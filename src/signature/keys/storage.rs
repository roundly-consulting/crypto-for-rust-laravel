//! Key material on a storage disk: read it, or generate it once under a lock.

use std::future::Future;

use zeroize::Zeroizing;

use crate::error::{KeyLoad, Result};

fn disk(disk: &str) -> Result<laravel::storage::Disk> {
    // Outside a running application there are no disks, and `laravel::storage` would panic.
    if !package_toolkit_for_rust_laravel::app::is_running() {
        return Err(
            KeyLoad::from(package_toolkit_for_rust_laravel::app::NoApplication::new(format!(
                "the storage disk [{disk}]"
            )))
            .into(),
        );
    }
    laravel::storage::disk(disk).map_err(|_| KeyLoad::UnknownDisk(disk.to_owned()).into())
}

/// The bytes at `path` on `disk`.
pub(crate) async fn read(disk_name: &str, path: &str) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = disk(disk_name)?.get(path).await.map_err(|_| KeyLoad::MissingFile {
        disk: disk_name.to_owned(),
        path: path.to_owned(),
    })?;
    Ok(Zeroizing::new(bytes.to_vec()))
}

/// The value of a config field that should hold key material.
pub(crate) fn config<'a>(name: &str, value: &'a package_toolkit_for_rust_laravel::config::Secret) -> Result<&'a str> {
    let text = value.expose();
    if text.trim().is_empty() {
        return Err(KeyLoad::MissingConfig(name.to_owned()).into());
    }
    Ok(text)
}

/// The raw key bytes of a config field: `base64:` followed by padded standard base64 (Laravel's
/// `APP_KEY` convention), or else the value's own bytes.
///
/// PHP reads the config string's bytes as they are; a PHP host decodes binary key material in its
/// config file. A Rust config value is UTF-8 text from the environment, so the prefix is how a host
/// hands over binary keys. Malformed base64 fails as `unreadable` does, the same error a wrong
/// length gives.
pub(crate) fn config_bytes(
    name: &str,
    value: &package_toolkit_for_rust_laravel::config::Secret,
    unreadable: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let text = config(name, value)?;
    match text.strip_prefix("base64:") {
        Some(encoded) => crate::codec::base64::decode(encoded)
            .map(Zeroizing::new)
            .map_err(|_| KeyLoad::Unreadable(unreadable.to_owned()).into()),
        None => Ok(Zeroizing::new(text.as_bytes().to_vec())),
    }
}

/// The bytes at `path`, generated and written first when there are none. Concurrent first boots
/// serialise on a lock file and re-check, so exactly one key is minted, and every caller reads
/// back what is stored.
pub(crate) async fn read_or_generate<F>(disk_name: &str, path: &str, generate: F) -> Result<Zeroizing<Vec<u8>>>
where
    F: FnOnce() -> Result<Zeroizing<Vec<u8>>>,
{
    let storage = disk(disk_name)?;
    if exists(&storage, disk_name, path).await? {
        return read(disk_name, path).await;
    }
    if is_public(disk_name) {
        return Err(KeyLoad::PublicDisk {
            disk: disk_name.to_owned(),
            path: path.to_owned(),
        }
        .into());
    }
    let lock = lock(disk_name, path).await?;
    let result = generate_unless_present(&storage, disk_name, path, generate).await;
    drop(lock);
    result
}

async fn generate_unless_present<F>(
    storage: &laravel::storage::Disk,
    disk_name: &str,
    path: &str,
    generate: F,
) -> Result<Zeroizing<Vec<u8>>>
where
    F: FnOnce() -> Result<Zeroizing<Vec<u8>>>,
{
    if !exists(storage, disk_name, path).await? {
        let contents = generate()?;
        storage
            .put(path, contents.to_vec())
            .await
            .map_err(|_| KeyLoad::Unwritable {
                disk: disk_name.to_owned(),
                path: path.to_owned(),
            })?;
    }
    read(disk_name, path).await
}

/// Whether `path` exists. A disk that can't tell is an error, never "missing": treating it as
/// missing would generate a key over the live one (PHP lets `UnableToCheckExistence` through).
async fn exists(storage: &laravel::storage::Disk, disk_name: &str, path: &str) -> Result<bool> {
    storage.exists(path).await.map_err(|_| {
        KeyLoad::Uncheckable {
            disk: disk_name.to_owned(),
            path: path.to_owned(),
        }
        .into()
    })
}

/// Whether `disk_name` serves its files to anyone: a public local disk (also as a read-through
/// disk's primary). PHP forces a generated key's visibility to private; Laravel Rust has no
/// visibility to set, and a public mount serves even an owner-only file, so such a disk is
/// refused instead.
fn is_public(disk_name: &str) -> bool {
    use laravel::config::filesystems::DiskConfig;

    let config = laravel::config();
    let mut name = disk_name;
    // A read-through chain can't loop forever: there are only so many disks.
    for _ in 0..=config.filesystems.disks.len() {
        match config.filesystems.disks.get(name) {
            Some(DiskConfig::Local(local)) => return local.public,
            Some(DiskConfig::ReadThrough(read_through)) => name = &read_through.primary,
            _ => return false,
        }
    }
    false
}

/// An exclusive OS file lock, released on drop. On a local disk (also as a read-through disk's
/// primary) the lock file sits beside the key (`<key>.lock`), as in the PHP twin, so every process
/// and container sharing the key's directory takes the same lock. Any other disk locks in the
/// app's own `storage/framework/crypto-locks` directory (owner-only), keyed by disk and path. The
/// shared temp directory is never used: any local user could pre-create or symlink a lock there
/// and block or redirect key generation.
fn lock(disk_name: &str, path: &str) -> impl Future<Output = Result<std::fs::File>> + Send {
    let location = beside_the_key(disk_name, path);
    let key =
        crate::codec::hex::encode(crate::hash::HashAlgorithm::Sha256.hash(format!("{disk_name}\0{path}").as_bytes()));
    let directory = laravel::config().app.storage_path("framework/crypto-locks");
    let unlockable = KeyLoad::Unlockable {
        disk: disk_name.to_owned(),
        path: path.to_owned(),
    };
    async move {
        tokio::task::spawn_blocking(move || {
            let file = match location {
                Some((key_directory, name)) => {
                    // The key's own directory (created as the disk would), resolved, so a disk
                    // root behind a symlink still locks; the lock file itself is checked as ever.
                    std::fs::create_dir_all(&key_directory).ok()?;
                    let resolved = std::fs::canonicalize(&key_directory).ok()?;
                    private_lock_file(&resolved, &name).ok()?
                }
                None => private_lock_file(&directory, &format!("crypto-key-{key}.lock")).ok()?,
            };
            file.lock().ok()?;
            Some(file)
        })
        .await
        .ok()
        .flatten()
        .ok_or_else(|| unlockable.into())
    }
}

/// The directory and lock file name beside the key at `path` on a local disk; `None` for any
/// other disk, and for a path that isn't plainly relative (the disk refuses those anyway).
fn beside_the_key(disk_name: &str, path: &str) -> Option<(std::path::PathBuf, String)> {
    use laravel::config::filesystems::DiskConfig;
    use std::path::{Component, Path};

    let config = laravel::config();
    let mut name = disk_name;
    let mut root = None;
    for _ in 0..=config.filesystems.disks.len() {
        match config.filesystems.disks.get(name)? {
            DiskConfig::Local(local) => {
                root = Some(config.app.base_path.join(&local.root));
                break;
            }
            DiskConfig::ReadThrough(read_through) => name = &read_through.primary,
            _ => return None,
        }
    }
    let relative = Path::new(path);
    if relative.components().next().is_none()
        || !relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return None;
    }
    let key = root?.join(relative);
    let file = key.file_name()?.to_str()?;
    Some((key.parent()?.to_path_buf(), format!("{file}.lock")))
}

/// Opens (creating it owner-only first, `O_CREAT | O_EXCL`) the regular file `name` in the
/// owner-only `directory`. Neither the directory nor the file may be a symlink, and the file opened
/// must be the one checked, so a swap between the check and the open is refused too.
fn private_lock_file(directory: &std::path::Path, name: &str) -> std::io::Result<std::fs::File> {
    use std::io::{Error, ErrorKind};

    let refused = || Error::new(ErrorKind::PermissionDenied, "not a private lock file");
    create_private_directory(directory)?;
    if !std::fs::symlink_metadata(directory)?.file_type().is_dir() {
        return Err(refused());
    }
    let file = directory.join(name);
    let mut create = std::fs::OpenOptions::new();
    // `create_new` is `O_CREAT | O_EXCL`, which never follows a symlink, even a dangling one.
    create.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut create, 0o600);
    match create.open(&file) {
        Ok(handle) => return Ok(handle),
        Err(error) if error.kind() != ErrorKind::AlreadyExists => return Err(error),
        Err(_) => {}
    }
    let checked = std::fs::symlink_metadata(&file)?;
    if !checked.file_type().is_file() {
        return Err(refused());
    }
    let handle = std::fs::OpenOptions::new().write(true).open(&file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let opened = handle.metadata()?;
        if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) {
            return Err(refused());
        }
    }
    Ok(handle)
}

/// `directory` and its missing parents; the lock directory itself is owner-only (`0700`).
fn create_private_directory(directory: &std::path::Path) -> std::io::Result<()> {
    if let Some(parent) = directory.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}
