//! Key material on a storage disk: read it, or generate it once under a lock.

use std::future::Future;

use zeroize::Zeroizing;

use crate::error::{KeyLoad, Result};

fn disk(disk: &str) -> Result<laravel::storage::Disk> {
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

/// The bytes at `path`, generated and written first when there are none. Concurrent first boots
/// serialise on a lock file and re-check, so exactly one key is minted, and every caller reads
/// back what is stored.
pub(crate) async fn read_or_generate<F>(disk_name: &str, path: &str, generate: F) -> Result<Zeroizing<Vec<u8>>>
where
    F: FnOnce() -> Result<Zeroizing<Vec<u8>>>,
{
    let storage = disk(disk_name)?;
    if storage.exists(path).await.unwrap_or(false) {
        return read(disk_name, path).await;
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
    if !storage.exists(path).await.unwrap_or(false) {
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

/// An exclusive OS file lock in the system temp directory, keyed by disk and path. Released on
/// drop.
fn lock(disk_name: &str, path: &str) -> impl Future<Output = Result<std::fs::File>> + Send {
    let key =
        crate::codec::hex::encode(crate::hash::HashAlgorithm::Sha256.hash(format!("{disk_name}\0{path}").as_bytes()));
    let file = std::env::temp_dir().join(format!("crypto-key-{key}.lock"));
    let unlockable = KeyLoad::Unlockable {
        disk: disk_name.to_owned(),
        path: path.to_owned(),
    };
    async move {
        tokio::task::spawn_blocking(move || {
            let handle = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&file)
                .ok()?;
            handle.lock().ok()?;
            Some(handle)
        })
        .await
        .ok()
        .flatten()
        .ok_or_else(|| unlockable.into())
    }
}
