//! Regressions from the wave 2a dual review. Every expected verdict below was checked against
//! the PHP twin (`crypto-for-laravel`, PHP 8.5 + OpenSSL 3.5) on the same bytes.

mod common;

use std::time::{Duration, Instant};

use common::{DIR, golden, text};
use crypto_for_rust_laravel::codec::{base64, hex};
use crypto_for_rust_laravel::cose::CborDecoder;
use crypto_for_rust_laravel::error::{KeyLoad, MalformedCertificate};
use crypto_for_rust_laravel::jose::{Claims, Json, JsonObject, Jwk};
use crypto_for_rust_laravel::signature::keys::{EcKey, RsaKey};
use crypto_for_rust_laravel::x509::Certificate;
use crypto_for_rust_laravel::{CryptoError, CryptoServiceProvider, crypto};
use laravel::config::filesystems::LocalDisk;
use laravel::storage;
use laravel::testing::prelude::*;

fn create() -> Application {
    testing_for_rust_laravel::app::configure(DIR, CryptoServiceProvider).create()
}

/// A local disk `keys` in a fresh directory, which the test owns.
fn keys_root() -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("crypto-hardening-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("keys")).expect("creates the disk root");
    root
}

fn create_with_a_keys_disk() -> Application {
    let root = keys_root();
    testing_for_rust_laravel::app::configure(DIR, CryptoServiceProvider)
        .with_config(move |config, _| {
            config.filesystems.add_disk("keys", LocalDisk::new(root.clone()));
        })
        .create()
}

fn pem_to_hex(pem: &str) -> String {
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    hex::encode(base64::decode(&body).expect("base64"))
}

fn hex_to_pem(label: &str, hex_der: &str) -> String {
    let encoded = base64::encode(hex::decode(hex_der).expect("hex"));
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).expect("ascii"))
        .collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// `hex` with the bytes at `needle` (hex) replaced by `replacement`; `needle` must occur.
fn patch(hex_der: &str, needle: &str, replacement: &str) -> String {
    assert!(hex_der.contains(needle), "{needle} is not in the DER");
    hex_der.replacen(needle, replacement, 1)
}

fn leaf_hex() -> String {
    pem_to_hex(text(&golden("x509")["minted"], "leaf"))
}

fn certificate_error(hex_der: &str) -> Option<CryptoError> {
    Certificate::from_der(hex::decode(hex_der).expect("hex")).err()
}

#[laravel::test(app = create_with_a_keys_disk)]
async fn a_failed_existence_check_never_overwrites_the_key(_app: Application) -> laravel::Result<()> {
    // A symlink the local disk refuses to follow: `exists` errors, while a write would replace it.
    let root = keys_root_of_current_test();
    let outside = root.with_extension("outside");
    std::fs::write(&outside, b"the live key").expect("writes the live key");
    std::os::unix::fs::symlink(&outside, root.join("keys/jwt.pem")).expect("links the key");
    assert!(storage::disk("keys")?.exists("keys/jwt.pem").await.is_err());

    let result = crypto()
        .keys()
        .hmac()
        .from_storage_or_generate("keys", "keys/jwt.pem", 32)
        .await;
    assert!(result.is_err(), "a key was generated over an unreadable path");
    assert!(
        std::fs::symlink_metadata(root.join("keys/jwt.pem"))
            .expect("still there")
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read(&outside).expect("reads"), b"the live key");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&outside);
    Ok(())
}

fn keys_root_of_current_test() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("crypto-hardening-{}", std::process::id()))
}

#[laravel::test(app = create)]
async fn private_key_material_is_never_written_to_a_public_disk(_app: Application) -> laravel::Result<()> {
    let disk = storage::fake("public")?;
    let result = crypto()
        .keys()
        .ec()
        .from_storage_or_generate("public", "keys/jwt.pem", "P-256")
        .await;
    assert!(
        matches!(result, Err(CryptoError::KeyLoad(KeyLoad::PublicDisk { .. }))),
        "{result:?}"
    );
    disk.assert_missing("keys/jwt.pem").await;
    let result = crypto()
        .keys()
        .hmac()
        .from_storage_or_generate("public", "hmac.key", 32)
        .await;
    assert!(matches!(result, Err(CryptoError::KeyLoad(KeyLoad::PublicDisk { .. }))));
    Ok(())
}

#[test]
fn a_large_cbor_map_decodes_in_linear_time() {
    let entries: u32 = 100_000;
    let mut bytes = vec![0xBA];
    bytes.extend(entries.to_be_bytes());
    for index in 0..entries {
        bytes.push(0x1A);
        bytes.extend((70_000 + index).to_be_bytes());
        bytes.push(0x00);
    }
    let started = Instant::now();
    assert!(CborDecoder.decode(&bytes).is_ok());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "took {:?}",
        started.elapsed()
    );
}

#[test]
fn an_infinite_integer_claim_reports_the_range() {
    let Some(Json::Object(object)) = Json::parse(r#"{"exp":1e400}"#) else {
        panic!("an object");
    };
    let error = Claims::new(object).int("exp").expect_err("not an i64");
    assert_eq!(
        error.to_string(),
        "Claim [exp] is not an integer within the 64-bit integer range."
    );
    let _ = JsonObject::new();
}

#[test]
fn pem_tolerates_trailing_whitespace_and_a_bom_like_openssl() {
    let keys = golden("keys");
    let public = text(&keys["ec"]["P-256"], "public");
    let expected = EcKey::public(public).expect("reads").public_pem();
    for variant in [
        public.replacen("-----BEGIN PUBLIC KEY-----", "-----BEGIN PUBLIC KEY----- ", 1),
        public.replace('\n', " \n"),
        public.replace('\n', "\t\n"),
        format!("\u{feff}{public}"),
    ] {
        let key = EcKey::public(&variant).unwrap_or_else(|error| panic!("{variant:?}: {error}"));
        assert_eq!(key.public_pem(), expected);
    }
    let x509 = golden("x509");
    let leaf = text(&x509["minted"], "leaf");
    assert!(Certificate::from_pem(leaf.replace('\n', " \n")).is_ok());
}

#[test]
fn floats_on_a_shortest_digit_tie_print_as_php_does() {
    for (bits, php) in [
        (0x42e8_91f3_616c_9064_u64, "216121060582531.12"),
        (0xc311_5d70_baee_d8a9, "-1221953339504170.2"),
        (0x42ad_b131_2369_3220, "16323435410585.062"),
    ] {
        assert_eq!(Json::Float(f64::from_bits(bits)).to_php_json().as_deref(), Some(php));
    }
    assert_eq!(Json::Float(0.1).to_php_json().as_deref(), Some("0.1"));
    assert_eq!(Json::Float(1.5e300).to_php_json().as_deref(), Some("1.5e+300"));
}

#[test]
fn utc_time_years_below_68_are_this_century_like_php() {
    let patched = patch(&leaf_hex(), "170d323731323034", "170d363631323034");
    let certificate = Certificate::from_der(hex::decode(&patched).expect("hex")).expect("reads");
    assert_eq!(certificate.not_after().as_second(), 3_058_714_018);
}

#[test]
fn certificates_openssl_refuses_are_refused() {
    let leaf = leaf_hex();
    let cn = format!("0c18{}", hex::encode(b"leaf"));
    let unreadable = [
        // A UTF8String CN that is not UTF-8.
        patch(&leaf, &cn, &format!("0c1888{}", &hex::encode(b"leaf")[2..])),
        // A padded attribute OID.
        patch(&leaf, &format!("0603550403{cn}"), &format!("0603800403{cn}")),
        // An OCTET STRING, a context tag and a VisibleString as a name value.
        patch(&leaf, &cn, &format!("0418{}", &cn[4..])),
        patch(&leaf, &cn, &format!("8018{}", &cn[4..])),
        patch(&leaf, &cn, &format!("1a18{}", &cn[4..])),
        // A UniversalString whose units are not characters.
        patch(&leaf, &cn, &format!("1c18{}", &cn[4..])),
        // A padded signature-algorithm OID.
        patch(&leaf, "06082a8648ce3d040302", "06082a8048ce3d040302"),
        // An SPKI BIT STRING with 9 unused bits.
        patch(&leaf, "05000382010f00", "05000382010f09"),
    ];
    for (index, der) in unreadable.iter().enumerate() {
        assert!(
            matches!(
                certificate_error(der),
                Some(CryptoError::MalformedCertificate(MalformedCertificate::Unreadable))
            ),
            "case {index}: {:?}",
            certificate_error(der)
        );
    }
    // Unused bits on the signature BIT STRING with non-zero padding: OpenSSL rewrites it.
    let signature = leaf.rfind("300a06082a8648ce3d040302").expect("the outer algorithm") + 24;
    let mut padded = leaf.clone();
    padded.replace_range(signature + 4..signature + 6, "04");
    padded.replace_range(padded.len() - 2.., "ff");
    assert!(matches!(
        certificate_error(&padded),
        Some(CryptoError::MalformedCertificate(MalformedCertificate::NotExactDer))
    ));
    // OpenSSL reads these, and so does the port.
    for der in [
        patch(&leaf, &cn, &format!("1418{}", &cn[4..])),
        patch(&leaf, &cn, &format!("0718{}", &cn[4..])),
        patch(&leaf, &cn, &format!("1e18{}", &cn[4..])),
        patch(&leaf, "05000382010f00", "05000382010f01"),
    ] {
        assert!(certificate_error(&der).is_none(), "{:?}", certificate_error(&der));
    }
    // A key read from such a certificate is refused too.
    let bad = patch(&leaf, &cn, &format!("0418{}", &cn[4..]));
    assert!(RsaKey::public(hex_to_pem("CERTIFICATE", &bad)).is_err());
}

#[test]
fn key_containers_must_be_universal_sequences() {
    let keys = golden("keys");
    let ec_public = pem_to_hex(text(&keys["ec"]["P-256"], "public"));
    let ec_private = pem_to_hex(text(&keys["ec"]["P-256"], "private"));
    let rsa_public = pem_to_hex(text(&keys["rsa"], "public"));
    let rsa_private = pem_to_hex(text(&keys["rsa"], "private"));
    let replace_at = |der: &str, at: usize, byte: &str| {
        let mut der = der.to_owned();
        der.replace_range(at..at + 2, byte);
        der
    };
    assert!(EcKey::public(hex_to_pem("PUBLIC KEY", &replace_at(&ec_public, 0, "b0"))).is_err());
    assert!(EcKey::public(hex_to_pem("PUBLIC KEY", &replace_at(&ec_public, 4, "a0"))).is_err());
    assert!(RsaKey::public(hex_to_pem("PUBLIC KEY", &replace_at(&rsa_public, 0, "70"))).is_err());
    assert!(EcKey::private(hex_to_pem("PRIVATE KEY", &replace_at(&ec_private, 0, "e4"))).is_err());
    assert!(EcKey::private(hex_to_pem("PRIVATE KEY", &replace_at(&ec_private, 12, "a0"))).is_err());
    let sec1 = ec_private.find("046d306b").expect("the SEC1 key") + 4;
    assert!(EcKey::private(hex_to_pem("PRIVATE KEY", &replace_at(&ec_private, sec1, "b0"))).is_err());
    let pkcs1 = rsa_private.find("048204a7308204a3").expect("the PKCS#1 key") + 8;
    assert!(RsaKey::private(hex_to_pem("PRIVATE KEY", &replace_at(&rsa_private, pkcs1, "b0"))).is_err());
    let null = rsa_private.find("06092a864886f70d0101010500").expect("the algorithm") + 22;
    assert!(RsaKey::private(hex_to_pem("PRIVATE KEY", &replace_at(&rsa_private, null, "00"))).is_err());
    assert!(RsaKey::private(hex_to_pem("RSA PRIVATE KEY", &rsa_private[pkcs1..])).is_ok());
}

#[test]
fn jwk_json_errors_carry_php_messages() {
    for (document, message) in [
        (r#"{"kty":""#, "Control character error, possibly incorrectly encoded"),
        (
            r#"{"kty":"\ud83d\u123"}"#,
            "Single unpaired UTF-16 surrogate in unicode escape",
        ),
        (r#"{"kty":["EC"}"#, "State mismatch (invalid or malformed JSON)"),
        (r#"{"kty":"EC"]"#, "State mismatch (invalid or malformed JSON)"),
        ("[}", "State mismatch (invalid or malformed JSON)"),
        ("{]", "State mismatch (invalid or malformed JSON)"),
        (
            r#"{"kty":"\ud83d\n"}"#,
            "Single unpaired UTF-16 surrogate in unicode escape",
        ),
        ("[1,}", "Syntax error"),
        (r#"{"kty":"\"#, "Syntax error"),
    ] {
        let error = Jwk::from_json(document).expect_err(document).to_string();
        assert!(error.contains(message), "{document}: {error}");
    }
}

/// An app whose base path (and so storage path) is a fresh directory the test owns.
fn base_root(test: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("crypto-hardening-{test}-{}", std::process::id()))
}

fn create_for_the_planted_lock() -> Application {
    create_with_a_private_base_path(base_root("planted"))
}

fn create_for_the_private_lock() -> Application {
    create_with_a_private_base_path(base_root("private"))
}

fn create_with_a_private_base_path(root: std::path::PathBuf) -> Application {
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("creates the base path");
    testing_for_rust_laravel::app::configure(DIR, CryptoServiceProvider)
        .with_config(move |config, _| config.app.base_path = root.clone())
        .create()
}

/// The lock file the shared temp directory held before: anyone on the host could create it.
fn old_temp_lock(disk: &str, path: &str) -> std::path::PathBuf {
    let key = hex::encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        format!("{disk}\0{path}").as_bytes(),
    ));
    std::env::temp_dir().join(format!("crypto-key-{key}.lock"))
}

#[laravel::test(app = create_for_the_planted_lock)]
async fn a_lock_planted_in_the_shared_temp_dir_neither_blocks_nor_redirects(_app: Application) -> laravel::Result<()> {
    let _disk = storage::fake("local")?;
    // A held lock on the old path: generation used to wait on it forever.
    let held = old_temp_lock("local", "held.key");
    let _ = std::fs::remove_file(&held);
    let holder = std::fs::File::create(&held).expect("creates the planted lock");
    holder.lock().expect("holds it");
    let generated = tokio::time::timeout(
        Duration::from_secs(5),
        crypto().keys().hmac().from_storage_or_generate("local", "held.key", 32),
    )
    .await;
    assert!(matches!(generated, Ok(Ok(_))), "a planted lock blocked generation");
    drop(holder);
    let _ = std::fs::remove_file(&held);

    // A dangling symlink on the old path: opening it used to create the file it points to.
    let linked = old_temp_lock("local", "linked.key");
    let target = base_root("planted").with_extension("target");
    let _ = std::fs::remove_file(&linked);
    let _ = std::fs::remove_file(&target);
    std::os::unix::fs::symlink(&target, &linked).expect("plants the symlink");
    crypto()
        .keys()
        .hmac()
        .from_storage_or_generate("local", "linked.key", 32)
        .await?;
    assert!(!target.exists(), "the lock followed a planted symlink");
    let _ = std::fs::remove_file(&linked);
    let _ = std::fs::remove_dir_all(base_root("planted"));
    Ok(())
}

#[laravel::test(app = create_for_the_private_lock)]
async fn the_lock_file_is_owner_only_and_never_a_symlink(_app: Application) -> laravel::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    // A local disk: the lock sits beside the key, owner-only.
    let root = laravel::config().app.base_path.join(local_root());
    crypto()
        .keys()
        .hmac()
        .from_storage_or_generate("local", "one.key", 32)
        .await?;
    let lock = std::fs::symlink_metadata(root.join("one.key.lock")).expect("the lock file");
    assert!(lock.file_type().is_file());
    assert_eq!(lock.permissions().mode() & 0o777, 0o600);
    assert!(!base_root("private").join("storage/framework/crypto-locks").exists());

    // A symlink in the lock's place is refused, and its target is never created.
    let target = base_root("private").with_extension("target");
    let _ = std::fs::remove_file(&target);
    std::os::unix::fs::symlink(&target, root.join("two.key.lock")).expect("plants");
    let result = crypto()
        .keys()
        .hmac()
        .from_storage_or_generate("local", "two.key", 32)
        .await;
    assert!(
        matches!(result, Err(CryptoError::KeyLoad(KeyLoad::Unlockable { .. }))),
        "{result:?}"
    );
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(base_root("private"));
    Ok(())
}

/// The `local` disk's configured root.
fn local_root() -> std::path::PathBuf {
    match laravel::config().filesystems.disks.get("local") {
        Some(laravel::config::filesystems::DiskConfig::Local(local)) => local.root.clone(),
        other => panic!("the local disk: {other:?}"),
    }
}

/// Two apps with their own storage paths share one local key disk (`shared`), as two hosts or
/// containers mounting one key volume do.
fn create_on_the_shared_key_disk(app: &str) -> Application {
    let root = base_root("beside");
    let base = root.join(app);
    std::fs::create_dir_all(&base).expect("creates the base path");
    let shared = root.join("shared");
    testing_for_rust_laravel::app::configure(DIR, CryptoServiceProvider)
        .with_config(move |config, _| {
            config.app.base_path = base.clone();
            config.filesystems.disks.insert(
                "keys".to_owned(),
                laravel::config::filesystems::DiskConfig::Local(LocalDisk::new(shared.clone())),
            );
        })
        .create()
}

fn create_on_the_shared_key_disk_a() -> Application {
    let _ = std::fs::remove_dir_all(base_root("beside"));
    create_on_the_shared_key_disk("a")
}

#[laravel::test(app = create_on_the_shared_key_disk_a)]
async fn cr1_a_local_disks_lock_sits_beside_the_key(_app: Application) -> laravel::Result<()> {
    crypto()
        .keys()
        .hmac()
        .from_storage_or_generate("keys", "jwt/signing.key", 32)
        .await?;
    let root = base_root("beside");
    let lock = root.join("shared/jwt/signing.key.lock");
    let metadata = std::fs::symlink_metadata(&lock).expect("the lock beside the key");
    assert!(metadata.file_type().is_file());
    // Not in the app's own storage, which another host or container doesn't share.
    assert!(!root.join("a/storage/framework/crypto-locks").exists());

    // The other app, with its own storage path, contends for the same lock file.
    let other = create_on_the_shared_key_disk("b");
    let held = std::fs::OpenOptions::new().write(true).open(&lock)?;
    held.lock()?;
    let read = async || {
        crypto()
            .keys()
            .hmac()
            .from_storage_or_generate("keys", "jwt/signing.key", 32)
            .await
            .map(|_| ())
    };
    // The key exists by now, so only a generation would lock: plant a missing key's case.
    std::fs::remove_file(root.join("shared/jwt/signing.key"))?;
    let blocked = tokio::time::timeout(Duration::from_millis(300), other.scope(read)).await;
    assert!(blocked.is_err(), "the other app didn't wait for the lock");
    drop(held);
    other.scope(read).await?;
    let _ = std::fs::remove_dir_all(root);
    Ok(())
}
