//! The manager's `keys()` sub-accessors: one place per key kind to read, load and generate.

use package_toolkit_for_rust_laravel::config::Secret;
use zeroize::Zeroizing;

use crate::error::Result;
use crate::signature::keys::{EcKey, HmacSecret, OkpKey, RsaKey, storage};

/// Key loaders by kind: `crypto().keys().rsa().private(pem)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Keys;

impl Keys {
    /// RSA keys.
    pub fn rsa(&self) -> RsaKeys {
        RsaKeys
    }

    /// EC keys.
    pub fn ec(&self) -> EcKeys {
        EcKeys
    }

    /// Ed25519 keys.
    pub fn ed25519(&self) -> Ed25519Keys {
        Ed25519Keys
    }

    /// HMAC secrets.
    pub fn hmac(&self) -> HmacSecrets {
        HmacSecrets
    }
}

/// RSA key loaders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RsaKeys;

impl RsaKeys {
    /// See [`RsaKey::public`].
    pub fn public(&self, pem: impl AsRef<[u8]>) -> Result<RsaKey> {
        RsaKey::public(pem)
    }

    /// See [`RsaKey::private`].
    pub fn private(&self, pem: impl AsRef<[u8]>) -> Result<RsaKey> {
        RsaKey::private(pem)
    }

    /// See [`RsaKey::from_modulus_exponent`].
    pub fn from_modulus_exponent(&self, modulus: &[u8], exponent: &[u8]) -> Result<RsaKey> {
        RsaKey::from_modulus_exponent(modulus, exponent)
    }

    /// See [`RsaKey::generate`].
    pub fn generate(&self, bits: usize) -> Result<RsaKey> {
        RsaKey::generate(bits)
    }

    /// The public key stored at `path` on `disk`.
    ///
    /// Fails on an unknown disk, a missing file, and as [`RsaKey::public`] does.
    pub async fn public_from_storage(&self, disk: &str, path: &str) -> Result<RsaKey> {
        RsaKey::public(storage::read(disk, path).await?)
    }

    /// The private key stored at `path` on `disk`.
    ///
    /// Fails on an unknown disk, a missing file, and as [`RsaKey::private`] does.
    pub async fn private_from_storage(&self, disk: &str, path: &str) -> Result<RsaKey> {
        RsaKey::private(storage::read(disk, path).await?)
    }

    /// The public key in a config field (`name` is reported when it is blank).
    ///
    /// Fails on a blank value, and as [`RsaKey::public`] does.
    pub fn public_from_config(&self, name: &str, value: &Secret) -> Result<RsaKey> {
        RsaKey::public(storage::config(name, value)?)
    }

    /// The private key in a config field.
    ///
    /// Fails on a blank value, and as [`RsaKey::private`] does.
    pub fn private_from_config(&self, name: &str, value: &Secret) -> Result<RsaKey> {
        RsaKey::private(storage::config(name, value)?)
    }

    /// The private key at `path` on `disk`, generated (`bits` bits) and stored owner-only first
    /// when there is none. Concurrent first boots mint exactly one key.
    ///
    /// Fails on an unknown disk, a lock or write failure, and as [`RsaKey::private`] does.
    pub async fn from_storage_or_generate(&self, disk: &str, path: &str, bits: usize) -> Result<RsaKey> {
        let pem = storage::read_or_generate(disk, path, || {
            Ok(Zeroizing::new(
                RsaKey::generate(bits)?.private_pem()?.as_bytes().to_vec(),
            ))
        })
        .await?;
        RsaKey::private(pem)
    }
}

/// EC key loaders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EcKeys;

impl EcKeys {
    /// See [`EcKey::public`].
    pub fn public(&self, pem: impl AsRef<[u8]>) -> Result<EcKey> {
        EcKey::public(pem)
    }

    /// See [`EcKey::private`].
    pub fn private(&self, pem: impl AsRef<[u8]>) -> Result<EcKey> {
        EcKey::private(pem)
    }

    /// See [`EcKey::from_coordinates`].
    pub fn from_coordinates(&self, x: &[u8], y: &[u8], curve: &str) -> Result<EcKey> {
        EcKey::from_coordinates(x, y, curve)
    }

    /// See [`EcKey::generate`].
    pub fn generate(&self, curve: &str) -> Result<EcKey> {
        EcKey::generate(curve)
    }

    /// The public key stored at `path` on `disk`.
    ///
    /// Fails on an unknown disk, a missing file, and as [`EcKey::public`] does.
    pub async fn public_from_storage(&self, disk: &str, path: &str) -> Result<EcKey> {
        EcKey::public(storage::read(disk, path).await?)
    }

    /// The private key stored at `path` on `disk`.
    ///
    /// Fails on an unknown disk, a missing file, and as [`EcKey::private`] does.
    pub async fn private_from_storage(&self, disk: &str, path: &str) -> Result<EcKey> {
        EcKey::private(storage::read(disk, path).await?)
    }

    /// The public key in a config field.
    ///
    /// Fails on a blank value, and as [`EcKey::public`] does.
    pub fn public_from_config(&self, name: &str, value: &Secret) -> Result<EcKey> {
        EcKey::public(storage::config(name, value)?)
    }

    /// The private key in a config field.
    ///
    /// Fails on a blank value, and as [`EcKey::private`] does.
    pub fn private_from_config(&self, name: &str, value: &Secret) -> Result<EcKey> {
        EcKey::private(storage::config(name, value)?)
    }

    /// The private key at `path` on `disk`, generated on `curve` first when there is none.
    ///
    /// Fails on an unknown disk, a lock or write failure, and as [`EcKey::private`] does.
    pub async fn from_storage_or_generate(&self, disk: &str, path: &str, curve: &str) -> Result<EcKey> {
        let pem = storage::read_or_generate(disk, path, || {
            Ok(Zeroizing::new(
                EcKey::generate(curve)?.private_pem()?.as_bytes().to_vec(),
            ))
        })
        .await?;
        EcKey::private(pem)
    }
}

/// Ed25519 key loaders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ed25519Keys;

impl Ed25519Keys {
    /// See [`OkpKey::ed25519`].
    pub fn public(&self, raw: impl AsRef<[u8]>) -> Result<OkpKey> {
        OkpKey::ed25519(raw)
    }

    /// See [`OkpKey::from_secret_key`].
    pub fn private(&self, secret: impl AsRef<[u8]>) -> Result<OkpKey> {
        OkpKey::from_secret_key(secret)
    }

    /// See [`OkpKey::generate`].
    pub fn generate(&self) -> Result<OkpKey> {
        OkpKey::generate()
    }

    /// The raw public key stored at `path` on `disk`.
    ///
    /// Fails on an unknown disk, a missing file, and a length other than 32.
    pub async fn public_from_storage(&self, disk: &str, path: &str) -> Result<OkpKey> {
        OkpKey::ed25519(storage::read(disk, path).await?)
    }

    /// The 64-byte secret key stored at `path` on `disk`.
    ///
    /// Fails on an unknown disk, a missing file, and as [`OkpKey::from_secret_key`] does.
    pub async fn private_from_storage(&self, disk: &str, path: &str) -> Result<OkpKey> {
        OkpKey::from_secret_key(storage::read(disk, path).await?)
    }

    /// The raw 32-byte public key in a config field.
    ///
    /// Write the key as `base64:` followed by its padded standard base64
    /// (`ED25519_PUBLIC=base64:…`). A value without the prefix is taken as the key's own bytes,
    /// as PHP reads its config string.
    ///
    /// Fails on a blank value, malformed base64 after the prefix, and a length other than 32.
    pub fn public_from_config(&self, name: &str, value: &Secret) -> Result<OkpKey> {
        OkpKey::ed25519(storage::config_bytes(name, value, "Ed25519 public")?)
    }

    /// The 64-byte libsodium secret key (`seed ‖ public`) in a config field.
    ///
    /// Write the key as `base64:` followed by its padded standard base64
    /// (`ED25519_SECRET=base64:…`). A value without the prefix is taken as the key's own bytes,
    /// as PHP reads its config string.
    ///
    /// Fails on a blank value, malformed base64 after the prefix, and as
    /// [`OkpKey::from_secret_key`] does.
    pub fn private_from_config(&self, name: &str, value: &Secret) -> Result<OkpKey> {
        OkpKey::from_secret_key(storage::config_bytes(name, value, "Ed25519 secret")?)
    }

    /// The secret key at `path` on `disk`, generated first when there is none.
    ///
    /// Fails on an unknown disk, a lock or write failure, and as [`OkpKey::from_secret_key`] does.
    pub async fn from_storage_or_generate(&self, disk: &str, path: &str) -> Result<OkpKey> {
        let secret = storage::read_or_generate(disk, path, || {
            let key = OkpKey::generate()?;
            Ok(Zeroizing::new(
                key.secret_key().map_or_default(|secret| secret.to_vec()),
            ))
        })
        .await?;
        OkpKey::from_secret_key(secret)
    }
}

/// HMAC secret loaders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HmacSecrets;

impl HmacSecrets {
    /// See [`HmacSecret::from_bytes`].
    pub fn from_bytes(&self, secret: impl AsRef<[u8]>) -> Result<HmacSecret> {
        HmacSecret::from_bytes(secret)
    }

    /// See [`HmacSecret::generate`].
    pub fn generate(&self, bytes: usize) -> Result<HmacSecret> {
        HmacSecret::generate(bytes)
    }

    /// The secret stored at `path` on `disk`.
    ///
    /// Fails on an unknown disk, a missing file, and as [`HmacSecret::from_bytes`] does.
    pub async fn from_storage(&self, disk: &str, path: &str) -> Result<HmacSecret> {
        HmacSecret::from_bytes(storage::read(disk, path).await?)
    }

    /// The secret in a config field.
    ///
    /// Fails on a blank value, and as [`HmacSecret::from_bytes`] does.
    pub fn from_config(&self, name: &str, value: &Secret) -> Result<HmacSecret> {
        HmacSecret::from_bytes(storage::config(name, value)?)
    }

    /// The secret at `path` on `disk`, generated (`bytes` bytes) first when there is none.
    ///
    /// Fails on an unknown disk, a lock or write failure, and as [`HmacSecret::from_bytes`] does.
    pub async fn from_storage_or_generate(&self, disk: &str, path: &str, bytes: usize) -> Result<HmacSecret> {
        let secret = storage::read_or_generate(disk, path, || {
            Ok(Zeroizing::new(HmacSecret::generate(bytes)?.expose().to_vec()))
        })
        .await?;
        HmacSecret::from_bytes(secret)
    }
}
