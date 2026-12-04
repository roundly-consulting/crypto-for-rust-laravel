use crate::codec::hex;
use crate::error::{Result, WeakKey};
use crate::hash::{HashAlgorithm, constant_time_equals};

/// HMAC over one hash. An empty key is refused when signing and fails verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hmac {
    algorithm: HashAlgorithm,
}

impl Hmac {
    /// HMAC over `algorithm`.
    pub fn new(algorithm: HashAlgorithm) -> Self {
        Self { algorithm }
    }

    /// The raw MAC of `message` under `key`.
    ///
    /// Fails with [`WeakKey::EmptySecret`] on an empty key.
    pub fn sign(&self, message: impl AsRef<[u8]>, key: impl AsRef<[u8]>) -> Result<Vec<u8>> {
        let key = key.as_ref();
        if key.is_empty() {
            return Err(WeakKey::EmptySecret.into());
        }
        Ok(self.algorithm.mac(key, message.as_ref()))
    }

    /// The lower-case hex MAC of `message` under `key`.
    ///
    /// Fails with [`WeakKey::EmptySecret`] on an empty key.
    pub fn sign_hex(&self, message: impl AsRef<[u8]>, key: impl AsRef<[u8]>) -> Result<String> {
        self.sign(message, key).map(hex::encode)
    }

    /// Whether `signature` is the raw MAC of `message` under `key`, compared in constant time.
    /// An empty key never verifies.
    pub fn verify(&self, message: impl AsRef<[u8]>, signature: impl AsRef<[u8]>, key: impl AsRef<[u8]>) -> bool {
        self.sign(message, key)
            .is_ok_and(|expected| constant_time_equals(expected, signature))
    }
}
