//! Digests, HMAC, HKDF and constant-time comparison, on `aws-lc-rs`.

mod digest;
mod hkdf;
mod hmac;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub use digest::Digest;
pub use hkdf::Hkdf;
pub use hmac::Hmac;

/// A hash function. The serialized value is PHP's (`sha256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    /// SHA-1: legacy, for interop only.
    Sha1,
    /// SHA-256.
    #[default]
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl HashAlgorithm {
    /// Every algorithm, in PHP's case order.
    pub const ALL: [Self; 4] = [Self::Sha1, Self::Sha256, Self::Sha384, Self::Sha512];

    /// The PHP backing value: `sha1`, `sha256`, `sha384` or `sha512`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// The algorithm for a PHP backing value.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| algorithm.as_str() == name)
    }

    /// Whether it is kept only for interop (SHA-1).
    pub fn is_legacy(self) -> bool {
        self == Self::Sha1
    }

    /// The digest size in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub(crate) fn digest_algorithm(self) -> &'static aws_lc_rs::digest::Algorithm {
        match self {
            Self::Sha1 => &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &aws_lc_rs::digest::SHA256,
            Self::Sha384 => &aws_lc_rs::digest::SHA384,
            Self::Sha512 => &aws_lc_rs::digest::SHA512,
        }
    }

    pub(crate) fn hmac_algorithm(self) -> aws_lc_rs::hmac::Algorithm {
        match self {
            Self::Sha1 => aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => aws_lc_rs::hmac::HMAC_SHA256,
            Self::Sha384 => aws_lc_rs::hmac::HMAC_SHA384,
            Self::Sha512 => aws_lc_rs::hmac::HMAC_SHA512,
        }
    }

    /// The raw digest of `data`.
    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> {
        aws_lc_rs::digest::digest(self.digest_algorithm(), data)
            .as_ref()
            .to_vec()
    }

    /// The raw HMAC of `data` under `key` (any length, the empty key included).
    pub(crate) fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let key = aws_lc_rs::hmac::Key::new(self.hmac_algorithm(), key);
        aws_lc_rs::hmac::sign(&key, data).as_ref().to_vec()
    }
}

impl std::fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Compares a known secret with a user-supplied value in constant time.
///
/// An empty `known` never matches, so an unset secret can't be satisfied by an empty input.
pub fn constant_time_equals(known: impl AsRef<[u8]>, user: impl AsRef<[u8]>) -> bool {
    let known = known.as_ref();
    let user = user.as_ref();
    !known.is_empty() && known.len() == user.len() && bool::from(known.ct_eq(user))
}
