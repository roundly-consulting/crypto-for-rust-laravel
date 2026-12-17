//! JWS signature algorithms, signers and verifiers over keys, on `aws-lc-rs`.

pub mod ec_der;
pub mod keys;
mod signers;

use serde::{Deserialize, Serialize};

pub use ec_der::DerCodec;
pub use keys::PublicKey;
pub use signers::{EdDsa, Es, Hs, KeyVerifier, Rs};

use crate::error::Result;

/// A JWS signature algorithm (RFC 7518). Serialized as its JOSE name (`RS256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Algorithm {
    /// HMAC SHA-256.
    HS256,
    /// HMAC SHA-384.
    HS384,
    /// HMAC SHA-512.
    HS512,
    /// RSASSA-PKCS1-v1_5 SHA-256.
    RS256,
    /// RSASSA-PKCS1-v1_5 SHA-384.
    RS384,
    /// RSASSA-PKCS1-v1_5 SHA-512.
    RS512,
    /// ECDSA P-256 SHA-256.
    ES256,
    /// ECDSA P-384 SHA-384.
    ES384,
    /// ECDSA P-521 SHA-512.
    ES512,
    /// Ed25519.
    EdDSA,
}

impl Algorithm {
    /// Every algorithm, in PHP's case order.
    pub const ALL: [Self; 10] = [
        Self::HS256,
        Self::HS384,
        Self::HS512,
        Self::RS256,
        Self::RS384,
        Self::RS512,
        Self::ES256,
        Self::ES384,
        Self::ES512,
        Self::EdDSA,
    ];

    /// The JOSE name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HS256 => "HS256",
            Self::HS384 => "HS384",
            Self::HS512 => "HS512",
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::ES512 => "ES512",
            Self::EdDSA => "EdDSA",
        }
    }

    /// The algorithm for a JOSE name (exact, case-sensitive).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| algorithm.as_str() == name)
    }

    /// Whether it is an HMAC algorithm.
    pub fn is_hmac(self) -> bool {
        matches!(self, Self::HS256 | Self::HS384 | Self::HS512)
    }

    /// Whether it is a public-key algorithm.
    pub fn is_asymmetric(self) -> bool {
        !self.is_hmac()
    }

    /// The hash it uses (`EdDSA` reports SHA-512, as PHP does).
    pub fn hash(self) -> crate::hash::HashAlgorithm {
        use crate::hash::HashAlgorithm;
        match self {
            Self::HS256 | Self::RS256 | Self::ES256 => HashAlgorithm::Sha256,
            Self::HS384 | Self::RS384 | Self::ES384 => HashAlgorithm::Sha384,
            Self::HS512 | Self::RS512 | Self::ES512 | Self::EdDSA => HashAlgorithm::Sha512,
        }
    }
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Produces signatures.
pub trait Signer: Send + Sync {
    /// The algorithm it signs with.
    fn algorithm(&self) -> Algorithm;

    /// Signs `message`.
    ///
    /// # Errors
    ///
    /// Fails when the key can't sign (a public key, or an unsupported curve).
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
}

/// Checks signatures. Every failure, malformed input included, is `false`.
pub trait Verifier: Send + Sync {
    /// The algorithm it verifies.
    fn algorithm(&self) -> Algorithm;

    /// Whether `signature` is valid for `message`.
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}
