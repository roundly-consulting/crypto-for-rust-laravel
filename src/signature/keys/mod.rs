//! Keys: RSA, EC, Ed25519 (OKP) and HMAC secrets, read from PEM, raw bytes, storage or config.

mod accessors;
mod curve;
pub(crate) mod der;
mod ec;
mod hmac_secret;
pub(crate) mod nist;
mod okp;
mod rsa;
mod storage;

pub use accessors::{EcKeys, Ed25519Keys, HmacSecrets, Keys, RsaKeys};
pub use curve::EcCurve;
pub use ec::{EcCoordinates, EcKey};
pub use hmac_secret::HmacSecret;
pub use okp::OkpKey;
pub use rsa::RsaKey;

use crate::signature::{Algorithm, EdDsa, Es, Rs, Verifier};

/// A public key of any supported type: what a JWK, a COSE key or a certificate carries.
#[derive(Debug, Clone, PartialEq)]
pub enum PublicKey {
    /// RSA.
    Rsa(RsaKey),
    /// EC (P-256, P-384, P-521).
    Ec(EcKey),
    /// Ed25519.
    Okp(OkpKey),
}

impl PublicKey {
    /// The key's default JWS algorithm.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Rsa(key) => key.algorithm(),
            Self::Ec(key) => key.algorithm(),
            Self::Okp(key) => key.algorithm(),
        }
    }

    /// A verifier for the key's default algorithm.
    pub fn verifier(&self) -> Box<dyn Verifier> {
        match self {
            Self::Rsa(key) => Box::new(Rs::with_key(key.clone())),
            Self::Ec(key) => Box::new(Es::new(key.clone())),
            Self::Okp(key) => Box::new(EdDsa::new(key.clone())),
        }
    }

    /// The public key as `PUBLIC KEY` PEM.
    pub fn public_pem(&self) -> String {
        match self {
            Self::Rsa(key) => key.public_pem(),
            Self::Ec(key) => key.public_pem(),
            Self::Okp(key) => key.public_pem(),
        }
    }
}

impl From<RsaKey> for PublicKey {
    fn from(key: RsaKey) -> Self {
        Self::Rsa(key)
    }
}

impl From<EcKey> for PublicKey {
    fn from(key: EcKey) -> Self {
        Self::Ec(key)
    }
}

impl From<OkpKey> for PublicKey {
    fn from(key: OkpKey) -> Self {
        Self::Okp(key)
    }
}

/// The system CSPRNG as the `rand_core` RNG the `rsa` crate generates keys with.
pub(crate) struct Rng;

/// The system CSPRNG failed.
#[derive(Debug)]
pub(crate) struct RngFailure;

impl std::fmt::Display for RngFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the system CSPRNG failed")
    }
}

impl std::error::Error for RngFailure {}

impl rand_core::TryRng for Rng {
    type Error = RngFailure;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buffer = [0u8; 4];
        self.try_fill_bytes(&mut buffer)?;
        Ok(u32::from_le_bytes(buffer))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buffer = [0u8; 8];
        self.try_fill_bytes(&mut buffer)?;
        Ok(u64::from_le_bytes(buffer))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        crate::random::fill(destination).map_err(|_| RngFailure)
    }
}

impl rand_core::TryCryptoRng for Rng {}
