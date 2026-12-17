use std::fmt;
use std::sync::Arc;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use zeroize::Zeroizing;

use crate::asn1::pem;
use crate::error::{KeyLoad, Result};
use crate::hash::constant_time_equals;
use crate::signature::Algorithm;
use crate::signature::keys::der;

/// An Ed25519 key (the JOSE `OKP` type): a raw 32-byte public key, or a 64-byte libsodium
/// secret key (`seed ‖ public`) that can sign.
#[derive(Clone)]
pub struct OkpKey {
    public: [u8; 32],
    private: Option<Arc<OkpPrivate>>,
}

struct OkpPrivate {
    secret: Zeroizing<[u8; 64]>,
    pair: Ed25519KeyPair,
}

impl fmt::Debug for OkpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OkpKey")
            .field("public", &crate::codec::hex::encode(self.public))
            .field("private", &self.is_private())
            .finish()
    }
}

impl PartialEq for OkpKey {
    fn eq(&self, other: &Self) -> bool {
        self.public == other.public && self.is_private() == other.is_private()
    }
}

impl OkpKey {
    /// A public key from its 32 raw bytes.
    ///
    /// Fails on any other length.
    pub fn ed25519(public: impl AsRef<[u8]>) -> Result<Self> {
        let public = public
            .as_ref()
            .try_into()
            .map_err(|_| KeyLoad::Unreadable("Ed25519 public".to_owned()))?;
        Ok(Self { public, private: None })
    }

    /// A key pair from a 64-byte libsodium secret key (`seed ‖ public`).
    ///
    /// Fails on any other length, and when the public half is not the seed's.
    pub fn from_secret_key(secret: impl AsRef<[u8]>) -> Result<Self> {
        let secret: [u8; 64] = secret
            .as_ref()
            .try_into()
            .map_err(|_| KeyLoad::Unreadable("Ed25519 secret".to_owned()))?;
        let secret = Zeroizing::new(secret);
        let pair = Ed25519KeyPair::from_seed_unchecked(&secret[..32])
            .map_err(|_| KeyLoad::Unreadable("Ed25519 secret".to_owned()))?;
        if !constant_time_equals(pair.public_key().as_ref(), &secret[32..]) {
            return Err(KeyLoad::MismatchedKeyPair("Ed25519".to_owned()).into());
        }
        let mut public = [0u8; 32];
        public.copy_from_slice(&secret[32..]);
        Ok(Self {
            public,
            private: Some(Arc::new(OkpPrivate { secret, pair })),
        })
    }

    /// Generates a key pair.
    ///
    /// Fails when the CSPRNG fails.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::random::fill(seed.as_mut())?;
        let pair = Ed25519KeyPair::from_seed_unchecked(seed.as_ref()).map_err(|_| KeyLoad::GenerationFailed)?;
        let mut secret = Zeroizing::new([0u8; 64]);
        secret[..32].copy_from_slice(seed.as_ref());
        secret[32..].copy_from_slice(pair.public_key().as_ref());
        Self::from_secret_key(secret.as_ref())
    }

    /// Whether this key can sign.
    pub fn is_private(&self) -> bool {
        self.private.is_some()
    }

    /// `EdDSA`.
    pub fn algorithm(&self) -> Algorithm {
        Algorithm::EdDSA
    }

    /// The raw 32-byte public key.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    /// The 64-byte secret key (`seed ‖ public`), for a key pair.
    pub fn secret_key(&self) -> Option<&[u8; 64]> {
        self.private.as_deref().map(|private| &*private.secret)
    }

    /// The public key as `PUBLIC KEY` (`SubjectPublicKeyInfo`) PEM.
    pub fn public_pem(&self) -> String {
        pem::encode("PUBLIC KEY", &der::ed25519_spki(&self.public))
    }

    pub(crate) fn pair(&self) -> Option<&Ed25519KeyPair> {
        self.private.as_deref().map(|private| &private.pair)
    }
}
