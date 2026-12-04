use ring::signature::{self as ring_signature, RsaPublicKeyComponents, UnparsedPublicKey};

use crate::error::{AlgorithmMismatch, KeyLoad, Result, WeakKey};
use crate::hash::constant_time_equals;
use crate::signature::keys::{EcKey, HmacSecret, OkpKey, PublicKey, RsaKey};
use crate::signature::{Algorithm, Signer, Verifier, ec_der};

/// HS256 / HS384 / HS512 over an [`HmacSecret`].
#[derive(Debug, Clone)]
pub struct Hs {
    key: HmacSecret,
    algorithm: Algorithm,
}

impl Hs {
    /// An HMAC signer and verifier.
    ///
    /// Fails on a non-HMAC algorithm, and on a secret shorter than the algorithm's hash
    /// (RFC 7518 §3.2).
    pub fn new(key: &HmacSecret, algorithm: Algorithm) -> Result<Self> {
        if !algorithm.is_hmac() {
            return Err(AlgorithmMismatch::KeyForAlgorithm(algorithm).into());
        }
        let minimum = algorithm.hash().output_len();
        if key.len() < minimum {
            return Err(WeakKey::ShortSecretFor {
                algorithm,
                minimum,
                bytes: key.len(),
            }
            .into());
        }
        Ok(Self {
            key: key.clone(),
            algorithm,
        })
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn mac(&self, message: &[u8]) -> Vec<u8> {
        self.algorithm.hash().mac(self.key.expose(), message)
    }
}

impl Signer for Hs {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        Ok(self.mac(message))
    }
}

impl Verifier for Hs {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        constant_time_equals(self.mac(message), signature)
    }
}

/// RS256 / RS384 / RS512 (RSASSA-PKCS1-v1_5) over an [`RsaKey`].
#[derive(Debug, Clone)]
pub struct Rs {
    key: RsaKey,
    algorithm: Algorithm,
}

impl Rs {
    /// An RSA signer (for a private key) and verifier.
    ///
    /// Fails on a non-RSA algorithm.
    pub fn new(key: RsaKey, algorithm: Algorithm) -> Result<Self> {
        if !matches!(algorithm, Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512) {
            return Err(AlgorithmMismatch::KeyForAlgorithm(algorithm).into());
        }
        Ok(Self { key, algorithm })
    }

    /// RS256 over `key`.
    pub fn with_key(key: RsaKey) -> Self {
        Self {
            key,
            algorithm: Algorithm::RS256,
        }
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn parameters(
        &self,
    ) -> (
        &'static dyn ring_signature::RsaEncoding,
        &'static ring_signature::RsaParameters,
    ) {
        match self.algorithm {
            Algorithm::RS384 => (
                &ring_signature::RSA_PKCS1_SHA384,
                &ring_signature::RSA_PKCS1_2048_8192_SHA384,
            ),
            Algorithm::RS512 => (
                &ring_signature::RSA_PKCS1_SHA512,
                &ring_signature::RSA_PKCS1_2048_8192_SHA512,
            ),
            _ => (
                &ring_signature::RSA_PKCS1_SHA256,
                &ring_signature::RSA_PKCS1_2048_8192_SHA256,
            ),
        }
    }
}

impl Signer for Rs {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let pair = self.key.pair().ok_or(KeyLoad::SigningFailed)?;
        let mut signature = vec![0u8; pair.public().modulus_len()];
        pair.sign(
            self.parameters().0,
            &ring::rand::SystemRandom::new(),
            message,
            &mut signature,
        )
        .map_err(|_| KeyLoad::SigningFailed)?;
        Ok(signature)
    }
}

impl Verifier for Rs {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        RsaPublicKeyComponents {
            n: self.key.modulus(),
            e: self.key.exponent(),
        }
        .verify(self.parameters().1, message, signature)
        .is_ok()
    }
}

/// ES256 / ES384 / ES512 over an [`EcKey`], the algorithm following the curve. Signatures are
/// the fixed `r ‖ s` form.
#[derive(Debug, Clone)]
pub struct Es {
    key: EcKey,
}

impl Es {
    /// An ECDSA signer (for a private key) and verifier.
    pub fn new(key: EcKey) -> Self {
        Self { key }
    }

    /// The algorithm of the key's curve.
    pub fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }
}

impl Signer for Es {
    fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let pair = self.key.signing_pair()?;
        let signature = pair
            .sign(&ring::rand::SystemRandom::new(), message)
            .map_err(|_| KeyLoad::SigningFailed)?;
        Ok(signature.as_ref().to_vec())
    }
}

impl Verifier for Es {
    fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.key.coordinate_bytes() * 2 {
            return false;
        }
        let Some(algorithm) = self.key.curve().fixed_verification() else {
            return false;
        };
        UnparsedPublicKey::new(algorithm, self.key.point())
            .verify(message, signature)
            .is_ok()
    }
}

/// `EdDSA` (Ed25519) over an [`OkpKey`].
#[derive(Debug, Clone)]
pub struct EdDsa {
    key: OkpKey,
}

impl EdDsa {
    /// An Ed25519 signer (for a key pair) and verifier.
    pub fn new(key: OkpKey) -> Self {
        Self { key }
    }

    /// `EdDSA`.
    pub fn algorithm(&self) -> Algorithm {
        Algorithm::EdDSA
    }
}

impl Signer for EdDsa {
    fn algorithm(&self) -> Algorithm {
        Algorithm::EdDSA
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let pair = self.key.pair().ok_or(KeyLoad::SigningFailed)?;
        Ok(pair.sign(message).as_ref().to_vec())
    }
}

impl Verifier for EdDsa {
    fn algorithm(&self) -> Algorithm {
        Algorithm::EdDSA
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        signature.len() == 64
            && UnparsedPublicKey::new(&ring_signature::ED25519, self.key.public_key())
                .verify(message, signature)
                .is_ok()
    }
}

/// Verifies with whatever key it is handed, its algorithm pinned by the key. ECDSA signatures may
/// be DER or raw `r ‖ s`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyVerifier;

impl KeyVerifier {
    /// Whether `signature` is valid for `message` under `key`.
    pub fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        match key {
            PublicKey::Ec(ec) => {
                let size = ec.coordinate_bytes();
                let raw = if ec_der::is_valid(signature) {
                    match ec_der::to_raw(signature, size) {
                        Ok(raw) => raw,
                        Err(_) => return false,
                    }
                } else if signature.len() == size * 2 {
                    signature.to_vec()
                } else {
                    return false;
                };
                Verifier::verify(&Es::new(ec.clone()), message, &raw)
            }
            other => other.verifier().verify(message, signature),
        }
    }
}
