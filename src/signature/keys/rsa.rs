use std::fmt;
use std::sync::Arc;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::RsaKeyPair;
use zeroize::Zeroizing;

use crate::asn1::pem;
use crate::error::{CryptoError, KeyLoad, Result, WeakKey};
use crate::signature::Algorithm;
use crate::signature::keys::der::{self, Private, Public};

/// PHP's `RsaKey::MIN_BITS` and `MAX_BITS`: public keys, private keys and generation alike.
const MIN_BITS: usize = 2048;
const MAX_BITS: usize = 8192;
/// Exponents verify up to 2^33 − 1 only: AWS-LC's denial-of-service limit (`rsa_check_public_key`), which
/// `aws-lc-rs` doesn't let a caller lift.
const MAX_EXPONENT_BITS: usize = 33;

/// An RSA key: public (`n`, `e`), or a key pair that can sign.
#[derive(Clone)]
pub struct RsaKey {
    n: Vec<u8>,
    e: Vec<u8>,
    private: Option<Arc<RsaPrivate>>,
}

struct RsaPrivate {
    /// PKCS#1 `RSAPrivateKey` DER.
    pkcs1: Zeroizing<Vec<u8>>,
    pair: RsaKeyPair,
}

impl fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaKey")
            .field("bits", &self.bits())
            .field("private", &self.is_private())
            .finish_non_exhaustive()
    }
}

impl PartialEq for RsaKey {
    fn eq(&self, other: &Self) -> bool {
        self.n == other.n && self.e == other.e && self.is_private() == other.is_private()
    }
}

impl RsaKey {
    /// Reads a public key from PEM text: a `PUBLIC KEY`, a PKCS#1 `RSA PUBLIC KEY`, or the key of
    /// a `CERTIFICATE`, found the way OpenSSL finds it.
    ///
    /// Fails when nothing readable is found, the key is not RSA, it is under 2048 or over 8192
    /// bits, or its exponent is even or below 3.
    pub fn public(pem: impl AsRef<[u8]>) -> Result<Self> {
        match der::public_from_pem(pem.as_ref()) {
            Some(Public::Rsa { n, e }) => Self::checked(n, e, None, "public"),
            Some(_) => Err(wrong_type("public")),
            None => Err(KeyLoad::Unreadable("public".to_owned()).into()),
        }
    }

    /// Reads a private key from PEM text: PKCS#8 `PRIVATE KEY` or PKCS#1 `RSA PRIVATE KEY`.
    ///
    /// Fails as [`public`](Self::public) does, and on a key `aws-lc-rs` refuses (an exponent under
    /// 65537, inconsistent parameters).
    pub fn private(pem: impl AsRef<[u8]>) -> Result<Self> {
        match der::private_from_pem(pem.as_ref()) {
            Some(Private::Rsa { pkcs1, n, e }) => Self::checked(n, e, Some(Zeroizing::new(pkcs1)), "private"),
            Some(_) => Err(wrong_type("private")),
            None => Err(KeyLoad::Unreadable("private".to_owned()).into()),
        }
    }

    /// A public key from its big-endian modulus and exponent (a JWK's `n` and `e`).
    ///
    /// Fails on an empty value, a modulus over 8192 bits, and the [`public`](Self::public) policy.
    pub fn from_modulus_exponent(modulus: &[u8], exponent: &[u8]) -> Result<Self> {
        if modulus.is_empty() || exponent.is_empty() {
            return Err(KeyLoad::Unreadable("public".to_owned()).into());
        }
        let significant = modulus.iter().skip_while(|byte| **byte == 0).count();
        if significant > MAX_BITS / 8 {
            return Err(WeakKey::RsaTooLarge(significant * 8).into());
        }
        Self::public(pem::encode("PUBLIC KEY", &der::rsa_spki(modulus, exponent)))
    }

    /// Generates a key pair of `bits` bits (2048 to 8192, as PHP) with exponent 65537.
    ///
    /// Fails on a size under 2048 or over 8192 bits, and when generation fails.
    pub fn generate(bits: usize) -> Result<Self> {
        if bits < MIN_BITS {
            return Err(WeakKey::RsaTooSmall(bits).into());
        }
        if bits > MAX_BITS {
            return Err(WeakKey::RsaTooLarge(bits).into());
        }
        // The common sizes on `aws-lc-rs` (an 8192-bit key in seconds); any other size on the `rsa`
        // crate (named exception: key generation only).
        let pkcs8 = if let Some(size) = standard_size(bits) {
            RsaKeyPair::generate(size)
                .and_then(|pair| pair.as_der())
                .map(|der| der.as_ref().to_vec())
                .map_err(|_| KeyLoad::GenerationFailed)?
        } else {
            let key = ::rsa::PrivateKey::new(&mut crate::signature::keys::Rng, bits)
                .map_err(|_| KeyLoad::GenerationFailed)?;
            ::rsa::pkcs8::EncodePrivateKey::to_pkcs8_der(&key)
                .map_err(|_| KeyLoad::GenerationFailed)?
                .as_bytes()
                .to_vec()
        };
        let pkcs8 = Zeroizing::new(pkcs8);
        Self::private(pem::encode("PRIVATE KEY", &pkcs8)).map_err(|_| KeyLoad::GenerationFailed.into())
    }

    fn checked(n: Vec<u8>, e: Vec<u8>, pkcs1: Option<Zeroizing<Vec<u8>>>, kind: &str) -> Result<Self> {
        let bits = bit_length(&n);
        if bits < MIN_BITS {
            return Err(WeakKey::RsaTooSmall(bits).into());
        }
        if bits > MAX_BITS {
            return Err(WeakKey::RsaTooLarge(bits).into());
        }
        let odd = e.last().is_some_and(|byte| byte & 1 == 1);
        if e == [0] || e == [1] || !odd {
            return Err(WeakKey::RsaBadExponent.into());
        }
        if bit_length(&e) > MAX_EXPONENT_BITS {
            return Err(WeakKey::RsaLargeExponent.into());
        }
        let private = match pkcs1 {
            None => None,
            Some(pkcs1) => {
                let pair = RsaKeyPair::from_der(&pkcs1).map_err(|_| KeyLoad::Unreadable(kind.to_owned()))?;
                Some(Arc::new(RsaPrivate { pkcs1, pair }))
            }
        };
        Ok(Self { n, e, private })
    }

    /// Whether this key can sign.
    pub fn is_private(&self) -> bool {
        self.private.is_some()
    }

    /// The modulus size in bits.
    pub fn bits(&self) -> usize {
        bit_length(&self.n)
    }

    /// The default JWS algorithm for RSA keys: RS256.
    pub fn algorithm(&self) -> Algorithm {
        Algorithm::RS256
    }

    /// The public key as `PUBLIC KEY` (`SubjectPublicKeyInfo`) PEM.
    pub fn public_pem(&self) -> String {
        pem::encode("PUBLIC KEY", &self.spki_der())
    }

    /// The private key as PKCS#8 `PRIVATE KEY` PEM.
    ///
    /// Fails on a public key.
    pub fn private_pem(&self) -> Result<Zeroizing<String>> {
        let private = self
            .private
            .as_ref()
            .ok_or_else(|| KeyLoad::NotPrivate("RSA".to_owned()))?;
        Ok(Zeroizing::new(pem::encode(
            "PRIVATE KEY",
            &Zeroizing::new(der::rsa_pkcs8(&private.pkcs1)),
        )))
    }

    /// The modulus, big-endian and minimal.
    pub fn modulus(&self) -> &[u8] {
        &self.n
    }

    /// The public exponent, big-endian and minimal.
    pub fn exponent(&self) -> &[u8] {
        &self.e
    }

    pub(crate) fn spki_der(&self) -> Vec<u8> {
        der::rsa_spki(&self.n, &self.e)
    }

    pub(crate) fn pair(&self) -> Option<&RsaKeyPair> {
        self.private.as_deref().map(|private| &private.pair)
    }
}

fn wrong_type(kind: &str) -> CryptoError {
    KeyLoad::WrongType {
        kind: kind.to_owned(),
        expected: "RSA".to_owned(),
    }
    .into()
}

fn standard_size(bits: usize) -> Option<KeySize> {
    match bits {
        2048 => Some(KeySize::Rsa2048),
        3072 => Some(KeySize::Rsa3072),
        4096 => Some(KeySize::Rsa4096),
        8192 => Some(KeySize::Rsa8192),
        _ => None,
    }
}

pub(crate) fn bit_length(magnitude: &[u8]) -> usize {
    let mut bytes = magnitude.iter().skip_while(|byte| **byte == 0);
    match bytes.next() {
        None => 0,
        Some(first) => (8 - first.leading_zeros() as usize) + 8 * bytes.count(),
    }
}
