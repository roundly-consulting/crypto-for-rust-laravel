use std::fmt;
use std::sync::Arc;

use ring::signature::EcdsaKeyPair;
use zeroize::Zeroizing;

use crate::asn1::pem;
use crate::error::{CryptoError, KeyLoad, Result, WeakKey};
use crate::signature::Algorithm;
use crate::signature::keys::der::{self, Private, Public};
use crate::signature::keys::{EcCurve, nist};

/// An EC point's affine coordinates, each left-padded to the curve's size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcCoordinates {
    /// X.
    pub x: Vec<u8>,
    /// Y.
    pub y: Vec<u8>,
}

/// An EC key on P-256, P-384 or P-521: public, or a key pair that can sign.
///
/// P-256 and P-384 sign on `ring`; P-521 (ES512), which `ring` lacks, signs on `RustCrypto`'s
/// `p521`.
#[derive(Clone)]
pub struct EcKey {
    curve: EcCurve,
    x: Vec<u8>,
    y: Vec<u8>,
    private: Option<Arc<EcPrivate>>,
}

struct EcPrivate {
    scalar: Zeroizing<Vec<u8>>,
    /// `ring`'s key pair, for P-256 and P-384; P-521 signs with the scalar.
    pair: Option<EcdsaKeyPair>,
}

impl fmt::Debug for EcKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcKey")
            .field("curve", &self.curve)
            .field("private", &self.is_private())
            .finish_non_exhaustive()
    }
}

impl PartialEq for EcKey {
    fn eq(&self, other: &Self) -> bool {
        self.curve == other.curve && self.x == other.x && self.y == other.y && self.is_private() == other.is_private()
    }
}

impl EcKey {
    /// Reads a public key from PEM text (`PUBLIC KEY`, or a `CERTIFICATE`'s key).
    ///
    /// Fails when nothing readable is found, the key is not EC, or its curve is not supported.
    pub fn public(pem: impl AsRef<[u8]>) -> Result<Self> {
        match der::public_from_pem(pem.as_ref()) {
            Some(Public::Ec { curve, x, y }) => Ok(Self {
                curve,
                x,
                y,
                private: None,
            }),
            Some(Public::OtherCurve(name)) => Err(KeyLoad::UnsupportedCurve(name).into()),
            Some(_) => Err(wrong_type("public")),
            None => Err(KeyLoad::Unreadable("public".to_owned()).into()),
        }
    }

    /// Reads a private key from PEM text: PKCS#8 `PRIVATE KEY` or SEC1 `EC PRIVATE KEY`.
    ///
    /// Fails as [`public`](Self::public) does, and on a key whose public point doesn't match. A key
    /// written without its public point (`openssl ec -no_public`) gets the point derived, as
    /// OpenSSL does. A scalar whose leading zeros were stripped (older OpenSSL) is padded back,
    /// as OpenSSL loads it.
    pub fn private(pem: impl AsRef<[u8]>) -> Result<Self> {
        match der::private_from_pem(pem.as_ref()) {
            Some(Private::Ec { curve, scalar, x, y }) => Self::pair(curve, Zeroizing::new(scalar), x, y),
            Some(Private::OtherCurve(name)) => Err(KeyLoad::UnsupportedCurve(name).into()),
            Some(_) => Err(wrong_type("private")),
            None => Err(KeyLoad::Unreadable("private".to_owned()).into()),
        }
    }

    /// A public key from its coordinates (a JWK's `x` and `y`) on `curve` (`P-256`, `P-384`,
    /// `P-521`).
    ///
    /// Fails on an unknown curve, coordinates of the wrong size, and a point off the curve.
    pub fn from_coordinates(x: &[u8], y: &[u8], curve: &str) -> Result<Self> {
        let curve = EcCurve::from_name(curve).ok_or_else(|| WeakKey::UnsupportedCurve(curve.to_owned()))?;
        if x.len() != curve.coordinate_bytes() || y.len() != curve.coordinate_bytes() || !curve.contains(x, y) {
            return Err(KeyLoad::Unreadable("public".to_owned()).into());
        }
        Ok(Self {
            curve,
            x: x.to_vec(),
            y: y.to_vec(),
            private: None,
        })
    }

    /// Generates a key pair on `curve` (`P-256`, `P-384` or `P-521`).
    ///
    /// Fails on an unknown curve, and when generation fails.
    pub fn generate(curve: &str) -> Result<Self> {
        let curve = EcCurve::from_name(curve).ok_or_else(|| WeakKey::UnsupportedCurve(curve.to_owned()))?;
        let Some(algorithm) = curve.fixed_signing() else {
            let (scalar, point) = nist::generate(curve)?;
            let (x, y) = curve.decode_point(&point).ok_or(KeyLoad::GenerationFailed)?;
            return Self::pair(curve, scalar, x, y);
        };
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).map_err(|_| KeyLoad::GenerationFailed)?;
        Self::private(pem::encode("PRIVATE KEY", pkcs8.as_ref())).map_err(|_| KeyLoad::GenerationFailed.into())
    }

    fn pair(curve: EcCurve, scalar: Zeroizing<Vec<u8>>, x: Vec<u8>, y: Vec<u8>) -> Result<Self> {
        let pair = match curve.fixed_signing() {
            // `ring` checks the point against the scalar; for P-521 the point is derived and
            // compared here.
            None => {
                if nist::public_point(curve, &scalar).as_deref() != Some(der::uncompressed(&x, &y).as_slice()) {
                    return Err(KeyLoad::Unreadable("private".to_owned()).into());
                }
                None
            }
            Some(algorithm) => Some(
                EcdsaKeyPair::from_private_key_and_public_key(
                    algorithm,
                    &scalar,
                    &der::uncompressed(&x, &y),
                    &ring::rand::SystemRandom::new(),
                )
                .map_err(|_| KeyLoad::Unreadable("private".to_owned()))?,
            ),
        };
        Ok(Self {
            curve,
            x,
            y,
            private: Some(Arc::new(EcPrivate { scalar, pair })),
        })
    }

    /// Whether this key can sign.
    pub fn is_private(&self) -> bool {
        self.private.is_some()
    }

    /// The curve.
    pub fn curve(&self) -> EcCurve {
        self.curve
    }

    /// The JWS algorithm of the curve: ES256, ES384 or ES512.
    pub fn algorithm(&self) -> Algorithm {
        self.curve.algorithm()
    }

    /// The size of one coordinate in bytes: 32, 48 or 66.
    pub fn coordinate_bytes(&self) -> usize {
        self.curve.coordinate_bytes()
    }

    /// The public point's coordinates.
    pub fn coordinates(&self) -> EcCoordinates {
        EcCoordinates {
            x: self.x.clone(),
            y: self.y.clone(),
        }
    }

    /// The public key as `PUBLIC KEY` (`SubjectPublicKeyInfo`) PEM.
    pub fn public_pem(&self) -> String {
        pem::encode("PUBLIC KEY", &self.spki_der())
    }

    /// The private key as PKCS#8 `PRIVATE KEY` PEM, laid out as OpenSSL writes it.
    ///
    /// Fails on a public key.
    pub fn private_pem(&self) -> Result<Zeroizing<String>> {
        let private = self
            .private
            .as_ref()
            .ok_or_else(|| KeyLoad::NotPrivate("EC".to_owned()))?;
        let der = Zeroizing::new(der::ec_pkcs8(self.curve, &private.scalar, &self.x, &self.y));
        Ok(Zeroizing::new(pem::encode("PRIVATE KEY", &der)))
    }

    pub(crate) fn spki_der(&self) -> Vec<u8> {
        der::ec_spki(self.curve, &self.x, &self.y)
    }

    pub(crate) fn point(&self) -> Vec<u8> {
        der::uncompressed(&self.x, &self.y)
    }

    /// The fixed `r ‖ s` signature over `message` (hashed with the curve's SHA-2); `Err` for a
    /// public key.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let private = self.private.as_deref().ok_or(KeyLoad::SigningFailed)?;
        match &private.pair {
            Some(pair) => pair
                .sign(&ring::rand::SystemRandom::new(), message)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| KeyLoad::SigningFailed.into()),
            None => nist::sign_prehash(self.curve, &private.scalar, &self.algorithm().hash().hash(message)),
        }
    }

    /// Whether the fixed `r ‖ s` `signature` over `message` verifies under this key.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.coordinate_bytes() * 2 {
            return false;
        }
        match self.curve.fixed_verification() {
            Some(algorithm) => ring::signature::UnparsedPublicKey::new(algorithm, self.point())
                .verify(message, signature)
                .is_ok(),
            None => nist::verify_prehash(
                self.curve,
                &self.point(),
                &self.algorithm().hash().hash(message),
                signature,
            ),
        }
    }
}

fn wrong_type(kind: &str) -> CryptoError {
    KeyLoad::WrongType {
        kind: kind.to_owned(),
        expected: "EC".to_owned(),
    }
    .into()
}
