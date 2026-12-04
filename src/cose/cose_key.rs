use crate::cose::{CborDecoder, CborKey, CborValue, MajorType};
use crate::error::{MalformedCbor, Result, UnsupportedAlgorithm};
use crate::signature::Algorithm;
use crate::signature::keys::{EcKey, OkpKey, PublicKey, RsaKey};

/// A COSE algorithm identifier this crate verifies (IANA COSE registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoseAlgorithm {
    /// -7.
    ES256,
    /// -8.
    EdDSA,
    /// -35.
    ES384,
    /// -36.
    ES512,
    /// -257.
    RS256,
}

impl CoseAlgorithm {
    /// The algorithm for an identifier.
    pub fn from_id(id: i64) -> Option<Self> {
        Some(match id {
            -7 => Self::ES256,
            -8 => Self::EdDSA,
            -35 => Self::ES384,
            -36 => Self::ES512,
            -257 => Self::RS256,
            _ => return None,
        })
    }

    /// The identifier.
    pub fn id(self) -> i64 {
        match self {
            Self::ES256 => -7,
            Self::EdDSA => -8,
            Self::ES384 => -35,
            Self::ES512 => -36,
            Self::RS256 => -257,
        }
    }

    /// The equivalent JWS algorithm.
    pub fn to_signature_algorithm(self) -> Algorithm {
        match self {
            Self::ES256 => Algorithm::ES256,
            Self::ES384 => Algorithm::ES384,
            Self::ES512 => Algorithm::ES512,
            Self::EdDSA => Algorithm::EdDSA,
            Self::RS256 => Algorithm::RS256,
        }
    }
}

/// Reads `COSE_Key` bytes into a [`PublicKey`]: EC2 (P-256/384/521), RSA (RS256) or OKP
/// (Ed25519). Key material must be byte strings; the algorithm must match the key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoseKey;

type Entries = Vec<(CborKey, MajorType, CborValue)>;

impl CoseKey {
    /// The public key in `bytes`.
    ///
    /// Fails on malformed CBOR, a missing or mistyped member, and an unsupported key type,
    /// curve or algorithm (or one the key type can't serve).
    pub fn from_cbor(bytes: &[u8]) -> Result<PublicKey> {
        let cose = CborDecoder.decode_map_with_types(bytes)?;
        let kty = int(&cose, 1, "kty")?;
        let alg = int(&cose, 3, "alg")?;
        let algorithm = CoseAlgorithm::from_id(alg).ok_or(UnsupportedAlgorithm::ForId(alg))?;
        match kty {
            2 => {
                let curve = int(&cose, -1, "crv")?;
                let (name, expected) = match curve {
                    1 => ("P-256", CoseAlgorithm::ES256),
                    2 => ("P-384", CoseAlgorithm::ES384),
                    3 => ("P-521", CoseAlgorithm::ES512),
                    _ => return Err(UnsupportedAlgorithm::Curve(curve).into()),
                };
                if algorithm != expected {
                    return Err(UnsupportedAlgorithm::ForId(algorithm.id()).into());
                }
                Ok(PublicKey::Ec(EcKey::from_coordinates(
                    bytes_of(&cose, -2, "x")?,
                    bytes_of(&cose, -3, "y")?,
                    name,
                )?))
            }
            3 => {
                if algorithm != CoseAlgorithm::RS256 {
                    return Err(UnsupportedAlgorithm::ForId(algorithm.id()).into());
                }
                Ok(PublicKey::Rsa(RsaKey::from_modulus_exponent(
                    bytes_of(&cose, -1, "n")?,
                    bytes_of(&cose, -2, "e")?,
                )?))
            }
            1 => {
                if algorithm != CoseAlgorithm::EdDSA {
                    return Err(UnsupportedAlgorithm::ForId(algorithm.id()).into());
                }
                let curve = int(&cose, -1, "crv")?;
                if curve != 6 {
                    return Err(UnsupportedAlgorithm::Curve(curve).into());
                }
                Ok(PublicKey::Okp(OkpKey::ed25519(bytes_of(&cose, -2, "x")?)?))
            }
            _ => Err(UnsupportedAlgorithm::KeyType(kty).into()),
        }
    }
}

fn entry(cose: &Entries, label: i64) -> Option<(MajorType, &CborValue)> {
    cose.iter()
        .find(|(key, _, _)| *key == CborKey::Integer(label))
        .map(|(_, major, value)| (*major, value))
}

fn int(cose: &Entries, label: i64, name: &'static str) -> Result<i64> {
    match entry(cose, label) {
        Some((MajorType::Unsigned | MajorType::Negative, CborValue::Integer(value))) => Ok(*value),
        _ => Err(MalformedCbor::MissingInteger(name).into()),
    }
}

fn bytes_of<'a>(cose: &'a Entries, label: i64, name: &'static str) -> Result<&'a [u8]> {
    match entry(cose, label) {
        Some((MajorType::Bytes, CborValue::Bytes(value))) if !value.is_empty() => Ok(value),
        _ => Err(MalformedCbor::MissingBytes(name).into()),
    }
}
