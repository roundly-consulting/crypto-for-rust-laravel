//! `X509_verify` on `ring`: the outer and inner signature algorithms must be identical, and the
//! signature must verify under the issuer's key with the algorithm both name.

use ring::signature::{self as ring_signature, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm};

use crate::asn1::{DerElement, TagClass};
use crate::signature::keys::EcCurve;
use crate::signature::keys::der::{self as key_der, Public};
use crate::x509::certificate::encode;

/// A certificate's signature and the algorithm it names.
#[derive(Debug, Clone)]
pub(crate) struct Signed {
    algorithm: Option<SignatureAlgorithm>,
    algorithms_match: bool,
    signature: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureAlgorithm {
    Pkcs1(Hash),
    Pss(Hash),
    Ecdsa(Hash),
    Ed25519,
}

impl Signed {
    pub(crate) fn new(outer: &DerElement, inner: &DerElement, signature: &DerElement) -> Self {
        let signature = (signature.is(TagClass::Universal, 3) && !signature.constructed)
            .then(|| match signature.contents.split_first() {
                Some((0, bits)) => Some(bits.to_vec()),
                _ => None,
            })
            .flatten();
        Self {
            algorithm: algorithm(outer),
            algorithms_match: encode(outer) == encode(inner),
            signature,
        }
    }
}

/// Whether `issuer_spki`'s key made the signature over `tbs`.
pub(crate) fn signed_by(tbs: &[u8], signed: &Signed, issuer_spki: &[u8]) -> bool {
    let (Some(algorithm), Some(signature)) = (signed.algorithm, signed.signature.as_deref()) else {
        return false;
    };
    if !signed.algorithms_match {
        return false;
    }
    match (algorithm, key_der::spki(issuer_spki)) {
        (SignatureAlgorithm::Pkcs1(hash), Some(Public::Rsa { n, e })) => {
            let parameters: &ring_signature::RsaParameters = match hash {
                Hash::Sha1 => &ring_signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                Hash::Sha256 => &ring_signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                Hash::Sha384 => &ring_signature::RSA_PKCS1_2048_8192_SHA384,
                Hash::Sha512 => &ring_signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            };
            RsaPublicKeyComponents { n: &n, e: &e }
                .verify(parameters, tbs, signature)
                .is_ok()
        }
        (SignatureAlgorithm::Pss(hash), Some(Public::Rsa { n, e })) => {
            let parameters: &ring_signature::RsaParameters = match hash {
                Hash::Sha256 => &ring_signature::RSA_PSS_2048_8192_SHA256,
                Hash::Sha384 => &ring_signature::RSA_PSS_2048_8192_SHA384,
                Hash::Sha512 => &ring_signature::RSA_PSS_2048_8192_SHA512,
                Hash::Sha1 => return false,
            };
            RsaPublicKeyComponents { n: &n, e: &e }
                .verify(parameters, tbs, signature)
                .is_ok()
        }
        (SignatureAlgorithm::Ecdsa(hash), Some(Public::Ec { curve, x, y })) => {
            let verification: &dyn VerificationAlgorithm = match (curve, hash) {
                (EcCurve::P256, Hash::Sha256) => &ring_signature::ECDSA_P256_SHA256_ASN1,
                (EcCurve::P256, Hash::Sha384) => &ring_signature::ECDSA_P256_SHA384_ASN1,
                (EcCurve::P384, Hash::Sha256) => &ring_signature::ECDSA_P384_SHA256_ASN1,
                (EcCurve::P384, Hash::Sha384) => &ring_signature::ECDSA_P384_SHA384_ASN1,
                _ => return false,
            };
            UnparsedPublicKey::new(verification, key_der::uncompressed(&x, &y))
                .verify(tbs, signature)
                .is_ok()
        }
        (SignatureAlgorithm::Ed25519, Some(Public::Ed25519(public))) => {
            UnparsedPublicKey::new(&ring_signature::ED25519, public)
                .verify(tbs, signature)
                .is_ok()
        }
        _ => false,
    }
}

fn algorithm(identifier: &DerElement) -> Option<SignatureAlgorithm> {
    let fields = identifier.children().ok()?;
    let oid = fields.first()?.oid().ok()?;
    let parameters = fields.get(1);
    let absent_or_null = parameters.is_none_or(DerElement::is_null);
    Some(match oid.as_str() {
        "1.2.840.113549.1.1.5" if absent_or_null => SignatureAlgorithm::Pkcs1(Hash::Sha1),
        "1.2.840.113549.1.1.11" if absent_or_null => SignatureAlgorithm::Pkcs1(Hash::Sha256),
        "1.2.840.113549.1.1.12" if absent_or_null => SignatureAlgorithm::Pkcs1(Hash::Sha384),
        "1.2.840.113549.1.1.13" if absent_or_null => SignatureAlgorithm::Pkcs1(Hash::Sha512),
        "1.2.840.113549.1.1.10" => SignatureAlgorithm::Pss(pss(parameters?)?),
        "1.2.840.10045.4.3.2" if parameters.is_none() => SignatureAlgorithm::Ecdsa(Hash::Sha256),
        "1.2.840.10045.4.3.3" if parameters.is_none() => SignatureAlgorithm::Ecdsa(Hash::Sha384),
        "1.2.840.10045.4.3.4" if parameters.is_none() => SignatureAlgorithm::Ecdsa(Hash::Sha512),
        "1.3.101.112" if parameters.is_none() => SignatureAlgorithm::Ed25519,
        _ => return None,
    })
}

/// RSASSA-PSS-params `ring` can verify: SHA-256/384/512, MGF1 with the same hash, a salt as long
/// as the hash, the default trailer.
fn pss(parameters: &DerElement) -> Option<Hash> {
    let mut hash = None;
    let mut mask = None;
    let mut salt = 20i64;
    for field in parameters.children().ok()? {
        let inner = field.children().ok()?.first()?;
        match field.tag {
            0 if field.class == TagClass::ContextSpecific => hash = Some(hash_of(inner)?),
            1 if field.class == TagClass::ContextSpecific => {
                let mgf = inner.children().ok()?;
                if mgf.first()?.oid().ok()? != "1.2.840.113549.1.1.8" {
                    return None;
                }
                mask = Some(hash_of(mgf.get(1)?)?);
            }
            2 if field.class == TagClass::ContextSpecific => match inner.integer().ok()? {
                crate::asn1::DerInteger::Small(value) => salt = value,
                crate::asn1::DerInteger::Big(_) => return None,
            },
            3 if field.class == TagClass::ContextSpecific => {
                if inner.integer().ok()? != crate::asn1::DerInteger::Small(1) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let hash = hash?;
    let length = match hash {
        Hash::Sha256 => 32,
        Hash::Sha384 => 48,
        Hash::Sha512 => 64,
        Hash::Sha1 => return None,
    };
    (mask == Some(hash) && salt == length).then_some(hash)
}

fn hash_of(identifier: &DerElement) -> Option<Hash> {
    let fields = identifier.children().ok()?;
    if fields.get(1).is_some_and(|parameters| !parameters.is_null()) {
        return None;
    }
    Some(match fields.first()?.oid().ok()?.as_str() {
        "1.3.14.3.2.26" => Hash::Sha1,
        "2.16.840.1.101.3.4.2.1" => Hash::Sha256,
        "2.16.840.1.101.3.4.2.2" => Hash::Sha384,
        "2.16.840.1.101.3.4.2.3" => Hash::Sha512,
        _ => return None,
    })
}
