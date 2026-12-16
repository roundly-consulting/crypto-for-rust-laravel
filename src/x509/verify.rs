//! `X509_verify` on `ring`: the outer and inner signature algorithms must be identical, and the
//! signature must verify under the issuer's key with the algorithm both name. ECDSA pairs `ring`
//! has no verifier for (P-521, SHA-1, SHA-224, SHA-512) verify on `RustCrypto`'s curves.

use ring::signature::{self as ring_signature, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm};

use crate::asn1::{DerElement, TagClass};
use crate::signature::ec_der;
use crate::signature::keys::der::{self as key_der, Public};
use crate::signature::keys::{EcCurve, nist};
use crate::x509::certificate::encode;

/// What a signature check found. A `bool` check ([`Certificate::is_signed_by`]) reads only
/// [`Valid`](Self::Valid) as `true`.
///
/// [`Certificate::is_signed_by`]: crate::x509::Certificate::is_signed_by
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureCheck {
    /// The issuer's key made the signature.
    Valid,
    /// The signature is malformed, doesn't match the issuer's key, or the outer and inner
    /// algorithms differ.
    Invalid,
    /// The algorithm can't be verified here, though OpenSSL (and so the PHP twin) may: RSA with
    /// SHA-224, RSA-PSS with SHA-1 or SHA-224, Ed448, DSA, or an algorithm this crate doesn't
    /// know.
    Unsupported,
}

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
    Sha224,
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
    /// A signature algorithm `ring` has no verifier for (Ed448, DSA, …).
    Unverifiable,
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
pub(crate) fn signed_by(tbs: &[u8], signed: &Signed, issuer_spki: &[u8]) -> SignatureCheck {
    let Some(signature) = signed.signature.as_deref() else {
        return SignatureCheck::Invalid;
    };
    if !signed.algorithms_match {
        return SignatureCheck::Invalid;
    }
    let Some(algorithm) = signed.algorithm else {
        return SignatureCheck::Unsupported;
    };
    let verified = match (algorithm, key_der::spki(issuer_spki)) {
        (SignatureAlgorithm::Pkcs1(hash), Some(Public::Rsa { n, e })) => {
            let parameters: &ring_signature::RsaParameters = match hash {
                Hash::Sha1 => &ring_signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                Hash::Sha224 => return SignatureCheck::Unsupported,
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
                Hash::Sha1 | Hash::Sha224 => return SignatureCheck::Unsupported,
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
                _ => {
                    return check(ec_der::to_raw(signature, curve.coordinate_bytes()).is_ok_and(|raw| {
                        nist::verify_prehash(curve, &key_der::uncompressed(&x, &y), &digest(hash, tbs), &raw)
                    }));
                }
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
        (SignatureAlgorithm::Unverifiable, _) => return SignatureCheck::Unsupported,
        _ => false,
    };
    check(verified)
}

fn check(verified: bool) -> SignatureCheck {
    if verified {
        SignatureCheck::Valid
    } else {
        SignatureCheck::Invalid
    }
}

/// `data`'s digest under `hash`.
fn digest(hash: Hash, data: &[u8]) -> Vec<u8> {
    use crate::hash::HashAlgorithm;
    use sha2::Digest as _;

    match hash {
        Hash::Sha1 => HashAlgorithm::Sha1.hash(data),
        Hash::Sha224 => sha2::Sha224::digest(data).to_vec(),
        Hash::Sha256 => HashAlgorithm::Sha256.hash(data),
        Hash::Sha384 => HashAlgorithm::Sha384.hash(data),
        Hash::Sha512 => HashAlgorithm::Sha512.hash(data),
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
        "1.2.840.10045.4.1" if parameters.is_none() => SignatureAlgorithm::Ecdsa(Hash::Sha1),
        "1.2.840.10045.4.3.1" if parameters.is_none() => SignatureAlgorithm::Ecdsa(Hash::Sha224),
        "1.2.840.113549.1.1.14" if absent_or_null => SignatureAlgorithm::Pkcs1(Hash::Sha224),
        "1.3.101.112" if parameters.is_none() => SignatureAlgorithm::Ed25519,
        // Known, but no verifier: Ed448, DSA with SHA-1/SHA-224/SHA-256.
        "1.3.101.113" | "1.2.840.10040.4.3" | "2.16.840.1.101.3.4.3.1" | "2.16.840.1.101.3.4.3.2" => {
            SignatureAlgorithm::Unverifiable
        }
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
        Hash::Sha1 | Hash::Sha224 => return None,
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
