//! The NIST-curve arithmetic `ring` lacks, on `RustCrypto`'s `p256` / `p384` / `p521` (named
//! exceptions, owner answers Q1 + Q29): ECDSA on P-521, a public point from a private scalar, and
//! ECDSA over any digest (X.509's SHA-1, SHA-224 and SHA-512 on P-256 / P-384).
//!
//! ES256 and ES384 still sign and verify on `ring`; this module serves only what it can't.

use zeroize::Zeroizing;

use crate::error::{KeyLoad, Result};
use crate::signature::keys::EcCurve;

macro_rules! curve {
    ($module:ident, $krate:ident) => {
        mod $module {
            use $krate::ecdsa::signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
            use $krate::ecdsa::{Signature, SigningKey, VerifyingKey};

            pub(super) fn public_point(scalar: &[u8]) -> Option<Vec<u8>> {
                let key = SigningKey::from_slice(scalar).ok()?;
                Some(key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
            }

            pub(super) fn verify_prehash(point: &[u8], prehash: &[u8], signature: &[u8]) -> bool {
                let (Ok(key), Ok(signature)) = (
                    VerifyingKey::from_sec1_bytes(point),
                    Signature::from_slice(signature),
                ) else {
                    return false;
                };
                key.verify_prehash(prehash, &signature).is_ok()
            }

            pub(super) fn sign_prehash(scalar: &[u8], prehash: &[u8]) -> Option<Vec<u8>> {
                let key = SigningKey::from_slice(scalar).ok()?;
                let signature: Signature = key
                    .sign_prehash_with_rng(&mut crate::signature::keys::Rng, prehash)
                    .ok()?;
                Some(signature.to_bytes().to_vec())
            }
        }
    };
}

curve!(nist_p256, p256);
curve!(nist_p384, p384);
curve!(nist_p521, p521);

/// The uncompressed public point (`04 ‖ x ‖ y`) of the private `scalar`; `None` for a scalar that
/// is zero, not below the curve order, or of the wrong length.
pub(crate) fn public_point(curve: EcCurve, scalar: &[u8]) -> Option<Vec<u8>> {
    match curve {
        EcCurve::P256 => nist_p256::public_point(scalar),
        EcCurve::P384 => nist_p384::public_point(scalar),
        EcCurve::P521 => nist_p521::public_point(scalar),
    }
}

/// Whether the raw `r ‖ s` `signature` over the digest `prehash` verifies under the uncompressed
/// `point`. A digest longer than the curve order keeps its leftmost bits (FIPS 186-5), as
/// OpenSSL does.
pub(crate) fn verify_prehash(curve: EcCurve, point: &[u8], prehash: &[u8], signature: &[u8]) -> bool {
    match curve {
        EcCurve::P256 => nist_p256::verify_prehash(point, prehash, signature),
        EcCurve::P384 => nist_p384::verify_prehash(point, prehash, signature),
        EcCurve::P521 => nist_p521::verify_prehash(point, prehash, signature),
    }
}

/// The raw `r ‖ s` signature over the digest `prehash`: RFC 6979 nonces hedged with fresh
/// randomness, so a signature is never repeated (OpenSSL's are random too).
pub(crate) fn sign_prehash(curve: EcCurve, scalar: &[u8], prehash: &[u8]) -> Result<Vec<u8>> {
    match curve {
        EcCurve::P256 => nist_p256::sign_prehash(scalar, prehash),
        EcCurve::P384 => nist_p384::sign_prehash(scalar, prehash),
        EcCurve::P521 => nist_p521::sign_prehash(scalar, prehash),
    }
    .ok_or_else(|| KeyLoad::SigningFailed.into())
}

/// A fresh private scalar on `curve` from the system CSPRNG, with its uncompressed public point.
pub(crate) fn generate(curve: EcCurve) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    // Out of range happens with probability below 2^-32 on every curve: a few tries always do.
    for _ in 0..16 {
        let mut scalar = Zeroizing::new(vec![0u8; curve.coordinate_bytes()]);
        crate::random::fill(&mut scalar).map_err(|_| KeyLoad::GenerationFailed)?;
        if curve == EcCurve::P521 {
            // 521 bits in 66 bytes: the top byte holds one bit.
            scalar[0] &= 0x01;
        }
        if let Some(point) = public_point(curve, &scalar) {
            return Ok((scalar, point));
        }
    }
    Err(KeyLoad::GenerationFailed.into())
}

#[cfg(test)]
mod tests {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};

    use super::{EcCurve, generate, public_point, sign_prehash, verify_prehash};
    use crate::hash::HashAlgorithm;

    #[test]
    fn signatures_made_here_verify_on_ring_and_back() {
        for (curve, hash, ring) in [
            (EcCurve::P256, HashAlgorithm::Sha256, &ECDSA_P256_SHA256_FIXED),
            (EcCurve::P384, HashAlgorithm::Sha384, &ECDSA_P384_SHA384_FIXED),
        ] {
            let (scalar, point) = generate(curve).expect("generates");
            assert_eq!(public_point(curve, &scalar), Some(point.clone()));
            let signature = sign_prehash(curve, &scalar, &hash.hash(b"m")).expect("signs");
            assert!(
                UnparsedPublicKey::new(ring, &point).verify(b"m", &signature).is_ok(),
                "{curve:?}"
            );
            assert!(verify_prehash(curve, &point, &hash.hash(b"m"), &signature), "{curve:?}");
            assert!(
                !verify_prehash(curve, &point, &hash.hash(b"n"), &signature),
                "{curve:?}"
            );
        }
    }

    #[test]
    fn bad_scalars_points_and_signatures_are_refused() {
        for curve in EcCurve::ALL {
            let size = curve.coordinate_bytes();
            assert_eq!(public_point(curve, &vec![0; size]), None, "zero");
            assert_eq!(public_point(curve, &vec![0xff; size]), None, "not below the order");
            assert_eq!(public_point(curve, &[1]), None, "short");
            assert!(sign_prehash(curve, &vec![0; size], b"digest").is_err());
            let (_, point) = generate(curve).expect("generates");
            assert!(!verify_prehash(curve, &point, b"digest", &vec![0; size * 2]));
            assert!(!verify_prehash(curve, &point, b"digest", b"short"));
            assert!(!verify_prehash(curve, b"\x04", b"digest", &vec![1; size * 2]));
        }
    }
}
