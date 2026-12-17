//! NIST-curve operations `aws-lc-rs` has no ready-made call for: a public point from a private
//! scalar, and ECDSA over any digest (X.509's SHA-1 and SHA-224, or SHA-512 on P-256 / P-384).
//!
//! ES256, ES384 and ES512 sign and verify on `aws-lc-rs`'s fixed algorithms; this module serves the
//! rest, on `aws-lc-rs` too.

use aws_lc_rs::agreement::PrivateKey;
use aws_lc_rs::digest::Digest;
use aws_lc_rs::signature::UnparsedPublicKey;

use crate::signature::keys::EcCurve;

/// The uncompressed public point (`04 ‖ x ‖ y`) of the private `scalar`; `None` for a scalar that
/// is zero, not below the curve order, or of the wrong length.
pub(crate) fn public_point(curve: EcCurve, scalar: &[u8]) -> Option<Vec<u8>> {
    let key = PrivateKey::from_private_key(curve.agreement(), scalar).ok()?;
    Some(key.compute_public_key().ok()?.as_ref().to_vec())
}

/// Whether the raw `r ‖ s` `signature` over the digest `prehash` (at most 64 bytes) verifies under
/// the uncompressed `point`. A digest longer than the curve order keeps its leftmost bits
/// (FIPS 186-5), as OpenSSL does.
pub(crate) fn verify_prehash(curve: EcCurve, point: &[u8], prehash: &[u8], signature: &[u8]) -> bool {
    // ECDSA reads a digest as the integer of its leftmost bits, up to the order's size. The curve's
    // own SHA-2 is exactly that size on P-256 and P-384 and below it on P-521, so a shorter digest
    // left-padded with zeros, or a longer one cut to that size, is the same integer, and
    // `aws-lc-rs` verifies it under the curve's own algorithm.
    let algorithm = curve.digest();
    let size = algorithm.output_len();
    let normalised = if prehash.len() > size {
        if curve == EcCurve::P521 {
            return false;
        }
        prehash[..size].to_vec()
    } else {
        [vec![0; size - prehash.len()], prehash.to_vec()].concat()
    };
    let Ok(digest) = Digest::import_less_safe(&normalised, algorithm) else {
        return false;
    };
    UnparsedPublicKey::new(curve.fixed_verification(), point)
        .verify_digest(&digest, signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair};

    use super::{EcCurve, public_point, verify_prehash};
    use crate::hash::HashAlgorithm;

    #[test]
    fn digests_of_any_size_verify_on_every_curve() {
        for curve in EcCurve::ALL {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(curve.fixed_signing(), &SystemRandom::new()).expect("generates");
            let pair = EcdsaKeyPair::from_pkcs8(curve.fixed_signing(), pkcs8.as_ref()).expect("loads");
            let point = pair.public_key().as_ref().to_vec();
            let scalar = aws_lc_rs::encoding::AsBigEndian::as_be_bytes(&pair.private_key()).expect("a scalar");
            assert_eq!(public_point(curve, scalar.as_ref()), Some(point.clone()), "{curve:?}");
            let own = curve.algorithm().hash();
            let signature = pair.sign(&SystemRandom::new(), b"m").expect("signs");
            assert!(
                verify_prehash(curve, &point, &own.hash(b"m"), signature.as_ref()),
                "{curve:?}"
            );
            assert!(
                !verify_prehash(curve, &point, &own.hash(b"n"), signature.as_ref()),
                "{curve:?}"
            );
            let others = [HashAlgorithm::Sha1, HashAlgorithm::Sha256, HashAlgorithm::Sha512];
            for other in others.into_iter().filter(|other| *other != own) {
                assert!(
                    !verify_prehash(curve, &point, &other.hash(b"m"), signature.as_ref()),
                    "{curve:?}"
                );
            }
        }
    }

    #[test]
    fn bad_scalars_points_and_signatures_are_refused() {
        for curve in EcCurve::ALL {
            let size = curve.coordinate_bytes();
            assert_eq!(public_point(curve, &vec![0; size]), None, "zero");
            assert_eq!(public_point(curve, &vec![0xff; size]), None, "not below the order");
            assert_eq!(public_point(curve, &[1]), None, "short");
            let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(curve.fixed_signing(), &SystemRandom::new())
                .expect("generates");
            let pair = EcdsaKeyPair::from_pkcs8(curve.fixed_signing(), pkcs8.as_ref()).expect("loads");
            let point = pair.public_key().as_ref();
            assert!(!verify_prehash(curve, point, b"digest", &vec![0; size * 2]));
            assert!(!verify_prehash(curve, point, b"digest", b"short"));
            assert!(!verify_prehash(curve, b"\x04", b"digest", &vec![1; size * 2]));
            assert!(!verify_prehash(curve, point, &[1; 65], &vec![1; size * 2]));
        }
    }
}
