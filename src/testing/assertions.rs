//! Assertions for host test suites; each panics with a readable message.

use laravel::time::Timestamp;

use crate::hash::HashAlgorithm;
use crate::jose::{Claims, Jwk, Jws};
use crate::otp::Totp;
use crate::signature::{Algorithm, Verifier};
use crate::x509::{Certificate, Chain};

/// Asserts `token` verifies under `verifier` pinned to `algorithm`, and returns its claims.
///
/// # Panics
///
/// When the token does not verify.
pub fn assert_jws_valid(token: &str, verifier: &dyn Verifier, algorithm: Algorithm) -> Claims {
    Jws.verify(token, verifier, algorithm)
        .unwrap_or_else(|error| panic!("expected a valid {algorithm} JWS, got: {error}"))
}

/// Asserts `code` is a valid SHA-1 / 6-digit / 30-second TOTP for `secret` (±1 step).
///
/// # Panics
///
/// When it is not.
pub fn assert_totp_valid(code: &str, secret: &str, at: Option<Timestamp>) {
    let matched = Totp::default()
        .verify(secret, code, 1, at)
        .unwrap_or_else(|error| panic!("TOTP verification failed: {error}"));
    assert!(matched.is_some(), "expected [{code}] to be a valid TOTP");
}

/// Asserts every certificate in `chain` is signed by the next.
///
/// # Panics
///
/// When it is not.
pub fn assert_linked(chain: &Chain) {
    assert!(chain.is_linked(), "expected the chain to be linked");
}

/// Asserts `certificate` is signed by `issuer`'s key.
///
/// # Panics
///
/// When it is not.
pub fn assert_signed_by(certificate: &Certificate, issuer: &Certificate) {
    assert!(
        certificate.is_signed_by(issuer),
        "expected the certificate to be signed by the issuer"
    );
}

/// Asserts `jwk`'s thumbprint over `algorithm` is `thumbprint`.
///
/// # Panics
///
/// When it is not.
pub fn assert_thumbprint(jwk: &Jwk, thumbprint: &str, algorithm: HashAlgorithm) {
    assert_eq!(jwk.thumbprint(algorithm), thumbprint, "the JWK thumbprint differs");
}
