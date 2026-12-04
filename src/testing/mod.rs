//! Test helpers for host crates (feature `testing`): fixed keys and OTP vectors, minted
//! certificate chains and assertion helpers. Never use any of it in production.

mod assertions;
mod certificates;

pub use assertions::{assert_jws_valid, assert_linked, assert_signed_by, assert_thumbprint, assert_totp_valid};
pub use certificates::{LeafKey, TestCertificateChain, TestCertificates, TestLeafOptions};

use laravel::time::Timestamp;

use crate::error::Result;
use crate::otp::Totp;
use crate::signature::keys::{EcKey, HmacSecret, OkpKey, RsaKey};

/// Ready-made key material for tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TestKeys;

impl TestKeys {
    /// A fixed 64-byte HMAC secret, long enough for HS512.
    ///
    /// # Panics
    ///
    /// Never: the fixed secret satisfies the policy.
    pub fn hmac_secret() -> HmacSecret {
        #[allow(clippy::expect_used, reason = "a compile-time constant the policy accepts")]
        HmacSecret::from_bytes("0123456789abcdef".repeat(4)).expect("the fixed secret is valid")
    }

    /// A fresh RSA private key of `bits` bits (2048–4096).
    ///
    /// Fails as [`RsaKey::generate`] does.
    pub fn rsa(bits: usize) -> Result<RsaKey> {
        RsaKey::generate(bits)
    }

    /// A fresh EC private key on `curve` (`P-256` or `P-384`).
    ///
    /// Fails as [`EcKey::generate`] does.
    pub fn ec(curve: &str) -> Result<EcKey> {
        EcKey::generate(curve)
    }

    /// A fresh Ed25519 key pair.
    ///
    /// Fails as [`OkpKey::generate`] does.
    pub fn ed25519() -> Result<OkpKey> {
        OkpKey::generate()
    }
}

/// A fixed OTP secret and its codes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TestOtp;

impl TestOtp {
    /// A fixed base32 secret.
    pub const SECRET: &'static str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    /// The SHA-1 / 6-digit / 30-second code for [`SECRET`](Self::SECRET) at `at`.
    ///
    /// # Panics
    ///
    /// Never: the fixed secret is valid.
    pub fn code_at(at: Timestamp) -> String {
        #[allow(clippy::expect_used, reason = "a compile-time constant the policy accepts")]
        Totp::default()
            .code_at(Self::SECRET, Some(at))
            .expect("the fixed secret is valid")
    }
}
