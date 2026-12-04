//! RFC 4226 HOTP and RFC 6238 TOTP over base32 secrets, and the `otpauth://` provisioning URI.

use std::fmt::Write as _;

use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::codec::base32;
use crate::error::{InvalidOtpParameter, Result};
use crate::hash::{HashAlgorithm, constant_time_equals};

/// An HMAC hash for HOTP/TOTP. Serialized lower-case (`sha1`), as PHP's backing value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpAlgorithm {
    /// SHA-1 (the authenticator-app default).
    #[default]
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

impl OtpAlgorithm {
    /// The lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    fn hash(self) -> HashAlgorithm {
        match self {
            Self::Sha1 => HashAlgorithm::Sha1,
            Self::Sha256 => HashAlgorithm::Sha256,
            Self::Sha512 => HashAlgorithm::Sha512,
        }
    }
}

/// RFC 4226 HOTP. Secrets are base32 text and must decode to at least ten bytes that are not all
/// zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hotp {
    algorithm: OtpAlgorithm,
    digits: u32,
}

impl Default for Hotp {
    fn default() -> Self {
        Self {
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
        }
    }
}

impl Hotp {
    /// The shortest secret accepted, in decoded bytes (80 bits).
    pub const MIN_SECRET_BYTES: usize = 10;

    /// A generator of `digits` (6–10) digit codes.
    ///
    /// Fails on digits outside 6–10.
    pub fn new(algorithm: OtpAlgorithm, digits: u32) -> Result<Self> {
        if !(6..=10).contains(&digits) {
            return Err(InvalidOtpParameter::Digits(digits).into());
        }
        Ok(Self { algorithm, digits })
    }

    /// The code for `secret` at `counter` (a negative counter is its 64-bit two's complement, as
    /// PHP's `pack('J')` writes it).
    ///
    /// Fails on a secret that is not canonical base32, empty, under ten bytes or all zero.
    pub fn at(&self, secret: &str, counter: i64) -> Result<String> {
        let key = zeroize::Zeroizing::new(base32::decode(secret)?);
        if key.is_empty() {
            return Err(InvalidOtpParameter::EmptySecret.into());
        }
        if key.len() < Self::MIN_SECRET_BYTES {
            return Err(InvalidOtpParameter::ShortSecret(Self::MIN_SECRET_BYTES).into());
        }
        if key.iter().all(|byte| *byte == 0) {
            return Err(InvalidOtpParameter::ZeroSecret.into());
        }
        let hash = self.algorithm.hash().mac(&key, &counter.to_be_bytes());
        let offset = usize::from(hash[hash.len() - 1] & 0x0F);
        let binary = u32::from_be_bytes([
            hash[offset] & 0x7F,
            hash[offset + 1],
            hash[offset + 2],
            hash[offset + 3],
        ]);
        let code = if self.digits >= 10 {
            binary
        } else {
            binary % 10u32.pow(self.digits)
        };
        Ok(format!("{code:0width$}", width = self.digits as usize))
    }

    /// The digit count.
    pub fn digits(&self) -> u32 {
        self.digits
    }

    /// The hash.
    pub fn algorithm(&self) -> OtpAlgorithm {
        self.algorithm
    }
}

/// RFC 6238 TOTP. Verification walks the whole drift window with constant-time compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Totp {
    hotp: Hotp,
    period: u64,
}

impl Default for Totp {
    fn default() -> Self {
        Self {
            hotp: Hotp::default(),
            period: 30,
        }
    }
}

impl Totp {
    /// The largest drift window, in steps either side.
    pub const MAX_WINDOW: u32 = 10;

    /// A TOTP of `digits` digits and `period` seconds.
    ///
    /// Fails on a zero period and digits outside 6–10.
    pub fn new(algorithm: OtpAlgorithm, digits: u32, period: u64) -> Result<Self> {
        if period < 1 {
            return Err(InvalidOtpParameter::Period(period).into());
        }
        Ok(Self {
            hotp: Hotp::new(algorithm, digits)?,
            period,
        })
    }

    /// The code at the timestep index `timestep`.
    ///
    /// Fails as [`Hotp::at`] does.
    pub fn at(&self, secret: &str, timestep: i64) -> Result<String> {
        self.hotp.at(secret, timestep)
    }

    /// The code at `at`, or now.
    ///
    /// Fails as [`Hotp::at`] does.
    pub fn code_at(&self, secret: &str, at: Option<Timestamp>) -> Result<String> {
        self.at(secret, self.timestep_at(at.unwrap_or_else(crate::clock::now)))
    }

    /// The timestep index of a time (its Unix seconds truncated toward zero, as PHP's `intdiv`).
    pub fn timestep_at(&self, at: Timestamp) -> i64 {
        i64::try_from(i128::from(at.as_second()) / i128::from(self.period)).unwrap_or(0)
    }

    /// The matched timestep of `code` within `window` steps of `at` (or now), the last
    /// match when several do; `None` for no match or a malformed code.
    ///
    /// Fails on a window over 10, and as [`Hotp::at`] does.
    pub fn verify(&self, secret: &str, code: &str, window: u32, at: Option<Timestamp>) -> Result<Option<i64>> {
        if window > Self::MAX_WINDOW {
            return Err(InvalidOtpParameter::Window(window).into());
        }
        if code.len() != self.hotp.digits as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Ok(None);
        }
        let current = self.timestep_at(at.unwrap_or_else(crate::clock::now));
        let mut matched = None;
        for delta in -i64::from(window)..=i64::from(window) {
            let Some(step) = current.checked_add(delta) else {
                continue;
            };
            if constant_time_equals(self.at(secret, step)?, code) {
                matched = Some(step);
            }
        }
        Ok(matched)
    }

    /// The digit count.
    pub fn digits(&self) -> u32 {
        self.hotp.digits
    }

    /// The period in seconds.
    pub fn period(&self) -> u64 {
        self.period
    }

    /// The hash.
    pub fn algorithm(&self) -> OtpAlgorithm {
        self.hotp.algorithm
    }
}

/// The `otpauth://totp/…` URI authenticator apps import (the Key URI Format).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisioningUri;

impl ProvisioningUri {
    /// `otpauth://totp/<issuer>:<label>?secret=…&issuer=…&algorithm=…&digits=…&period=…` for
    /// `totp`'s parameters, every part RFC 3986-encoded; the secret is written upper-case and
    /// unpadded.
    ///
    /// Fails on a secret that is not canonical base32 or is empty.
    pub fn totp(secret: &str, label: &str, issuer: &str, totp: &Totp) -> Result<String> {
        let key = zeroize::Zeroizing::new(base32::decode(secret)?);
        if key.is_empty() {
            return Err(InvalidOtpParameter::EmptySecret.into());
        }
        Ok(format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
            raw_url_encode(issuer),
            raw_url_encode(label),
            raw_url_encode(&base32::encode(&*key)),
            raw_url_encode(issuer),
            totp.algorithm().as_str().to_uppercase(),
            totp.digits(),
            totp.period(),
        ))
    }
}

/// PHP's `rawurlencode`: everything but `A–Z a–z 0–9 - _ . ~` as `%XX`.
pub(crate) fn raw_url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
