//! The three NIST curves: names, sizes, OIDs and the point checks OpenSSL makes on load.

use crypto_bigint::{BoxedUint, NonZero, Odd};

use crate::signature::Algorithm;

/// A supported elliptic curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcCurve {
    /// NIST P-256 (`prime256v1`), for ES256.
    P256,
    /// NIST P-384 (`secp384r1`), for ES384.
    P384,
    /// NIST P-521 (`secp521r1`), for ES512.
    P521,
}

impl EcCurve {
    /// Every curve.
    pub const ALL: [Self; 3] = [Self::P256, Self::P384, Self::P521];

    /// The JOSE name: `P-256`, `P-384` or `P-521`.
    pub fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }

    /// The curve for a JOSE name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|curve| curve.name() == name)
    }

    /// The size of one coordinate (and of a private scalar) in bytes.
    pub fn coordinate_bytes(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// The JWS algorithm keys on this curve sign with.
    pub fn algorithm(self) -> Algorithm {
        match self {
            Self::P256 => Algorithm::ES256,
            Self::P384 => Algorithm::ES384,
            Self::P521 => Algorithm::ES512,
        }
    }

    pub(crate) fn oid(self) -> &'static str {
        match self {
            Self::P256 => "1.2.840.10045.3.1.7",
            Self::P384 => "1.3.132.0.34",
            Self::P521 => "1.3.132.0.35",
        }
    }

    pub(crate) fn from_oid(oid: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|curve| curve.oid() == oid)
    }

    /// The curve's JWS signing algorithm on `aws-lc-rs` (raw `r ‖ s`): ES256, ES384 or ES512.
    pub(crate) fn fixed_signing(self) -> &'static aws_lc_rs::signature::EcdsaSigningAlgorithm {
        match self {
            Self::P256 => &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            Self::P384 => &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            Self::P521 => &aws_lc_rs::signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        }
    }

    /// The curve's JWS verification algorithm on `aws-lc-rs` (raw `r ‖ s`).
    pub(crate) fn fixed_verification(self) -> &'static aws_lc_rs::signature::EcdsaVerificationAlgorithm {
        match self {
            Self::P256 => &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
            Self::P384 => &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED,
            Self::P521 => &aws_lc_rs::signature::ECDSA_P521_SHA512_FIXED,
        }
    }

    /// The SHA-2 digest that pairs with [`fixed_verification`](Self::fixed_verification).
    pub(crate) fn digest(self) -> &'static aws_lc_rs::digest::Algorithm {
        match self {
            Self::P256 => &aws_lc_rs::digest::SHA256,
            Self::P384 => &aws_lc_rs::digest::SHA384,
            Self::P521 => &aws_lc_rs::digest::SHA512,
        }
    }

    /// The ECDH algorithm on the same curve (`aws-lc-rs` derives a public point there).
    pub(crate) fn agreement(self) -> &'static aws_lc_rs::agreement::Algorithm {
        match self {
            Self::P256 => &aws_lc_rs::agreement::ECDH_P256,
            Self::P384 => &aws_lc_rs::agreement::ECDH_P384,
            Self::P521 => &aws_lc_rs::agreement::ECDH_P521,
        }
    }

    fn prime_hex(self) -> &'static str {
        match self {
            Self::P256 => "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            Self::P384 => {
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
            }
            Self::P521 => {
                "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            }
        }
    }

    fn b_hex(self) -> &'static str {
        match self {
            Self::P256 => "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            Self::P384 => {
                "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"
            }
            Self::P521 => {
                "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00"
            }
        }
    }

    fn field(self) -> Option<Field> {
        let bits = 576;
        let prime = BoxedUint::from_be_slice(&crate::codec::hex::decode(self.prime_hex()).ok()?, bits).ok()?;
        let b = BoxedUint::from_be_slice(&crate::codec::hex::decode(self.b_hex()).ok()?, bits).ok()?;
        Some(Field { prime, b, bits })
    }

    /// `(x, y)` for an uncompressed (`04‖x‖y`) or compressed (`02/03‖x`) point on the curve, as
    /// OpenSSL accepts them; `None` for anything off the curve or malformed.
    pub(crate) fn decode_point(self, point: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let size = self.coordinate_bytes();
        let field = self.field()?;
        match point.split_first() {
            Some((0x04, rest)) if rest.len() == 2 * size => {
                let (x, y) = rest.split_at(size);
                field.on_curve(x, y).then(|| (x.to_vec(), y.to_vec()))
            }
            Some((prefix @ (0x02 | 0x03), x)) if x.len() == size => {
                let y = field.decompress(x, *prefix == 0x03, size)?;
                Some((x.to_vec(), y))
            }
            _ => None,
        }
    }

    /// Whether `(x, y)` is a point on the curve.
    pub(crate) fn contains(self, x: &[u8], y: &[u8]) -> bool {
        x.len() == self.coordinate_bytes()
            && y.len() == self.coordinate_bytes()
            && self.field().is_some_and(|field| field.on_curve(x, y))
    }
}

struct Field {
    prime: BoxedUint,
    b: BoxedUint,
    bits: u32,
}

impl Field {
    fn element(&self, bytes: &[u8]) -> Option<BoxedUint> {
        let value = BoxedUint::from_be_slice(bytes, self.bits).ok()?;
        (value.cmp_vartime(&self.prime) == std::cmp::Ordering::Less).then_some(value)
    }

    /// `x³ − 3x + b mod p`.
    fn rhs(&self, x: &BoxedUint) -> Option<BoxedUint> {
        let p = NonZero::new(self.prime.clone()).into_option()?;
        let x2 = x.mul_mod(x, &p);
        let x3 = x2.mul_mod(x, &p);
        let three = BoxedUint::from_be_slice(&[3], self.bits).ok()?;
        let three_x = x.mul_mod(&three, &p);
        Some(x3.sub_mod(&three_x, &p).add_mod(&self.b, &p))
    }

    fn on_curve(&self, x: &[u8], y: &[u8]) -> bool {
        let (Some(x), Some(y)) = (self.element(x), self.element(y)) else {
            return false;
        };
        let Some(p) = NonZero::new(self.prime.clone()).into_option() else {
            return false;
        };
        self.rhs(&x)
            .is_some_and(|rhs| y.mul_mod(&y, &p).cmp_vartime(&rhs) == std::cmp::Ordering::Equal)
    }

    fn decompress(&self, x: &[u8], odd: bool, size: usize) -> Option<Vec<u8>> {
        let x = self.element(x)?;
        let rhs = self.rhs(&x)?;
        let p = Odd::new(self.prime.clone()).into_option()?;
        let one = BoxedUint::from_be_slice(&[1], self.bits).ok()?;
        // Every supported p is 3 mod 4, so a square root is rhs^((p + 1) / 4).
        let exponent = self.prime.wrapping_add(&one).shr(2);
        let mut y = rhs.pow_mod(&exponent, &p);
        let nz = NonZero::new(self.prime.clone()).into_option()?;
        if y.mul_mod(&y, &nz).cmp_vartime(&rhs) != std::cmp::Ordering::Equal {
            return None;
        }
        let bytes = y.to_be_bytes();
        let is_odd = bytes.last().is_some_and(|byte| byte & 1 == 1);
        if is_odd != odd {
            y = self.prime.wrapping_sub(&y);
        }
        let bytes = y.to_be_bytes();
        Some(bytes[bytes.len() - size..].to_vec())
    }
}
