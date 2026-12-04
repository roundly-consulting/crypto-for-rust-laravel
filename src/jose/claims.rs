use std::time::Duration;

use laravel::time::Timestamp;

use crate::error::{ClaimMismatch, CryptoError, Result, TokenNotYetValid};
use crate::jose::json::{Json, JsonObject};

/// A verified token's claims, with PHP's typed readers.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims {
    claims: JsonObject,
}

impl Claims {
    /// Wraps a claims object.
    pub fn new(claims: JsonObject) -> Self {
        Self { claims }
    }

    /// Whether `name` is present (even as `null`).
    pub fn has(&self, name: &str) -> bool {
        self.claims.contains_key(name)
    }

    /// The value of `name`, if present.
    pub fn get(&self, name: &str) -> Option<&Json> {
        self.claims.get(name)
    }

    /// The value of `name`.
    ///
    /// Fails when it is absent.
    pub fn require(&self, name: &str) -> Result<&Json> {
        self.claims
            .get(name)
            .ok_or_else(|| ClaimMismatch::Missing(name.to_owned()).into())
    }

    /// The string `name`.
    ///
    /// Fails when it is absent or not a string.
    pub fn string(&self, name: &str) -> Result<&str> {
        self.require(name)?.as_str().ok_or_else(|| not_a(name, "a string"))
    }

    /// The integer `name`. A whole float is accepted when it is within the `i64` range.
    ///
    /// Fails when it is absent, not a whole number, or out of range.
    pub fn int(&self, name: &str) -> Result<i64> {
        match self.require(name)? {
            Json::Int(value) => Ok(*value),
            // PHP's `floor(INF) === INF` passes as whole, so ±INF reaches the range check.
            Json::Float(value) if value.fract() == 0.0 || value.is_infinite() => {
                // [-2^63, 2^63) is exactly what an i64 holds.
                const FLOOR: f64 = -9_223_372_036_854_775_808.0;
                if *value < FLOOR || *value >= -FLOOR {
                    return Err(not_a(name, "an integer within the 64-bit integer range"));
                }
                #[allow(clippy::cast_possible_truncation, reason = "whole and range-checked above")]
                Ok(*value as i64)
            }
            _ => Err(not_a(name, "an integer")),
        }
    }

    /// The list of strings `name`.
    ///
    /// Fails when it is absent, not a list, or holds anything but strings.
    pub fn list(&self, name: &str) -> Result<Vec<String>> {
        let items = php_list(self.require(name)?).ok_or_else(|| not_a(name, "a list"))?;
        items
            .into_iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| not_a(name, "a list of strings"))
            })
            .collect()
    }

    /// Every claim, in order.
    pub fn all(&self) -> &JsonObject {
        &self.claims
    }

    /// Checks `exp` (required), and `nbf` and `iat` when present, against now, with `leeway`
    /// of grace (whole seconds count; PHP's leeway is an integer of seconds).
    ///
    /// Fails with [`CryptoError::TokenExpired`], [`TokenNotYetValid`], or a claim error.
    pub fn assert_temporal(&self, leeway: Duration) -> Result<()> {
        self.assert_temporal_at(leeway, crate::clock::now())
    }

    /// [`assert_temporal`](Self::assert_temporal) at `now`.
    ///
    /// Fails as [`assert_temporal`](Self::assert_temporal) does.
    pub fn assert_temporal_at(&self, leeway: Duration, now: Timestamp) -> Result<()> {
        let now = i128::from(now.as_second());
        let leeway = i128::from(leeway.as_secs());
        if now - leeway >= i128::from(self.int("exp")?) {
            return Err(CryptoError::TokenExpired);
        }
        if self.has("nbf") && i128::from(self.int("nbf")?) > now + leeway {
            return Err(TokenNotYetValid::NotBefore.into());
        }
        if self.has("iat") && i128::from(self.int("iat")?) > now + leeway {
            return Err(TokenNotYetValid::IssuedInFuture.into());
        }
        Ok(())
    }
}

fn not_a(name: &str, kind: &'static str) -> CryptoError {
    ClaimMismatch::NotA {
        name: name.to_owned(),
        kind,
    }
    .into()
}

/// The items of a value PHP's `array_is_list` accepts: an array, or an object keyed `"0"`,
/// `"1"`, … in order (PHP decodes both to the same array).
pub(crate) fn php_list(value: &Json) -> Option<Vec<&Json>> {
    match value {
        Json::Array(items) => Some(items.iter().collect()),
        Json::Object(object) => object
            .iter()
            .enumerate()
            .map(|(index, (key, item))| (key == index.to_string()).then_some(item))
            .collect(),
        _ => None,
    }
}
