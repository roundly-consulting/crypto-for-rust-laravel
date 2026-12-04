//! Shared helpers for the golden tests.

#![allow(dead_code, clippy::missing_panics_doc)]

use serde_json::Value;

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

/// A contract golden.
pub fn golden(name: &str) -> Value {
    testing_for_rust_laravel::goldens::json(DIR, &format!("contract/{name}.json"))
}

/// A string member.
pub fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("[{key}] is not a string in {value}"))
}

/// A hex member, decoded.
pub fn hex(value: &Value, key: &str) -> Vec<u8> {
    crypto_for_rust_laravel::codec::hex::decode(text(value, key)).unwrap_or_else(|_| panic!("[{key}] is not hex"))
}

/// An integer member.
pub fn int(value: &Value, key: &str) -> i64 {
    value[key]
        .as_i64()
        .unwrap_or_else(|| panic!("[{key}] is not an integer in {value}"))
}

/// A hash algorithm member.
pub fn algorithm(value: &Value, key: &str) -> crypto_for_rust_laravel::hash::HashAlgorithm {
    crypto_for_rust_laravel::hash::HashAlgorithm::from_name(text(value, key)).expect("a known hash")
}

/// Asserts `result` failed with exactly `message`.
#[track_caller]
pub fn assert_error<T: std::fmt::Debug>(result: crypto_for_rust_laravel::Result<T>, message: &str) {
    match result {
        Ok(value) => panic!("expected the error [{message}], got {value:?}"),
        Err(error) => assert_eq!(error.to_string(), message),
    }
}

/// The list at `key`.
pub fn list<'a>(value: &'a Value, key: &str) -> &'a Vec<Value> {
    value[key].as_array().unwrap_or_else(|| panic!("[{key}] is not a list"))
}
