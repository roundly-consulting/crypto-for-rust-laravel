//! RFC 4648 base32, the TOTP secret encoding: unpadded out, case-insensitive and canonical in.

use crate::error::{InvalidEncoding, Result};

/// The RFC 4648 base32 alphabet.
pub const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encodes `bytes` as unpadded base32.
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Decodes base32, case-insensitively, with optional RFC 4648 padding.
///
/// Fails on a character outside the alphabet, interior or mis-sized padding (reported as `=`),
/// a dangling character that completes no byte, and non-zero unused bits.
pub fn decode(text: &str) -> Result<Vec<u8>> {
    let normalized = text.to_ascii_uppercase();
    let body = normalized.trim_end_matches('=');
    let padding = normalized.len() - body.len();
    if body.contains('=') {
        return Err(InvalidEncoding::Base32("=".to_owned()).into());
    }
    if padding != 0 && (!normalized.len().is_multiple_of(8) || ![1, 3, 4, 6].contains(&padding)) {
        return Err(InvalidEncoding::Base32("=".to_owned()).into());
    }
    let body = body.as_bytes();
    let mut values = Vec::with_capacity(body.len());
    for byte in body {
        let value = ALPHABET
            .iter()
            .position(|symbol| symbol == byte)
            .ok_or_else(|| InvalidEncoding::Base32(String::from_utf8_lossy(&[*byte]).into_owned()))?;
        values.push(u32::try_from(value).unwrap_or(0));
    }
    let remainder = (values.len() * 5) % 8;
    if remainder >= 5 {
        let last = body.last().copied().unwrap_or(b'=');
        return Err(InvalidEncoding::Base32(char::from(last).to_string()).into());
    }
    if remainder != 0 && values.last().is_some_and(|last| last & ((1 << remainder) - 1) != 0) {
        return Err(InvalidEncoding::NonCanonicalBase32.into());
    }
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for value in values {
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}
