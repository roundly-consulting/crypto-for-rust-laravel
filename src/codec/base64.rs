//! Padded standard base64 (RFC 4648 §4), as X.509 `x5c` entries use it.

use crate::error::{InvalidEncoding, Result};

/// Encodes `bytes` as padded standard base64.
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    super::encode_with(bytes.as_ref(), super::STANDARD, true)
}

/// Decodes strict, padded, canonical standard base64.
///
/// Fails on empty input, a length that is not a multiple of four, any byte outside the
/// standard alphabet, padding anywhere but the tail, and non-zero unused bits.
pub fn decode(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(InvalidEncoding::Base64.into());
    }
    let body = text.trim_end_matches('=');
    if bytes.len() - body.len() > 2 {
        return Err(InvalidEncoding::Base64.into());
    }
    let decoded = super::decode_with(body.as_bytes(), super::STANDARD).ok_or(InvalidEncoding::Base64)?;
    if encode(&decoded) != text {
        return Err(InvalidEncoding::Base64.into());
    }
    Ok(decoded)
}
