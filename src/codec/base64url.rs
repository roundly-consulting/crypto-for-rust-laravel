//! Unpadded base64url (RFC 4648 §5), the JOSE encoding.

use crate::error::{InvalidEncoding, Result};

/// Encodes `bytes` as unpadded base64url.
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    super::encode_with(bytes.as_ref(), super::URL_SAFE, false)
}

/// Decodes strict, unpadded, canonical base64url.
///
/// Fails on empty input, any byte outside `A–Z a–z 0–9 - _` (padding included), a length that
/// leaves one dangling character, and a final character with non-zero unused bits.
pub fn decode(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(InvalidEncoding::Base64Url.into());
    }
    let decoded = super::decode_with(bytes, super::URL_SAFE).ok_or(InvalidEncoding::Base64Url)?;
    if encode(&decoded) != text {
        return Err(InvalidEncoding::Base64Url.into());
    }
    Ok(decoded)
}
