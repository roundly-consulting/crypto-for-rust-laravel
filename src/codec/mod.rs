//! Strict, canonical codecs: every decoder accepts exactly one spelling per value.
//!
//! The PHP twin's `RoundlyConsulting\Crypto\Codec\*`. Decoders refuse anything a re-encode
//! would not reproduce, so a value has one encoding (a JWK member hashed for its thumbprint, a
//! JWS segment used as a replay key).

pub mod base32;
pub mod base64;
pub mod base64url;
pub mod hex;

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 over `alphabet`, padded with `=` when `pad`.
fn encode_with(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let symbols = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63];
        let used = chunk.len() + 1;
        for (index, symbol) in symbols.iter().enumerate() {
            if index < used {
                out.push(char::from(alphabet[*symbol as usize]));
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes unpadded base64 over `alphabet`; `None` on a foreign byte or a dangling symbol.
/// Callers check canonical form by re-encoding.
fn decode_with(text: &[u8], alphabet: &[u8; 64]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in text {
        let value = alphabet.iter().position(|symbol| symbol == byte)?;
        buffer = (buffer << 6) | u32::try_from(value).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).ok()?);
        }
    }
    Some(out)
}
