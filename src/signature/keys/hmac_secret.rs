use std::fmt;

use zeroize::Zeroizing;

use crate::asn1::pem;
use crate::error::{Result, WeakKey};
use crate::signature::keys::der;

const MIN_BYTES: usize = 32;
const MAX_BYTES: usize = 1024;

/// An HMAC secret of at least 32 bytes that is not key material in disguise. Wiped on drop; its
/// `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct HmacSecret {
    value: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for HmacSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSecret([redacted])")
    }
}

impl HmacSecret {
    /// Accepts `secret` as an HMAC key.
    ///
    /// Fails on an empty secret; on PEM text (after a BOM and whitespace), a PEM public key or
    /// certificate anywhere in it, or raw DER public-key bytes; on fewer than 32 bytes; and on
    /// one byte repeated.
    pub fn from_bytes(secret: impl AsRef<[u8]>) -> Result<Self> {
        let secret = secret.as_ref();
        if secret.is_empty() {
            return Err(WeakKey::EmptySecret.into());
        }
        if carries_key_material(secret) {
            return Err(WeakKey::PemAsSecret.into());
        }
        if secret.len() < MIN_BYTES {
            return Err(WeakKey::ShortSecret.into());
        }
        if secret.iter().all(|byte| *byte == secret[0]) {
            return Err(WeakKey::LowEntropySecret.into());
        }
        Ok(Self {
            value: Zeroizing::new(secret.to_vec()),
        })
    }

    /// A fresh random secret of `bytes` bytes (32 to 1024).
    ///
    /// Fails on a size outside 32..=1024.
    pub fn generate(bytes: usize) -> Result<Self> {
        if bytes < MIN_BYTES {
            return Err(WeakKey::ShortSecret.into());
        }
        if bytes > MAX_BYTES {
            return Err(WeakKey::LongSecret.into());
        }
        Ok(Self {
            value: Zeroizing::new(crate::random::bytes(bytes)?),
        })
    }

    /// The secret bytes.
    pub fn expose(&self) -> &[u8] {
        &self.value
    }

    /// The size in bytes.
    pub fn len(&self) -> usize {
        self.value.len()
    }

    /// Always `false`: a secret is never empty.
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }
}

/// Whether `secret` is (or hides) public-key material, as the PHP twin checks it.
fn carries_key_material(secret: &[u8]) -> bool {
    let text = secret.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(secret);
    let start = text
        .iter()
        .position(|byte| !b" \t\n\r\0\x0B".contains(byte))
        .unwrap_or(text.len());
    if text[start..].starts_with(b"-----BEGIN") {
        return true;
    }
    if pem::is_pem_text(secret) && der::public_from_pem(secret).is_some() {
        return true;
    }
    // Raw DER key bytes, which OpenSSL would read as a SubjectPublicKeyInfo.
    crate::asn1::DerDecoder
        .decode_first(secret)
        .is_ok_and(|result| der::spki_element(&result.element).is_some())
}
