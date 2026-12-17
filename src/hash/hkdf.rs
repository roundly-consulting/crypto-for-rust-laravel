use crate::error::{InvalidHkdfParameter, Result};
use crate::hash::HashAlgorithm;

/// HKDF (RFC 5869) with an explicit output length.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hkdf {
    algorithm: HashAlgorithm,
}

impl Hkdf {
    /// HKDF over `algorithm`.
    pub fn new(algorithm: HashAlgorithm) -> Self {
        Self { algorithm }
    }

    /// Derives `length` bytes from `ikm`, bound to `info` and `salt` (an empty salt is the
    /// RFC's string of zero bytes).
    ///
    /// Fails on empty `ikm`, and on a length outside 1 to 255 × the hash length.
    pub fn derive(
        &self,
        ikm: impl AsRef<[u8]>,
        length: usize,
        info: impl AsRef<[u8]>,
        salt: impl AsRef<[u8]>,
    ) -> Result<Vec<u8>> {
        let ikm = ikm.as_ref();
        if ikm.is_empty() {
            return Err(InvalidHkdfParameter::EmptyKeyMaterial.into());
        }
        let size = self.algorithm.output_len();
        let maximum = 255 * size;
        if length < 1 || length > maximum {
            return Err(InvalidHkdfParameter::Length { length, maximum }.into());
        }
        // RFC 5869 by hand on HMAC: `aws-lc-rs`'s HKDF has no SHA-1, and PHP offers it.
        let salt = salt.as_ref();
        let zeros = vec![0u8; size];
        let prk = self.algorithm.mac(if salt.is_empty() { &zeros } else { salt }, ikm);
        let info = info.as_ref();
        let mut okm = Vec::with_capacity(length + size);
        let mut previous: Vec<u8> = Vec::new();
        let mut counter = 1u8;
        while okm.len() < length {
            let mut input = Vec::with_capacity(previous.len() + info.len() + 1);
            input.extend_from_slice(&previous);
            input.extend_from_slice(info);
            input.push(counter);
            previous = self.algorithm.mac(&prk, &input);
            okm.extend_from_slice(&previous);
            counter = counter.wrapping_add(1);
        }
        okm.truncate(length);
        Ok(okm)
    }
}
