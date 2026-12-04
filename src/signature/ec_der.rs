//! ECDSA signatures between the fixed `r ‖ s` form (JOSE, COSE) and DER (X.509, WebAuthn).

use crate::asn1::writer;
use crate::error::{CryptoError, Result};

/// The DER codec as an injectable value (the manager's `ec_der()`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DerCodec;

impl DerCodec {
    /// See [`from_raw`].
    pub fn from_raw(&self, raw: &[u8], coordinate_bytes: usize) -> Result<Vec<u8>> {
        from_raw(raw, coordinate_bytes)
    }

    /// See [`to_raw`].
    pub fn to_raw(&self, der: &[u8], coordinate_bytes: usize) -> Result<Vec<u8>> {
        to_raw(der, coordinate_bytes)
    }

    /// See [`is_valid`].
    pub fn is_valid(&self, der: &[u8]) -> bool {
        is_valid(der)
    }
}

/// `r ‖ s` (each `coordinate_bytes` long) as a DER `SEQUENCE { r, s }`.
///
/// Fails with [`CryptoError::InvalidSignature`] on a length other than `2 × coordinate_bytes`.
pub fn from_raw(raw: &[u8], coordinate_bytes: usize) -> Result<Vec<u8>> {
    if raw.len() != coordinate_bytes * 2 {
        return Err(CryptoError::InvalidSignature);
    }
    let (r, s) = raw.split_at(coordinate_bytes);
    Ok(writer::sequence(
        &[writer::unsigned_integer(r), writer::unsigned_integer(s)].concat(),
    ))
}

/// A DER ECDSA signature as `r ‖ s`, each left-padded to `coordinate_bytes`.
///
/// Fails with [`CryptoError::InvalidSignature`] on DER that [`is_valid`] refuses, or an integer
/// wider than `coordinate_bytes`.
pub fn to_raw(der: &[u8], coordinate_bytes: usize) -> Result<Vec<u8>> {
    if !is_valid(der) {
        return Err(CryptoError::InvalidSignature);
    }
    let mut offset = 1;
    read_length(der, &mut offset).ok_or(CryptoError::InvalidSignature)?;
    let mut raw = Vec::with_capacity(coordinate_bytes * 2);
    for _ in 0..2 {
        offset += 1;
        let length = read_length(der, &mut offset).ok_or(CryptoError::InvalidSignature)?;
        let value = &der[offset..offset + length];
        offset += length;
        let value = &value[value.iter().position(|byte| *byte != 0).unwrap_or(value.len())..];
        if value.len() > coordinate_bytes {
            return Err(CryptoError::InvalidSignature);
        }
        raw.extend(std::iter::repeat_n(0u8, coordinate_bytes - value.len()));
        raw.extend_from_slice(value);
    }
    Ok(raw)
}

/// Whether `der` is a strict DER `SEQUENCE` of two minimal, non-negative INTEGERs (at least
/// eight bytes, minimal lengths of at most four octets, nothing trailing).
pub fn is_valid(der: &[u8]) -> bool {
    if der.len() < 8 || der[0] != 0x30 {
        return false;
    }
    let mut offset = 1;
    let Some(sequence) = read_length(der, &mut offset) else {
        return false;
    };
    if offset + sequence != der.len() {
        return false;
    }
    for _ in 0..2 {
        if offset >= der.len() || der[offset] != 0x02 {
            return false;
        }
        offset += 1;
        let Some(length) = read_length(der, &mut offset) else {
            return false;
        };
        if length < 1 || offset + length > der.len() || !is_minimal_integer(&der[offset..offset + length]) {
            return false;
        }
        offset += length;
    }
    offset == der.len()
}

fn is_minimal_integer(content: &[u8]) -> bool {
    if content[0] == 0x00 {
        return content.len() > 1 && content[1] & 0x80 != 0;
    }
    content[0] & 0x80 == 0
}

fn read_length(der: &[u8], offset: &mut usize) -> Option<usize> {
    let first = *der.get(*offset)?;
    *offset += 1;
    if first < 0x80 {
        return Some(usize::from(first));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > 4 || *offset + count > der.len() || der[*offset] == 0 {
        return None;
    }
    let value = der[*offset..*offset + count]
        .iter()
        .fold(0usize, |value, byte| (value << 8) | usize::from(*byte));
    *offset += count;
    (value >= 0x80).then_some(value)
}
