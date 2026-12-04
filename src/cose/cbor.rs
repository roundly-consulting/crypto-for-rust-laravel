use std::collections::HashSet;

use crate::error::{CryptoError, MalformedCbor, Result};

/// The most items reserved up front: a declared length is only bounded by the remaining input,
/// so nested containers could otherwise reserve many times the input's size before failing.
const MAX_RESERVED: usize = 1024;

/// A decoded CBOR item of the supported subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    /// An unsigned or negative integer.
    Integer(i64),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A text string (valid UTF-8).
    Text(String),
    /// A definite-length array.
    Array(Vec<CborValue>),
    /// A definite-length map, in encoding order.
    Map(Vec<(CborKey, CborValue)>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
}

/// A map key: an integer, or a string (byte or text, which PHP can't tell apart, so a byte key
/// and a text key with the same bytes are the same key).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CborKey {
    /// An integer label.
    Integer(i64),
    /// A string label's bytes.
    String(Vec<u8>),
}

/// A CBOR major type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MajorType {
    /// 0.
    Unsigned,
    /// 1.
    Negative,
    /// 2.
    Bytes,
    /// 3.
    Text,
    /// 4.
    Array,
    /// 5.
    Map,
    /// 7.
    Simple,
}

impl MajorType {
    fn of(initial: u8) -> Self {
        match initial >> 5 {
            0 => Self::Unsigned,
            1 => Self::Negative,
            2 => Self::Bytes,
            3 => Self::Text,
            4 => Self::Array,
            5 => Self::Map,
            _ => Self::Simple,
        }
    }
}

/// The first item of some bytes and how far it ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CborResult {
    /// The item.
    pub value: CborValue,
    /// The bytes it took.
    pub bytes_consumed: usize,
}

/// A minimal, defensive CBOR decoder for WebAuthn: integers, byte and text strings,
/// definite-length arrays and maps, false/true/null. Indefinite lengths, tags, floats, other
/// simple values, non-shortest arguments, duplicate keys and text keys that read as integers are
/// refused; depth is capped at 16 and every length is checked against the input.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CborDecoder;

impl CborDecoder {
    /// The nesting cap.
    pub const MAX_DEPTH: usize = 16;

    /// Decodes exactly one item.
    ///
    /// Fails on anything outside the subset, and on trailing bytes.
    pub fn decode(&self, bytes: &[u8]) -> Result<CborValue> {
        let result = self.decode_first(bytes)?;
        if result.bytes_consumed != bytes.len() {
            return Err(MalformedCbor::TrailingBytes.into());
        }
        Ok(result.value)
    }

    /// Decodes the first item and reports how many bytes it took.
    ///
    /// Fails on anything outside the subset.
    pub fn decode_first(&self, bytes: &[u8]) -> Result<CborResult> {
        let mut offset = 0;
        let value = read_item(bytes, &mut offset, 0)?;
        Ok(CborResult {
            value,
            bytes_consumed: offset,
        })
    }

    /// Decodes exactly one top-level map, with each value's major type next to it (a COSE key
    /// must tell a byte string from a text string).
    ///
    /// Fails on anything but a map, anything outside the subset, and trailing bytes.
    pub fn decode_map_with_types(&self, bytes: &[u8]) -> Result<Vec<(CborKey, MajorType, CborValue)>> {
        let mut offset = 0;
        let initial = read_byte(bytes, &mut offset)?;
        if initial >> 5 != 5 {
            return Err(MalformedCbor::NotAMap.into());
        }
        let length = read_length(bytes, &mut offset, initial & 0x1F)?;
        let entries = read_map_entries(bytes, &mut offset, length, 0)?;
        if offset != bytes.len() {
            return Err(MalformedCbor::TrailingBytes.into());
        }
        Ok(entries)
    }
}

fn malformed(reason: MalformedCbor) -> CryptoError {
    reason.into()
}

fn read_item(bytes: &[u8], offset: &mut usize, depth: usize) -> Result<CborValue> {
    if depth > CborDecoder::MAX_DEPTH {
        return Err(MalformedCbor::TooDeep.into());
    }
    let initial = read_byte(bytes, offset)?;
    let additional = initial & 0x1F;
    Ok(match initial >> 5 {
        0 => CborValue::Integer(argument(bytes, offset, additional)?),
        1 => CborValue::Integer(-1 - argument(bytes, offset, additional)?),
        2 => {
            let length = read_length(bytes, offset, additional)?;
            CborValue::Bytes(read_bytes(bytes, offset, length)?.to_vec())
        }
        3 => {
            let length = read_length(bytes, offset, additional)?;
            let text = read_bytes(bytes, offset, length)?;
            CborValue::Text(String::from_utf8(text.to_vec()).map_err(|_| malformed(MalformedCbor::InvalidUtf8))?)
        }
        4 => {
            let length = read_length(bytes, offset, additional)?;
            if offset.saturating_add(length) > bytes.len() {
                return Err(MalformedCbor::ArrayLength.into());
            }
            let mut items = Vec::with_capacity(length.min(MAX_RESERVED));
            for _ in 0..length {
                items.push(read_item(bytes, offset, depth + 1)?);
            }
            CborValue::Array(items)
        }
        5 => {
            let length = read_length(bytes, offset, additional)?;
            let entries = read_map_entries(bytes, offset, length, depth)?;
            CborValue::Map(entries.into_iter().map(|(key, _, value)| (key, value)).collect())
        }
        7 => match additional {
            20 => CborValue::Bool(false),
            21 => CborValue::Bool(true),
            22 => CborValue::Null,
            _ => return Err(MalformedCbor::UnsupportedSimple.into()),
        },
        major => return Err(MalformedCbor::UnsupportedMajorType(major).into()),
    })
}

fn read_byte(bytes: &[u8], offset: &mut usize) -> Result<u8> {
    let byte = *bytes.get(*offset).ok_or(MalformedCbor::UnexpectedEnd)?;
    *offset += 1;
    Ok(byte)
}

/// The argument as an `i64` (it is never above `i64::MAX`).
fn argument(bytes: &[u8], offset: &mut usize, additional: u8) -> Result<i64> {
    let value = read_length(bytes, offset, additional)?;
    i64::try_from(value).map_err(|_| malformed(MalformedCbor::LengthOutOfRange))
}

fn read_length(bytes: &[u8], offset: &mut usize, additional: u8) -> Result<usize> {
    if additional < 24 {
        return Ok(usize::from(additional));
    }
    let count = match additional {
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return Err(MalformedCbor::ReservedLength.into()),
    };
    let chunk = read_bytes(bytes, offset, count)?;
    if count == 8 && chunk[0] >= 0x80 {
        return Err(MalformedCbor::LengthOutOfRange.into());
    }
    let value = chunk.iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let minimum: u64 = match count {
        1 => 24,
        2 => 0x100,
        4 => 0x1_0000,
        _ => 0x1_0000_0000,
    };
    if value < minimum {
        return Err(MalformedCbor::NonCanonical.into());
    }
    // A length past the address space is past the input too.
    Ok(usize::try_from(value).unwrap_or(usize::MAX))
}

fn read_bytes<'a>(bytes: &'a [u8], offset: &mut usize, length: usize) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .ok_or(MalformedCbor::DeclaredLength)?;
    let slice = &bytes[*offset..end];
    *offset = end;
    Ok(slice)
}

fn read_map_entries(
    bytes: &[u8],
    offset: &mut usize,
    length: usize,
    depth: usize,
) -> Result<Vec<(CborKey, MajorType, CborValue)>> {
    if offset.saturating_add(length) > bytes.len() {
        return Err(MalformedCbor::MapLength.into());
    }
    let mut map: Vec<(CborKey, MajorType, CborValue)> = Vec::with_capacity(length.min(MAX_RESERVED));
    // A set beside the entries keeps the duplicate check linear (PHP: `array_key_exists`).
    let mut seen: HashSet<CborKey> = HashSet::with_capacity(length.min(MAX_RESERVED));
    for _ in 0..length {
        let key = match read_item(bytes, offset, depth + 1)? {
            CborValue::Integer(value) => CborKey::Integer(value),
            CborValue::Bytes(value) => CborKey::String(value),
            CborValue::Text(value) => CborKey::String(value.into_bytes()),
            _ => return Err(MalformedCbor::MapKeyType.into()),
        };
        if let CborKey::String(text) = &key
            && reads_as_integer(text)
        {
            return Err(MalformedCbor::IntegerTextKey.into());
        }
        if !seen.insert(key.clone()) {
            return Err(MalformedCbor::DuplicateKey.into());
        }
        let major = MajorType::of(*bytes.get(*offset).ok_or(MalformedCbor::UnexpectedEnd)?);
        let value = read_item(bytes, offset, depth + 1)?;
        map.push((key, major, value));
    }
    Ok(map)
}

/// PHP's `(string) (int) $key === $key`: a canonical decimal integer within the `i64` range.
fn reads_as_integer(text: &[u8]) -> bool {
    std::str::from_utf8(text)
        .ok()
        .and_then(|text| text.parse::<i64>().ok().map(|value| value.to_string() == text))
        .unwrap_or(false)
}
