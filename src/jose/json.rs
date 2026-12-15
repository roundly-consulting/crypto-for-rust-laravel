//! JSON with PHP's semantics, for byte-identical JOSE output.
//!
//! `json_decode($text, true)` and `json_encode($value, JSON_UNESCAPED_SLASHES)` are the reference:
//! objects keep their member order (a repeated key keeps its first position and takes the last
//! value), an integer that does not fit an `i64` becomes a float, strings escape every non-ASCII
//! character as `\uXXXX`, and floats print as PHP prints them (`1.0e+25`, `0.1`, whole floats
//! without a fraction).

use std::fmt::Write as _;

use serde::Serialize;
use serde::ser::{SerializeMap, SerializeSeq};

/// A JSON value as PHP decodes it.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer that fits an `i64`.
    Int(i64),
    /// Any other number.
    Float(f64),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, in member order.
    Object(JsonObject),
}

/// A JSON object that keeps its member order, as a PHP array does.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JsonObject {
    members: Vec<(String, Json)>,
}

/// Why text is not JSON, worded as PHP's `json_last_error_msg()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsonError {
    Syntax,
    Depth,
    ControlCharacter,
    Utf8,
    Utf16,
    StateMismatch,
}

impl JsonError {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Syntax => "Syntax error",
            Self::Depth => "Maximum stack depth exceeded",
            Self::ControlCharacter => "Control character error, possibly incorrectly encoded",
            Self::Utf8 => "Malformed UTF-8 characters, possibly incorrectly encoded",
            Self::Utf16 => "Single unpaired UTF-16 surrogate in unicode escape",
            Self::StateMismatch => "State mismatch (invalid or malformed JSON)",
        }
    }
}

impl Json {
    /// Parses `text` as PHP's `json_decode($text, true, 512)` does.
    ///
    /// Returns `None` when PHP would return `null` with an error.
    pub fn parse(text: &str) -> Option<Self> {
        parse(text.as_bytes(), 512).ok()
    }

    /// The value of a `Serialize` type, through `serde_json` (struct fields keep their order).
    ///
    /// Returns `None` when it can't be represented (a non-string map key, nesting past 512, a NaN
    /// or infinite float, which `serde_json` would write as `null` and PHP's `json_encode`
    /// refuses).
    pub fn from_serialize<T: Serialize + ?Sized>(value: &T) -> Option<Self> {
        value.serialize(finite::Check).ok()?;
        let text = serde_json::to_string(value).ok()?;
        parse(text.as_bytes(), 513).ok()
    }

    /// The value of a `serde_json::Value`.
    pub fn from_value(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(value) => Self::Bool(*value),
            serde_json::Value::Number(number) => number
                .as_i64()
                .map_or_else(|| Self::Float(number.as_f64().unwrap_or(0.0)), Self::Int),
            serde_json::Value::String(value) => Self::String(value.clone()),
            serde_json::Value::Array(items) => Self::Array(items.iter().map(Self::from_value).collect()),
            serde_json::Value::Object(map) => {
                let mut object = JsonObject::new();
                for (key, item) in map {
                    object.insert(key.clone(), Self::from_value(item));
                }
                Self::Object(object)
            }
        }
    }

    /// The value as a `serde_json::Value` (object member order follows `serde_json`'s map).
    pub fn to_value(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(value) => serde_json::Value::Bool(*value),
            Self::Int(value) => serde_json::Value::from(*value),
            Self::Float(value) => {
                serde_json::Number::from_f64(*value).map_or(serde_json::Value::Null, serde_json::Value::Number)
            }
            Self::String(value) => serde_json::Value::String(value.clone()),
            Self::Array(items) => serde_json::Value::Array(items.iter().map(Self::to_value).collect()),
            Self::Object(object) => serde_json::Value::Object(
                object
                    .iter()
                    .map(|(key, value)| (key.to_owned(), value.to_value()))
                    .collect(),
            ),
        }
    }

    /// PHP's `json_encode($value, JSON_UNESCAPED_SLASHES)`.
    ///
    /// Returns `None` for a non-finite float, which PHP refuses to encode.
    pub fn to_php_json(&self) -> Option<String> {
        let mut out = String::new();
        self.write(&mut out)?;
        Some(out)
    }

    /// The string, if it is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    /// The object, if it is one.
    pub fn as_object(&self) -> Option<&JsonObject> {
        match self {
            Self::Object(object) => Some(object),
            _ => None,
        }
    }

    fn write(&self, out: &mut String) -> Option<()> {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Self::Int(value) => {
                let _ = write!(out, "{value}");
            }
            Self::Float(value) => out.push_str(&php_float(*value)?),
            Self::String(value) => write_string(out, value),
            Self::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write(out)?;
                }
                out.push(']');
            }
            Self::Object(object) => object.write(out)?,
        }
        Some(())
    }
}

impl JsonObject {
    /// An empty object.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses `text`, which must be a JSON object (PHP's `json_decode` semantics).
    ///
    /// Returns `None` for invalid JSON or any other JSON type.
    pub fn parse(text: &str) -> Option<Self> {
        match Json::parse(text)? {
            Json::Object(object) => Some(object),
            _ => None,
        }
    }

    /// The object a `Serialize` type serializes to (a struct, a map).
    ///
    /// Returns `None` when it serializes to anything but an object.
    pub fn from_serialize<T: Serialize + ?Sized>(value: &T) -> Option<Self> {
        match Json::from_serialize(value)? {
            Json::Object(object) => Some(object),
            _ => None,
        }
    }

    /// Sets `key`: in place when it exists, appended otherwise (a PHP array assignment).
    pub fn insert(&mut self, key: impl Into<String>, value: Json) {
        let key = key.into();
        match self.members.iter_mut().find(|(existing, _)| *existing == key) {
            Some((_, slot)) => *slot = value,
            None => self.members.push((key, value)),
        }
    }

    /// Removes `key`, returning its value.
    pub fn remove(&mut self, key: &str) -> Option<Json> {
        let index = self.members.iter().position(|(existing, _)| existing == key)?;
        Some(self.members.remove(index).1)
    }

    /// The value of `key`.
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.members
            .iter()
            .find(|(existing, _)| existing == key)
            .map(|(_, value)| value)
    }

    /// Whether `key` is present (even as `null`).
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// The members, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Json)> {
        self.members.iter().map(|(key, value)| (key.as_str(), value))
    }

    /// The keys, in order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.members.iter().map(|(key, _)| key.as_str())
    }

    /// How many members.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// PHP's `json_encode((object) $array, JSON_UNESCAPED_SLASHES)`.
    ///
    /// Returns `None` for a non-finite float.
    pub fn to_php_json(&self) -> Option<String> {
        let mut out = String::new();
        self.write(&mut out)?;
        Some(out)
    }

    fn write(&self, out: &mut String) -> Option<()> {
        out.push('{');
        for (index, (key, value)) in self.members.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            write_string(out, key);
            out.push(':');
            value.write(out)?;
        }
        out.push('}');
        Some(())
    }
}

impl FromIterator<(String, Json)> for JsonObject {
    fn from_iter<I: IntoIterator<Item = (String, Json)>>(iter: I) -> Self {
        let mut object = Self::new();
        for (key, value) in iter {
            object.insert(key, value);
        }
        object
    }
}

impl From<&str> for Json {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for Json {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<i64> for Json {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<JsonObject> for Json {
    fn from(value: JsonObject) -> Self {
        Self::Object(value)
    }
}

impl Serialize for Json {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Int(value) => serializer.serialize_i64(*value),
            Self::Float(value) => serializer.serialize_f64(*value),
            Self::String(value) => serializer.serialize_str(value),
            Self::Array(items) => {
                let mut sequence = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    sequence.serialize_element(item)?;
                }
                sequence.end()
            }
            Self::Object(object) => object.serialize(serializer),
        }
    }
}

impl Serialize for JsonObject {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.members.len()))?;
        for (key, value) in &self.members {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

fn write_string(out: &mut String, value: &str) {
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{00}'..='\u{1F}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(character));
            }
            '\u{20}'..='\u{7F}' => out.push(character),
            _ => {
                let mut units = [0u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// A float as PHP's `json_encode` prints it (`serialize_precision = -1`): the shortest
/// round-trip digits, fixed notation for exponents −4..=16, else `d.ddde±N`.
pub(crate) fn php_float(value: f64) -> Option<String> {
    if !value.is_finite() {
        return None;
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if value == 0.0 {
        return Some(format!("{sign}0"));
    }
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e')?;
    let exponent: i32 = exponent.parse().ok()?;
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits = tie_to_even(value.abs(), digits, exponent);
    let decimal_point = exponent + 1;
    let mut out = String::from(sign);
    if !(-3..=17).contains(&decimal_point) {
        let (first, rest) = digits.split_at(1);
        let rest = if rest.is_empty() { "0" } else { rest };
        let _ = write!(
            out,
            "{first}.{rest}e{}{}",
            if exponent < 0 { '-' } else { '+' },
            exponent.abs()
        );
    } else if decimal_point <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', usize::try_from(-decimal_point).ok()?));
        out.push_str(&digits);
    } else {
        let point = usize::try_from(decimal_point).ok()?;
        if digits.len() <= point {
            out.push_str(&digits);
            out.extend(std::iter::repeat_n('0', point - digits.len()));
        } else {
            let (whole, fraction) = digits.split_at(point);
            let _ = write!(out, "{whole}.{fraction}");
        }
    }
    Some(out)
}

/// PHP's shortest digits (`zend_gcvt`, mode 0) settle a tie between two equally close
/// candidates on the even one, where Rust's shortest formatter rounds up: `…531.125` prints as
/// `…531.12` in PHP and `…531.13` in Rust. When the exact value sits halfway between the two,
/// the even candidate is taken, provided it reads back as the same float.
fn tie_to_even(value: f64, digits: String, exponent: i32) -> String {
    // 800 fraction digits hold every double's exact expansion (at most 767 significant digits).
    let exact = format!("{value:.800e}");
    let Some((mantissa, exact_exponent)) = exact.split_once('e') else {
        return digits;
    };
    if exact_exponent.parse::<i32>().ok() != Some(exponent) {
        return digits;
    }
    let exact: Vec<u8> = mantissa.bytes().filter(u8::is_ascii_digit).collect();
    let length = digits.len();
    let (Some(kept), Some(rest)) = (exact.get(..length), exact.get(length..)) else {
        return digits;
    };
    let halfway = rest.first() == Some(&b'5') && rest.iter().skip(1).all(|digit| *digit == b'0');
    let Some(&last) = kept.last() else {
        return digits;
    };
    if !halfway {
        return digits;
    }
    let mut even = kept.to_vec();
    if (last - b'0') % 2 == 1 {
        if last == b'9' {
            return digits;
        }
        if let Some(digit) = even.last_mut() {
            *digit += 1;
        }
    }
    let Ok(even) = String::from_utf8(even) else {
        return digits;
    };
    let (first, fraction) = even.split_at(1);
    let candidate = if fraction.is_empty() {
        format!("{first}e{exponent}")
    } else {
        format!("{first}.{fraction}e{exponent}")
    };
    let reads_back = candidate.parse::<f64>().ok() == Some(value);
    if reads_back { even } else { digits }
}

/// Parses `bytes` with PHP's rules; `max_depth` is `json_decode`'s `$depth` (containers may
/// nest `max_depth − 1` deep).
pub(crate) fn parse(bytes: &[u8], max_depth: usize) -> Result<Json, JsonError> {
    let mut parser = Parser {
        bytes,
        offset: 0,
        depth: 0,
        max_depth,
    };
    parser.whitespace();
    let value = parser.value()?;
    parser.whitespace();
    if parser.offset != bytes.len() {
        return Err(parser.stray());
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    offset: usize,
    depth: usize,
    max_depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.offset += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), JsonError> {
        self.whitespace();
        if self.peek() == Some(byte) {
            self.offset += 1;
            Ok(())
        } else {
            Err(self.stray())
        }
    }

    fn value(&mut self) -> Result<Json, JsonError> {
        self.whitespace();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => self.literal(b"true", Json::Bool(true)),
            Some(b'f') => self.literal(b"false", Json::Bool(false)),
            Some(b'n') => self.literal(b"null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.stray()),
        }
    }

    /// The error for an unexpected token. PHP's parser reads its lookahead token through the
    /// scanner first, so a scanner error there wins over the grammar's: a malformed UTF-8
    /// sequence, a control character, or a string token that does not scan.
    fn stray(&self) -> JsonError {
        let rest = self.bytes.get(self.offset..).unwrap_or_default();
        match rest.first() {
            Some(byte) if *byte >= 0x80 && utf8_len(rest).is_none() => JsonError::Utf8,
            Some(0x00..=0x1F) => JsonError::ControlCharacter,
            Some(b'"') => {
                let mut lookahead = Parser {
                    bytes: self.bytes,
                    offset: self.offset,
                    depth: self.depth,
                    max_depth: self.max_depth,
                };
                lookahead.string().err().unwrap_or(JsonError::Syntax)
            }
            _ => JsonError::Syntax,
        }
    }

    fn literal(&mut self, word: &[u8], value: Json) -> Result<Json, JsonError> {
        if self.bytes[self.offset..].starts_with(word) {
            self.offset += word.len();
            Ok(value)
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn enter(&mut self) -> Result<(), JsonError> {
        self.depth += 1;
        if self.depth >= self.max_depth {
            return Err(JsonError::Depth);
        }
        Ok(())
    }

    fn object(&mut self) -> Result<Json, JsonError> {
        self.offset += 1;
        self.enter()?;
        let mut object = JsonObject::new();
        self.whitespace();
        match self.peek() {
            Some(b'}') => {
                self.offset += 1;
                self.depth -= 1;
                return Ok(Json::Object(object));
            }
            // PHP's parser: an object closed by `]` is a state mismatch, not a syntax error.
            Some(b']') => return Err(JsonError::StateMismatch),
            _ => {}
        }
        loop {
            self.whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.stray());
            }
            let key = self.string()?;
            self.expect(b':')?;
            let value = self.value()?;
            object.insert(key, value);
            self.whitespace();
            match self.peek() {
                Some(b',') => self.offset += 1,
                Some(b'}') => {
                    self.offset += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(object));
                }
                Some(b']') => return Err(JsonError::StateMismatch),
                _ => return Err(self.stray()),
            }
        }
    }

    fn array(&mut self) -> Result<Json, JsonError> {
        self.offset += 1;
        self.enter()?;
        let mut items = Vec::new();
        self.whitespace();
        match self.peek() {
            Some(b']') => {
                self.offset += 1;
                self.depth -= 1;
                return Ok(Json::Array(items));
            }
            Some(b'}') => return Err(JsonError::StateMismatch),
            _ => {}
        }
        loop {
            items.push(self.value()?);
            self.whitespace();
            match self.peek() {
                Some(b',') => self.offset += 1,
                Some(b']') => {
                    self.offset += 1;
                    self.depth -= 1;
                    return Ok(Json::Array(items));
                }
                Some(b'}') => return Err(JsonError::StateMismatch),
                _ => return Err(self.stray()),
            }
        }
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.offset;
        if self.peek() == Some(b'-') {
            self.offset += 1;
        }
        match self.peek() {
            Some(b'0') => self.offset += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(JsonError::Syntax),
        }
        let mut float = false;
        if self.peek() == Some(b'.') {
            self.offset += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::Syntax);
            }
            self.digits();
            float = true;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.offset += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.offset += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::Syntax);
            }
            self.digits();
            float = true;
        }
        if matches!(self.peek(), Some(b'0'..=b'9')) {
            return Err(JsonError::Syntax);
        }
        let text = std::str::from_utf8(&self.bytes[start..self.offset]).map_err(|_| JsonError::Syntax)?;
        if !float && let Ok(value) = text.parse::<i64>() {
            return Ok(Json::Int(value));
        }
        text.parse::<f64>().map(Json::Float).map_err(|_| JsonError::Syntax)
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.offset += 1;
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.offset += 1;
        let mut out = String::new();
        loop {
            // PHP's scanner meets the input's terminating NUL: a control character in a string.
            let byte = self.peek().ok_or(JsonError::ControlCharacter)?;
            match byte {
                b'"' => {
                    self.offset += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.offset += 1;
                    let escape = self.peek().ok_or(JsonError::Syntax)?;
                    self.offset += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode()?),
                        _ => return Err(JsonError::Syntax),
                    }
                }
                0x00..=0x1F => return Err(JsonError::ControlCharacter),
                0x20..=0x7F => {
                    out.push(char::from(byte));
                    self.offset += 1;
                }
                _ => {
                    let rest = &self.bytes[self.offset..];
                    let length = utf8_len(rest).ok_or(JsonError::Utf8)?;
                    let text = std::str::from_utf8(&rest[..length]).map_err(|_| JsonError::Utf8)?;
                    out.push_str(text);
                    self.offset += length;
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self.bytes.get(self.offset..self.offset + 4).ok_or(JsonError::Syntax)?;
        let text = std::str::from_utf8(digits).map_err(|_| JsonError::Syntax)?;
        if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(JsonError::Syntax);
        }
        self.offset += 4;
        u32::from_str_radix(text, 16).map_err(|_| JsonError::Syntax)
    }

    fn unicode(&mut self) -> Result<char, JsonError> {
        let unit = self.hex4()?;
        match unit {
            0xD800..=0xDBFF => {
                if self.bytes.get(self.offset..self.offset + 2) != Some(b"\\u") {
                    return Err(JsonError::Utf16);
                }
                self.offset += 2;
                // Anything but a complete low surrogate leaves the high one unpaired.
                let low = self.hex4().map_err(|_| JsonError::Utf16)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err(JsonError::Utf16);
                }
                char::from_u32(0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)).ok_or(JsonError::Utf16)
            }
            0xDC00..=0xDFFF => Err(JsonError::Utf16),
            _ => char::from_u32(unit).ok_or(JsonError::Utf16),
        }
    }
}

/// The length of the valid UTF-8 sequence `bytes` starts with.
fn utf8_len(bytes: &[u8]) -> Option<usize> {
    let length = match bytes.first()? {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    std::str::from_utf8(bytes.get(..length)?).ok().map(|_| length)
}

/// A serializer that writes nothing and fails on a NaN or infinite float, anywhere in a value.
mod finite {
    use std::fmt;

    use serde::ser::{self, Serialize};

    #[derive(Debug)]
    pub(super) struct NonFinite;

    impl fmt::Display for NonFinite {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a NaN or infinite float")
        }
    }

    impl std::error::Error for NonFinite {}

    impl ser::Error for NonFinite {
        fn custom<T: fmt::Display>(_message: T) -> Self {
            Self
        }
    }

    pub(super) struct Check;

    type Done = Result<(), NonFinite>;

    macro_rules! accept {
        ($($method:ident($type:ty)),* $(,)?) => {$(
            fn $method(self, _value: $type) -> Done {
                Ok(())
            }
        )*};
    }

    macro_rules! compound {
        ($($trait:ident { $($method:ident($($key:ident),*)),* }),* $(,)?) => {$(
            impl ser::$trait for Check {
                type Ok = ();
                type Error = NonFinite;

                $(fn $method<T: ?Sized + Serialize>(&mut self, $($key: &'static str,)* value: &T) -> Done {
                    value.serialize(Check)
                })*

                fn end(self) -> Done {
                    Ok(())
                }
            }
        )*};
    }

    compound! {
        SerializeSeq { serialize_element() },
        SerializeTuple { serialize_element() },
        SerializeTupleStruct { serialize_field() },
        SerializeTupleVariant { serialize_field() },
        SerializeStruct { serialize_field(_key) },
        SerializeStructVariant { serialize_field(_key) },
    }

    impl ser::SerializeMap for Check {
        type Ok = ();
        type Error = NonFinite;

        fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Done {
            key.serialize(Check)
        }

        fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Done {
            value.serialize(Check)
        }

        fn end(self) -> Done {
            Ok(())
        }
    }

    impl ser::Serializer for Check {
        type Ok = ();
        type Error = NonFinite;
        type SerializeSeq = Self;
        type SerializeTuple = Self;
        type SerializeTupleStruct = Self;
        type SerializeTupleVariant = Self;
        type SerializeMap = Self;
        type SerializeStruct = Self;
        type SerializeStructVariant = Self;

        accept! {
            serialize_bool(bool), serialize_i8(i8), serialize_i16(i16), serialize_i32(i32),
            serialize_i64(i64), serialize_i128(i128), serialize_u8(u8), serialize_u16(u16),
            serialize_u32(u32), serialize_u64(u64), serialize_u128(u128), serialize_char(char),
            serialize_str(&str), serialize_bytes(&[u8]),
        }

        fn serialize_f32(self, value: f32) -> Done {
            if value.is_finite() { Ok(()) } else { Err(NonFinite) }
        }

        fn serialize_f64(self, value: f64) -> Done {
            if value.is_finite() { Ok(()) } else { Err(NonFinite) }
        }

        fn serialize_none(self) -> Done {
            Ok(())
        }

        fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Done {
            value.serialize(Check)
        }

        fn serialize_unit(self) -> Done {
            Ok(())
        }

        fn serialize_unit_struct(self, _name: &'static str) -> Done {
            Ok(())
        }

        fn serialize_unit_variant(self, _name: &'static str, _index: u32, _variant: &'static str) -> Done {
            Ok(())
        }

        fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _name: &'static str, value: &T) -> Done {
            value.serialize(Check)
        }

        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _name: &'static str,
            _index: u32,
            _variant: &'static str,
            value: &T,
        ) -> Done {
            value.serialize(Check)
        }

        fn serialize_seq(self, _len: Option<usize>) -> Result<Self, NonFinite> {
            Ok(Self)
        }

        fn serialize_tuple(self, _len: usize) -> Result<Self, NonFinite> {
            Ok(Self)
        }

        fn serialize_tuple_struct(self, _name: &'static str, _len: usize) -> Result<Self, NonFinite> {
            Ok(Self)
        }

        fn serialize_tuple_variant(
            self,
            _name: &'static str,
            _index: u32,
            _variant: &'static str,
            _len: usize,
        ) -> Result<Self, NonFinite> {
            Ok(Self)
        }

        fn serialize_map(self, _len: Option<usize>) -> Result<Self, NonFinite> {
            Ok(Self)
        }

        fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Self, NonFinite> {
            Ok(Self)
        }

        fn serialize_struct_variant(
            self,
            _name: &'static str,
            _index: u32,
            _variant: &'static str,
            _len: usize,
        ) -> Result<Self, NonFinite> {
            Ok(Self)
        }
    }
}
