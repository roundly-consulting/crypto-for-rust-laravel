use crate::error::{MalformedDer, Result};

/// An ASN.1 tag class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagClass {
    /// Universal (0).
    Universal = 0,
    /// Application (1).
    Application = 1,
    /// Context-specific (2).
    ContextSpecific = 2,
    /// Private (3).
    Private = 3,
}

impl TagClass {
    fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Universal,
            1 => Self::Application,
            2 => Self::ContextSpecific,
            _ => Self::Private,
        }
    }
}

/// A DER INTEGER: an `i64` when it fits in eight bytes, else its validated content bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerInteger {
    /// Up to eight content bytes, sign-extended.
    Small(i64),
    /// More than eight content bytes, as encoded (two's complement, minimal).
    Big(Vec<u8>),
}

/// One decoded DER element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerElement {
    /// The tag class.
    pub class: TagClass,
    /// The tag number.
    pub tag: u32,
    /// Whether it is constructed.
    pub constructed: bool,
    /// The content octets.
    pub contents: Vec<u8>,
    children: Vec<DerElement>,
}

/// The first element of an input and how many bytes it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerResult {
    /// The element.
    pub element: DerElement,
    /// Bytes read.
    pub bytes_read: usize,
}

/// A strict DER decoder: minimal lengths and tags, DER's primitive/constructed forms for
/// universal tags, empty NULLs, at most 64 KiB, 16 levels and 4096 elements.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DerDecoder;

const PRIMITIVE_UNIVERSAL_TAGS: [u32; 19] = [1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 19, 20, 22, 23, 24, 26, 27, 28, 30];
const CONSTRUCTED_UNIVERSAL_TAGS: [u32; 2] = [16, 17];

impl DerDecoder {
    /// The input cap.
    pub const MAX_INPUT_BYTES: usize = 65536;
    /// The nesting cap.
    pub const MAX_DEPTH: usize = 16;
    /// The element cap.
    pub const MAX_ELEMENTS: usize = 4096;

    /// Decodes exactly one element.
    ///
    /// Fails on anything that is not strict DER, or that leaves trailing bytes.
    pub fn decode(&self, der: &[u8]) -> Result<DerElement> {
        let result = self.decode_first(der)?;
        let trailing = der.len() - result.bytes_read;
        if trailing != 0 {
            return Err(MalformedDer::TrailingBytes(trailing).into());
        }
        Ok(result.element)
    }

    /// Decodes the first element and reports how far it ran.
    ///
    /// Fails on anything that is not strict DER.
    pub fn decode_first(&self, der: &[u8]) -> Result<DerResult> {
        if der.len() > Self::MAX_INPUT_BYTES {
            return Err(MalformedDer::TooLarge {
                bytes: der.len() as u64,
                max: Self::MAX_INPUT_BYTES,
            }
            .into());
        }
        let mut offset = 0;
        let mut elements = 0;
        let element = read_element(der, &mut offset, 0, &mut elements)?;
        Ok(DerResult {
            element,
            bytes_read: offset,
        })
    }
}

fn read_element(bytes: &[u8], offset: &mut usize, depth: usize, elements: &mut usize) -> Result<DerElement> {
    if depth > DerDecoder::MAX_DEPTH {
        return Err(MalformedDer::TooDeep(DerDecoder::MAX_DEPTH).into());
    }
    *elements += 1;
    if *elements > DerDecoder::MAX_ELEMENTS {
        return Err(MalformedDer::TooManyElements(DerDecoder::MAX_ELEMENTS).into());
    }
    let identifier = read_byte(bytes, offset)?;
    let class = TagClass::from_bits(identifier >> 6);
    let constructed = identifier & 0x20 != 0;
    let tag = read_tag(bytes, offset, identifier & 0x1F)?;
    if class == TagClass::Universal {
        if constructed && PRIMITIVE_UNIVERSAL_TAGS.contains(&tag) {
            return Err(MalformedDer::MustBePrimitive(tag).into());
        }
        if !constructed && CONSTRUCTED_UNIVERSAL_TAGS.contains(&tag) {
            return Err(MalformedDer::MustBeConstructed(tag).into());
        }
    }
    let length = read_length(bytes, offset)?;
    let contents = read_bytes(bytes, offset, length)?.to_vec();
    if class == TagClass::Universal && tag == 5 && !contents.is_empty() {
        return Err(MalformedDer::MalformedContents {
            kind: "NULL",
            reason: "it carries content octets",
        }
        .into());
    }
    let children = if constructed {
        let mut children = Vec::new();
        let mut inner = 0;
        while inner < contents.len() {
            children.push(read_element(&contents, &mut inner, depth + 1, elements)?);
        }
        children
    } else {
        Vec::new()
    };
    Ok(DerElement {
        class,
        tag,
        constructed,
        contents,
        children,
    })
}

fn read_tag(bytes: &[u8], offset: &mut usize, low: u8) -> Result<u32> {
    if low != 0x1F {
        return Ok(u32::from(low));
    }
    let mut tag = 0u32;
    let mut read = 0;
    loop {
        let byte = read_byte(bytes, offset)?;
        if read == 0 && byte == 0x80 {
            return Err(MalformedDer::NonMinimalTag.into());
        }
        read += 1;
        if read > 4 {
            return Err(MalformedDer::MalformedContents {
                kind: "tag",
                reason: "it is wider than four octets",
            }
            .into());
        }
        tag = (tag << 7) | u32::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            break;
        }
    }
    if tag < 0x1F {
        return Err(MalformedDer::NonMinimalTag.into());
    }
    Ok(tag)
}

fn read_length(bytes: &[u8], offset: &mut usize) -> Result<usize> {
    let first = read_byte(bytes, offset)?;
    if first < 0x80 {
        return Ok(usize::from(first));
    }
    if first == 0x80 {
        return Err(MalformedDer::IndefiniteLength.into());
    }
    if first == 0xFF {
        return Err(MalformedDer::ReservedLength.into());
    }
    let count = usize::from(first & 0x7F);
    if count > 8 {
        return Err(MalformedDer::MalformedContents {
            kind: "length",
            reason: "it is wider than eight octets",
        }
        .into());
    }
    let chunk = read_bytes(bytes, offset, count)?;
    if chunk[0] == 0x00 {
        return Err(MalformedDer::NonMinimalLength.into());
    }
    if count == 8 && chunk[0] >= 0x80 {
        return Err(MalformedDer::TooLarge {
            bytes: i64::MAX as u64,
            max: DerDecoder::MAX_INPUT_BYTES,
        }
        .into());
    }
    let length = chunk.iter().fold(0u64, |length, byte| (length << 8) | u64::from(*byte));
    if length < 0x80 {
        return Err(MalformedDer::NonMinimalLength.into());
    }
    // Anything past the address space is past the input too.
    Ok(usize::try_from(length).unwrap_or(usize::MAX))
}

fn read_byte(bytes: &[u8], offset: &mut usize) -> Result<u8> {
    let byte = *bytes.get(*offset).ok_or(MalformedDer::Truncated)?;
    *offset += 1;
    Ok(byte)
}

fn read_bytes<'a>(bytes: &'a [u8], offset: &mut usize, length: usize) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .ok_or(MalformedDer::Truncated)?;
    let slice = &bytes[*offset..end];
    *offset = end;
    Ok(slice)
}

impl DerElement {
    /// The children of a constructed element.
    ///
    /// Fails on a primitive element.
    pub fn children(&self) -> Result<&[DerElement]> {
        if !self.constructed {
            return Err(MalformedDer::NotConstructed(self.tag).into());
        }
        Ok(&self.children)
    }

    /// The first context-specific child with tag `tag`, if any.
    ///
    /// Fails on a primitive element.
    pub fn tagged(&self, tag: u32) -> Result<Option<&DerElement>> {
        Ok(self
            .children()?
            .iter()
            .find(|child| child.class == TagClass::ContextSpecific && child.tag == tag))
    }

    /// The dotted OBJECT IDENTIFIER.
    ///
    /// Fails on another tag, empty contents, a padded or overflowing subidentifier, and an
    /// unterminated one.
    pub fn oid(&self) -> Result<String> {
        self.assert_universal(6, "OBJECT IDENTIFIER")?;
        let bad = |reason| MalformedDer::MalformedContents {
            kind: "OBJECT IDENTIFIER",
            reason,
        };
        if self.contents.is_empty() {
            return Err(bad("it is empty").into());
        }
        let mut subidentifiers: Vec<i64> = Vec::new();
        let mut value: i64 = 0;
        let mut started = false;
        for byte in &self.contents {
            if !started && *byte == 0x80 {
                return Err(bad("a subidentifier is padded").into());
            }
            if value > (i64::MAX >> 7) {
                return Err(bad("a subidentifier overflows").into());
            }
            value = (value << 7) | i64::from(byte & 0x7F);
            started = true;
            if byte & 0x80 == 0 {
                subidentifiers.push(value);
                value = 0;
                started = false;
            }
        }
        if started {
            return Err(bad("the final subidentifier is unterminated").into());
        }
        let first = subidentifiers.remove(0);
        let mut arcs = match first {
            0..40 => vec![0, first],
            40..80 => vec![1, first - 40],
            _ => vec![2, first - 80],
        };
        arcs.extend(subidentifiers);
        Ok(arcs.iter().map(i64::to_string).collect::<Vec<_>>().join("."))
    }

    /// The INTEGER.
    ///
    /// Fails on another tag, empty contents and a padded (non-minimal) encoding.
    pub fn integer(&self) -> Result<DerInteger> {
        self.assert_universal(2, "INTEGER")?;
        let bytes = &self.contents;
        let bad = |reason| MalformedDer::MalformedContents {
            kind: "INTEGER",
            reason,
        };
        if bytes.is_empty() {
            return Err(bad("it is empty").into());
        }
        if bytes.len() > 1 && ((bytes[0] == 0x00 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xFF && bytes[1] & 0x80 != 0))
        {
            return Err(bad("it is padded").into());
        }
        if bytes.len() > 8 {
            return Ok(DerInteger::Big(bytes.clone()));
        }
        let mut buffer = if bytes[0] & 0x80 != 0 { [0xFFu8; 8] } else { [0u8; 8] };
        buffer[8 - bytes.len()..].copy_from_slice(bytes);
        Ok(DerInteger::Small(i64::from_be_bytes(buffer)))
    }

    /// The OCTET STRING's contents.
    ///
    /// Fails on another tag.
    pub fn octet_string(&self) -> Result<&[u8]> {
        self.assert_universal(4, "OCTET STRING")?;
        Ok(&self.contents)
    }

    /// The BOOLEAN.
    ///
    /// Fails on another tag, a length other than one, and a true that is not `0xFF`.
    pub fn boolean(&self) -> Result<bool> {
        self.assert_universal(1, "BOOLEAN")?;
        match self.contents.as_slice() {
            [0x00] => Ok(false),
            [0xFF] => Ok(true),
            [_] => Err(MalformedDer::MalformedContents {
                kind: "BOOLEAN",
                reason: "DER encodes true as 0xFF",
            }
            .into()),
            _ => Err(MalformedDer::MalformedContents {
                kind: "BOOLEAN",
                reason: "it is not a single octet",
            }
            .into()),
        }
    }

    /// Whether it is a universal, primitive NULL.
    pub fn is_null(&self) -> bool {
        self.class == TagClass::Universal && self.tag == 5 && !self.constructed
    }

    pub(crate) fn is(&self, class: TagClass, tag: u32) -> bool {
        self.class == class && self.tag == tag
    }

    fn assert_universal(&self, tag: u32, name: &'static str) -> Result<()> {
        if self.class != TagClass::Universal || self.tag != tag || self.constructed {
            return Err(MalformedDer::UnexpectedTag {
                expected: name,
                actual: self.tag,
            }
            .into());
        }
        Ok(())
    }
}
