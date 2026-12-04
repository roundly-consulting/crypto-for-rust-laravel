//! The certificate skeleton OpenSSL's `d2i_X509` insists on, read leniently (any tag, any
//! definite length), to tell "not a certificate" apart from "a certificate whose fields this
//! crate's strict DER walk refuses". The content checks `d2i_X509` makes are made here too:
//! object identifiers, BIT STRINGs and name values OpenSSL can't decode make the certificate
//! unreadable, as they do in the PHP twin.

/// What the lenient read found.
pub(crate) struct Read {
    /// The bytes the certificate spans.
    pub length: usize,
    /// Whether OpenSSL would rewrite any encoding: a length that is not minimal, or a BIT STRING
    /// whose unused bits are not zero.
    pub non_minimal: bool,
}

/// The universal tags OpenSSL accepts as a name attribute's value (`B_ASN1_PRINTABLE`, with the
/// tags it maps to `B_ASN1_UNKNOWN`). Only SEQUENCE (16) is constructed.
const NAME_VALUE_TAGS: [u8; 17] = [3, 7, 8, 9, 11, 12, 13, 14, 15, 16, 18, 19, 20, 22, 28, 29, 30];

struct Tlv {
    identifier: u8,
    start: usize,
    end: usize,
}

struct Reader<'a> {
    bytes: &'a [u8],
    non_minimal: bool,
}

impl Reader<'_> {
    fn contents(&self, tlv: &Tlv) -> &[u8] {
        self.bytes.get(tlv.start..tlv.end).unwrap_or_default()
    }

    /// An OBJECT IDENTIFIER OpenSSL decodes (`c2i_ASN1_OBJECT`): not empty, the last octet ends a
    /// subidentifier, and no subidentifier starts with a padding octet `0x80`.
    fn object_identifier(&self, tlv: &Tlv) -> bool {
        let contents = self.contents(tlv);
        tlv.identifier == 0x06
            && contents.last().is_some_and(|last| last & 0x80 == 0)
            && contents
                .iter()
                .enumerate()
                .all(|(index, byte)| *byte != 0x80 || (index > 0 && contents[index - 1] & 0x80 != 0))
    }

    /// An `ANY` value (algorithm parameters) as `ASN1_TYPE` decodes it: an OBJECT IDENTIFIER must
    /// be valid, a NULL empty and a BOOLEAN one octet; other types are kept as they are.
    fn any(&self, tlv: &Tlv) -> bool {
        match tlv.identifier {
            0x06 => self.object_identifier(tlv),
            0x05 => tlv.start == tlv.end,
            0x01 => tlv.end - tlv.start == 1,
            _ => true,
        }
    }

    /// A BIT STRING OpenSSL decodes (`c2i_ASN1_BIT_STRING`): an unused-bits octet of at most 7.
    fn bit_string(&self, tlv: &Tlv) -> bool {
        self.contents(tlv).first().is_some_and(|unused| *unused <= 7)
    }

    /// The signature BIT STRING, which (unlike the TBS fields, whose encoding OpenSSL keeps) is
    /// re-encoded: unused bits that are not zero, or that pad nothing, come back rewritten.
    fn signature(&mut self, tlv: &Tlv) -> bool {
        let contents = self.contents(tlv);
        let Some((&unused, data)) = contents.split_first() else {
            return false;
        };
        if unused > 7 {
            return false;
        }
        let padded = match data.last() {
            Some(last) => last & ((1u8 << unused) - 1) != 0,
            None => unused != 0,
        };
        if padded {
            self.non_minimal = true;
        }
        true
    }

    /// A name attribute's value OpenSSL decodes and can canonicalise (`x509_name_canon`): a
    /// universal string type it accepts, valid UTF-8, BMP or UCS-4 where it converts them.
    fn name_value(&mut self, tlv: &Tlv) -> bool {
        let identifier = tlv.identifier;
        let tag = identifier & 0x1F;
        let constructed = identifier & 0x20 != 0;
        if identifier & 0xC0 != 0 || !NAME_VALUE_TAGS.contains(&tag) || constructed != (tag == 16) {
            return false;
        }
        let contents = self.contents(tlv);
        match tag {
            3 => self.bit_string(tlv),
            12 => std::str::from_utf8(contents).is_ok(),
            28 => {
                contents.len().is_multiple_of(4)
                    && contents
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .all(|unit| char::from_u32(u32::from_be_bytes(*unit)).is_some())
            }
            30 => {
                contents.len().is_multiple_of(2)
                    && contents
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .all(|unit| char::from_u32(u32::from(u16::from_be_bytes(*unit))).is_some())
            }
            _ => true,
        }
    }

    fn tlv(&mut self, offset: usize, limit: usize) -> Option<Tlv> {
        let identifier = *self.bytes.get(offset)?;
        let mut cursor = offset + 1;
        if identifier & 0x1F == 0x1F {
            loop {
                let byte = *self.bytes.get(cursor)?;
                cursor += 1;
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        let first = *self.bytes.get(cursor)?;
        cursor += 1;
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7F);
            if count == 0 || count > 4 {
                return None;
            }
            let octets = self.bytes.get(cursor..cursor + count)?;
            cursor += count;
            let length = octets
                .iter()
                .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
            if octets[0] == 0 || length < 0x80 {
                self.non_minimal = true;
            }
            length
        };
        let end = cursor.checked_add(length)?;
        (end <= limit).then_some(Tlv {
            identifier,
            start: cursor,
            end,
        })
    }

    /// The children of `parent`, which must tile its contents exactly.
    fn children(&mut self, parent: &Tlv) -> Option<Vec<Tlv>> {
        if parent.identifier & 0x20 == 0 {
            return None;
        }
        let mut children = Vec::new();
        let mut offset = parent.start;
        while offset < parent.end {
            let child = self.tlv(offset, parent.end)?;
            offset = child.end;
            children.push(child);
        }
        Some(children)
    }
}

/// The certificate at the start of `der`, if its skeleton holds.
pub(crate) fn certificate(der: &[u8]) -> Option<Read> {
    let mut reader = Reader {
        bytes: der,
        non_minimal: false,
    };
    let certificate = reader.tlv(0, der.len())?;
    let fields = reader.children(&certificate)?;
    let [tbs, algorithm, signature] = fields.as_slice() else {
        return None;
    };
    if certificate.identifier != 0x30
        || signature.identifier != 0x03
        || !reader.signature(signature)
        || !algorithm_identifier(&mut reader, algorithm)
    {
        return None;
    }
    if !tbs_certificate(&mut reader, tbs) {
        return None;
    }
    Some(Read {
        length: certificate.end,
        non_minimal: reader.non_minimal,
    })
}

fn tbs_certificate(reader: &mut Reader<'_>, tbs: &Tlv) -> bool {
    let Some(parts) = (tbs.identifier == 0x30).then(|| reader.children(tbs)).flatten() else {
        return false;
    };
    let mut parts = parts.iter().peekable();
    if parts.peek().is_some_and(|part| part.identifier == 0xA0) {
        parts.next();
    }
    let expected = [0x02, 0x30, 0x30, 0x30, 0x30, 0x30];
    let mut fixed = Vec::new();
    for identifier in expected {
        match parts.next() {
            Some(part) if part.identifier == identifier => fixed.push(part),
            _ => return false,
        }
    }
    let [_, algorithm, issuer, validity, subject, spki] = fixed.as_slice() else {
        return false;
    };
    if !algorithm_identifier(reader, algorithm)
        || !name(reader, issuer)
        || !name(reader, subject)
        || !validity_times(reader, validity)
        || !subject_public_key_info(reader, spki)
    {
        return false;
    }
    let mut last = 0;
    for part in parts {
        // The unique identifiers are IMPLICIT BIT STRINGs, so primitive.
        let rank = match part.identifier {
            0x81 => 1,
            0x82 => 2,
            0xA3 => 3,
            _ => return false,
        };
        if rank <= last || (rank == 3 && !extensions(reader, part)) || (rank < 3 && !reader.bit_string(part)) {
            return false;
        }
        last = rank;
    }
    true
}

fn algorithm_identifier(reader: &mut Reader<'_>, algorithm: &Tlv) -> bool {
    algorithm.identifier == 0x30
        && reader
            .children(algorithm)
            .is_some_and(|fields| match fields.as_slice() {
                [oid] => reader.object_identifier(oid),
                [oid, parameters] => reader.object_identifier(oid) && reader.any(parameters),
                _ => false,
            })
}

fn name(reader: &mut Reader<'_>, name: &Tlv) -> bool {
    let Some(rdns) = reader.children(name) else {
        return false;
    };
    rdns.iter().all(|rdn| {
        rdn.identifier == 0x31
            && reader.children(rdn).is_some_and(|attributes| {
                !attributes.is_empty()
                    && attributes.iter().all(|attribute| {
                        attribute.identifier == 0x30
                            && reader.children(attribute).is_some_and(|pair| match pair.as_slice() {
                                [kind, value] => reader.object_identifier(kind) && reader.name_value(value),
                                _ => false,
                            })
                    })
            })
    })
}

fn validity_times(reader: &mut Reader<'_>, validity: &Tlv) -> bool {
    reader
        .children(validity)
        .is_some_and(|times| times.len() == 2 && times.iter().all(|time| matches!(time.identifier, 0x17 | 0x18)))
}

fn subject_public_key_info(reader: &mut Reader<'_>, spki: &Tlv) -> bool {
    match reader.children(spki).as_deref() {
        Some([algorithm, key]) => {
            key.identifier == 0x03 && reader.bit_string(key) && algorithm_identifier(reader, algorithm)
        }
        _ => false,
    }
}

fn extensions(reader: &mut Reader<'_>, wrapper: &Tlv) -> bool {
    let Some(inner) = reader.children(wrapper) else {
        return false;
    };
    let [list] = inner.as_slice() else {
        return false;
    };
    list.identifier == 0x30
        && reader.children(list).is_some_and(|entries| {
            !entries.is_empty()
                && entries.iter().all(|entry| {
                    entry.identifier == 0x30
                        && reader.children(entry).is_some_and(|fields| match fields.as_slice() {
                            [oid, value] => reader.object_identifier(oid) && value.identifier == 0x04,
                            [oid, critical, value] => {
                                reader.object_identifier(oid) && critical.identifier == 0x01 && value.identifier == 0x04
                            }
                            _ => false,
                        })
                })
        })
}
