//! The certificate skeleton OpenSSL's `d2i_X509` insists on, read leniently (any tag, any
//! definite length), to tell "not a certificate" apart from "a certificate whose fields this
//! crate's strict DER walk refuses".

/// What the lenient read found.
pub(crate) struct Read {
    /// The bytes the certificate spans.
    pub length: usize,
    /// Whether any length was not minimally encoded (OpenSSL would rewrite it).
    pub non_minimal: bool,
}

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
    if certificate.identifier != 0x30 || signature.identifier != 0x03 || !algorithm_identifier(&mut reader, algorithm) {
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
        let rank = match part.identifier {
            0x81 | 0xA1 => 1,
            0x82 | 0xA2 => 2,
            0xA3 => 3,
            _ => return false,
        };
        if rank <= last || (rank == 3 && !extensions(reader, part)) {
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
            .is_some_and(|fields| fields.first().is_some_and(|oid| oid.identifier == 0x06) && fields.len() <= 2)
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
                            && reader
                                .children(attribute)
                                .is_some_and(|pair| pair.len() == 2 && pair[0].identifier == 0x06)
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
        Some([algorithm, key]) => key.identifier == 0x03 && algorithm_identifier(reader, algorithm),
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
                            [oid, value] => oid.identifier == 0x06 && value.identifier == 0x04,
                            [oid, critical, value] => {
                                oid.identifier == 0x06 && critical.identifier == 0x01 && value.identifier == 0x04
                            }
                            _ => false,
                        })
                })
        })
}
