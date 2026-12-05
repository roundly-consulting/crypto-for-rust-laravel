//! What `openssl_x509_parse()` reports, rebuilt from the DER: name attributes by short name,
//! the signature algorithm's long name, and validity times.

use laravel::time::Timestamp;

use crate::asn1::{DerElement, TagClass};
use crate::x509::DistinguishedName;

/// The OpenSSL long names of the OIDs a certificate's signature algorithm may carry.
const LONG_NAMES: [(&str, &str); 34] = [
    ("1.2.840.113549.1.1.1", "rsaEncryption"),
    ("1.2.840.113549.1.1.2", "md2WithRSAEncryption"),
    ("1.2.840.113549.1.1.3", "md4WithRSAEncryption"),
    ("1.2.840.113549.1.1.4", "md5WithRSAEncryption"),
    ("1.2.840.113549.1.1.5", "sha1WithRSAEncryption"),
    ("1.2.840.113549.1.1.10", "rsassaPss"),
    ("1.2.840.113549.1.1.11", "sha256WithRSAEncryption"),
    ("1.2.840.113549.1.1.12", "sha384WithRSAEncryption"),
    ("1.2.840.113549.1.1.13", "sha512WithRSAEncryption"),
    ("1.2.840.113549.1.1.14", "sha224WithRSAEncryption"),
    ("1.2.840.113549.1.1.15", "sha512-224WithRSAEncryption"),
    ("1.2.840.113549.1.1.16", "sha512-256WithRSAEncryption"),
    ("1.2.840.10045.2.1", "id-ecPublicKey"),
    ("1.2.840.10045.4.1", "ecdsa-with-SHA1"),
    ("1.2.840.10045.4.3.1", "ecdsa-with-SHA224"),
    ("1.2.840.10045.4.3.2", "ecdsa-with-SHA256"),
    ("1.2.840.10045.4.3.3", "ecdsa-with-SHA384"),
    ("1.2.840.10045.4.3.4", "ecdsa-with-SHA512"),
    ("1.3.101.112", "ED25519"),
    ("1.3.101.113", "ED448"),
    ("1.2.840.10040.4.1", "dsaEncryption"),
    ("1.2.840.10040.4.3", "dsaWithSHA1"),
    ("2.16.840.1.101.3.4.3.1", "dsa_with_SHA224"),
    ("2.16.840.1.101.3.4.3.2", "dsa_with_SHA256"),
    ("2.16.840.1.101.3.4.3.9", "ecdsa_with_SHA3-224"),
    ("2.16.840.1.101.3.4.3.10", "ecdsa_with_SHA3-256"),
    ("2.16.840.1.101.3.4.3.11", "ecdsa_with_SHA3-384"),
    ("2.16.840.1.101.3.4.3.12", "ecdsa_with_SHA3-512"),
    ("2.16.840.1.101.3.4.3.13", "RSA-SHA3-224"),
    ("2.16.840.1.101.3.4.3.14", "RSA-SHA3-256"),
    ("2.16.840.1.101.3.4.3.15", "RSA-SHA3-384"),
    ("2.16.840.1.101.3.4.3.16", "RSA-SHA3-512"),
    ("1.2.156.10197.1.501", "SM2-with-SM3"),
    ("1.3.14.3.2.29", "sha1WithRSA"),
];

/// The signature `AlgorithmIdentifier`'s OpenSSL long name; `undefined` for an OID it doesn't name
/// (`OBJ_nid2ln(NID_undef)`).
pub(crate) fn signature_long_name(algorithm: &DerElement) -> String {
    let oid = algorithm
        .children()
        .ok()
        .and_then(<[DerElement]>::first)
        .and_then(|oid| oid.oid().ok());
    oid.and_then(|oid| LONG_NAMES.iter().find(|(known, _)| *known == oid))
        .map_or("undefined", |(_, name)| name)
        .to_owned()
}

/// A Name's CN, O, OU, C, ST and L: the first value of each, converted to UTF-8 the way
/// `ASN1_STRING_to_UTF8` converts it; a value that does not convert, or is empty, is absent.
pub(crate) fn distinguished_name(name: &DerElement) -> DistinguishedName {
    let mut found: Vec<(&'static str, String)> = Vec::new();
    for rdn in name.children().unwrap_or_default() {
        for attribute in rdn.children().unwrap_or_default() {
            let Ok([kind, value]) = attribute.children() else {
                continue;
            };
            let Some(short) = kind.oid().ok().and_then(|oid| short_name(&oid)) else {
                continue;
            };
            if found.iter().any(|(existing, _)| *existing == short) {
                continue;
            }
            if let Some(text) = to_utf8(value) {
                found.push((short, text));
            }
        }
    }
    let take = |short: &str| {
        found
            .iter()
            .find(|(existing, _)| *existing == short)
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
    };
    DistinguishedName {
        common_name: take("CN"),
        organization: take("O"),
        organizational_unit: take("OU"),
        country: take("C"),
        state: take("ST"),
        locality: take("L"),
    }
}

fn short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.6" => "C",
        "2.5.4.8" => "ST",
        "2.5.4.7" => "L",
        _ => return None,
    })
}

fn to_utf8(value: &DerElement) -> Option<String> {
    if value.class != TagClass::Universal || value.constructed {
        return None;
    }
    let bytes = &value.contents;
    match value.tag {
        12 => String::from_utf8(bytes.clone()).ok(),
        18 | 19 | 20 | 22 | 23 | 24 | 26 => Some(bytes.iter().map(|byte| char::from(*byte)).collect()),
        28 => {
            if !bytes.len().is_multiple_of(4) {
                return None;
            }
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|unit| char::from_u32(u32::from_be_bytes([unit[0], unit[1], unit[2], unit[3]])))
                .collect()
        }
        30 => {
            if !bytes.len().is_multiple_of(2) {
                return None;
            }
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|unit| char::from_u32(u32::from(u16::from_be_bytes([unit[0], unit[1]]))))
                .collect()
        }
        _ => None,
    }
}

/// A validity time: `UTCTime` `YYMMDDHHMMSSZ` or `GeneralizedTime` `YYYYMMDDHHMMSSZ`. Two-digit
/// years below 68 are 20xx, as PHP's `openssl_x509_parse()` reads `validFrom_time_t` /
/// `validTo_time_t` (the PHP twin's dates), not RFC 5280's pivot of 50.
pub(crate) fn time(element: &DerElement) -> Option<Timestamp> {
    if element.class != TagClass::Universal || element.constructed {
        return None;
    }
    let text = std::str::from_utf8(&element.contents).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (element.tag, digits.len()) {
        (23, 12) => {
            let year: i64 = digits[..2].parse().ok()?;
            (if year < 68 { 2000 + year } else { 1900 + year }, &digits[2..])
        }
        (24, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let field = |index: usize| rest.get(index * 2..index * 2 + 2)?.parse::<i64>().ok();
    let (month, day, hour, minute, second) = (field(0)?, field(1)?, field(2)?, field(3)?, field(4)?);
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    // RFC 5280's "no well-defined expiry" (`99991231235959Z`) lies past the last instant jiff
    // holds: it reads as that instant, as PHP's openssl reads it as a date in year 9999.
    Timestamp::from_second(seconds)
        .ok()
        .or_else(|| (seconds > Timestamp::MAX.as_second()).then_some(Timestamp::MAX))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use laravel::time::Timestamp;

    use super::time;
    use crate::asn1::DerDecoder;

    fn generalized(text: &str) -> Option<Timestamp> {
        let mut der = vec![0x18, u8::try_from(text.len()).unwrap_or(0)];
        der.extend_from_slice(text.as_bytes());
        time(&DerDecoder.decode(&der).ok()?)
    }

    #[test]
    fn no_well_defined_expiry_reads_as_the_last_instant() {
        assert_eq!(generalized("99991231235959Z"), Some(Timestamp::MAX));
        assert_eq!(
            generalized("20500101000000Z").map(Timestamp::as_second),
            Some(2_524_608_000)
        );
        assert_eq!(generalized("99991340000000Z"), None);
    }
}
