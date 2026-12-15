use std::time::Duration;

use laravel::time::Timestamp;
use serde::Serialize;

use crate::asn1::{DerDecoder, DerElement, DerInteger, TagClass, pem, writer};
use crate::codec::base64;
use crate::error::{CryptoError, MalformedCertificate, Result};
use crate::hash::{HashAlgorithm, constant_time_equals};
use crate::signature::keys::der::{self as key_der, Public};
use crate::signature::keys::{EcKey, PublicKey, RsaKey};
use crate::x509::verify::SignatureCheck;
use crate::x509::{names, read, verify};

/// An RFC 5280 subject or issuer name: the attributes a caller reads. A repeated attribute takes
/// its first value; an absent or empty one is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DistinguishedName {
    /// `CN`.
    pub common_name: Option<String>,
    /// `O`.
    pub organization: Option<String>,
    /// `OU`.
    pub organizational_unit: Option<String>,
    /// `C`.
    pub country: Option<String>,
    /// `ST`.
    pub state: Option<String>,
    /// `L`.
    pub locality: Option<String>,
}

impl std::fmt::Display for DistinguishedName {
    /// The present attributes in a fixed order: `CN=leaf.example, O=Acme, C=US`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts = [
            ("CN", &self.common_name),
            ("O", &self.organization),
            ("OU", &self.organizational_unit),
            ("C", &self.country),
            ("ST", &self.state),
            ("L", &self.locality),
        ];
        let present: Vec<String> = parts
            .iter()
            .filter_map(|(label, value)| value.as_ref().map(|value| format!("{label}={value}")))
            .collect();
        f.write_str(&present.join(", "))
    }
}

/// One X.509 v3 extension as encoded: the OID, the criticality flag and the raw DER inside
/// `extnValue`. Interpreting the bytes is the caller's business ([`DerDecoder`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// The extension OID, dotted.
    pub oid: String,
    /// Whether it is marked critical.
    pub critical: bool,
    /// The contents of the `extnValue` OCTET STRING.
    pub der: Vec<u8>,
}

/// A parsed X.509 certificate (RFC 5280). Every accessor is a fact; nothing here rules on trust.
///
/// Parsing is eager: a certificate that was built can't fail to parse later.
#[derive(Debug, Clone)]
pub struct Certificate {
    der: Vec<u8>,
    subject: DistinguishedName,
    issuer: DistinguishedName,
    dns_names: Vec<String>,
    serial_number: String,
    signature_algorithm: Option<String>,
    not_before: Timestamp,
    not_after: Timestamp,
    version: u8,
    subject_is_empty: bool,
    extensions: Vec<Extension>,
    tbs: Vec<u8>,
    signature_parameters: verify::Signed,
    spki: Vec<u8>,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.equals(other)
    }
}

impl Eq for Certificate {}

impl Certificate {
    /// The cap on one certificate's bytes.
    pub const MAX_CERTIFICATE_BYTES: usize = 65536;

    /// Reads the first `CERTIFICATE` block of PEM text (never a `file://` path).
    ///
    /// Fails over the size cap, on text with no readable certificate, and on a certificate whose
    /// fields can't be parsed.
    pub fn from_pem(pem_text: impl AsRef<[u8]>) -> Result<Self> {
        let input = pem_text.as_ref();
        assert_within_cap(input.len())?;
        let block = pem::find(input, &["CERTIFICATE", "X509 CERTIFICATE"]).ok_or(MalformedCertificate::Unreadable)?;
        let read = read::certificate(&block.der).ok_or(MalformedCertificate::Unreadable)?;
        if read.non_minimal {
            // OpenSSL would rewrite the encoding; this crate does not re-encode.
            return Err(MalformedCertificate::Unparseable.into());
        }
        Self::parse(block.der[..read.length].to_vec())
    }

    /// Reads exactly one DER certificate. Trailing bytes, or an encoding OpenSSL would rewrite,
    /// are refused, so two different inputs are never the same certificate.
    ///
    /// Fails over the size cap, on bytes that are not a certificate, on trailing bytes, and on a
    /// certificate whose fields can't be parsed.
    pub fn from_der(der: impl AsRef<[u8]>) -> Result<Self> {
        let der = der.as_ref();
        assert_within_cap(der.len())?;
        let read = read::certificate(der).ok_or(MalformedCertificate::Unreadable)?;
        if read.length != der.len() || read.non_minimal {
            return Err(MalformedCertificate::NotExactDer.into());
        }
        Self::parse(der.to_vec())
    }

    /// Reads an `x5c` entry: standard, padded base64 of the DER (RFC 7515 §4.1.6).
    ///
    /// Fails over the encoded cap, on invalid base64, and as [`from_der`](Self::from_der) does.
    pub fn from_base64(encoded: &str) -> Result<Self> {
        let max = Self::MAX_CERTIFICATE_BYTES * 4 / 3 + 4;
        if encoded.len() > max {
            return Err(MalformedCertificate::TooLarge {
                bytes: encoded.len(),
                max,
            }
            .into());
        }
        Self::from_der(base64::decode(encoded)?)
    }

    /// The certificate as PEM (64-column lines, trailing newline).
    pub fn pem(&self) -> String {
        pem::encode("CERTIFICATE", &self.der)
    }

    /// The DER.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The `x5c` form: standard padded base64 of the DER.
    pub fn base64(&self) -> String {
        base64::encode(&self.der)
    }

    /// The fingerprint: lower-case hex of the DER's digest, no colons.
    pub fn fingerprint(&self, algorithm: HashAlgorithm) -> String {
        crate::codec::hex::encode(algorithm.hash(&self.der))
    }

    /// The public key, under this crate's key policy (RSA of 2048+ bits, a supported curve).
    /// Dates gate nothing: an expired certificate still hands over its key.
    ///
    /// Fails on a key that is neither RSA nor EC, and when the key policy refuses it.
    pub fn public_key(&self) -> Result<PublicKey> {
        let pem = pem::encode("PUBLIC KEY", &self.spki);
        match key_der::spki(&self.spki) {
            Some(Public::Rsa { .. }) => Ok(PublicKey::Rsa(RsaKey::public(pem)?)),
            Some(Public::Ec { .. } | Public::OtherCurve(_)) => Ok(PublicKey::Ec(EcKey::public(pem)?)),
            _ => Err(MalformedCertificate::UnsupportedKeyType.into()),
        }
    }

    /// The subject.
    pub fn subject(&self) -> &DistinguishedName {
        &self.subject
    }

    /// The issuer.
    pub fn issuer(&self) -> &DistinguishedName {
        &self.issuer
    }

    /// The subject's common name.
    pub fn common_name(&self) -> Option<&str> {
        self.subject.common_name.as_deref()
    }

    /// The subjectAltName dNSName entries, verbatim and in order (wildcards included). Other SAN
    /// types are ignored.
    pub fn dns_names(&self) -> &[String] {
        &self.dns_names
    }

    /// The extension with this OID (the first, should it repeat).
    pub fn extension(&self, oid: &str) -> Option<&Extension> {
        self.extensions.iter().find(|extension| extension.oid == oid)
    }

    /// Every extension, in encoding order, the first occurrence of each OID.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// The version: 1, 2 or 3.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Whether the subject is an empty SEQUENCE (legal; TPM attestation certificates do it).
    pub fn subject_is_empty(&self) -> bool {
        self.subject_is_empty
    }

    /// The serial number as upper-case hex, leading zero bytes stripped (`0` for zero, `-` for a
    /// negative serial), as OpenSSL prints it.
    pub fn serial_number(&self) -> &str {
        &self.serial_number
    }

    /// The signature algorithm's OpenSSL long name (`sha256WithRSAEncryption`,
    /// `ecdsa-with-SHA256`, `ED25519`, …), `undefined` for an OID OpenSSL does not name.
    pub fn signature_algorithm(&self) -> Option<&str> {
        self.signature_algorithm.as_deref()
    }

    /// The start of the validity period.
    pub fn not_before(&self) -> Timestamp {
        self.not_before
    }

    /// The end of the validity period.
    pub fn not_after(&self) -> Timestamp {
        self.not_after
    }

    /// Whether `at` (now when `None`) falls inside the validity period, widened by `leeway` at
    /// both ends. A date fact, not a trust ruling.
    pub fn is_valid_at(&self, at: Option<Timestamp>, leeway: Duration) -> bool {
        !self.is_expired_at(at, leeway) && !self.is_not_yet_valid_at(at, leeway)
    }

    /// Whether `at` (now when `None`) is past `not_after + leeway`.
    pub fn is_expired_at(&self, at: Option<Timestamp>, leeway: Duration) -> bool {
        i128::from(instant(at)) > i128::from(self.not_after.as_second()) + seconds(leeway)
    }

    /// Whether `at` (now when `None`) is before `not_before - leeway`.
    pub fn is_not_yet_valid_at(&self, at: Option<Timestamp>, leeway: Duration) -> bool {
        i128::from(instant(at)) < i128::from(self.not_before.as_second()) - seconds(leeway)
    }

    /// Whether `issuer`'s key made this certificate's signature. Pure math: it says nothing about
    /// whether to believe `issuer`.
    pub fn is_signed_by(&self, issuer: &Self) -> bool {
        self.signature_check(issuer) == SignatureCheck::Valid
    }

    /// [`is_signed_by`](Self::is_signed_by) that tells a bad signature
    /// ([`SignatureCheck::Invalid`]) from one this crate can't check
    /// ([`SignatureCheck::Unsupported`]: ECDSA with SHA-1, SHA-224 or SHA-512, …), which
    /// OpenSSL and the PHP twin may still verify.
    pub fn signature_check(&self, issuer: &Self) -> SignatureCheck {
        verify::signed_by(&self.tbs, &self.signature_parameters, &issuer.spki)
    }

    /// Whether the certificate signed itself (the mathematical check).
    pub fn is_self_signed(&self) -> bool {
        self.is_signed_by(self)
    }

    /// Whether both are the same DER, compared in constant time.
    pub fn equals(&self, other: &Self) -> bool {
        constant_time_equals(&self.der, &other.der)
    }

    fn parse(der: Vec<u8>) -> Result<Self> {
        let unparseable = |_| CryptoError::from(MalformedCertificate::Unparseable);
        let certificate = DerDecoder.decode(&der).map_err(unparseable)?;
        let fields = certificate.children().map_err(unparseable)?;
        let [tbs, outer_algorithm, signature] = fields else {
            return Err(MalformedCertificate::Unparseable.into());
        };
        let parts = tbs.children().map_err(unparseable)?;
        let offset = usize::from(
            parts
                .first()
                .is_some_and(|first| first.is(TagClass::ContextSpecific, 0)),
        );
        let field = |index: usize| parts.get(offset + index).ok_or(MalformedCertificate::Unparseable);
        let serial = field(0)?;
        let inner_algorithm = field(1)?;
        let validity = field(3)?.children().map_err(unparseable)?;
        let [not_before, not_after] = validity else {
            return Err(MalformedCertificate::Unparseable.into());
        };
        let subject = field(4)?;
        let spki = field(5)?;
        let extensions = extensions_from(tbs).map_err(unparseable)?;
        let dns_names = dns_names_from(&extensions).map_err(unparseable)?;
        Ok(Self {
            subject: names::distinguished_name(subject),
            issuer: names::distinguished_name(field(2)?),
            dns_names,
            serial_number: serial_hex(serial).ok_or(MalformedCertificate::Unparseable)?,
            signature_algorithm: Some(names::signature_long_name(outer_algorithm)),
            not_before: names::time(not_before).ok_or(MalformedCertificate::Unparseable)?,
            not_after: names::time(not_after).ok_or(MalformedCertificate::Unparseable)?,
            version: version_from(parts)?,
            subject_is_empty: subject.children().map_err(unparseable)?.is_empty(),
            extensions,
            tbs: encode(tbs),
            signature_parameters: verify::Signed::new(outer_algorithm, inner_algorithm, signature),
            spki: encode(spki),
            der,
        })
    }
}

/// An element's DER (the decoder holds strict DER, so re-encoding is exact).
pub(crate) fn encode(element: &DerElement) -> Vec<u8> {
    let class = (element.class as u8) << 6;
    let constructed = if element.constructed { 0x20 } else { 0 };
    let mut identifier = vec![class | constructed];
    if element.tag < 0x1F {
        #[allow(clippy::cast_possible_truncation, reason = "below 0x1F")]
        {
            identifier[0] |= element.tag as u8;
        }
    } else {
        identifier[0] |= 0x1F;
        let mut groups = Vec::new();
        let mut tag = element.tag;
        loop {
            #[allow(clippy::cast_possible_truncation, reason = "masked to seven bits")]
            groups.push((tag & 0x7F) as u8);
            tag >>= 7;
            if tag == 0 {
                break;
            }
        }
        groups.reverse();
        let last = groups.len() - 1;
        for (index, group) in groups.iter().enumerate() {
            identifier.push(if index == last { *group } else { group | 0x80 });
        }
    }
    [
        identifier,
        writer::length(element.contents.len()),
        element.contents.clone(),
    ]
    .concat()
}

fn version_from(parts: &[DerElement]) -> Result<u8> {
    let Some(first) = parts.first() else {
        return Err(MalformedCertificate::Unparseable.into());
    };
    if !first.is(TagClass::ContextSpecific, 0) {
        return Ok(1);
    }
    let version = first
        .children()
        .ok()
        .and_then(<[DerElement]>::first)
        .and_then(|encoded| encoded.integer().ok());
    match version {
        Some(DerInteger::Small(value @ 0..=2)) => Ok(u8::try_from(value + 1).unwrap_or(3)),
        _ => Err(MalformedCertificate::Unparseable.into()),
    }
}

fn extensions_from(tbs: &DerElement) -> Result<Vec<Extension>> {
    let Some(wrapper) = tbs.tagged(3)? else {
        return Ok(Vec::new());
    };
    let list = wrapper
        .children()?
        .first()
        .ok_or(crate::error::MalformedDer::Truncated)?;
    let mut extensions: Vec<Extension> = Vec::new();
    for entry in list.children()? {
        let fields = entry.children()?;
        let oid = fields.first().ok_or(crate::error::MalformedDer::Truncated)?.oid()?;
        let value = fields
            .last()
            .ok_or(crate::error::MalformedDer::Truncated)?
            .octet_string()?;
        let critical = fields.len() == 3 && fields[1].boolean()?;
        if !extensions.iter().any(|existing| existing.oid == oid) {
            extensions.push(Extension {
                oid,
                critical,
                der: value.to_vec(),
            });
        }
    }
    Ok(extensions)
}

fn dns_names_from(extensions: &[Extension]) -> Result<Vec<String>> {
    let Some(san) = extensions.iter().find(|extension| extension.oid == "2.5.29.17") else {
        return Ok(Vec::new());
    };
    let general_names = DerDecoder.decode(&san.der)?;
    if !general_names.is(TagClass::Universal, 16) {
        return Err(crate::error::MalformedDer::UnexpectedTag {
            expected: "GeneralNames SEQUENCE",
            actual: general_names.tag,
        }
        .into());
    }
    let mut names = Vec::new();
    for general in general_names.children()? {
        if !general.is(TagClass::ContextSpecific, 2) {
            continue;
        }
        if general.constructed || !general.contents.is_ascii() {
            return Err(crate::error::MalformedDer::MalformedContents {
                kind: "dNSName",
                reason: "it is not a primitive IA5String",
            }
            .into());
        }
        names.push(String::from_utf8_lossy(&general.contents).into_owned());
    }
    Ok(names)
}

/// OpenSSL's `BN_bn2hex` of the serial: upper-case, whole bytes, leading zero bytes stripped.
fn serial_hex(serial: &DerElement) -> Option<String> {
    serial.integer().ok()?;
    let contents = &serial.contents;
    let negative = contents.first()? & 0x80 != 0;
    let magnitude = if negative {
        // Two's complement → magnitude.
        let mut bytes: Vec<u8> = contents.iter().map(|byte| !byte).collect();
        for byte in bytes.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        bytes
    } else {
        contents.clone()
    };
    let significant: Vec<u8> = magnitude.into_iter().skip_while(|byte| *byte == 0).collect();
    if significant.is_empty() {
        return Some("0".to_owned());
    }
    let hex = crate::codec::hex::encode(&significant).to_uppercase();
    Some(if negative { format!("-{hex}") } else { hex })
}

fn assert_within_cap(bytes: usize) -> Result<()> {
    if bytes > Certificate::MAX_CERTIFICATE_BYTES {
        return Err(MalformedCertificate::TooLarge {
            bytes,
            max: Certificate::MAX_CERTIFICATE_BYTES,
        }
        .into());
    }
    Ok(())
}

fn instant(at: Option<Timestamp>) -> i64 {
    at.map_or_else(crate::clock::timestamp, laravel::time::Timestamp::as_second)
}

fn seconds(leeway: Duration) -> i128 {
    i128::from(leeway.as_secs())
}
