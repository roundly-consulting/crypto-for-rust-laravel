//! Key structures: `SubjectPublicKeyInfo`, PKCS#1, PKCS#8 and SEC1, read and written.

use crate::asn1::{DerDecoder, DerElement, TagClass, pem, writer};
use crate::signature::keys::EcCurve;

pub(crate) const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
pub(crate) const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub(crate) const ED25519: &str = "1.3.101.112";

/// Key-algorithm OIDs OpenSSL loads but this crate does not use: a key of one of these types is
/// "not an RSA/EC key" rather than unreadable.
const OTHER_LOADABLE: [&str; 8] = [
    "1.3.101.113",           // Ed448
    "1.3.101.110",           // X25519
    "1.3.101.111",           // X448
    "1.2.840.10040.4.1",     // DSA
    "1.2.840.113549.1.3.1",  // DH
    "1.2.840.10046.2.1",     // X9.42 DH
    "1.2.840.113549.1.1.10", // RSASSA-PSS
    "1.2.156.10197.1.301",   // SM2
];

/// Named curves OpenSSL knows that this crate does not support, by OpenSSL short name.
const OTHER_CURVES: [(&str, &str); 7] = [
    ("1.3.132.0.10", "secp256k1"),
    ("1.2.840.10045.3.1.1", "prime192v1"),
    ("1.3.132.0.33", "secp224r1"),
    ("1.3.36.3.3.2.8.1.1.7", "brainpoolP256r1"),
    ("1.3.36.3.3.2.8.1.1.11", "brainpoolP384r1"),
    ("1.3.36.3.3.2.8.1.1.13", "brainpoolP512r1"),
    ("1.3.132.0.39", "sect571r1"),
];

/// A public key, as read from SPKI, PKCS#1 or a certificate.
pub(crate) enum Public {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ec {
        curve: EcCurve,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    /// An EC key on a curve OpenSSL knows but this crate doesn't (its OpenSSL name, or `unknown`).
    OtherCurve(String),
    Ed25519([u8; 32]),
    /// A key type OpenSSL loads that this crate does not use.
    Other,
}

/// A private key, as read from PKCS#8, PKCS#1 or SEC1.
pub(crate) enum Private {
    Rsa {
        pkcs1: Vec<u8>,
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ec {
        curve: EcCurve,
        scalar: Vec<u8>,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    OtherCurve(String),
    /// A SEC1 key without its `[1] publicKey` field.
    EcWithoutPoint(EcCurve),
    Other,
}

fn decode(der: &[u8]) -> Option<DerElement> {
    DerDecoder.decode(der).ok()
}

fn children(element: &DerElement) -> Option<&[DerElement]> {
    element.children().ok()
}

/// The fields of a universal SEQUENCE; any other container (a context, application or private
/// tag, a SET) is not a key structure OpenSSL reads.
fn sequence(element: &DerElement) -> Option<&[DerElement]> {
    if !element.is(TagClass::Universal, 16) {
        return None;
    }
    children(element)
}

/// A positive INTEGER's magnitude, minimal (no leading zero byte; zero is `[0]`).
fn positive(element: &DerElement) -> Option<Vec<u8>> {
    element.integer().ok()?;
    let contents = &element.contents;
    if contents[0] & 0x80 != 0 {
        return None;
    }
    let start = contents
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(contents.len() - 1);
    Some(contents[start..].to_vec())
}

fn bit_string(element: &DerElement) -> Option<&[u8]> {
    if !element.is(TagClass::Universal, 3) || element.constructed {
        return None;
    }
    match element.contents.split_first() {
        Some((0, rest)) => Some(rest),
        _ => None,
    }
}

/// `SEQUENCE { n, e }` (PKCS#1 `RSAPublicKey`).
pub(crate) fn rsa_public_key(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let element = decode(der)?;
    match children(&element)? {
        [n, e] if element.is(TagClass::Universal, 16) => Some((positive(n)?, positive(e)?)),
        _ => None,
    }
}

/// A `SubjectPublicKeyInfo`.
pub(crate) fn spki(der: &[u8]) -> Option<Public> {
    spki_element(&decode(der)?)
}

pub(crate) fn spki_element(element: &DerElement) -> Option<Public> {
    let [algorithm, key] = sequence(element)? else {
        return None;
    };
    let fields = sequence(algorithm)?;
    let oid = fields.first()?.oid().ok()?;
    let key = bit_string(key)?;
    match oid.as_str() {
        RSA_ENCRYPTION => {
            if fields.get(1).is_some_and(|parameters| !parameters.is_null()) || fields.len() > 2 {
                return None;
            }
            let (n, e) = rsa_public_key(key)?;
            Some(Public::Rsa { n, e })
        }
        EC_PUBLIC_KEY => match curve_of(fields.get(1)?)? {
            Ok(curve) => {
                let (x, y) = curve.decode_point(key)?;
                Some(Public::Ec { curve, x, y })
            }
            Err(name) => Some(Public::OtherCurve(name)),
        },
        ED25519 => Some(Public::Ed25519(key.try_into().ok()?)),
        other if OTHER_LOADABLE.contains(&other) => Some(Public::Other),
        _ => None,
    }
}

/// A named-curve parameter: one of ours, or another curve's OpenSSL name.
fn curve_of(parameters: &DerElement) -> Option<Result<EcCurve, String>> {
    if !parameters.is(TagClass::Universal, 6) {
        // Explicit curve parameters: OpenSSL loads them, with no curve name.
        return parameters
            .is(TagClass::Universal, 16)
            .then(|| Err("unknown".to_owned()));
    }
    let oid = parameters.oid().ok()?;
    if let Some(curve) = EcCurve::from_oid(&oid) {
        return Some(Ok(curve));
    }
    OTHER_CURVES
        .iter()
        .find(|(known, _)| *known == oid)
        .map(|(_, name)| Err((*name).to_owned()))
}

/// The public key of a PEM text, the way OpenSSL's `openssl_pkey_get_public` finds one: a
/// certificate block first, then a `PUBLIC KEY` (or PKCS#1 `RSA PUBLIC KEY`) block.
pub(crate) fn public_from_pem(input: &[u8]) -> Option<Public> {
    if !pem::is_pem_text(input) {
        return None;
    }
    if let Some(block) = pem::find(input, &["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"])
        && let Some(public) = certificate_public_key(&block.der)
    {
        return Some(public);
    }
    let block = pem::find(input, &["PUBLIC KEY", "RSA PUBLIC KEY"])?;
    if block.label == "RSA PUBLIC KEY" {
        let (n, e) = rsa_public_key(&block.der)?;
        return Some(Public::Rsa { n, e });
    }
    spki(&block.der)
}

/// The `SubjectPublicKeyInfo` of a DER certificate.
pub(crate) fn certificate_spki(der: &[u8]) -> Option<DerElement> {
    // A certificate OpenSSL can't decode yields no key in PHP either.
    crate::x509::read::certificate(der)?;
    let certificate = DerDecoder.decode_first(der).ok()?.element;
    let tbs = children(&certificate)?.first()?;
    let fields = children(tbs)?;
    let offset = usize::from(fields.first()?.is(TagClass::ContextSpecific, 0));
    fields.get(offset + 5).cloned()
}

fn certificate_public_key(der: &[u8]) -> Option<Public> {
    spki_element(&certificate_spki(der)?)
}

/// The private key of a PEM text: a PKCS#8 `PRIVATE KEY`, PKCS#1 `RSA PRIVATE KEY` or SEC1
/// `EC PRIVATE KEY` block, the first one wins.
pub(crate) fn private_from_pem(input: &[u8]) -> Option<Private> {
    let block = pem::find(input, &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])?;
    match block.label.as_str() {
        "PRIVATE KEY" => pkcs8(&block.der),
        "RSA PRIVATE KEY" => rsa_private(&block.der),
        _ => sec1(&block.der, None),
    }
}

fn pkcs8(der: &[u8]) -> Option<Private> {
    let element = decode(der)?;
    let fields = sequence(&element)?;
    let (version, algorithm, key) = (fields.first()?, fields.get(1)?, fields.get(2)?);
    if !matches!(version.integer().ok()?, crate::asn1::DerInteger::Small(0 | 1)) {
        return None;
    }
    let parameters = sequence(algorithm)?;
    let key = key.octet_string().ok()?;
    match parameters.first()?.oid().ok()?.as_str() {
        // As in an SPKI: the parameters are NULL or absent.
        RSA_ENCRYPTION if parameters.get(1).is_some_and(|parameters| !parameters.is_null()) || parameters.len() > 2 => {
            None
        }
        RSA_ENCRYPTION => rsa_private(key),
        EC_PUBLIC_KEY => match curve_of(parameters.get(1)?)? {
            Ok(curve) => sec1(key, Some(curve)),
            Err(name) => Some(Private::OtherCurve(name)),
        },
        oid if oid == ED25519 || OTHER_LOADABLE.contains(&oid) => Some(Private::Other),
        _ => None,
    }
}

fn rsa_private(der: &[u8]) -> Option<Private> {
    let element = decode(der)?;
    let fields = sequence(&element)?;
    if fields.len() < 9 {
        return None;
    }
    Some(Private::Rsa {
        pkcs1: der.to_vec(),
        n: positive(&fields[1])?,
        e: positive(&fields[2])?,
    })
}

/// SEC1 `ECPrivateKey`; `outer` is the curve a PKCS#8 wrapper named.
fn sec1(der: &[u8], outer: Option<EcCurve>) -> Option<Private> {
    let element = decode(der)?;
    let fields = sequence(&element)?;
    if !matches!(fields.first()?.integer().ok()?, crate::asn1::DerInteger::Small(1)) {
        return None;
    }
    let scalar = fields.get(1)?.octet_string().ok()?.to_vec();
    let mut curve = outer.map(Ok);
    let mut point = None;
    for field in &fields[2..] {
        if field.is(TagClass::ContextSpecific, 0) {
            curve = Some(curve_of(children(field)?.first()?)?);
        } else if field.is(TagClass::ContextSpecific, 1) {
            point = Some(bit_string(children(field)?.first()?)?.to_vec());
        }
    }
    let curve = match curve? {
        Ok(curve) => curve,
        Err(name) => return Some(Private::OtherCurve(name)),
    };
    // Some tools (OpenSSL 1.0.x among them) strip the scalar's leading zeros: pad it back, as
    // OpenSSL does on load. Longer than the curve, or zero, is no key.
    let size = curve.coordinate_bytes();
    if scalar.len() > size || scalar.iter().all(|byte| *byte == 0) {
        return None;
    }
    let scalar = [vec![0; size - scalar.len()], scalar].concat();
    // Without the public point (`openssl ec -no_public`) the key can't be checked or used here.
    let Some(point) = point else {
        return Some(Private::EcWithoutPoint(curve));
    };
    let (x, y) = curve.decode_point(&point)?;
    Some(Private::Ec { curve, scalar, x, y })
}

/// `SubjectPublicKeyInfo` DER for an RSA key.
pub(crate) fn rsa_spki(n: &[u8], e: &[u8]) -> Vec<u8> {
    let key = writer::sequence(&[writer::unsigned_integer(n), writer::unsigned_integer(e)].concat());
    let algorithm = writer::sequence(&[oid(RSA_ENCRYPTION), vec![0x05, 0x00]].concat());
    writer::sequence(&[algorithm, writer::bit_string(&key)].concat())
}

/// `SubjectPublicKeyInfo` DER for an EC key.
pub(crate) fn ec_spki(curve: EcCurve, x: &[u8], y: &[u8]) -> Vec<u8> {
    let algorithm = writer::sequence(&[oid(EC_PUBLIC_KEY), oid(curve.oid())].concat());
    writer::sequence(&[algorithm, writer::bit_string(&uncompressed(x, y))].concat())
}

/// `SubjectPublicKeyInfo` DER for an Ed25519 key.
pub(crate) fn ed25519_spki(public: &[u8]) -> Vec<u8> {
    let algorithm = writer::sequence(&oid(ED25519));
    writer::sequence(&[algorithm, writer::bit_string(public)].concat())
}

/// PKCS#8 DER around a PKCS#1 RSA key.
pub(crate) fn rsa_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    let algorithm = writer::sequence(&[oid(RSA_ENCRYPTION), vec![0x05, 0x00]].concat());
    writer::sequence(&[writer::small_integer(0), algorithm, writer::octet_string(pkcs1)].concat())
}

/// PKCS#8 DER for an EC key, laid out as OpenSSL writes it (SEC1 inside, no inner curve, the
/// public point included).
pub(crate) fn ec_pkcs8(curve: EcCurve, scalar: &[u8], x: &[u8], y: &[u8]) -> Vec<u8> {
    let inner = writer::sequence(
        &[
            writer::small_integer(1),
            writer::octet_string(scalar),
            writer::explicit(1, &writer::bit_string(&uncompressed(x, y))),
        ]
        .concat(),
    );
    let algorithm = writer::sequence(&[oid(EC_PUBLIC_KEY), oid(curve.oid())].concat());
    writer::sequence(&[writer::small_integer(0), algorithm, writer::octet_string(&inner)].concat())
}

pub(crate) fn uncompressed(x: &[u8], y: &[u8]) -> Vec<u8> {
    [&[0x04][..], x, y].concat()
}

/// A constant OID's DER; the constants are well formed.
pub(crate) fn oid(dotted: &str) -> Vec<u8> {
    writer::oid(dotted).unwrap_or_default()
}
