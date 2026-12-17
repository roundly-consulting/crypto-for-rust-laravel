//! Throwaway certificate chains, minted with this crate's DER writer and `aws-lc-rs`.

use crate::asn1::{DerDecoder, writer};
use crate::error::{MalformedCertificate, Result};
use crate::hash::HashAlgorithm;
use crate::signature::keys::{EcCurve, EcKey, RsaKey};
use crate::signature::{Algorithm, Es, Rs, Signer, ec_der};
use crate::x509::{Certificate, Chain};

/// The key a test leaf certifies.
#[derive(Debug, Clone, PartialEq)]
pub enum LeafKey {
    /// An EC key.
    Ec(EcKey),
    /// An RSA key.
    Rsa(RsaKey),
}

impl LeafKey {
    fn spki_der(&self) -> Vec<u8> {
        match self {
            Self::Ec(key) => key.spki_der(),
            Self::Rsa(key) => key.spki_der(),
        }
    }

    fn signature_algorithm(&self) -> Vec<u8> {
        match self {
            Self::Ec(key) => {
                let oid = if key.curve() == EcCurve::P384 {
                    "1.2.840.10045.4.3.3"
                } else {
                    "1.2.840.10045.4.3.2"
                };
                writer::sequence(&oid_der(oid))
            }
            Self::Rsa(_) => writer::sequence(&[oid_der("1.2.840.113549.1.1.11"), vec![0x05, 0x00]].concat()),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Ec(key) => {
                let raw = Es::new(key.clone()).sign(message)?;
                ec_der::from_raw(&raw, key.coordinate_bytes())
            }
            Self::Rsa(key) => Rs::new(key.clone(), Algorithm::RS256)?.sign(message),
        }
    }
}

/// Extension-shaped knobs for a test leaf: minting instructions, not policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestLeafOptions {
    /// `(OID, raw DER)` extensions to carry verbatim.
    pub raw_extensions: Vec<(String, Vec<u8>)>,
    /// Mark every raw extension critical.
    pub critical_raw_extensions: bool,
    /// Extended key usage OIDs (serverAuth when empty).
    pub extended_key_usage_oids: Vec<String>,
    /// `(attribute, value)` pairs for a critical directoryName SAN; the attribute is a short
    /// name (`CN`, `O`, `OU`, `C`, `ST`, `L`) or a dotted OID.
    pub directory_name_san: Vec<(String, String)>,
    /// Issue the leaf with an empty subject.
    pub empty_subject: bool,
    /// An OU for the leaf's subject.
    pub subject_organizational_unit: Option<String>,
}

/// A minted chain and its leaf's key.
#[derive(Debug, Clone, PartialEq)]
pub struct TestCertificateChain {
    /// The chain, leaf first.
    pub chain: Chain,
    /// The key the leaf certifies.
    pub leaf_key: LeafKey,
}

impl TestCertificateChain {
    /// The leaf.
    pub fn leaf(&self) -> &Certificate {
        self.chain.leaf()
    }

    /// The root.
    pub fn root(&self) -> &Certificate {
        self.chain.root()
    }

    /// The chain as a JOSE `x5c` value.
    pub fn x5c(&self) -> Vec<String> {
        self.chain.certificates().iter().map(Certificate::base64).collect()
    }

    /// The concatenated PEM.
    pub fn pem_bundle(&self) -> String {
        self.chain.pem_bundle()
    }

    /// Every fingerprint, leaf first.
    pub fn fingerprints(&self, algorithm: HashAlgorithm) -> Vec<String> {
        self.chain.fingerprints(algorithm)
    }

    /// The fingerprints a pinning host stores: every certificate but the leaf.
    pub fn pinned_fingerprints(&self, algorithm: HashAlgorithm) -> Vec<String> {
        self.chain.fingerprints(algorithm).into_iter().skip(1).collect()
    }
}

/// A builder for linked test chains: `TestCertificates::chain().length(2).issue()?`.
#[derive(Debug, Clone)]
pub struct TestCertificates {
    length: usize,
    rsa_leaf: bool,
    leaf_key: Option<LeafKey>,
    common_name: String,
    dns_names: Vec<String>,
    days: u32,
    options: TestLeafOptions,
}

impl TestCertificates {
    /// A root → intermediates → leaf chain: 3 certificates, an EC leaf, CN
    /// `leaf.crypto-test.example`, 365 days. Authorities are fresh P-256 keys.
    pub fn chain() -> Self {
        Self {
            length: 3,
            rsa_leaf: false,
            leaf_key: None,
            common_name: "leaf.crypto-test.example".to_owned(),
            dns_names: Vec::new(),
            days: 365,
            options: TestLeafOptions::default(),
        }
    }

    /// One self-signed certificate: an RSA key, CN and SAN `crypto-test.example`, 90 days.
    pub fn self_signed() -> Self {
        Self {
            length: 1,
            rsa_leaf: true,
            leaf_key: None,
            common_name: "crypto-test.example".to_owned(),
            dns_names: vec!["crypto-test.example".to_owned()],
            days: 90,
            options: TestLeafOptions::default(),
        }
    }

    /// The number of certificates (at least one).
    #[must_use]
    pub fn length(mut self, length: usize) -> Self {
        self.length = length.max(1);
        self
    }

    /// A fresh RSA (2048) leaf key instead of EC.
    #[must_use]
    pub fn rsa_leaf(mut self) -> Self {
        self.rsa_leaf = true;
        self
    }

    /// A fresh EC (P-256) leaf key instead of RSA.
    #[must_use]
    pub fn ec_leaf(mut self) -> Self {
        self.rsa_leaf = false;
        self
    }

    /// Certify an existing key (an attestation credential's, say).
    #[must_use]
    pub fn leaf_key(mut self, key: LeafKey) -> Self {
        self.leaf_key = Some(key);
        self
    }

    /// The leaf's common name.
    #[must_use]
    pub fn common_name(mut self, common_name: impl Into<String>) -> Self {
        self.common_name = common_name.into();
        self
    }

    /// The leaf's dNSName SANs.
    #[must_use]
    pub fn dns_names<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.dns_names = names.into_iter().map(Into::into).collect();
        self
    }

    /// The validity in days.
    #[must_use]
    pub fn days(mut self, days: u32) -> Self {
        self.days = days;
        self
    }

    /// The leaf's extension knobs.
    #[must_use]
    pub fn leaf_options(mut self, options: TestLeafOptions) -> Self {
        self.options = options;
        self
    }

    /// Mints the chain.
    ///
    /// Fails when key generation fails, or an option holds an OID or attribute that can't be
    /// encoded.
    pub fn issue(self) -> Result<TestCertificateChain> {
        let leaf_key = match self.leaf_key.clone() {
            Some(key) => key,
            None if self.rsa_leaf => LeafKey::Rsa(RsaKey::generate(2048)?),
            None => LeafKey::Ec(EcKey::generate("P-256")?),
        };
        let mut issuer: Option<(LeafKey, Vec<u8>)> = None;
        let mut certificates = Vec::with_capacity(self.length);
        for depth in (0..self.length).rev() {
            let key = if depth == 0 {
                leaf_key.clone()
            } else {
                LeafKey::Ec(EcKey::generate("P-256")?)
            };
            let leaf = depth == 0;
            let common_name = if leaf {
                self.common_name.clone()
            } else if depth == self.length - 1 {
                "Crypto Test Root CA".to_owned()
            } else {
                format!("Crypto Test Intermediate CA {depth}")
            };
            let subject = subject(&common_name, if leaf { Some(&self.options) } else { None })?;
            let extensions = if leaf {
                leaf_extensions(&key, &self.dns_names, &self.options)?
            } else {
                authority_extensions(&key)
            };
            let der = issue(&key, &subject, issuer.as_ref(), self.days, &extensions)?;
            certificates.insert(0, Certificate::from_der(&der)?);
            issuer = Some((key, subject));
        }
        Ok(TestCertificateChain {
            chain: Chain::new(certificates)?,
            leaf_key,
        })
    }

    /// A leaf with the same CN and SANs as `chain`'s, under a different, freshly minted issuer:
    /// it must never link to `chain`.
    ///
    /// Fails as [`issue`](Self::issue) does.
    pub fn rogue_leaf(chain: &TestCertificateChain) -> Result<Certificate> {
        let leaf = chain.leaf();
        let rogue = Self::chain()
            .length(2)
            .common_name(leaf.common_name().unwrap_or("leaf.crypto-test.example"))
            .dns_names(leaf.dns_names().to_vec())
            .issue()?;
        Ok(rogue.leaf().clone())
    }
}

fn oid_der(dotted: &str) -> Vec<u8> {
    writer::oid(dotted).unwrap_or_default()
}

fn checked_oid(dotted: &str) -> Result<Vec<u8>> {
    writer::oid(dotted).ok_or_else(|| MalformedCertificate::IssuanceFailed.into())
}

fn attribute(oid: &str, value: &str) -> Result<Vec<u8>> {
    // Countries are PrintableString; everything else is UTF8String (OpenSSL's `utf8only` mask).
    let tag = if oid == "2.5.4.6" { 0x13 } else { 0x0C };
    let pair = writer::sequence(&[checked_oid(oid)?, writer::tlv(tag, value.as_bytes())].concat());
    Ok(writer::set(&pair))
}

fn subject(common_name: &str, options: Option<&TestLeafOptions>) -> Result<Vec<u8>> {
    if options.is_some_and(|options| options.empty_subject) {
        return Ok(writer::sequence(&[]));
    }
    let mut rdns = vec![
        attribute("2.5.4.3", common_name)?,
        attribute("2.5.4.10", "Crypto Test")?,
        attribute("2.5.4.6", "SK")?,
    ];
    if let Some(unit) = options.and_then(|options| options.subject_organizational_unit.as_deref()) {
        rdns.push(attribute("2.5.4.11", unit)?);
    }
    Ok(writer::sequence(&rdns.concat()))
}

fn extension(oid: &str, critical: bool, value: &[u8]) -> Result<Vec<u8>> {
    let mut content = checked_oid(oid)?;
    if critical {
        content.extend([0x01, 0x01, 0xFF]);
    }
    content.extend(writer::octet_string(value));
    Ok(writer::sequence(&content))
}

fn subject_key_identifier(key: &LeafKey) -> Vec<u8> {
    let spki = key.spki_der();
    let bits = DerDecoder
        .decode(&spki)
        .ok()
        .and_then(|element| element.children().ok().and_then(|children| children.get(1).cloned()))
        .map_or_default(|bits| bits.contents.get(1..).map_or_default(<[u8]>::to_vec));
    writer::octet_string(&HashAlgorithm::Sha1.hash(&bits))
}

fn authority_extensions(key: &LeafKey) -> Vec<Vec<u8>> {
    [
        extension("2.5.29.19", true, &[0x30, 0x03, 0x01, 0x01, 0xFF]),
        extension("2.5.29.15", true, &[0x03, 0x02, 0x01, 0x06]),
        extension("2.5.29.14", false, &subject_key_identifier(key)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn leaf_extensions(key: &LeafKey, dns_names: &[String], options: &TestLeafOptions) -> Result<Vec<Vec<u8>>> {
    let usages = if options.extended_key_usage_oids.is_empty() {
        vec!["1.3.6.1.5.5.7.3.1".to_owned()]
    } else {
        options.extended_key_usage_oids.clone()
    };
    let usages = usages.iter().map(|oid| checked_oid(oid)).collect::<Result<Vec<_>>>()?;
    let mut extensions = vec![
        extension("2.5.29.19", true, &[0x30, 0x00])?,
        extension("2.5.29.15", true, &[0x03, 0x02, 0x07, 0x80])?,
        extension("2.5.29.37", false, &writer::sequence(&usages.concat()))?,
        extension("2.5.29.14", false, &subject_key_identifier(key))?,
    ];
    let mut names: Vec<Vec<u8>> = dns_names
        .iter()
        .map(|name| writer::tlv(0x82, name.as_bytes()))
        .collect();
    if !options.directory_name_san.is_empty() {
        let rdns = options
            .directory_name_san
            .iter()
            .map(|(name, value)| attribute(attribute_oid(name), value))
            .collect::<Result<Vec<_>>>()?;
        names.push(writer::tlv(0xA4, &writer::sequence(&rdns.concat())));
    }
    if !names.is_empty() {
        let critical = !options.directory_name_san.is_empty();
        extensions.push(extension("2.5.29.17", critical, &writer::sequence(&names.concat()))?);
    }
    for (oid, der) in &options.raw_extensions {
        extensions.push(extension(oid, options.critical_raw_extensions, der)?);
    }
    Ok(extensions)
}

fn attribute_oid(name: &str) -> &str {
    match name {
        "CN" => "2.5.4.3",
        "O" => "2.5.4.10",
        "OU" => "2.5.4.11",
        "C" => "2.5.4.6",
        "ST" => "2.5.4.8",
        "L" => "2.5.4.7",
        oid => oid,
    }
}

fn issue(
    key: &LeafKey,
    subject: &[u8],
    issuer: Option<&(LeafKey, Vec<u8>)>,
    days: u32,
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let (signer, issuer_name) = issuer.map_or((key, subject), |(key, name)| (key, name.as_slice()));
    let mut serial = crate::random::bytes(8)?;
    serial[0] &= 0x7F;
    serial[0] |= 0x01;
    let now = crate::clock::timestamp();
    let validity = writer::sequence(&[time(now), time(now + i64::from(days) * 86_400)].concat());
    let tbs = writer::sequence(
        &[
            writer::explicit(0, &writer::small_integer(2)),
            writer::unsigned_integer(&serial),
            signer.signature_algorithm(),
            issuer_name.to_vec(),
            validity,
            subject.to_vec(),
            key.spki_der(),
            writer::explicit(3, &writer::sequence(&extensions.concat())),
        ]
        .concat(),
    );
    let signature = signer.sign(&tbs)?;
    Ok(writer::sequence(
        &[tbs, signer.signature_algorithm(), writer::bit_string(&signature)].concat(),
    ))
}

/// `UTCTime` through 2049, `GeneralizedTime` after (RFC 5280 §4.1.2.5).
fn time(timestamp: i64) -> Vec<u8> {
    let days = timestamp.div_euclid(86_400);
    let seconds = timestamp.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let clock = format!(
        "{month:02}{day:02}{:02}{:02}{:02}Z",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    );
    if (1950..2050).contains(&year) {
        writer::tlv(0x17, format!("{:02}{clock}", year % 100).as_bytes())
    } else {
        writer::tlv(0x18, format!("{year:04}{clock}").as_bytes())
    }
}

/// The civil date of a day count since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}
