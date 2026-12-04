use crate::error::{InvalidChain, Result};
use crate::hash::HashAlgorithm;
use crate::x509::Certificate;

/// An ordered leaf → root certificate chain of 1 to 10 certificates.
///
/// [`is_linked`](Self::is_linked) proves the math (each certificate is signed by the next) and
/// nothing else: no trust, expiry, key usage or revocation. Pin your anchors yourself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    certificates: Vec<Certificate>,
}

impl Chain {
    /// The cap on an attacker-supplied chain.
    pub const MAX_CERTIFICATES: usize = 10;

    /// A chain of `certificates`, leaf first.
    ///
    /// Fails on an empty chain and one over the cap.
    pub fn new(certificates: Vec<Certificate>) -> Result<Self> {
        assert_count(certificates.len())?;
        Ok(Self { certificates })
    }

    /// A chain from PEM texts, leaf first.
    ///
    /// Fails on a count outside 1..=10 (checked before anything is parsed) and on any
    /// certificate [`Certificate::from_pem`] refuses.
    pub fn from_pems<S: AsRef<[u8]>>(pems: &[S]) -> Result<Self> {
        assert_count(pems.len())?;
        let certificates = pems.iter().map(Certificate::from_pem).collect::<Result<Vec<_>>>()?;
        Ok(Self { certificates })
    }

    /// A chain from a JOSE `x5c` header: standard base64 DER, leaf first.
    ///
    /// Fails as [`from_pems`](Self::from_pems) does, with [`Certificate::from_base64`].
    pub fn from_x5c<S: AsRef<str>>(x5c: &[S]) -> Result<Self> {
        assert_count(x5c.len())?;
        let certificates = x5c
            .iter()
            .map(|entry| Certificate::from_base64(entry.as_ref()))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { certificates })
    }

    /// A chain from a concatenated PEM bundle. The `CERTIFICATE` blocks are counted before any
    /// is parsed.
    ///
    /// Fails as [`from_pems`](Self::from_pems) does.
    pub fn from_pem_bundle(bundle: impl AsRef<[u8]>) -> Result<Self> {
        Self::from_pems(&pem_blocks(bundle.as_ref()))
    }

    /// The certificates, leaf first.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The first certificate.
    pub fn leaf(&self) -> &Certificate {
        &self.certificates[0]
    }

    /// The last certificate: not "a trusted root", just the last one.
    pub fn root(&self) -> &Certificate {
        &self.certificates[self.certificates.len() - 1]
    }

    /// The certificate at `index`.
    ///
    /// Fails past the end.
    pub fn get(&self, index: usize) -> Result<&Certificate> {
        self.certificates
            .get(index)
            .ok_or_else(|| InvalidChain::OutOfRange(index).into())
    }

    /// The certificates, leaf first.
    pub fn iter(&self) -> std::slice::Iter<'_, Certificate> {
        self.certificates.iter()
    }

    /// How many certificates.
    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    /// Always `false`: a chain holds at least one certificate.
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }

    /// Whether every certificate is signed by its successor. A single certificate is linked.
    pub fn is_linked(&self) -> bool {
        self.certificates.windows(2).all(|pair| pair[0].is_signed_by(&pair[1]))
    }

    /// The fingerprints, leaf first.
    pub fn fingerprints(&self, algorithm: HashAlgorithm) -> Vec<String> {
        self.certificates
            .iter()
            .map(|certificate| certificate.fingerprint(algorithm))
            .collect()
    }

    /// Every certificate's PEM, concatenated.
    pub fn pem_bundle(&self) -> String {
        self.certificates.iter().map(Certificate::pem).collect()
    }
}

impl<'a> IntoIterator for &'a Chain {
    type Item = &'a Certificate;
    type IntoIter = std::slice::Iter<'a, Certificate>;

    fn into_iter(self) -> Self::IntoIter {
        self.certificates.iter()
    }
}

fn assert_count(count: usize) -> Result<()> {
    if count == 0 {
        return Err(InvalidChain::Empty.into());
    }
    if count > Chain::MAX_CERTIFICATES {
        return Err(InvalidChain::TooLong(count).into());
    }
    Ok(())
}

/// `-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----`, non-overlapping, in order.
fn pem_blocks(bundle: &[u8]) -> Vec<&[u8]> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut offset = 0;
    while let Some(start) = find(&bundle[offset..], BEGIN).map(|found| offset + found) {
        let body = start + BEGIN.len();
        let Some(end) = find(&bundle[body..], END).map(|found| body + found + END.len()) else {
            break;
        };
        blocks.push(&bundle[start..end]);
        offset = end;
    }
    blocks
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// The manager's `x509()` accessor: certificates from any encoding, and the chain builders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Certificates;

impl Certificates {
    /// See [`Certificate::from_pem`].
    pub fn from_pem(&self, pem: impl AsRef<[u8]>) -> Result<Certificate> {
        Certificate::from_pem(pem)
    }

    /// See [`Certificate::from_der`].
    pub fn from_der(&self, der: impl AsRef<[u8]>) -> Result<Certificate> {
        Certificate::from_der(der)
    }

    /// See [`Certificate::from_base64`].
    pub fn from_base64(&self, encoded: &str) -> Result<Certificate> {
        Certificate::from_base64(encoded)
    }

    /// The chain builders.
    pub fn chain(&self) -> Chains {
        Chains
    }
}

/// The manager's `x509().chain()` accessor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Chains;

impl Chains {
    /// See [`Chain::from_x5c`].
    pub fn from_x5c<S: AsRef<str>>(&self, x5c: &[S]) -> Result<Chain> {
        Chain::from_x5c(x5c)
    }

    /// See [`Chain::from_pems`].
    pub fn from_pems<S: AsRef<[u8]>>(&self, pems: &[S]) -> Result<Chain> {
        Chain::from_pems(pems)
    }

    /// See [`Chain::from_pem_bundle`].
    pub fn from_pem_bundle(&self, bundle: impl AsRef<[u8]>) -> Result<Chain> {
        Chain::from_pem_bundle(bundle)
    }

    /// See [`Chain::new`].
    pub fn from_certificates(&self, certificates: Vec<Certificate>) -> Result<Chain> {
        Chain::new(certificates)
    }
}
