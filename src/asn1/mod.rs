//! A strict, bounded DER reader (the PHP twin's `Asn1\DerDecoder`), plus the DER writer and PEM
//! helpers the keys and certificates share.

mod decoder;
pub(crate) mod pem;
pub(crate) mod writer;

pub use decoder::{DerDecoder, DerElement, DerInteger, DerResult, TagClass};
