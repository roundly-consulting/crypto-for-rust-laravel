//! WebAuthn's CBOR subset, COSE keys and authenticator data (RFC 8949, RFC 9052/9053).

mod authenticator;
mod cbor;
mod cose_key;

pub use authenticator::{AuthenticatorData, AuthenticatorFlags};
pub use cbor::{CborDecoder, CborKey, CborResult, CborValue, MajorType};
pub use cose_key::{CoseAlgorithm, CoseKey};
