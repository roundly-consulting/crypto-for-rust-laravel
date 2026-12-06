//! Crypto for Laravel Rust: strict, PHP-compatible building blocks.
//!
//! Codecs, a CSPRNG, hashing and HMAC, HKDF, AES-256-GCM, RSA/EC/Ed25519/HMAC keys, JWS and JWK,
//! X.509 certificates and chains, DER, CBOR/COSE and WebAuthn authenticator data, and HOTP/TOTP.
//! Every wire format is byte-identical to the PHP twin `crypto-for-laravel`: a token, key,
//! ciphertext or digest made in one language reads in the other.
//!
//! The API comes in two layers that run the same code:
//!
//! - [`crypto()`] and [`CryptoManager`]: the whole toolbox behind one name;
//! - the types themselves ([`jose::Jws`], [`signature::keys::RsaKey`], [`x509::Certificate`], …).
//!
//! Everything is pure computation that reads no config and holds no secret; the only I/O is the
//! key loaders' `laravel::storage` reads. Register [`CryptoServiceProvider`] to resolve the
//! manager from the container:
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(crypto_for_rust_laravel::CryptoServiceProvider);
//! });
//! ```

pub mod aead;
pub mod asn1;
mod clock;
pub mod codec;
pub mod cose;
pub mod error;
pub mod hash;
pub mod jose;
mod manager;
pub mod otp;
mod provider;
pub mod random;
pub mod signature;
#[cfg(feature = "testing")]
pub mod testing;
pub mod x509;

pub use error::{CryptoError, Result};
pub use manager::CryptoManager;
/// The redacting string the `*_from_config` key loaders take.
pub use package_toolkit_for_rust_laravel::config::Secret;
pub use provider::CryptoServiceProvider;

/// The toolbox: `crypto().jws().verify(…)`.
pub fn crypto() -> CryptoManager {
    CryptoManager
}
