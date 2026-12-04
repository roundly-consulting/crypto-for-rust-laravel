use crate::aead::Aes256Gcm;
use crate::asn1::DerDecoder;
use crate::codec::{base32, base64, base64url, hex};
use crate::cose::{AuthenticatorData, CborDecoder, CoseKey};
use crate::error::Result;
use crate::hash::{Digest, HashAlgorithm, Hkdf, Hmac, constant_time_equals};
use crate::jose::{JsonObject, Jwk, Jws};
use crate::otp::{Hotp, OtpAlgorithm, ProvisioningUri, Totp};
use crate::random::Csprng;
use crate::signature::keys::{EcKey, HmacSecret, Keys, OkpKey, PublicKey, RsaKey};
use crate::signature::{Algorithm, DerCodec, EdDsa, Es, Hs, KeyVerifier, Rs};
use crate::x509::{Certificate, Certificates, Chain};

/// The whole toolbox behind one name: codecs, CSPRNG, hashing, key derivation, authenticated
/// encryption, keys, signers, JOSE, X.509, COSE and OTP.
///
/// It reads no config and holds no secret: key material and knobs are explicit arguments. Four
/// sub-accessors group the factories (`keys()`, `random()`, `x509()`, `ec_der()`); the flat
/// shortcuts run through them. There is no fake: everything here is pure computation, and the key
/// loaders' only I/O goes through `laravel::storage`, which tests fake already.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CryptoManager;

impl CryptoManager {
    /// Compact and flattened JWS.
    pub fn jws(&self) -> Jws {
        Jws
    }

    /// The JWK of a public key.
    pub fn jwk(&self, key: &PublicKey) -> Jwk {
        Jwk::from_public_key(key)
    }

    /// A JWK from its members, strictly.
    ///
    /// Fails as [`Jwk::from_members`] does.
    pub fn jwk_from_members(&self, members: &JsonObject) -> Result<Jwk> {
        Jwk::from_members(members)
    }

    /// A JWK from its JSON, strictly.
    ///
    /// Fails as [`Jwk::from_json`] does.
    pub fn jwk_from_json(&self, json: &str) -> Result<Jwk> {
        Jwk::from_json(json)
    }

    /// A certificate from PEM text.
    ///
    /// Fails as [`Certificate::from_pem`] does.
    pub fn certificate(&self, pem: impl AsRef<[u8]>) -> Result<Certificate> {
        self.x509().from_pem(pem)
    }

    /// A chain from a JOSE `x5c` header.
    ///
    /// Fails as [`Chain::from_x5c`] does.
    pub fn chain_from_x5c<S: AsRef<str>>(&self, x5c: &[S]) -> Result<Chain> {
        self.x509().chain().from_x5c(x5c)
    }

    /// A chain from a concatenated PEM bundle.
    ///
    /// Fails as [`Chain::from_pem_bundle`] does.
    pub fn chain_from_pem_bundle(&self, bundle: impl AsRef<[u8]>) -> Result<Chain> {
        self.x509().chain().from_pem_bundle(bundle)
    }

    /// Certificates from any encoding, and the chain builders.
    pub fn x509(&self) -> Certificates {
        Certificates
    }

    /// The strict DER decoder.
    pub fn der_decoder(&self) -> DerDecoder {
        DerDecoder
    }

    /// AES-256-GCM.
    pub fn aes256_gcm(&self) -> Aes256Gcm {
        Aes256Gcm
    }

    /// HMAC over `algorithm`.
    pub fn hmac(&self, algorithm: HashAlgorithm) -> Hmac {
        Hmac::new(algorithm)
    }

    /// Digests over `algorithm`.
    pub fn digest(&self, algorithm: HashAlgorithm) -> Digest {
        Digest::new(algorithm)
    }

    /// HKDF over `algorithm`.
    pub fn hkdf(&self, algorithm: HashAlgorithm) -> Hkdf {
        Hkdf::new(algorithm)
    }

    /// See [`constant_time_equals`].
    pub fn constant_time_equals(&self, known: impl AsRef<[u8]>, user: impl AsRef<[u8]>) -> bool {
        constant_time_equals(known, user)
    }

    /// An HS256/384/512 signer and verifier.
    ///
    /// Fails as [`Hs::new`] does.
    pub fn hs(&self, key: &HmacSecret, algorithm: Algorithm) -> Result<Hs> {
        Hs::new(key, algorithm)
    }

    /// An RS256/384/512 signer and verifier.
    ///
    /// Fails as [`Rs::new`] does.
    pub fn rs(&self, key: RsaKey, algorithm: Algorithm) -> Result<Rs> {
        Rs::new(key, algorithm)
    }

    /// An ES256/384/512 signer and verifier.
    pub fn es(&self, key: EcKey) -> Es {
        Es::new(key)
    }

    /// An `EdDSA` signer and verifier.
    pub fn eddsa(&self, key: OkpKey) -> EdDsa {
        EdDsa::new(key)
    }

    /// The key-pinned verifier.
    pub fn verifier(&self) -> KeyVerifier {
        KeyVerifier
    }

    /// A fresh HMAC secret of `bytes` bytes.
    ///
    /// Fails as [`HmacSecret::generate`] does.
    pub fn generate_hmac_secret(&self, bytes: usize) -> Result<HmacSecret> {
        self.keys().hmac().generate(bytes)
    }

    /// The key loaders.
    pub fn keys(&self) -> Keys {
        Keys
    }

    /// ECDSA signatures between `r ‖ s` and DER.
    pub fn ec_der(&self) -> DerCodec {
        DerCodec
    }

    /// The CBOR decoder.
    pub fn cbor(&self) -> CborDecoder {
        CborDecoder
    }

    /// The public key in `COSE_Key` bytes.
    ///
    /// Fails as [`CoseKey::from_cbor`] does.
    pub fn cose_key(&self, cose: &[u8]) -> Result<PublicKey> {
        CoseKey::from_cbor(cose)
    }

    /// Parsed authenticator data.
    ///
    /// Fails as [`AuthenticatorData::parse`] does.
    pub fn authenticator_data(&self, bytes: &[u8]) -> Result<AuthenticatorData> {
        AuthenticatorData::parse(bytes)
    }

    /// TOTP with the authenticator-app defaults (SHA-1, 6 digits, 30 seconds).
    pub fn totp(&self) -> Totp {
        Totp::default()
    }

    /// TOTP with explicit parameters.
    ///
    /// Fails as [`Totp::new`] does.
    pub fn totp_with(&self, algorithm: OtpAlgorithm, digits: u32, period: u64) -> Result<Totp> {
        Totp::new(algorithm, digits, period)
    }

    /// HOTP with explicit parameters.
    ///
    /// Fails as [`Hotp::new`] does.
    pub fn hotp(&self, algorithm: OtpAlgorithm, digits: u32) -> Result<Hotp> {
        Hotp::new(algorithm, digits)
    }

    /// The `otpauth://` URI for `totp`'s parameters.
    ///
    /// Fails as [`ProvisioningUri::totp`] does.
    pub fn provisioning_uri(&self, secret: &str, label: &str, issuer: &str, totp: &Totp) -> Result<String> {
        ProvisioningUri::totp(secret, label, issuer, totp)
    }

    /// The CSPRNG.
    pub fn random(&self) -> Csprng {
        Csprng
    }

    /// See [`Csprng::bytes`].
    pub fn random_bytes(&self, length: usize) -> Result<Vec<u8>> {
        self.random().bytes(length)
    }

    /// See [`Csprng::token`].
    pub fn random_token(&self, length: usize) -> Result<String> {
        self.random().token(length)
    }

    /// See [`Csprng::secret`].
    pub fn random_secret(&self, chars: usize) -> Result<String> {
        self.random().secret(chars)
    }

    /// Unpadded base64url.
    pub fn base64url_encode(&self, bytes: impl AsRef<[u8]>) -> String {
        base64url::encode(bytes)
    }

    /// Strict base64url.
    ///
    /// Fails as [`base64url::decode`] does.
    pub fn base64url_decode(&self, text: &str) -> Result<Vec<u8>> {
        base64url::decode(text)
    }

    /// Padded standard base64.
    pub fn base64_encode(&self, bytes: impl AsRef<[u8]>) -> String {
        base64::encode(bytes)
    }

    /// Strict standard base64.
    ///
    /// Fails as [`base64::decode`] does.
    pub fn base64_decode(&self, text: &str) -> Result<Vec<u8>> {
        base64::decode(text)
    }

    /// Unpadded upper-case base32.
    pub fn base32_encode(&self, bytes: impl AsRef<[u8]>) -> String {
        base32::encode(bytes)
    }

    /// Canonical base32.
    ///
    /// Fails as [`base32::decode`] does.
    pub fn base32_decode(&self, text: &str) -> Result<Vec<u8>> {
        base32::decode(text)
    }

    /// Lower-case hex.
    pub fn hex_encode(&self, bytes: impl AsRef<[u8]>) -> String {
        hex::encode(bytes)
    }

    /// Strict hex.
    ///
    /// Fails as [`hex::decode`] does.
    pub fn hex_decode(&self, text: &str) -> Result<Vec<u8>> {
        hex::decode(text)
    }
}
