//! AES-256-GCM, with the PHP twin's byte layout: `ciphertext ‖ tag`, sealed as
//! `nonce ‖ ciphertext ‖ tag`.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

use crate::error::{CryptoError, InvalidAeadParameter, Result};
use crate::random;

/// AES-256-GCM with a 12-byte nonce and a 16-byte tag.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Aes256Gcm;

impl Aes256Gcm {
    /// The key size.
    pub const KEY_BYTES: usize = 32;
    /// The nonce size.
    pub const NONCE_BYTES: usize = 12;
    /// The tag size.
    pub const TAG_BYTES: usize = 16;

    /// Encrypts `plaintext` under `key` and `nonce`, binding `associated_data`; returns
    /// `ciphertext ‖ tag`. Never reuse a nonce under one key.
    ///
    /// Fails on a key that is not 32 bytes or a nonce that is not 12.
    pub fn encrypt(&self, key: &[u8], nonce: &[u8], plaintext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>> {
        let (key, nonce) = Self::parameters(key, nonce)?;
        let mut sealed = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(associated_data), &mut sealed)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(sealed)
    }

    /// Decrypts `ciphertext ‖ tag`, checking `associated_data`.
    ///
    /// Fails on a bad key or nonce size, and with [`CryptoError::DecryptionFailed`] on anything
    /// that does not authenticate.
    pub fn decrypt(&self, key: &[u8], nonce: &[u8], ciphertext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>> {
        let (key, nonce) = Self::parameters(key, nonce)?;
        if ciphertext.len() < Self::TAG_BYTES {
            return Err(CryptoError::DecryptionFailed);
        }
        let mut buffer = ciphertext.to_vec();
        let plaintext = key
            .open_in_place(nonce, Aad::from(associated_data), &mut buffer)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(plaintext.to_vec())
    }

    /// Encrypts under a fresh random nonce; returns `nonce ‖ ciphertext ‖ tag`.
    ///
    /// Fails on a key that is not 32 bytes.
    pub fn seal(&self, key: &[u8], plaintext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>> {
        let nonce = random::bytes(Self::NONCE_BYTES)?;
        let mut sealed = nonce.clone();
        sealed.extend(self.encrypt(key, &nonce, plaintext, associated_data)?);
        Ok(sealed)
    }

    /// Opens a [`seal`](Self::seal)ed box.
    ///
    /// Fails with [`CryptoError::DecryptionFailed`] on a box under 28 bytes (whatever the key) or
    /// one that does not authenticate, and with [`InvalidAeadParameter::KeyLength`] on a key that
    /// is not 32 bytes, as in the PHP twin.
    pub fn open(&self, key: &[u8], sealed: &[u8], associated_data: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < Self::NONCE_BYTES + Self::TAG_BYTES {
            return Err(CryptoError::DecryptionFailed);
        }
        let (nonce, ciphertext) = sealed.split_at(Self::NONCE_BYTES);
        self.decrypt(key, nonce, ciphertext, associated_data)
    }

    fn parameters(key: &[u8], nonce: &[u8]) -> Result<(LessSafeKey, Nonce)> {
        if key.len() != Self::KEY_BYTES {
            return Err(InvalidAeadParameter::KeyLength(key.len()).into());
        }
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| InvalidAeadParameter::NonceLength(nonce.len()))?;
        let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| InvalidAeadParameter::KeyLength(key.len()))?;
        Ok((LessSafeKey::new(key), nonce))
    }
}
