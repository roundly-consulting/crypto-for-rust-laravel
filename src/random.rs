//! A CSPRNG for bytes, tokens and TOTP secrets, with the PHP twin's bounds and alphabets.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::codec::{base32, base64url};
use crate::error::{CryptoError, InvalidLength, KeyLoad, Result};

/// The most bytes one draw returns.
pub const MAXIMUM_BYTES: usize = 1_048_576;
/// The shortest URL-safe token.
pub const MINIMUM_TOKEN_LENGTH: usize = 32;
/// The longest token.
pub const MAXIMUM_TOKEN_LENGTH: usize = 4096;
/// The longest base32 secret.
pub const MAXIMUM_SECRET_CHARS: usize = 4096;
/// The digits alphabet.
pub const DIGITS: &str = "0123456789";
/// The alphanumeric alphabet.
pub const ALPHANUMERIC: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The CSPRNG, as an injectable value (the manager's `random()`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Csprng;

impl Csprng {
    /// See [`bytes`].
    pub fn bytes(&self, length: usize) -> Result<Vec<u8>> {
        bytes(length)
    }

    /// See [`token`].
    pub fn token(&self, length: usize) -> Result<String> {
        token(length)
    }

    /// See [`numeric`].
    pub fn numeric(&self, length: usize) -> Result<String> {
        numeric(length)
    }

    /// See [`alphanumeric`].
    pub fn alphanumeric(&self, length: usize) -> Result<String> {
        alphanumeric(length)
    }

    /// See [`from_alphabet`].
    pub fn from_alphabet(&self, alphabet: &str, length: usize) -> Result<String> {
        from_alphabet(alphabet, length)
    }

    /// See [`secret`].
    pub fn secret(&self, chars: usize) -> Result<String> {
        secret(chars)
    }
}

/// Fills `buffer` from the system CSPRNG.
pub(crate) fn fill(buffer: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buffer)
        .map_err(|_| CryptoError::KeyLoad(KeyLoad::GenerationFailed))
}

/// `length` random bytes, 1 to 1 MiB.
///
/// Fails on a length outside 1..=1 048 576.
pub fn bytes(length: usize) -> Result<Vec<u8>> {
    if length < 1 {
        return Err(InvalidLength::TooShort { length, minimum: 1 }.into());
    }
    if length > MAXIMUM_BYTES {
        return Err(InvalidLength::TooLong {
            length,
            maximum: MAXIMUM_BYTES,
        }
        .into());
    }
    let mut buffer = vec![0u8; length];
    fill(&mut buffer)?;
    Ok(buffer)
}

/// A URL-safe (base64url alphabet) token of exactly `length` characters, 32 to 4096.
///
/// Fails on a length outside 32..=4096.
pub fn token(length: usize) -> Result<String> {
    if length < MINIMUM_TOKEN_LENGTH {
        return Err(InvalidLength::TooShort {
            length,
            minimum: MINIMUM_TOKEN_LENGTH,
        }
        .into());
    }
    if length > MAXIMUM_TOKEN_LENGTH {
        return Err(InvalidLength::TooLong {
            length,
            maximum: MAXIMUM_TOKEN_LENGTH,
        }
        .into());
    }
    let mut encoded = base64url::encode(bytes((length * 3).div_ceil(4) + 1)?);
    encoded.truncate(length);
    Ok(encoded)
}

/// `length` random digits.
///
/// Fails on a length outside 1..=4096.
pub fn numeric(length: usize) -> Result<String> {
    from_alphabet(DIGITS, length)
}

/// `length` random characters from `0-9 A-Z a-z`.
///
/// Fails on a length outside 1..=4096.
pub fn alphanumeric(length: usize) -> Result<String> {
    from_alphabet(ALPHANUMERIC, length)
}

/// `length` characters drawn uniformly from `alphabet`, whole characters (code points) at a time.
///
/// Fails on an empty alphabet and a length outside 1..=4096.
pub fn from_alphabet(alphabet: &str, length: usize) -> Result<String> {
    let characters: Vec<char> = alphabet.chars().collect();
    if characters.is_empty() {
        return Err(InvalidLength::EmptyAlphabet.into());
    }
    if length < 1 {
        return Err(InvalidLength::TooShort { length, minimum: 1 }.into());
    }
    if length > MAXIMUM_TOKEN_LENGTH {
        return Err(InvalidLength::TooLong {
            length,
            maximum: MAXIMUM_TOKEN_LENGTH,
        }
        .into());
    }
    let mut token = String::with_capacity(length);
    for _ in 0..length {
        token.push(characters[uniform(characters.len())?]);
    }
    Ok(token)
}

/// A uniform index below `bound` (> 0), by rejection sampling.
pub(crate) fn uniform(bound: usize) -> Result<usize> {
    let bound = bound as u64;
    // The largest multiple of `bound` that fits, so every residue is equally likely.
    let limit = u64::MAX - (u64::MAX % bound);
    loop {
        let mut buffer = [0u8; 8];
        fill(&mut buffer)?;
        let value = u64::from_be_bytes(buffer);
        if value < limit {
            return usize::try_from(value % bound).map_err(|_| KeyLoad::GenerationFailed.into());
        }
    }
}

/// A canonical, unpadded base32 secret of `chars` characters (32 is 160 bits, the TOTP norm).
///
/// A length no base32 string can have (8n + 1, 3 or 6) is rounded up by one. The last
/// character's unused bits are zero, so the secret decodes.
///
/// Fails on a length outside 1..=4096.
pub fn secret(chars: usize) -> Result<String> {
    if chars < 1 {
        return Err(InvalidLength::TooShort {
            length: chars,
            minimum: 1,
        }
        .into());
    }
    if chars > MAXIMUM_SECRET_CHARS {
        return Err(InvalidLength::TooLong {
            length: chars,
            maximum: MAXIMUM_SECRET_CHARS,
        }
        .into());
    }
    let chars = if [1, 3, 6].contains(&(chars % 8)) {
        chars + 1
    } else {
        chars
    };
    let mut secret = base32::encode(bytes((chars * 5).div_ceil(8) + 1)?).into_bytes();
    secret.truncate(chars);
    let remainder = (chars * 5) % 8;
    if remainder != 0
        && let Some(last) = secret.last_mut()
    {
        let position = base32::ALPHABET.iter().position(|symbol| symbol == last).unwrap_or(0);
        *last = base32::ALPHABET[position & !((1 << remainder) - 1)];
    }
    Ok(String::from_utf8_lossy(&secret).into_owned())
}
