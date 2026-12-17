use std::io::Read;
use std::path::Path;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::codec::hex;
use crate::error::{Result, UnreadableInput};
use crate::hash::HashAlgorithm;

/// A plain or peppered (HMAC) digest, of bytes, a file or a stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Digest {
    algorithm: HashAlgorithm,
}

/// Incremental plain or keyed hashing.
enum Context {
    Plain(aws_lc_rs::digest::Context),
    Keyed(aws_lc_rs::hmac::Context),
}

impl Context {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Plain(context) => context.update(data),
            Self::Keyed(context) => context.update(data),
        }
    }

    fn finish(self) -> String {
        match self {
            Self::Plain(context) => hex::encode(context.finish()),
            Self::Keyed(context) => hex::encode(context.sign()),
        }
    }
}

const CHUNK: usize = 64 * 1024;

impl Digest {
    /// Digests over `algorithm`.
    pub fn new(algorithm: HashAlgorithm) -> Self {
        Self { algorithm }
    }

    /// The raw digest of `data`.
    pub fn raw(&self, data: impl AsRef<[u8]>) -> Vec<u8> {
        self.algorithm.hash(data.as_ref())
    }

    /// The lower-case hex digest of `data`.
    pub fn hex(&self, data: impl AsRef<[u8]>) -> String {
        hex::encode(self.raw(data))
    }

    /// The hex digest of `data`, or its hex HMAC under `pepper` when one is given (an empty
    /// pepper is a key too).
    pub fn with_pepper(&self, data: impl AsRef<[u8]>, pepper: Option<&[u8]>) -> String {
        match pepper {
            None => self.hex(data),
            Some(pepper) => hex::encode(self.algorithm.mac(pepper, data.as_ref())),
        }
    }

    /// The hex digest (or peppered HMAC) of a file, read in chunks.
    ///
    /// Fails on an empty path or one with a NUL byte, a directory, a missing file, an unreadable
    /// file, and a read that stops early. An empty pepper keys the HMAC with one NUL byte, as
    /// PHP's `hash_init` must.
    pub async fn file(&self, path: impl AsRef<Path>, pepper: Option<&[u8]>) -> Result<String> {
        let path = path.as_ref();
        let shown = path.to_string_lossy().into_owned();
        if shown.is_empty() || shown.contains('\0') {
            return Err(UnreadableInput::InvalidPath.into());
        }
        if tokio::fs::metadata(path).await.is_ok_and(|metadata| metadata.is_dir()) {
            return Err(UnreadableInput::NotAFile(shown).into());
        }
        let file = match tokio::fs::File::open(path).await {
            Ok(file) => file,
            Err(_) if tokio::fs::try_exists(path).await.unwrap_or(false) => {
                return Err(UnreadableInput::UnreadableFile(shown).into());
            }
            Err(_) => return Err(UnreadableInput::MissingFile(shown).into()),
        };
        self.stream(file, pepper).await
    }

    /// The hex digest (or peppered HMAC) of everything `reader` yields, read in chunks.
    ///
    /// Fails when a read fails before the end.
    pub async fn stream(&self, mut reader: impl AsyncRead + Unpin, pepper: Option<&[u8]>) -> Result<String> {
        let mut context = self.context(pepper);
        let mut buffer = vec![0u8; CHUNK];
        loop {
            let read = reader
                .read(&mut buffer)
                .await
                .map_err(|_| UnreadableInput::ReadFailed)?;
            if read == 0 {
                return Ok(context.finish());
            }
            context.update(&buffer[..read]);
        }
    }

    /// [`stream`](Self::stream) for a blocking reader.
    ///
    /// Fails when a read fails before the end.
    pub fn reader(&self, mut reader: impl Read, pepper: Option<&[u8]>) -> Result<String> {
        let mut context = self.context(pepper);
        let mut buffer = vec![0u8; CHUNK];
        loop {
            let read = reader.read(&mut buffer).map_err(|_| UnreadableInput::ReadFailed)?;
            if read == 0 {
                return Ok(context.finish());
            }
            context.update(&buffer[..read]);
        }
    }

    fn context(self, pepper: Option<&[u8]>) -> Context {
        match pepper {
            None => Context::Plain(aws_lc_rs::digest::Context::new(self.algorithm.digest_algorithm())),
            Some(pepper) => {
                // PHP's hash_init refuses an empty HMAC key; the twin keys it with "\0".
                let key = if pepper.is_empty() { &[0u8][..] } else { pepper };
                Context::Keyed(aws_lc_rs::hmac::Context::with_key(&aws_lc_rs::hmac::Key::new(
                    self.algorithm.hmac_algorithm(),
                    key,
                )))
            }
        }
    }
}
