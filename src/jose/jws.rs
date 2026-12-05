use serde::Serialize;

use crate::codec::base64url;
use crate::error::{AlgorithmMismatch, CryptoError, MalformedToken, Result};
use crate::jose::Claims;
use crate::jose::json::{self, Json, JsonObject};
use crate::signature::{Algorithm, Signer, Verifier};

/// Compact (RFC 7515 §7.1) and flattened JSON (§7.2.2) JWS.
///
/// Headers and payloads are encoded exactly as the PHP twin encodes them, so a token signed in
/// one language verifies, byte for byte, in the other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Jws;

/// A flattened JSON JWS: the three base64url members, serialized in this order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlattenedJws {
    /// The base64url protected header.
    pub protected: String,
    /// The base64url payload (empty for an empty payload, as ACME's POST-as-GET).
    pub payload: String,
    /// The base64url signature.
    pub signature: String,
}

impl Jws {
    /// The longest compact token `verify` reads; [`verify_with_max_bytes`](Self::verify_with_max_bytes)
    /// takes a caller's own cap.
    pub const MAX_ENCODED_BYTES: usize = 8192;

    /// Signs `payload` into a compact JWS. The header is `{"typ":"JWT", …header, "alg": …}`:
    /// `typ` defaults to `JWT`, `alg` always comes from the signer.
    ///
    /// `header` and `payload` are anything that serializes to a JSON object (a struct, a map, a
    /// [`JsonObject`]); a list payload becomes an object keyed `"0"`, `"1"`, … as PHP's
    /// `(object)` cast makes it.
    ///
    /// Fails with [`MalformedToken::Unencodable`] for anything else, and when the signer can't sign.
    pub fn sign<H, P>(&self, header: &H, payload: &P, signer: &dyn Signer) -> Result<String>
    where
        H: Serialize + ?Sized,
        P: Serialize + ?Sized,
    {
        let mut full = JsonObject::new();
        full.insert("typ", Json::from("JWT"));
        for (key, value) in object(header)?.iter() {
            full.insert(key, value.clone());
        }
        full.insert("alg", Json::from(signer.algorithm().as_str()));
        let header = base64url::encode(encode(&full)?);
        let payload = base64url::encode(encode(&object(payload)?)?);
        let signature = signer.sign(format!("{header}.{payload}").as_bytes())?;
        Ok(format!("{header}.{payload}.{}", base64url::encode(signature)))
    }

    /// Verifies a compact JWS and returns its claims.
    ///
    /// The checks run in the PHP twin's order: the verifier's algorithm must be `expected`; the
    /// token at most 8192 bytes ([`verify_with_max_bytes`](Self::verify_with_max_bytes) takes another
    /// cap), of three segments; the header a JSON object without `crit` whose
    /// `alg` is exactly `expected` (before the signature is touched); the payload a JSON object;
    /// then the signature.
    ///
    /// Fails with the matching [`CryptoError`] at the first check that does not hold.
    pub fn verify(&self, compact: &str, verifier: &dyn Verifier, expected: Algorithm) -> Result<Claims> {
        self.verify_with_max_bytes(compact, verifier, expected, Self::MAX_ENCODED_BYTES)
    }

    /// [`verify`](Self::verify) with the caller's cap on the token's length instead of 8192 bytes
    /// (the PHP twin's `maxEncodedBytes`), for a signed document larger than a bearer token: an App
    /// Store notification carries three certificates and two nested tokens.
    ///
    /// Fails as [`verify`](Self::verify) does, with [`MalformedToken::TooLong`] past `max_bytes`.
    pub fn verify_with_max_bytes(
        &self,
        compact: &str,
        verifier: &dyn Verifier,
        expected: Algorithm,
        max_bytes: usize,
    ) -> Result<Claims> {
        if verifier.algorithm() != expected {
            return Err(AlgorithmMismatch::KeyForAlgorithm(expected).into());
        }
        if compact.len() > max_bytes {
            return Err(MalformedToken::TooLong.into());
        }
        let parts: Vec<&str> = compact.split('.').collect();
        let [header_segment, payload_segment, signature_segment] = parts.as_slice() else {
            return Err(MalformedToken::Segments.into());
        };
        let header = decode_object(&base64url::decode(header_segment)?, "header")?;
        if header.contains_key("crit") {
            return Err(MalformedToken::Crit.into());
        }
        if header.get("alg").and_then(Json::as_str) != Some(expected.as_str()) {
            return Err(AlgorithmMismatch::Pinning.into());
        }
        let payload = decode_object(&base64url::decode(payload_segment)?, "payload")?;
        let signature = base64url::decode(signature_segment)?;
        if !verifier.verify(format!("{header_segment}.{payload_segment}").as_bytes(), &signature) {
            return Err(CryptoError::InvalidSignature);
        }
        Ok(Claims::new(payload))
    }

    /// Signs `payload` (raw bytes) as a flattened JSON JWS with `{…protected, "alg": …}` as its
    /// protected header. An empty payload stays an empty segment.
    ///
    /// Fails as [`sign`](Self::sign) does.
    pub fn flattened<H: Serialize + ?Sized>(
        &self,
        protected: &H,
        payload: &[u8],
        signer: &dyn Signer,
    ) -> Result<FlattenedJws> {
        let mut header = object(protected)?;
        header.insert("alg", Json::from(signer.algorithm().as_str()));
        let protected = base64url::encode(encode(&header)?);
        let payload = if payload.is_empty() {
            String::new()
        } else {
            base64url::encode(payload)
        };
        let signature = signer.sign(format!("{protected}.{payload}").as_bytes())?;
        Ok(FlattenedJws {
            protected,
            payload,
            signature: base64url::encode(signature),
        })
    }
}

/// A value as a JSON object, the way PHP's `(object)` cast treats an array.
fn object<T: Serialize + ?Sized>(value: &T) -> Result<JsonObject> {
    match Json::from_serialize(value) {
        Some(Json::Object(object)) => Ok(object),
        Some(Json::Array(items)) => Ok(items
            .into_iter()
            .enumerate()
            .map(|(index, item)| (index.to_string(), item))
            .collect()),
        _ => Err(MalformedToken::Unencodable.into()),
    }
}

fn encode(object: &JsonObject) -> Result<String> {
    object.to_php_json().ok_or_else(|| MalformedToken::Unencodable.into())
}

fn decode_object(bytes: &[u8], part: &'static str) -> Result<JsonObject> {
    let value = json::parse(bytes, 512).map_err(|_| MalformedToken::NotJson(part))?;
    // PHP reads `{}` and `[]` alike; the JSON type is read off the text.
    let first = bytes.iter().find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
    match value {
        Json::Object(object) if first == Some(&b'{') => Ok(object),
        _ => Err(MalformedToken::NotObject(part).into()),
    }
}
