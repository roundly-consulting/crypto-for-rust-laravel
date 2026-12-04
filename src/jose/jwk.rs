use std::collections::BTreeMap;

use serde::Serialize;

use crate::codec::base64url;
use crate::error::{MalformedJwk, Result};
use crate::hash::HashAlgorithm;
use crate::jose::json::{self, Json, JsonObject};
use crate::signature::Algorithm;
use crate::signature::keys::{EcKey, OkpKey, PublicKey, RsaKey};

/// A JWK key type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JwkKeyType {
    /// `RSA`.
    Rsa,
    /// `EC`.
    Ec,
    /// `OKP` (Ed25519).
    Okp,
}

impl JwkKeyType {
    /// The `kty` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::Ec => "EC",
            Self::Okp => "OKP",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [Self::Rsa, Self::Ec, Self::Okp]
            .into_iter()
            .find(|kind| kind.as_str() == name)
    }

    fn required(self) -> &'static [&'static str] {
        match self {
            Self::Ec => &["crv", "kty", "x", "y"],
            Self::Rsa => &["e", "kty", "n"],
            Self::Okp => &["crv", "kty", "x"],
        }
    }
}

const OPTIONAL_MEMBERS: [&str; 3] = ["alg", "kid", "use"];
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
const BINARY_MEMBERS: [&str; 4] = ["x", "y", "n", "e"];

/// A strict, public JSON Web Key: RSA, EC (P-256/384/521) or OKP (Ed25519), with string members
/// only, sorted by name. Private members and unknown members are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    key_type: JwkKeyType,
    members: BTreeMap<String, String>,
}

impl Serialize for Jwk {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.members.serialize(serializer)
    }
}

impl Jwk {
    /// The cap on a JWK document.
    pub const MAX_JSON_BYTES: usize = 16384;
    /// The cap on one member.
    pub const MAX_MEMBER_BYTES: usize = 8192;

    /// The JWK of a public key (its required members only).
    pub fn from_public_key(key: &PublicKey) -> Self {
        let mut members = BTreeMap::new();
        let key_type = match key {
            PublicKey::Ec(key) => {
                let coordinates = key.coordinates();
                members.insert("crv".to_owned(), key.curve().name().to_owned());
                members.insert("x".to_owned(), base64url::encode(&coordinates.x));
                members.insert("y".to_owned(), base64url::encode(&coordinates.y));
                JwkKeyType::Ec
            }
            PublicKey::Rsa(key) => {
                members.insert("e".to_owned(), base64url::encode(key.exponent()));
                members.insert("n".to_owned(), base64url::encode(key.modulus()));
                JwkKeyType::Rsa
            }
            PublicKey::Okp(key) => {
                members.insert("crv".to_owned(), "Ed25519".to_owned());
                members.insert("x".to_owned(), base64url::encode(key.public_key()));
                JwkKeyType::Okp
            }
        };
        members.insert("kty".to_owned(), key_type.as_str().to_owned());
        Self { key_type, members }
    }

    /// Parses a JWK document strictly.
    ///
    /// Fails on a document over 16 KiB, invalid JSON (or nesting of four levels), anything but an
    /// object, and every rule [`from_members`](Self::from_members) applies.
    pub fn from_json(json: &str) -> Result<Self> {
        if json.len() > Self::MAX_JSON_BYTES {
            return Err(MalformedJwk::TooLarge {
                bytes: json.len(),
                max: Self::MAX_JSON_BYTES,
            }
            .into());
        }
        let decoded =
            json::parse(json.as_bytes(), 4).map_err(|error| MalformedJwk::MalformedJson(error.message().to_owned()))?;
        match decoded {
            Json::Object(object) => Self::from_members(&object),
            Json::Array(items) => Self::from_members(
                &items
                    .into_iter()
                    .enumerate()
                    .map(|(index, item)| (index.to_string(), item))
                    .collect(),
            ),
            _ => Err(MalformedJwk::MalformedJson("the document is not a JSON object".to_owned()).into()),
        }
    }

    /// Accepts JWK members strictly: a member over 8 KiB, an unsupported `kty`, private members,
    /// unknown members, a missing required member, non-string members, bad base64url, a wrong
    /// curve or coordinate size, a non-minimal RSA integer, an empty `kid`, an `alg` the key can't
    /// serve and a `use` other than `sig` are all refused.
    pub fn from_members(members: &JsonObject) -> Result<Self> {
        for (_, value) in members.iter() {
            if let Json::String(text) = value
                && text.len() > Self::MAX_MEMBER_BYTES
            {
                return Err(MalformedJwk::TooLarge {
                    bytes: text.len(),
                    max: Self::MAX_MEMBER_BYTES,
                }
                .into());
            }
        }
        let key_type = read_key_type(members.get("kty"))?;
        let found: Vec<String> = PRIVATE_MEMBERS
            .iter()
            .filter(|member| members.contains_key(member))
            .map(|member| (*member).to_owned())
            .collect();
        if !found.is_empty() {
            return Err(MalformedJwk::PrivateMembersRejected(found).into());
        }
        for key in members.keys() {
            if !key_type.required().contains(&key) && !OPTIONAL_MEMBERS.contains(&key) {
                return Err(MalformedJwk::UnknownMember(key.to_owned()).into());
            }
        }
        for member in key_type.required() {
            if !members.contains_key(member) {
                return Err(MalformedJwk::MissingMember((*member).to_owned()).into());
            }
        }
        let mut strings = BTreeMap::new();
        for (key, value) in members.iter() {
            let Json::String(text) = value else {
                return Err(invalid(key, "must be a string"));
            };
            strings.insert(key.to_owned(), text.clone());
        }
        assert_shape(&strings, key_type)?;
        let jwk = Self {
            key_type,
            members: strings,
        };
        if jwk.members.get("kid").is_some_and(String::is_empty) {
            return Err(invalid("kid", "must not be empty"));
        }
        if let Some(alg) = jwk.members.get("alg") {
            jwk.assert_admissible(alg)?;
        }
        if let Some(usage) = jwk.members.get("use")
            && usage != "sig"
        {
            return Err(invalid(
                "use",
                &format!("is [{usage}]; only 'sig' keys are usable here"),
            ));
        }
        Ok(jwk)
    }

    /// The public key the JWK describes.
    ///
    /// Fails when the key itself is refused (a point off the curve, an RSA key outside policy).
    pub fn public_key(&self) -> Result<PublicKey> {
        let member = |name: &str| decode(name, self.members.get(name).map_or("", String::as_str));
        Ok(match self.key_type {
            JwkKeyType::Ec => PublicKey::Ec(EcKey::from_coordinates(
                &member("x")?,
                &member("y")?,
                self.members.get("crv").map_or("", String::as_str),
            )?),
            JwkKeyType::Rsa => PublicKey::Rsa(RsaKey::from_modulus_exponent(&member("n")?, &member("e")?)?),
            JwkKeyType::Okp => PublicKey::Okp(OkpKey::ed25519(member("x")?)?),
        })
    }

    /// The key type.
    pub fn key_type(&self) -> JwkKeyType {
        self.key_type
    }

    /// The algorithm to verify with: an RSA key's `alg` (RS256 by default), the curve's for EC,
    /// `EdDSA` for OKP.
    pub fn algorithm(&self) -> Algorithm {
        match self.key_type {
            JwkKeyType::Rsa => self.alg().and_then(Algorithm::from_name).unwrap_or(Algorithm::RS256),
            _ => self.admissible()[0],
        }
    }

    /// `kid`, if set.
    pub fn kid(&self) -> Option<&str> {
        self.members.get("kid").map(String::as_str)
    }

    /// `alg`, if set.
    pub fn alg(&self) -> Option<&str> {
        self.members.get("alg").map(String::as_str)
    }

    /// `use`, if set.
    pub fn usage(&self) -> Option<&str> {
        self.members.get("use").map(String::as_str)
    }

    /// A copy with `kid` set (or removed).
    ///
    /// Fails on an empty `kid`.
    pub fn with_kid(&self, kid: Option<&str>) -> Result<Self> {
        if kid == Some("") {
            return Err(invalid("kid", "must not be empty"));
        }
        Ok(self.with_optional("kid", kid))
    }

    /// A copy with `alg` set (or removed).
    ///
    /// Fails on an algorithm the key can't serve.
    pub fn with_alg(&self, alg: Option<Algorithm>) -> Result<Self> {
        if let Some(alg) = alg {
            self.assert_admissible(alg.as_str())?;
        }
        Ok(self.with_optional("alg", alg.map(Algorithm::as_str)))
    }

    /// A copy with `use` set (or removed).
    ///
    /// Fails on anything but `sig`.
    pub fn with_use(&self, usage: Option<&str>) -> Result<Self> {
        if let Some(usage) = usage
            && usage != "sig"
        {
            return Err(invalid(
                "use",
                &format!("is [{usage}]; only 'sig' keys are usable here"),
            ));
        }
        Ok(self.with_optional("use", usage))
    }

    /// The members, sorted by name.
    pub fn members(&self) -> &BTreeMap<String, String> {
        &self.members
    }

    /// The members as PHP JSON (`json_encode` with unescaped slashes).
    pub fn to_json(&self) -> String {
        members_json(self.members.iter())
    }

    /// The RFC 7638 thumbprint, base64url.
    pub fn thumbprint(&self, algorithm: HashAlgorithm) -> String {
        base64url::encode(self.thumbprint_raw(algorithm))
    }

    /// The RFC 7638 thumbprint, raw.
    pub fn thumbprint_raw(&self, algorithm: HashAlgorithm) -> Vec<u8> {
        algorithm.hash(members_json(self.required_members().iter()).as_bytes())
    }

    /// The required members only, sorted: what the thumbprint hashes.
    pub fn required_members(&self) -> BTreeMap<String, String> {
        self.key_type
            .required()
            .iter()
            .filter_map(|member| {
                self.members
                    .get(*member)
                    .map(|value| ((*member).to_owned(), value.clone()))
            })
            .collect()
    }

    fn admissible(&self) -> Vec<Algorithm> {
        match self.key_type {
            JwkKeyType::Rsa => vec![Algorithm::RS256, Algorithm::RS384, Algorithm::RS512],
            JwkKeyType::Okp => vec![Algorithm::EdDSA],
            JwkKeyType::Ec => vec![match self.members.get("crv").map(String::as_str) {
                Some("P-384") => Algorithm::ES384,
                Some("P-521") => Algorithm::ES512,
                _ => Algorithm::ES256,
            }],
        }
    }

    fn assert_admissible(&self, alg: &str) -> Result<()> {
        let admissible = self.admissible();
        if Algorithm::from_name(alg).is_some_and(|algorithm| admissible.contains(&algorithm)) {
            return Ok(());
        }
        let mut names: Vec<&str> = admissible.iter().map(|algorithm| algorithm.as_str()).collect();
        let last = names.pop().unwrap_or_default();
        let expected = if names.is_empty() {
            last.to_owned()
        } else {
            format!("{} or {last}", names.join(", "))
        };
        Err(invalid(
            "alg",
            &format!("is {alg}, which does not match this key (expected {expected})"),
        ))
    }

    fn with_optional(&self, member: &str, value: Option<&str>) -> Self {
        let mut members = self.members.clone();
        match value {
            None => {
                members.remove(member);
            }
            Some(value) => {
                members.insert(member.to_owned(), value.to_owned());
            }
        }
        Self {
            key_type: self.key_type,
            members,
        }
    }
}

fn members_json<'a>(members: impl Iterator<Item = (&'a String, &'a String)>) -> String {
    let object: JsonObject = members
        .map(|(key, value)| (key.clone(), Json::String(value.clone())))
        .collect();
    object.to_php_json().unwrap_or_default()
}

fn read_key_type(kty: Option<&Json>) -> Result<JwkKeyType> {
    let name = match kty {
        Some(Json::String(name)) => {
            return JwkKeyType::from_name(name).ok_or_else(|| MalformedJwk::UnsupportedKeyType(name.clone()).into());
        }
        // PHP's (string) cast of a scalar.
        Some(Json::Int(value)) => value.to_string(),
        Some(Json::Float(value)) => json::php_float(*value).unwrap_or_default().replace('e', "E"),
        Some(Json::Bool(true)) => "1".to_owned(),
        Some(Json::Bool(false)) => String::new(),
        _ => "missing".to_owned(),
    };
    Err(MalformedJwk::UnsupportedKeyType(name).into())
}

fn assert_shape(members: &BTreeMap<String, String>, key_type: JwkKeyType) -> Result<()> {
    for member in BINARY_MEMBERS {
        if let Some(value) = members.get(member) {
            decode(member, value)?;
        }
    }
    let get = |name: &str| members.get(name).map_or("", String::as_str);
    match key_type {
        JwkKeyType::Ec => {
            let curve = get("crv");
            let length = match curve {
                "P-256" => 32,
                "P-384" => 48,
                "P-521" => 66,
                _ => return Err(MalformedJwk::UnsupportedCurve(curve.to_owned()).into()),
            };
            for member in ["x", "y"] {
                let actual = decode(member, get(member))?.len();
                if actual != length {
                    return Err(invalid(
                        member,
                        &format!("must be exactly {length} bytes for {curve}, got {actual}"),
                    ));
                }
            }
        }
        JwkKeyType::Okp => {
            if get("crv") != "Ed25519" {
                return Err(MalformedJwk::UnsupportedCurve(get("crv").to_owned()).into());
            }
            let actual = decode("x", get("x"))?.len();
            if actual != 32 {
                return Err(invalid(
                    "x",
                    &format!("must be exactly 32 bytes for Ed25519, got {actual}"),
                ));
            }
        }
        JwkKeyType::Rsa => {
            for member in ["n", "e"] {
                if decode(member, get(member))?.first() == Some(&0) {
                    return Err(invalid(
                        member,
                        "is not a minimal big-endian integer (it has a leading zero octet)",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn decode(member: &str, value: &str) -> Result<Vec<u8>> {
    base64url::decode(value).map_err(|_| invalid(member, "is not valid base64url"))
}

fn invalid(member: &str, reason: &str) -> crate::error::CryptoError {
    MalformedJwk::InvalidMember {
        member: member.to_owned(),
        reason: reason.to_owned(),
    }
    .into()
}
