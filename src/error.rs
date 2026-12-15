//! The crate's one error type, with a typed reason per failure family.
//!
//! Every message is the PHP twin's English text, byte for byte, so a host that logs or compares
//! messages sees the same thing in both languages.

use crate::signature::Algorithm;

/// Everything that can go wrong in this crate.
///
/// Each variant mirrors one exception class of the PHP twin and carries a typed reason; its
/// `Display` is the PHP message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, laravel::errors::Status)]
#[status(500)]
pub enum CryptoError {
    /// Text that is not valid in the codec it was decoded with.
    #[error(transparent)]
    InvalidEncoding(#[from] InvalidEncoding),
    /// An HKDF input outside its bounds.
    #[error(transparent)]
    InvalidHkdfParameter(#[from] InvalidHkdfParameter),
    /// A file or stream that could not be digested.
    #[error(transparent)]
    UnreadableInput(#[from] UnreadableInput),
    /// An AES-256-GCM key or nonce of the wrong size.
    #[error(transparent)]
    InvalidAeadParameter(#[from] InvalidAeadParameter),
    /// A ciphertext that did not authenticate. Nothing was decrypted.
    #[error("The ciphertext could not be authenticated; nothing was decrypted.")]
    DecryptionFailed,
    /// A random length (or alphabet) outside its bounds.
    #[error(transparent)]
    InvalidLength(#[from] InvalidLength),
    /// Key material too weak, or of a shape this crate refuses.
    #[error(transparent)]
    WeakKey(#[from] WeakKey),
    /// Key material that could not be read, found, written or used.
    #[error(transparent)]
    KeyLoad(#[from] KeyLoad),
    /// A key used with an algorithm it doesn't serve, or a token whose `alg` isn't the pinned one.
    #[error(transparent)]
    AlgorithmMismatch(#[from] AlgorithmMismatch),
    /// A signature that does not verify.
    #[error("Signature verification failed.")]
    InvalidSignature,
    /// A compact JWS that is not well formed.
    #[error(transparent)]
    MalformedToken(#[from] MalformedToken),
    /// A claim that is missing or of the wrong type.
    #[error(transparent)]
    ClaimMismatch(#[from] ClaimMismatch),
    /// The token's `exp` has passed.
    #[error("The token has expired.")]
    TokenExpired,
    /// The token's `nbf` or `iat` lies in the future.
    #[error(transparent)]
    TokenNotYetValid(#[from] TokenNotYetValid),
    /// A JWK that is not a strict, public, supported key.
    #[error(transparent)]
    MalformedJwk(#[from] MalformedJwk),
    /// DER that is not strict, bounded DER.
    #[error(transparent)]
    MalformedDer(#[from] MalformedDer),
    /// CBOR outside the strict, canonical subset this crate reads.
    #[error("Malformed CBOR: {0}.")]
    MalformedCbor(MalformedCbor),
    /// A COSE algorithm, key type or curve this crate does not support.
    #[error(transparent)]
    UnsupportedAlgorithm(#[from] UnsupportedAlgorithm),
    /// An OTP parameter outside its bounds.
    #[error(transparent)]
    InvalidOtpParameter(#[from] InvalidOtpParameter),
    /// A certificate chain that is empty, too long or indexed past its end.
    #[error(transparent)]
    InvalidChain(#[from] InvalidChain),
    /// A certificate that could not be read or parsed.
    #[error(transparent)]
    MalformedCertificate(#[from] MalformedCertificate),
}

impl CryptoError {
    /// Whether this is a claim failure: a missing or mistyped claim, or a temporal one
    /// (`exp`, `nbf`, `iat`). PHP's `TokenExpiredException` and `TokenNotYetValidException`
    /// extend `ClaimMismatchException`; this answers the same `instanceof` question.
    pub fn is_claim_mismatch(&self) -> bool {
        matches!(
            self,
            Self::ClaimMismatch(_) | Self::TokenExpired | Self::TokenNotYetValid(_)
        )
    }
}

impl From<MalformedCbor> for CryptoError {
    fn from(reason: MalformedCbor) -> Self {
        Self::MalformedCbor(reason)
    }
}

/// Why a codec refused its input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidEncoding {
    /// Not strict, unpadded base64url.
    #[error("The value is not valid, unpadded base64url.")]
    Base64Url,
    /// Not strict, padded standard base64.
    #[error("The value is not valid, padded standard base64.")]
    Base64,
    /// A character outside the base32 alphabet (or misplaced padding, reported as `=`).
    #[error("The value contains a character outside the base32 alphabet: [{0}].")]
    Base32(String),
    /// Non-zero bits in the final base32 character's unused remainder.
    #[error("The base32 value has a non-zero sub-byte remainder and is not canonical.")]
    NonCanonicalBase32,
    /// Not hexadecimal.
    #[error("The value is not valid hexadecimal.")]
    Hex,
}

/// Why an HKDF call was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidHkdfParameter {
    /// Empty input keying material.
    #[error("The input keying material must not be empty.")]
    EmptyKeyMaterial,
    /// An output length outside 1..=255 × the hash length.
    #[error("A length of [{length}] is outside 1–{maximum} bytes (255 × the hash length).")]
    Length {
        /// The requested length.
        length: usize,
        /// The largest length the hash allows.
        maximum: usize,
    },
}

/// Why a file or stream could not be digested.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnreadableInput {
    /// An empty path, or one with a NUL byte.
    #[error("The path to digest is empty or contains a NUL byte.")]
    InvalidPath,
    /// No file at the path.
    #[error("The file [{0}] does not exist.")]
    MissingFile(String),
    /// The path is a directory.
    #[error("The path [{0}] is not a file.")]
    NotAFile(String),
    /// The file exists but can't be opened.
    #[error("The file [{0}] cannot be opened for reading.")]
    UnreadableFile(String),
    /// A read failed before the end of the stream.
    #[error("The stream could not be read to its end.")]
    ReadFailed,
}

/// Why AES-256-GCM refused its parameters.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidAeadParameter {
    /// A key that is not 32 bytes.
    #[error("An AES-256-GCM key must be 32 bytes, [{0}] given.")]
    KeyLength(usize),
    /// A nonce that is not 12 bytes.
    #[error("An AES-256-GCM nonce must be 12 bytes, [{0}] given.")]
    NonceLength(usize),
}

/// Why a random draw was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidLength {
    /// Below the minimum.
    #[error("A length of [{length}] is below the minimum of [{minimum}].")]
    TooShort {
        /// The requested length.
        length: usize,
        /// The minimum.
        minimum: usize,
    },
    /// Above the maximum.
    #[error("A length of [{length}] is above the maximum of [{maximum}].")]
    TooLong {
        /// The requested length.
        length: usize,
        /// The maximum.
        maximum: usize,
    },
    /// An empty alphabet.
    #[error("The alphabet must contain at least one character.")]
    EmptyAlphabet,
}

/// Why key material was refused as too weak or of the wrong shape.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WeakKey {
    /// An empty HMAC secret.
    #[error("The HMAC secret is empty.")]
    EmptySecret,
    /// A PEM or DER key handed in as an HMAC secret.
    #[error("A PEM-encoded key cannot be used as an HMAC secret.")]
    PemAsSecret,
    /// An HMAC secret shorter than the algorithm's hash.
    #[error("The {algorithm} secret must be at least {minimum} bytes (the hash size, RFC 7518 §3.2); got {bytes}.")]
    ShortSecretFor {
        /// The HMAC algorithm.
        algorithm: Algorithm,
        /// Its hash size.
        minimum: usize,
        /// The secret's size.
        bytes: usize,
    },
    /// An HMAC secret under 32 bytes.
    #[error("The HMAC secret must be at least 32 random bytes; generate one with `openssl rand -base64 48`.")]
    ShortSecret,
    /// An HMAC secret of one repeated byte.
    #[error("The HMAC secret is a single repeated byte; use at least 32 random bytes.")]
    LowEntropySecret,
    /// An HMAC secret generated over 1024 bytes.
    #[error("The HMAC secret must be at most 1024 bytes; a longer key adds no security.")]
    LongSecret,
    /// An RSA key under 2048 bits.
    #[error("The RSA key must be at least 2048 bits; got [{0}].")]
    RsaTooSmall(usize),
    /// An RSA key over 8192 bits.
    #[error("The RSA key must be at most 8192 bits; got [{0}].")]
    RsaTooLarge(usize),
    /// A private RSA key over 4096 bits: `ring`, which signs every RSA signature here, stops
    /// there. Public keys up to 8192 bits still verify. (Rust only; PHP signs up to 8192.)
    #[error("An RSA private key must be at most 4096 bits to sign; got [{0}].")]
    RsaPrivateTooLarge(usize),
    /// An even RSA exponent, or one below 3.
    #[error("The RSA public exponent must be an odd integer of at least 3 (65537 is the norm).")]
    RsaBadExponent,
    /// An RSA exponent of 2^33 or more: `ring`, which verifies every RSA signature here, stops
    /// below it, so the key could never verify. (Rust only; OpenSSL takes any size.)
    #[error("The RSA public exponent must be below 2^33 (65537 is the norm).")]
    RsaLargeExponent,
    /// A curve name this crate does not know.
    #[error("The curve [{0}] is not supported.")]
    UnsupportedCurve(String),
}

/// Why key material could not be loaded or used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyLoad {
    /// Not readable as a key of this kind (`public`, `private`, `Ed25519 public`, …).
    #[error("The {0} key could not be read.")]
    Unreadable(String),
    /// A readable key of another type.
    #[error("The {kind} key is not an {expected} key.")]
    WrongType {
        /// `public` or `private`.
        kind: String,
        /// `RSA` or `EC`.
        expected: String,
    },
    /// A secret key whose public half doesn't match its seed.
    #[error("The {0} secret key's public half does not match its seed.")]
    MismatchedKeyPair(String),
    /// An EC key on a curve this crate doesn't support.
    #[error("The EC curve [{0}] is not supported.")]
    UnsupportedCurve(String),
    /// A SEC1 EC private key written without its public point (`openssl ec -no_public`). OpenSSL
    /// derives the point; this crate doesn't (Rust only): re-export the key with it.
    #[error("The {0} private key has no public point; re-export it with one (`openssl ec -in key.pem`).")]
    MissingPublicPoint(String),
    /// Nothing at the storage path.
    #[error("No key material was found on disk [{disk}] at [{path}].")]
    MissingFile {
        /// The disk.
        disk: String,
        /// The path on it.
        path: String,
    },
    /// The disk isn't configured.
    #[error("The filesystem disk [{0}] is not configured.")]
    UnknownDisk(String),
    /// Generated key material could not be stored.
    #[error("Generated key material could not be written to disk [{disk}] at [{path}].")]
    Unwritable {
        /// The disk.
        disk: String,
        /// The path on it.
        path: String,
    },
    /// The disk could not say whether the key exists, so nothing is generated over it.
    #[error("Unable to check existence for: {path} (disk [{disk}]).")]
    Uncheckable {
        /// The disk.
        disk: String,
        /// The path on it.
        path: String,
    },
    /// Generated key material would be written to a public disk, where anyone could fetch it.
    #[error("Refusing to store generated key material on the public disk [{disk}] at [{path}].")]
    PublicDisk {
        /// The disk.
        disk: String,
        /// The path on it.
        path: String,
    },
    /// The generation lock could not be taken.
    #[error("Key generation for disk [{disk}] at [{path}] could not be locked.")]
    Unlockable {
        /// The disk.
        disk: String,
        /// The path on it.
        path: String,
    },
    /// A config value that holds no key material.
    #[error("Config key [{0}] holds no key material (missing, blank, or not a string).")]
    MissingConfig(String),
    /// Key material on a storage disk was asked for outside a running application, where no disk
    /// exists.
    #[error(transparent)]
    NoApplication(#[from] package_toolkit_for_rust_laravel::app::NoApplication),
    /// Key generation failed.
    #[error("Key generation failed.")]
    GenerationFailed,
    /// A public key asked for private material.
    #[error("The {0} key is a public key and holds no private material to export.")]
    NotPrivate(String),
    /// A signature could not be produced (no private key, or the signer refused).
    #[error("The signature could not be produced.")]
    SigningFailed,
}

/// Why a key and an algorithm don't go together.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AlgorithmMismatch {
    /// The key type can't serve the algorithm.
    #[error("The key type is not valid for algorithm [{0}].")]
    KeyForAlgorithm(Algorithm),
    /// The token's `alg` header isn't the pinned algorithm.
    #[error("The token algorithm does not match the pinned algorithm.")]
    Pinning,
}

/// Why a compact JWS is malformed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MalformedToken {
    /// Over the length cap (8192 bytes by default).
    #[error("The token exceeds the maximum permitted length.")]
    TooLong,
    /// Not three segments.
    #[error("A compact JWS must have exactly three segments.")]
    Segments,
    /// A segment that is not JSON (`header` or `payload`).
    #[error("The token {0} is not valid JSON.")]
    NotJson(&'static str),
    /// A segment that is JSON but not an object.
    #[error("The token {0} must be a JSON object.")]
    NotObject(&'static str),
    /// A `crit` header.
    #[error("The `crit` header is not supported.")]
    Crit,
    /// A value that can't be encoded (not an object, or not representable in JSON).
    #[error("A value could not be encoded to JSON.")]
    Unencodable,
}

/// Why a claim was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimMismatch {
    /// The claim is absent.
    #[error("Required claim [{0}] is missing.")]
    Missing(String),
    /// The claim is not of the asked type (`a string`, `an integer`, …).
    #[error("Claim [{name}] is not {kind}.")]
    NotA {
        /// The claim.
        name: String,
        /// What it should have been, as PHP words it.
        kind: &'static str,
    },
}

/// Why a token is not valid yet.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenNotYetValid {
    /// `nbf` lies in the future.
    #[error("The token is not valid yet (nbf).")]
    NotBefore,
    /// `iat` lies in the future.
    #[error("The token was issued in the future (iat).")]
    IssuedInFuture,
}

/// Why a JWK was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MalformedJwk {
    /// A `kty` that is not RSA, EC or OKP (or none).
    #[error("The JWK key type [{0}] is not supported; expected one of RSA, EC, OKP.")]
    UnsupportedKeyType(String),
    /// A required member is absent.
    #[error("The JWK is missing the required member \"{0}\".")]
    MissingMember(String),
    /// A member's value is wrong.
    #[error("The JWK member \"{member}\" {reason}.")]
    InvalidMember {
        /// The member.
        member: String,
        /// What is wrong, as PHP words it.
        reason: String,
    },
    /// Private members (`d`, `p`, …) are present.
    #[error("The JWK carries private member(s) \"{}\" — only public JWKs are accepted.", .0.join("\", \""))]
    PrivateMembersRejected(Vec<String>),
    /// A member this key type doesn't define.
    #[error("The JWK member \"{0}\" is not recognised for this key type and is rejected.")]
    UnknownMember(String),
    /// A curve this crate does not support.
    #[error("The JWK curve [{0}] is not supported; expected one of P-256, P-384, P-521 (EC) or Ed25519 (OKP).")]
    UnsupportedCurve(String),
    /// The document or a member is over its byte cap.
    #[error("The JWK input is {bytes} bytes, over the {max}-byte cap.")]
    TooLarge {
        /// The size.
        bytes: usize,
        /// The cap.
        max: usize,
    },
    /// The document is not valid JSON (PHP's `json_last_error_msg()` wording).
    #[error("The JWK document is not valid JSON: {0}.")]
    MalformedJson(String),
}

/// Why DER was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MalformedDer {
    /// The input ended inside an element.
    #[error("Malformed DER: the input ended inside an element.")]
    Truncated,
    /// The BER indefinite length form.
    #[error("Malformed DER: indefinite-length encoding is BER, not DER.")]
    IndefiniteLength,
    /// A length not in its minimal form.
    #[error("Malformed DER: the length is not encoded in the minimal form DER requires.")]
    NonMinimalLength,
    /// The reserved 0xFF length form.
    #[error("Malformed DER: the 0xFF length form is reserved.")]
    ReservedLength,
    /// A tag number not in its minimal form.
    #[error("Malformed DER: the tag number is not encoded in the minimal form DER requires.")]
    NonMinimalTag,
    /// Bytes after the top-level element.
    #[error("Malformed DER: {0} trailing bytes after the top-level element.")]
    TrailingBytes(usize),
    /// Nested deeper than the cap.
    #[error("Malformed DER: nesting deeper than {0} levels.")]
    TooDeep(usize),
    /// Over the input cap.
    #[error("Malformed DER: the input is {bytes} bytes, over the {max}-byte cap.")]
    TooLarge {
        /// The size (or `i64::MAX` for an 8-octet length with its top bit set, as PHP).
        bytes: u64,
        /// The cap.
        max: usize,
    },
    /// More elements than the cap.
    #[error("Malformed DER: more than {0} elements.")]
    TooManyElements(usize),
    /// Another tag where one type was expected.
    #[error("Malformed DER: expected {expected}, found tag {actual}.")]
    UnexpectedTag {
        /// What was expected.
        expected: &'static str,
        /// The tag found.
        actual: u32,
    },
    /// Children asked of a primitive element.
    #[error("Malformed DER: tag {0} is primitive and has no children.")]
    NotConstructed(u32),
    /// A universal tag DER requires primitive, found constructed.
    #[error("Malformed DER: universal tag {0} must be primitive in DER, not constructed.")]
    MustBePrimitive(u32),
    /// A universal tag DER requires constructed, found primitive.
    #[error("Malformed DER: universal tag {0} must be constructed in DER, not primitive.")]
    MustBeConstructed(u32),
    /// Contents that break the type's rules.
    #[error("Malformed DER: {kind} contents are invalid — {reason}.")]
    MalformedContents {
        /// The type.
        kind: &'static str,
        /// What is wrong.
        reason: &'static str,
    },
}

/// Why CBOR was refused; `Display` is the reason PHP puts after `Malformed CBOR: `.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MalformedCbor {
    /// Bytes after the top-level item.
    #[error("trailing bytes after top-level item")]
    TrailingBytes,
    /// The top-level item is not a map.
    #[error("the top-level item is not a map")]
    NotAMap,
    /// Nested deeper than the cap.
    #[error("maximum nesting depth exceeded")]
    TooDeep,
    /// A major type outside 0–5 and 7.
    #[error("unsupported major type {0}")]
    UnsupportedMajorType(u8),
    /// The input ended early.
    #[error("unexpected end of input")]
    UnexpectedEnd,
    /// A reserved or indefinite length.
    #[error("reserved or indefinite length")]
    ReservedLength,
    /// An 8-byte argument with its top bit set.
    #[error("length exceeds supported range")]
    LengthOutOfRange,
    /// An argument not in its shortest form.
    #[error("non-canonical (non-shortest) integer encoding")]
    NonCanonical,
    /// A declared byte length past the input.
    #[error("declared length exceeds remaining input")]
    DeclaredLength,
    /// Text that is not UTF-8.
    #[error("text string is not valid UTF-8")]
    InvalidUtf8,
    /// An array count past the input.
    #[error("array length exceeds remaining input")]
    ArrayLength,
    /// A map count past the input.
    #[error("map length exceeds remaining input")]
    MapLength,
    /// A map key that is neither an integer nor a string.
    #[error("map keys must be integers or strings")]
    MapKeyType,
    /// A text key that reads as an integer.
    #[error("text map key would be read as an integer")]
    IntegerTextKey,
    /// A repeated map key.
    #[error("duplicate map key")]
    DuplicateKey,
    /// A float or simple value other than false, true and null.
    #[error("unsupported simple value or float")]
    UnsupportedSimple,
    /// A COSE member that is missing or not an integer.
    #[error("missing or non-integer {0}")]
    MissingInteger(&'static str),
    /// A COSE member that is missing, empty or not a byte string.
    #[error("missing or non-binary {0}")]
    MissingBytes(&'static str),
    /// Authenticator data under 37 bytes.
    #[error("authenticator data is too short")]
    AuthenticatorDataTooShort,
    /// The AT flag without attested credential data.
    #[error("attested credential data is missing")]
    AttestedDataMissing,
    /// A credential id length of 0 or past the input.
    #[error("credential id length exceeds remaining input")]
    CredentialIdLength,
    /// The credential public key is not a map.
    #[error("COSE key is not a map")]
    CoseKeyNotAMap,
    /// Bytes after the authenticator data with no ED flag.
    #[error("unexpected trailing bytes")]
    UnexpectedTrailingBytes,
    /// The ED flag without extensions.
    #[error("extension data flag set but no extensions present")]
    ExtensionsMissing,
    /// Extensions that are not one map ending the data.
    #[error("malformed extension data")]
    MalformedExtensions,
}

/// Why a COSE key was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnsupportedAlgorithm {
    /// An algorithm identifier this crate doesn't support (or one the key type can't serve).
    #[error("Unsupported COSE algorithm identifier [{0}].")]
    ForId(i64),
    /// A key type this crate doesn't support.
    #[error("Unsupported COSE key type [{0}].")]
    KeyType(i64),
    /// A curve this crate doesn't support.
    #[error("Unsupported COSE curve [{0}].")]
    Curve(i64),
    /// ES512 (P-521) signing, verification and generation: `ring` has no P-521. P-521 keys
    /// still parse, serialize and thumbprint. (Rust only, pending the owner's `p521` decision.)
    #[error("ES512 (P-521) signatures are not supported by this build.")]
    Es512,
}

/// Why an OTP parameter was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidOtpParameter {
    /// Digits outside 6–10.
    #[error("OTP digits must be between 6 and 10; got [{0}].")]
    Digits(u32),
    /// A period of zero.
    #[error("OTP period must be a positive number of seconds; got [{0}].")]
    Period(u64),
    /// A window outside 0–10.
    #[error("OTP verification window must be between 0 and 10 steps; got [{0}].")]
    Window(u32),
    /// A secret under 10 bytes.
    #[error("OTP secret must decode to at least {0} bytes ({bits} bits).", bits = .0 * 8)]
    ShortSecret(usize),
    /// An all-zero secret.
    #[error("OTP secret must not be all zero bytes.")]
    ZeroSecret,
    /// An empty secret.
    #[error("OTP secret must not be empty.")]
    EmptySecret,
}

/// Why a certificate chain was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidChain {
    /// No certificates.
    #[error("A certificate chain must hold at least one certificate.")]
    Empty,
    /// More than ten certificates.
    #[error("The certificate chain holds {0} certificates, over the cap of 10.")]
    TooLong(usize),
    /// An index past the end.
    #[error("There is no certificate at index [{0}] in this chain.")]
    OutOfRange(usize),
}

/// Why a certificate was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MalformedCertificate {
    /// Not PEM or DER of a certificate.
    #[error("The certificate could not be read; it is not valid PEM or DER.")]
    Unreadable,
    /// DER with trailing bytes (or not in canonical form).
    #[error(
        "The input is not exactly one DER certificate: it carries trailing bytes, or an encoding OpenSSL had to rewrite."
    )]
    NotExactDer,
    /// Read, but a field could not be parsed.
    #[error("The certificate was read but could not be parsed.")]
    Unparseable,
    /// A public key that is neither RSA nor EC.
    #[error("The certificate carries a public key type this package does not support; expected RSA or EC.")]
    UnsupportedKeyType,
    /// Test certificate issuance failed.
    #[error("The certificate could not be issued; OpenSSL refused the request.")]
    IssuanceFailed,
    /// Over the size cap.
    #[error("The certificate is {bytes} bytes, over the {max}-byte cap.")]
    TooLarge {
        /// The size.
        bytes: usize,
        /// The cap.
        max: usize,
    },
}

/// The crate's result type.
pub type Result<T, E = CryptoError> = std::result::Result<T, E>;
