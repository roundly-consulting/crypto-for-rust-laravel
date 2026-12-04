//! Codecs, hashing, AEAD and OTP produce and accept exactly what the PHP twin does.

mod common;

use common::{algorithm, assert_error, golden, hex, int, list, text};
use crypto_for_rust_laravel::aead::Aes256Gcm;
use crypto_for_rust_laravel::codec::{base32, base64, base64url, hex as hex_codec};
use crypto_for_rust_laravel::hash::{Digest, Hkdf, Hmac, constant_time_equals};
use crypto_for_rust_laravel::otp::{Hotp, OtpAlgorithm, ProvisioningUri, Totp};

fn otp_algorithm(name: &str) -> OtpAlgorithm {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).expect("a known OTP algorithm")
}

type Decoder = fn(&str) -> crypto_for_rust_laravel::Result<Vec<u8>>;

#[test]
fn codecs_encode_like_php() {
    let golden = golden("codecs");
    for case in list(&golden, "encode") {
        let bytes = hex(case, "bytes");
        assert_eq!(base64url::encode(&bytes), text(case, "base64url"));
        assert_eq!(base64::encode(&bytes), text(case, "base64"));
        assert_eq!(base32::encode(&bytes), text(case, "base32"));
        assert_eq!(hex_codec::encode(&bytes), text(case, "hex"));
    }
}

#[test]
fn codecs_decode_and_refuse_like_php() {
    let golden = golden("codecs");
    let decoders: [(&str, Decoder); 4] = [
        ("base64url", base64url::decode),
        ("base64", base64::decode),
        ("base32", base32::decode),
        ("hex", hex_codec::decode),
    ];
    for (name, decode) in decoders {
        for case in list(&golden["decode"], name) {
            let input = text(case, "text");
            match case.get("error") {
                Some(error) => assert_error(decode(input), error.as_str().unwrap_or_default()),
                None => assert_eq!(decode(input).expect(input), hex(case, "bytes"), "{name} [{input}]"),
            }
        }
    }
}

#[test]
fn digests_match_php() {
    let golden = golden("hashing");
    for case in list(&golden, "digest") {
        let digest = Digest::new(algorithm(case, "algorithm"));
        let data = hex(case, "data");
        assert_eq!(hex_codec::encode(digest.raw(&data)), text(case, "raw"));
        assert_eq!(digest.hex(&data), text(case, "hex"));
    }
}

#[test]
fn peppered_digests_match_php() {
    let golden = golden("hashing");
    for case in list(&golden, "pepper") {
        let digest = Digest::new(algorithm(case, "algorithm"));
        let pepper = case["pepper"].as_str().map(str::as_bytes);
        assert_eq!(
            digest.with_pepper(hex(case, "data"), pepper),
            text(case, "hex"),
            "{case}"
        );
    }
}

#[tokio::test]
async fn streamed_digests_match_php() {
    let golden = golden("hashing");
    for case in list(&golden, "stream") {
        let digest = Digest::new(algorithm(case, "algorithm"));
        let pepper = case["pepper"].as_str().map(str::as_bytes);
        let data = hex(case, "data");
        assert_eq!(
            digest.stream(data.as_slice(), pepper).await.expect("streams"),
            text(case, "hex")
        );
        assert_eq!(
            digest.reader(data.as_slice(), pepper).expect("reads"),
            text(case, "hex")
        );
    }
}

#[test]
fn hmacs_match_php() {
    let golden = golden("hashing");
    for case in list(&golden, "hmac") {
        let hmac = Hmac::new(algorithm(case, "algorithm"));
        let (message, key) = (hex(case, "message"), hex(case, "key"));
        assert_eq!(
            hex_codec::encode(hmac.sign(&message, &key).expect("signs")),
            text(case, "mac")
        );
        assert_eq!(hmac.sign_hex(&message, &key).expect("signs"), text(case, "macHex"));
        assert!(hmac.verify(&message, hex(case, "mac"), &key));
    }
    assert_eq!(golden["hmacVerifyEmptyKey"], false);
    let hmac = Hmac::new(crypto_for_rust_laravel::hash::HashAlgorithm::Sha256);
    assert!(!hmac.verify(b"message", b"mac", b""));
}

#[test]
fn hkdf_matches_php() {
    let golden = golden("hashing");
    for case in list(&golden, "hkdf") {
        let hkdf = Hkdf::new(algorithm(case, "algorithm"));
        let length = usize::try_from(int(case, "length")).expect("a length");
        let result = hkdf.derive(hex(case, "ikm"), length, text(case, "info"), hex(case, "salt"));
        match case.get("error") {
            Some(error) => assert_error(result, error.as_str().unwrap_or_default()),
            None => assert_eq!(hex_codec::encode(result.expect("derives")), text(case, "okm")),
        }
    }
}

#[test]
fn hashing_errors_match_php() {
    let golden = golden("hashing");
    for case in list(&golden, "errors") {
        let sha256 = crypto_for_rust_laravel::hash::HashAlgorithm::Sha256;
        match text(case, "call") {
            "hmac.sign" => assert_error(Hmac::new(sha256).sign(b"message", b""), text(case, "error")),
            "hkdf.empty" => assert_error(Hkdf::new(sha256).derive(b"", 32, b"", b""), text(case, "error")),
            other => panic!("unknown call {other}"),
        }
    }
}

#[test]
fn constant_time_matches_php() {
    let golden = golden("hashing");
    for case in list(&golden, "constantTime") {
        assert_eq!(
            constant_time_equals(text(case, "known"), text(case, "user")),
            case["equals"].as_bool().expect("a bool")
        );
    }
}

#[test]
fn aes_gcm_encrypts_like_php_and_opens_php_seals() {
    let golden = golden("aead");
    for case in list(&golden, "encrypt") {
        let (key, nonce, aad) = (hex(case, "key"), hex(case, "nonce"), hex(case, "aad"));
        let ciphertext = Aes256Gcm
            .encrypt(&key, &nonce, &hex(case, "plaintext"), &aad)
            .expect("encrypts");
        assert_eq!(hex_codec::encode(&ciphertext), text(case, "ciphertext"));
        assert_eq!(
            Aes256Gcm.decrypt(&key, &nonce, &ciphertext, &aad).expect("decrypts"),
            hex(case, "plaintext")
        );
    }
    for case in list(&golden, "sealed") {
        let opened = Aes256Gcm
            .open(&hex(case, "key"), &hex(case, "sealed"), &hex(case, "aad"))
            .expect("opens");
        assert_eq!(opened, hex(case, "plaintext"));
    }
    for case in list(&golden, "reject") {
        assert_error(
            Aes256Gcm.open(&hex(case, "key"), &hex(case, "sealed"), &hex(case, "aad")),
            text(case, "error"),
        );
    }
    for case in list(&golden, "parameters") {
        let key = vec![7u8; usize::try_from(int(case, "keyLength")).expect("a length")];
        let nonce = vec![1u8; usize::try_from(int(case, "nonceLength")).expect("a length")];
        assert_error(Aes256Gcm.encrypt(&key, &nonce, b"text", b""), text(case, "error"));
    }
}

#[test]
fn rust_seals_open_with_the_same_format() {
    let key = [9u8; 32];
    let sealed = Aes256Gcm.seal(&key, b"hello", b"aad").expect("seals");
    assert_eq!(sealed.len(), 12 + 5 + 16);
    assert_eq!(Aes256Gcm.open(&key, &sealed, b"aad").expect("opens"), b"hello");
}

#[test]
fn hotp_and_totp_codes_match_php() {
    let golden = golden("otp");
    for case in list(&golden, "hotp") {
        let digits = u32::try_from(int(case, "digits")).expect("digits");
        let hotp = Hotp::new(otp_algorithm(text(case, "algorithm")), digits).expect("valid");
        assert_eq!(
            hotp.at(text(case, "secret"), int(case, "counter")).expect("a code"),
            text(case, "code")
        );
    }
    for case in list(&golden, "totp") {
        let digits = u32::try_from(int(case, "digits")).expect("digits");
        let period = u64::try_from(int(case, "period")).expect("period");
        let totp = Totp::new(otp_algorithm(text(case, "algorithm")), digits, period).expect("valid");
        assert_eq!(totp.timestep_at(at(int(case, "timestamp"))), int(case, "timestep"));
        assert_eq!(
            totp.code_at(text(case, "secret"), Some(at(int(case, "timestamp"))))
                .expect("a code"),
            text(case, "code")
        );
    }
}

#[test]
fn totp_verification_matches_php() {
    let golden = golden("otp");
    for case in list(&golden, "verify") {
        let window = u32::try_from(int(case, "window")).expect("window");
        let matched = Totp::default()
            .verify(
                text(case, "secret"),
                text(case, "code"),
                window,
                Some(at(int(case, "timestamp"))),
            )
            .expect("verifies");
        assert_eq!(matched, case["matched"].as_i64(), "{case}");
    }
}

#[test]
fn provisioning_uris_match_php() {
    let golden = golden("otp");
    for case in list(&golden, "uri") {
        let totp = Totp::new(
            otp_algorithm(text(case, "algorithm")),
            u32::try_from(int(case, "digits")).expect("digits"),
            u64::try_from(int(case, "period")).expect("period"),
        )
        .expect("valid");
        let uri = ProvisioningUri::totp(text(case, "secret"), text(case, "label"), text(case, "issuer"), &totp);
        assert_eq!(uri.expect("a uri"), text(case, "uri"));
    }
}

#[test]
fn otp_errors_match_php() {
    let golden = golden("otp");
    let secret = crypto_for_rust_laravel::testing::TestOtp::SECRET;
    for case in list(&golden, "errors") {
        let error = text(case, "error");
        match text(case, "call") {
            "hotp.digits5" | "uri.digits" => assert_error(Hotp::new(OtpAlgorithm::Sha1, 5), error),
            "hotp.digits11" => assert_error(Hotp::new(OtpAlgorithm::Sha1, 11), error),
            "totp.period0" | "uri.period" => assert_error(Totp::new(OtpAlgorithm::Sha1, 6, 0), error),
            "totp.window11" => assert_error(Totp::default().verify(secret, "123456", 11, Some(at(0))), error),
            // A window is a `u32` in Rust: a negative one doesn't compile.
            "totp.windowNegative" => {}
            "hotp.emptySecret" => assert_error(Hotp::default().at("", 0), error),
            "hotp.shortSecret" => assert_error(Hotp::default().at("GEZDGNBV", 0), error),
            "hotp.zeroSecret" => assert_error(Hotp::default().at("AAAAAAAAAAAAAAAA", 0), error),
            "hotp.badBase32" => assert_error(Hotp::default().at("GEZDGNBVGY3TQOJ1", 0), error),
            "uri.emptySecret" => {
                assert_error(ProvisioningUri::totp("", "label", "issuer", &Totp::default()), error);
            }
            other => panic!("unknown call {other}"),
        }
    }
}

fn at(seconds: i64) -> laravel::time::Timestamp {
    laravel::time::Timestamp::from_second(seconds).expect("in range")
}
