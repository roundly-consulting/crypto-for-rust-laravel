//! Keys and signatures read, write and verify exactly what the PHP twin does.

mod common;

use common::{DIR, assert_error, golden, hex, list, text};
use crypto_for_rust_laravel::codec::{base64, base64url, hex as hex_codec};
use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::jose::Jwk;
use crypto_for_rust_laravel::signature::keys::{EcKey, HmacSecret, OkpKey, PublicKey, RsaKey};
use crypto_for_rust_laravel::signature::{Algorithm, EdDsa, Es, Hs, KeyVerifier, Rs, Signer, Verifier, ec_der};
use serde_json::Value;

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/tests/fixtures/keys/{name}")).expect("a key fixture")
}

fn jwk_of(key: impl Into<PublicKey>) -> Value {
    serde_json::to_value(Jwk::from_public_key(&key.into())).expect("serializes")
}

fn thumbprint(key: impl Into<PublicKey>, algorithm: HashAlgorithm) -> String {
    Jwk::from_public_key(&key.into()).thumbprint(algorithm)
}

#[test]
fn rsa_keys_round_trip_byte_for_byte() {
    let golden = golden("keys");
    let rsa = &golden["rsa"];
    let key = RsaKey::private(text(rsa, "private")).expect("reads PHP's PKCS#8");
    assert_eq!(key.public_pem(), text(rsa, "public"));
    assert_eq!(key.private_pem().expect("private").as_str(), text(rsa, "private"));
    assert_eq!(
        RsaKey::private(text(rsa, "privatePkcs1"))
            .expect("reads PKCS#1")
            .public_pem(),
        text(rsa, "public")
    );
    assert_eq!(
        RsaKey::public(text(rsa, "publicPkcs1"))
            .expect("reads PKCS#1")
            .public_pem(),
        text(rsa, "public")
    );
    assert_eq!(base64url::encode(key.modulus()), text(rsa, "modulus"));
    assert_eq!(base64url::encode(key.exponent()), text(rsa, "exponent"));
    assert_eq!(jwk_of(key.clone()), rsa["jwk"]);
    assert_eq!(thumbprint(key.clone(), HashAlgorithm::Sha256), text(rsa, "thumbprint"));
    assert_eq!(
        thumbprint(key.clone(), HashAlgorithm::Sha1),
        text(rsa, "thumbprintSha1")
    );
    assert_eq!(
        thumbprint(key.clone(), HashAlgorithm::Sha384),
        text(rsa, "thumbprintSha384")
    );
    assert_eq!(thumbprint(key, HashAlgorithm::Sha512), text(rsa, "thumbprintSha512"));
}

#[test]
fn ec_keys_round_trip_byte_for_byte() {
    let golden = golden("keys");
    for curve in ["P-256", "P-384", "P-521"] {
        let case = &golden["ec"][curve];
        let key = EcKey::private(text(case, "private")).expect("reads PHP's PKCS#8");
        assert_eq!(key.curve().name(), curve);
        assert_eq!(key.public_pem(), text(case, "public"));
        assert_eq!(
            key.private_pem().expect("private").as_str(),
            text(case, "private"),
            "{curve}"
        );
        assert_eq!(base64url::encode(key.coordinates().x), text(case, "x"));
        assert_eq!(base64url::encode(key.coordinates().y), text(case, "y"));
        assert_eq!(jwk_of(key.clone()), case["jwk"]);
        assert_eq!(thumbprint(key, HashAlgorithm::Sha256), text(case, "thumbprint"));
        assert_eq!(
            EcKey::public(text(case, "public")).expect("reads").public_pem(),
            text(case, "public")
        );
    }
    let sec1 = &golden["ecSec1"];
    let key = EcKey::private(text(sec1, "private")).expect("reads SEC1");
    assert_eq!(key.public_pem(), text(sec1, "public"));
    assert_eq!(jwk_of(key), sec1["jwk"]);
}

#[test]
fn ed25519_keys_match_php() {
    let golden = golden("keys");
    let case = &golden["ed25519"];
    let key = OkpKey::from_secret_key(hex(case, "secret")).expect("reads the secret");
    assert_eq!(hex_codec::encode(key.public_key()), text(case, "public"));
    assert_eq!(key.public_pem(), text(case, "publicPem"));
    assert_eq!(jwk_of(key.clone()), case["jwk"]);
    assert_eq!(thumbprint(key, HashAlgorithm::Sha256), text(case, "thumbprint"));
}

#[test]
fn fixture_keys_match_php() {
    let golden = golden("keys");
    for (name, case) in golden["fixtures"].as_object().expect("an object") {
        let key: PublicKey = if name.contains("ec") {
            EcKey::private(text(case, "private")).expect("reads").into()
        } else {
            RsaKey::private(text(case, "private")).expect("reads").into()
        };
        assert_eq!(text(case, "private"), fixture(&format!("{name}.pem")));
        assert_eq!(key.public_pem(), text(case, "public"));
        assert_eq!(
            serde_json::to_value(Jwk::from_public_key(&key)).expect("json"),
            case["jwk"]
        );
        assert_eq!(
            Jwk::from_public_key(&key).thumbprint(HashAlgorithm::Sha256),
            text(case, "thumbprint")
        );
    }
}

#[test]
fn hmac_secrets_php_accepts_are_accepted() {
    let golden = golden("keys");
    for secret in golden["hmacAccepted"].as_array().expect("a list") {
        let bytes = hex_codec::decode(secret.as_str().expect("hex")).expect("hex");
        assert_eq!(
            HmacSecret::from_bytes(&bytes).expect("accepted").expose(),
            bytes.as_slice()
        );
    }
}

#[allow(clippy::too_many_lines, reason = "one arm per PHP error case")]
#[test]
fn key_errors_match_php() {
    let golden = golden("keys");
    let rsa_private = text(&golden["rsa"], "private");
    let rsa = RsaKey::private(rsa_private).expect("reads");
    let rsa_public = RsaKey::public(rsa.public_pem()).expect("reads");
    let ec_public = text(&golden["ec"]["P-256"], "public");
    let ec_private = text(&golden["ec"]["P-256"], "private");
    let ed_secret = hex(&golden["ed25519"], "secret");
    let okp_public = OkpKey::from_secret_key(&ed_secret)
        .expect("reads")
        .public_key()
        .to_vec();
    let secret = |text: &str| HmacSecret::from_bytes(text).expect("valid");
    let public_der = base64::decode(
        &rsa.public_pem()
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>(),
    )
    .expect("base64");
    for case in list(&golden, "errors") {
        let error = text(case, "error");
        match text(case, "call") {
            "rsa.public.weak" => assert_error(RsaKey::public(fixture("weak-1024-public.pem")), error),
            "rsa.public.huge" => assert_error(RsaKey::public(fixture("rsa-9216-public.pem")), error),
            "rsa.public.ec" => assert_error(RsaKey::public(ec_public), error),
            "rsa.public.garbage" => {
                assert_error(
                    RsaKey::public(r"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"),
                    error,
                );
            }
            "rsa.public.file" => assert_error(RsaKey::public("file:///etc/hosts -----BEGIN "), error),
            "rsa.public.private" => assert_error(RsaKey::public(rsa_private), error),
            "rsa.private.public" => assert_error(RsaKey::private(rsa.public_pem()), error),
            "rsa.private.ec" => assert_error(RsaKey::private(ec_private), error),
            "rsa.modulus.empty" => assert_error(RsaKey::from_modulus_exponent(b"", &[1, 0, 1]), error),
            "rsa.modulus.huge" => {
                let modulus = [vec![0], vec![0xFF; 1025]].concat();
                assert_error(RsaKey::from_modulus_exponent(&modulus, &[1, 0, 1]), error);
            }
            "rsa.exponent.even" => assert_error(RsaKey::from_modulus_exponent(rsa.modulus(), &[1, 0, 0]), error),
            "rsa.exponent.one" => assert_error(RsaKey::from_modulus_exponent(rsa.modulus(), &[0, 1]), error),
            "rsa.generate.small" => assert_error(RsaKey::generate(1024), error),
            "rsa.generate.huge" => assert_error(RsaKey::generate(8193), error),
            "rsa.privatePem.public" => assert_error(rsa_public.private_pem(), error),
            "ec.public.rsa" => assert_error(EcKey::public(rsa.public_pem()), error),
            "ec.private.rsa" => assert_error(EcKey::private(rsa_private), error),
            "ec.coordinates.short" => assert_error(EcKey::from_coordinates(&[1; 31], &[1; 32], "P-256"), error),
            "ec.coordinates.curve" => assert_error(EcKey::from_coordinates(&[1; 32], &[1; 32], "P-192"), error),
            "ec.generate.curve" => assert_error(EcKey::generate("secp256k1"), error),
            "ec.privatePem.public" => assert_error(EcKey::public(ec_public).expect("reads").private_pem(), error),
            "okp.public.short" => assert_error(OkpKey::ed25519([1u8; 31]), error),
            "okp.secret.short" => assert_error(OkpKey::from_secret_key([1u8; 63]), error),
            "okp.secret.mismatch" => {
                assert_error(OkpKey::from_secret_key([&ed_secret[..32], &[1u8; 32]].concat()), error);
            }
            "hmac.empty" => assert_error(HmacSecret::from_bytes(""), error),
            "hmac.short" => assert_error(HmacSecret::from_bytes("ab".repeat(15)), error),
            "hmac.repeated" => assert_error(HmacSecret::from_bytes("a".repeat(64)), error),
            "hmac.pem" => assert_error(HmacSecret::from_bytes(rsa.public_pem()), error),
            "hmac.pemBom" => assert_error(HmacSecret::from_bytes(format!("\u{FEFF}  {}", rsa.public_pem())), error),
            "hmac.der" => assert_error(HmacSecret::from_bytes(&public_der), error),
            "hmac.generate.short" => assert_error(HmacSecret::generate(31), error),
            "hmac.generate.long" => assert_error(HmacSecret::generate(1025), error),
            "hs.short384" => assert_error(Hs::new(&secret(&"0123456789abcdef".repeat(2)), Algorithm::HS384), error),
            "hs.rs256" => assert_error(Hs::new(&secret(&"0123456789abcdef".repeat(4)), Algorithm::RS256), error),
            "rs.hs256" => assert_error(Rs::new(rsa.clone(), Algorithm::HS256), error),
            "rs.sign.public" => assert_error(Rs::with_key(rsa_public.clone()).sign(b"m"), error),
            "es.sign.public" => assert_error(Es::new(EcKey::public(ec_public).expect("reads")).sign(b"m"), error),
            "eddsa.sign.public" => {
                assert_error(
                    EdDsa::new(OkpKey::ed25519(&okp_public).expect("reads")).sign(b"m"),
                    error,
                );
            }
            other => panic!("unknown call {other}"),
        }
    }
}

#[test]
fn deterministic_signatures_match_php_byte_for_byte() {
    let keys = golden("keys");
    let golden = golden("signatures");
    let secret = HmacSecret::from_bytes(hex(&golden, "hmacSecret")).expect("valid");
    let rsa = RsaKey::private(text(&keys["rsa"], "private")).expect("reads");
    let ed = OkpKey::from_secret_key(hex(&keys["ed25519"], "secret")).expect("reads");
    for case in list(&golden, "deterministic") {
        let algorithm = Algorithm::from_name(text(case, "alg")).expect("an algorithm");
        let signer: Box<dyn Signer> = match algorithm {
            Algorithm::EdDSA => Box::new(EdDsa::new(ed.clone())),
            algorithm if algorithm.is_hmac() => Box::new(Hs::new(&secret, algorithm).expect("valid")),
            algorithm => Box::new(Rs::new(rsa.clone(), algorithm).expect("valid")),
        };
        let message = hex(case, "message");
        assert_eq!(
            hex_codec::encode(signer.sign(&message).expect("signs")),
            text(case, "signature"),
            "{algorithm}"
        );
    }
}

#[test]
fn php_ecdsa_signatures_verify_raw_and_der() {
    let keys = golden("keys");
    let golden = golden("signatures");
    for case in list(&golden, "ecdsa") {
        let curve = text(case, "curve");
        let key = EcKey::public(text(&keys["ec"][curve], "public")).expect("reads");
        let (message, raw) = (hex(case, "message"), hex(case, "signature"));
        assert_eq!(
            hex_codec::encode(ec_der::from_raw(&raw, key.coordinate_bytes()).expect("converts")),
            text(case, "der")
        );
        // ring has no P-521: ES512 verification fails closed (pending the owner's `p521` call).
        let supported = curve != "P-521";
        assert_eq!(Es::new(key.clone()).verify(&message, &raw), supported, "{curve}");
        assert_eq!(
            KeyVerifier.verify(&PublicKey::Ec(key), &message, &hex(case, "der")),
            supported,
            "{curve}"
        );
    }
}

#[test]
fn ecdsa_der_conversion_matches_php() {
    let golden = golden("signatures");
    for case in list(&golden, "derToRaw") {
        let der = hex(case, "der");
        assert_eq!(
            ec_der::is_valid(&der),
            case["valid"].as_bool().expect("a bool"),
            "{case}"
        );
        match case.get("error") {
            Some(error) => assert_error(ec_der::to_raw(&der, 32), error.as_str().unwrap_or_default()),
            None => assert_eq!(
                hex_codec::encode(ec_der::to_raw(&der, 32).expect("converts")),
                text(case, "raw")
            ),
        }
    }
    for case in list(&golden, "derFromRaw") {
        let size = usize::try_from(case["coordinateBytes"].as_u64().expect("a size")).expect("a size");
        let result = ec_der::from_raw(&hex(case, "raw"), size);
        match case.get("error") {
            Some(error) => assert_error(result, error.as_str().unwrap_or_default()),
            None => assert_eq!(hex_codec::encode(result.expect("converts")), text(case, "der")),
        }
    }
}

#[test]
fn malformed_signatures_are_rejected_like_php() {
    let keys = golden("keys");
    let golden = golden("signatures");
    let message = "crypto-for-laravel contract message: héllo/wörld".as_bytes();
    let secret = HmacSecret::from_bytes("0123456789abcdef".repeat(4)).expect("valid");
    let rsa = RsaKey::private(text(&keys["rsa"], "private")).expect("reads");
    let rsa_public = RsaKey::public(rsa.public_pem()).expect("reads");
    let ed = OkpKey::from_secret_key(hex(&keys["ed25519"], "secret")).expect("reads");
    let okp_public = OkpKey::ed25519(ed.public_key()).expect("reads");
    let ec = EcKey::public(text(&keys["ec"]["P-256"], "public")).expect("reads");
    let hs = Hs::new(&secret, Algorithm::HS256).expect("valid");
    for case in list(&golden, "rejected") {
        let verified = match text(case, "case") {
            "RS256 empty" => Rs::with_key(rsa_public.clone()).verify(message, b""),
            "RS256 other message" => {
                Rs::with_key(rsa_public.clone()).verify(b"x", &Rs::with_key(rsa.clone()).sign(message).expect("signs"))
            }
            "HS256 truncated" => hs.verify(message, &hs.sign(message).expect("signs")[..31]),
            "EdDSA 63 bytes" => EdDsa::new(okp_public.clone()).verify(message, &[0; 63]),
            "EdDSA zero" => EdDsa::new(okp_public.clone()).verify(message, &[0; 64]),
            "ES256 wrong length" => Es::new(ec.clone()).verify(message, &[1; 63]),
            "ES256 zero" => Es::new(ec.clone()).verify(message, &[0; 64]),
            other => panic!("unknown case {other}"),
        };
        assert_eq!(verified, case["verified"].as_bool().expect("a bool"));
    }
}

#[test]
fn rust_signatures_verify_and_round_trip() {
    let message = b"rust to php";
    let ec = EcKey::generate("P-384").expect("generates");
    let raw = Es::new(ec.clone()).sign(message).expect("signs");
    assert!(Es::new(EcKey::public(ec.public_pem()).expect("reads")).verify(message, &raw));
    let der = ec_der::from_raw(&raw, 48).expect("converts");
    assert!(KeyVerifier.verify(&PublicKey::Ec(ec), message, &der));
    let ed = OkpKey::generate().expect("generates");
    let signature = EdDsa::new(ed.clone()).sign(message).expect("signs");
    assert!(KeyVerifier.verify(&PublicKey::Okp(ed), message, &signature));
}
