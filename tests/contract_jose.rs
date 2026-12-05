//! JWS tokens, claims and JWKs are byte-identical to the PHP twin's.

mod common;

use common::{assert_error, golden, hex, int, list, text};
use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::jose::{Claims, Json, JsonObject, Jwk, Jws};
use crypto_for_rust_laravel::signature::keys::{EcKey, HmacSecret, OkpKey, PublicKey, RsaKey};
use crypto_for_rust_laravel::signature::{Algorithm, EdDsa, Es, Hs, Rs, Signer, Verifier};
use serde_json::Value;

struct Keys {
    hmac: HmacSecret,
    rsa: RsaKey,
    ed: OkpKey,
    golden: Value,
}

fn keys() -> Keys {
    let keys = golden("keys");
    Keys {
        hmac: HmacSecret::from_bytes("0123456789abcdef".repeat(4)).expect("valid"),
        rsa: RsaKey::private(text(&keys["rsa"], "private")).expect("reads"),
        ed: OkpKey::from_secret_key(hex(&keys["ed25519"], "secret")).expect("reads"),
        golden: keys,
    }
}

fn signer(keys: &Keys, alg: &str) -> Box<dyn SignerVerifier> {
    let algorithm = Algorithm::from_name(alg).expect("an algorithm");
    match algorithm {
        Algorithm::EdDSA => Box::new(EdDsa::new(keys.ed.clone())),
        algorithm if algorithm.is_hmac() => Box::new(Hs::new(&keys.hmac, algorithm).expect("valid")),
        algorithm => Box::new(Rs::new(keys.rsa.clone(), algorithm).expect("valid")),
    }
}

trait SignerVerifier: Signer + Verifier {
    fn as_signer(&self) -> &dyn Signer;
    fn as_verifier(&self) -> &dyn Verifier;
}

impl<T: Signer + Verifier> SignerVerifier for T {
    fn as_signer(&self) -> &dyn Signer {
        self
    }

    fn as_verifier(&self) -> &dyn Verifier {
        self
    }
}

/// PHP JSON text as a value. PHP wrote the float `-0.0` as `-0`, which reads back as the integer
/// 0 (in PHP too); the fixture's source value was the float, so it is restored as one.
fn php_value(text: &str) -> Json {
    Json::parse(&text.replace(",-0,", ",-0.0,")).expect("PHP JSON")
}

#[test]
fn compact_tokens_match_php_byte_for_byte() {
    let keys = keys();
    let golden = golden("jose");
    for case in list(&golden, "compact") {
        let signer = signer(&keys, text(case, "alg"));
        let header = php_value(text(case, "header"));
        let payload = php_value(text(case, "payload"));
        let token = Jws.sign(&header, &payload, signer.as_signer()).expect("signs");
        assert_eq!(token, text(case, "token"), "{case}");
        let algorithm = Algorithm::from_name(text(case, "alg")).expect("an algorithm");
        let claims = Jws
            .verify(text(case, "token"), signer.as_verifier(), algorithm)
            .expect("verifies");
        assert_eq!(
            claims.all().to_php_json(),
            Json::parse(text(case, "payload")).and_then(|json| json.to_php_json())
        );
    }
}

#[test]
fn php_ecdsa_tokens_verify() {
    let keys = keys();
    let golden = golden("jose");
    for case in list(&golden, "ecdsaTokens") {
        let curve = text(case, "curve");
        let key = EcKey::public(text(&keys.golden["ec"][curve], "public")).expect("reads");
        let algorithm = key.algorithm();
        let result = Jws.verify(text(case, "token"), &Es::new(key), algorithm);
        if curve == "P-521" {
            // ring has no P-521: ES512 fails closed (pending the owner's `p521` call).
            assert_error(result, "Signature verification failed.");
        } else {
            assert_eq!(result.expect("verifies").string("sub").expect("a sub"), "alice");
        }
    }
}

#[test]
fn flattened_jws_matches_php_byte_for_byte() {
    let keys = keys();
    let golden = golden("jose");
    for case in list(&golden, "flattened") {
        let signer = signer(&keys, text(case, "alg"));
        let protected = php_value(text(case, "protected"));
        let jws = Jws
            .flattened(&protected, &hex(case, "payload"), signer.as_signer())
            .expect("signs");
        assert_eq!(serde_json::to_value(&jws).expect("json"), case["jws"], "{case}");
    }
}

#[test]
fn verification_errors_match_php() {
    let keys = keys();
    let golden = golden("jose");
    let hs = Hs::new(&keys.hmac, Algorithm::HS256).expect("valid");
    for case in list(&golden, "verifyErrors") {
        let algorithm = Algorithm::from_name(text(case, "alg")).expect("an algorithm");
        assert_error(Jws.verify(text(case, "token"), &hs, algorithm), text(case, "error"));
    }
}

#[test]
fn claim_readers_match_php() {
    let golden = golden("jose");
    for case in list(&golden, "claims") {
        let claims = Claims::new(JsonObject::parse(text(case, "claims")).expect("an object"));
        assert_eq!(claims.has("n"), case["has"].as_bool().expect("a bool"));
        let expect = |key: &str, actual: Result<Value, String>| match case[key].get("error") {
            Some(error) => assert_eq!(
                actual.expect_err("an error"),
                error.as_str().unwrap_or_default(),
                "{case}"
            ),
            None => assert_eq!(actual.expect("a value"), case[key]["value"], "{case}"),
        };
        expect(
            "string",
            claims.string("n").map(Value::from).map_err(|error| error.to_string()),
        );
        expect(
            "int",
            claims.int("n").map(Value::from).map_err(|error| error.to_string()),
        );
        expect(
            "list",
            claims.list("n").map(Value::from).map_err(|error| error.to_string()),
        );
    }
}

#[test]
fn temporal_checks_match_php() {
    let golden = golden("jose");
    for case in list(&golden, "temporal") {
        let claims = Claims::new(JsonObject::parse(text(case, "claims")).expect("an object"));
        let result = claims.assert_temporal_at(
            std::time::Duration::from_secs(u64::try_from(int(case, "leeway")).expect("leeway")),
            laravel::time::Timestamp::from_second(int(case, "now")).expect("in range"),
        );
        match case["error"].as_str() {
            Some(error) => assert_error(result, error),
            None => result.expect("valid"),
        }
    }
}

#[test]
fn accepted_jwks_match_php() {
    let golden = golden("jose");
    for case in list(&golden, "jwkAccept") {
        let jwk = Jwk::from_json(text(case, "json")).expect("accepted");
        assert_eq!(serde_json::to_value(&jwk).expect("json"), case["members"]);
        assert_eq!(
            serde_json::to_value(jwk.required_members()).expect("json"),
            case["required"]
        );
        assert_eq!(jwk.algorithm().as_str(), text(case, "algorithm"));
        assert_eq!(jwk.thumbprint(HashAlgorithm::Sha256), text(case, "thumbprint"));
        assert_eq!(jwk.thumbprint(HashAlgorithm::Sha512), text(case, "thumbprintSha512"));
        let key = jwk.public_key().expect("a key");
        assert_eq!(
            serde_json::to_value(Jwk::from_public_key(&key)).expect("json"),
            case["keyJwk"]
        );
    }
}

#[test]
fn rejected_jwks_match_php() {
    let golden = golden("jose");
    for case in list(&golden, "jwkReject") {
        let result = Jwk::from_json(text(case, "json")).and_then(|jwk| jwk.public_key());
        assert_error(result, text(case, "error"));
    }
}

#[test]
fn jwk_builders_match_php() {
    let keys = keys();
    let golden = golden("jose");
    let base = Jwk::from_public_key(&PublicKey::Rsa(keys.rsa.clone()));
    let ec = Jwk::from_public_key(&PublicKey::Ec(
        EcKey::public(text(&keys.golden["ec"]["P-256"], "public")).expect("reads"),
    ));
    let okp = Jwk::from_public_key(&PublicKey::Okp(keys.ed.clone()));
    for case in list(&golden, "jwkErrors") {
        let error = text(case, "error");
        match text(case, "call") {
            "withKid.empty" => assert_error(base.with_kid(Some("")), error),
            "withUse.enc" => assert_error(base.with_use(Some("enc")), error),
            "withAlg.ES256" => assert_error(base.with_alg(Some(Algorithm::ES256)), error),
            "withAlg.ec.ES384" => assert_error(ec.with_alg(Some(Algorithm::ES384)), error),
            "withAlg.okp.RS256" => assert_error(okp.with_alg(Some(Algorithm::RS256)), error),
            other => panic!("unknown call {other}"),
        }
    }
    let built = base
        .with_kid(Some("k1"))
        .and_then(|jwk| jwk.with_alg(Some(Algorithm::RS384)))
        .and_then(|jwk| jwk.with_use(Some("sig")))
        .and_then(|jwk| jwk.with_kid(None))
        .expect("builds");
    assert_eq!(serde_json::to_value(&built).expect("json"), golden["jwkWith"]);
}

#[test]
fn rust_tokens_round_trip() {
    let keys = keys();
    let ec = EcKey::generate("P-256").expect("generates");
    let payload = serde_json::json!({"sub": "bob", "exp": 4_000_000_000_i64, "scopes": ["a", "b"]});
    let token = Jws
        .sign(&serde_json::json!({"kid": "k"}), &payload, &Es::new(ec.clone()))
        .expect("signs");
    let claims = Jws.verify(&token, &Es::new(ec), Algorithm::ES256).expect("verifies");
    assert_eq!(
        claims.list("scopes").expect("a list"),
        vec!["a".to_owned(), "b".to_owned()]
    );
    claims.assert_temporal(std::time::Duration::ZERO).expect("not expired");
    let hs = Hs::new(&keys.hmac, Algorithm::HS512).expect("valid");
    let token = Jws.sign(&JsonObject::new(), &payload, &hs).expect("signs");
    assert!(Jws.verify(&token, &hs, Algorithm::HS512).is_ok());
}

/// The cap is the caller's (the PHP twin's `maxEncodedBytes`): a document past 8 KiB, such as an
/// App Store notification, verifies under a larger cap, and a caller may tighten it.
#[test]
fn the_size_cap_is_the_callers() {
    let keys = keys();
    let hs = Hs::new(&keys.hmac, Algorithm::HS256).expect("valid");
    let blob = "x".repeat(Jws::MAX_ENCODED_BYTES);
    let token = Jws
        .sign(&JsonObject::new(), &serde_json::json!({"blob": blob}), &hs)
        .expect("signs");
    assert!(token.len() > Jws::MAX_ENCODED_BYTES);
    assert_error(
        Jws.verify(&token, &hs, Algorithm::HS256),
        "The token exceeds the maximum permitted length.",
    );
    let claims = Jws
        .verify_with_max_bytes(&token, &hs, Algorithm::HS256, 65_536)
        .expect("verifies under the larger cap");
    assert_eq!(claims.string("blob").expect("a string"), blob);
    let small = Jws
        .sign(&JsonObject::new(), &serde_json::json!({"sub": "x"}), &hs)
        .expect("signs");
    assert_error(
        Jws.verify_with_max_bytes(&small, &hs, Algorithm::HS256, small.len() - 1),
        "The token exceeds the maximum permitted length.",
    );
    assert!(
        Jws.verify_with_max_bytes(&small, &hs, Algorithm::HS256, small.len())
            .is_ok()
    );
}
