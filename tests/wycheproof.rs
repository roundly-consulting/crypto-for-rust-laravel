//! Project Wycheproof known-answer vectors, the same corpus and policy as the PHP twin's
//! `WycheproofTest`: `valid` must verify, `invalid` must not, `acceptable` is skipped.

mod common;

use common::{DIR, hex, text};
use crypto_for_rust_laravel::aead::Aes256Gcm;
use crypto_for_rust_laravel::signature::keys::{EcKey, OkpKey, RsaKey};
use crypto_for_rust_laravel::signature::{Algorithm, EdDsa, Es, Rs, Verifier, ec_der};
use serde_json::Value;

fn corpus(file: &str) -> Value {
    let json = std::fs::read_to_string(format!("{DIR}/tests/fixtures/wycheproof/{file}")).expect("a vector file");
    serde_json::from_str(&json).expect("JSON")
}

fn groups(corpus: &Value) -> &Vec<Value> {
    corpus["testGroups"].as_array().expect("groups")
}

fn assert_corpus(file: &str, verify: impl Fn(&Value, &Value) -> bool) {
    let corpus = corpus(file);
    let (mut failures, mut checked) = (Vec::new(), 0);
    for group in groups(&corpus) {
        for test in group["tests"].as_array().expect("tests") {
            let result = text(test, "result");
            if result == "acceptable" {
                continue;
            }
            checked += 1;
            if verify(group, test) != (result == "valid") {
                failures.push(format!("tcId {} ({})", test["tcId"], text(test, "comment")));
            }
        }
    }
    assert_eq!(failures, Vec::<String>::new());
    assert!(checked > 0);
}

#[test]
fn ecdsa_p256_sha256() {
    assert_corpus("ecdsa_secp256r1_sha256.json", |group, test| {
        let verifier = Es::new(EcKey::public(text(group, "publicKeyPem")).expect("a key"));
        ec_der::to_raw(&hex(test, "sig"), 32).is_ok_and(|raw| verifier.verify(&hex(test, "msg"), &raw))
    });
}

#[test]
fn rsa_pkcs1_2048_sha256() {
    assert_corpus("rsa_signature_2048_sha256.json", |group, test| {
        let verifier = Rs::new(
            RsaKey::public(text(group, "publicKeyPem")).expect("a key"),
            Algorithm::RS256,
        )
        .expect("RS256");
        verifier.verify(&hex(test, "msg"), &hex(test, "sig"))
    });
}

#[test]
fn ed25519() {
    assert_corpus("ed25519.json", |group, test| {
        let verifier = EdDsa::new(OkpKey::ed25519(hex(&group["publicKey"], "pk")).expect("a key"));
        verifier.verify(&hex(test, "msg"), &hex(test, "sig"))
    });
}

#[test]
fn aes_256_gcm() {
    let corpus = corpus("aes_gcm_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for group in groups(&corpus) {
        if group["keySize"] != 256 || group["ivSize"] != 96 || group["tagSize"] != 128 {
            continue;
        }
        for test in group["tests"].as_array().expect("tests") {
            let (key, nonce, aad) = (hex(test, "key"), hex(test, "iv"), hex(test, "aad"));
            let sealed = [hex(test, "ct"), hex(test, "tag")].concat();
            if text(test, "result") == "valid" {
                let encrypted = Aes256Gcm
                    .encrypt(&key, &nonce, &hex(test, "msg"), &aad)
                    .expect("encrypts");
                assert_eq!(encrypted, sealed, "tcId {}", test["tcId"]);
                assert_eq!(
                    Aes256Gcm.decrypt(&key, &nonce, &sealed, &aad).expect("decrypts"),
                    hex(test, "msg")
                );
                valid += 1;
            } else {
                assert!(
                    Aes256Gcm.decrypt(&key, &nonce, &sealed, &aad).is_err(),
                    "tcId {}",
                    test["tcId"]
                );
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid), (39, 27));
}
