//! Writes Rust-made artefacts (non-deterministic formats: ECDSA tokens, fresh keys, sealed AEAD,
//! minted certificates) to `$CRYPTO_INTEROP_OUT`, for a PHP script to read and verify with the
//! PHP twin. Run on demand: `CRYPTO_INTEROP_OUT=… cargo test --test interop -- --ignored`.

mod common;

use crypto_for_rust_laravel::aead::Aes256Gcm;
use crypto_for_rust_laravel::codec::hex;
use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::jose::{Jwk, Jws};
use crypto_for_rust_laravel::signature::keys::{EcKey, OkpKey, PublicKey, RsaKey};
use crypto_for_rust_laravel::signature::{EdDsa, Es, Rs, Signer};
use crypto_for_rust_laravel::testing::TestCertificates;
use serde_json::json;

#[test]
#[ignore = "writes artefacts for the PHP interop script"]
fn write_interop_artefacts() {
    let Ok(out) = std::env::var("CRYPTO_INTEROP_OUT") else {
        return;
    };
    let payload = json!({"sub": "rust", "n": 1});
    let mut tokens = Vec::new();
    for curve in ["P-256", "P-384"] {
        let key = EcKey::generate(curve).expect("generates");
        let token = Jws
            .sign(&json!({"kid": curve}), &payload, &Es::new(key.clone()))
            .expect("signs");
        tokens.push(json!({"curve": curve, "public": key.public_pem(), "private": *key.private_pem().expect("pem"), "token": token}));
    }
    let rsa = RsaKey::generate(2048).expect("generates");
    let rsa_token = Jws
        .sign(&json!({}), &payload, &Rs::with_key(rsa.clone()))
        .expect("signs");
    let ed = OkpKey::generate().expect("generates");
    let ed_signature = EdDsa::new(ed.clone()).sign(b"rust").expect("signs");
    let key = crypto_for_rust_laravel::random::bytes(32).expect("random");
    let sealed = Aes256Gcm.seal(&key, b"sealed by rust", b"aad").expect("seals");
    let chain = TestCertificates::chain().length(3).issue().expect("mints");
    let rsa_chain = TestCertificates::chain().rsa_leaf().issue().expect("mints");
    let artefacts = json!({
        "ecdsa": tokens,
        "rsa": {"private": *rsa.private_pem().expect("pem"), "public": rsa.public_pem(), "token": rsa_token},
        "ed25519": {"secret": hex::encode(ed.secret_key().expect("a secret")), "public": ed.public_pem(), "signature": hex::encode(ed_signature)},
        "aead": {"key": hex::encode(&key), "sealed": hex::encode(&sealed)},
        "chain": {"pems": chain.chain.iter().map(crypto_for_rust_laravel::x509::Certificate::pem).collect::<Vec<_>>(), "fingerprints": chain.fingerprints(HashAlgorithm::Sha256)},
        "rsaChain": {"pems": rsa_chain.chain.iter().map(crypto_for_rust_laravel::x509::Certificate::pem).collect::<Vec<_>>()},
        "thumbprint": Jwk::from_public_key(&PublicKey::Rsa(rsa)).thumbprint(HashAlgorithm::Sha256),
    });
    std::fs::write(out, serde_json::to_string_pretty(&artefacts).expect("json")).expect("writes");
}
