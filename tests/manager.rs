//! The manager reaches the whole toolbox, and the CSPRNG keeps the PHP twin's bounds.

mod common;

use common::{assert_error, golden, hex, list, text};
use crypto_for_rust_laravel::crypto;
use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::otp::OtpAlgorithm;
use crypto_for_rust_laravel::random::{self, ALPHANUMERIC, DIGITS};
use crypto_for_rust_laravel::signature::Algorithm;
use crypto_for_rust_laravel::signature::keys::PublicKey;
use serde_json::json;

#[test]
fn random_errors_match_php() {
    let golden = golden("codecs");
    let csprng = crypto().random();
    for case in list(&golden, "random") {
        let error = text(case, "error");
        match text(case, "call") {
            "bytes.zero" => assert_error(csprng.bytes(0), error),
            "bytes.huge" => assert_error(csprng.bytes(random::MAXIMUM_BYTES + 1), error),
            "token.short" => assert_error(csprng.token(random::MINIMUM_TOKEN_LENGTH - 1), error),
            "token.long" => assert_error(csprng.token(random::MAXIMUM_TOKEN_LENGTH + 1), error),
            "numeric.zero" => assert_error(csprng.numeric(0), error),
            "alphanumeric.long" => assert_error(csprng.alphanumeric(random::MAXIMUM_TOKEN_LENGTH + 1), error),
            "alphabet.empty" => assert_error(csprng.from_alphabet("", 8), error),
            "alphabet.zero" => assert_error(csprng.from_alphabet("ab", 0), error),
            "secret.zero" => assert_error(csprng.secret(0), error),
            "secret.long" => assert_error(csprng.secret(random::MAXIMUM_SECRET_CHARS + 1), error),
            other => panic!("unknown call {other}"),
        }
    }
}

#[test]
fn random_values_have_the_requested_shape() {
    let csprng = crypto().random();
    assert_eq!(
        crypto().random_bytes(random::MAXIMUM_BYTES).expect("bytes").len(),
        random::MAXIMUM_BYTES
    );
    for length in [32, 33, 40, 4096] {
        let token = crypto().random_token(length).expect("a token");
        assert_eq!(token.len(), length);
        assert!(
            token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        );
    }
    assert!(csprng.numeric(12).expect("digits").chars().all(|c| DIGITS.contains(c)));
    assert!(
        csprng
            .alphanumeric(64)
            .expect("text")
            .chars()
            .all(|c| ALPHANUMERIC.contains(c))
    );
    let emoji = csprng.from_alphabet("áß😀", 300).expect("text");
    assert_eq!(emoji.chars().count(), 300);
    assert_eq!(emoji.chars().collect::<std::collections::BTreeSet<_>>().len(), 3);
    for chars in 1..=40 {
        let secret = crypto().random_secret(chars).expect("a secret");
        let expected = if [1, 3, 6].contains(&(chars % 8)) {
            chars + 1
        } else {
            chars
        };
        assert_eq!(secret.len(), expected);
        let bytes = crypto().base32_decode(&secret).expect("canonical base32");
        if bytes.len() >= 16 && bytes.iter().any(|byte| *byte != 0) {
            assert!(
                crypto()
                    .hotp(OtpAlgorithm::Sha1, 6)
                    .expect("valid")
                    .at(&secret, 0)
                    .is_ok()
            );
        }
    }
    assert_ne!(
        crypto().random_bytes(32).expect("bytes"),
        crypto().random_bytes(32).expect("bytes")
    );
}

#[test]
fn the_manager_reaches_the_whole_toolbox() {
    let manager = crypto();
    let keys = golden("keys");

    assert_eq!(manager.base64url_encode(b"\xfb\xff"), "-_8");
    assert_eq!(manager.base64url_decode("-_8").expect("decodes"), b"\xfb\xff");
    assert_eq!(manager.base64_encode(b"\xfb\xff"), "+/8=");
    assert_eq!(manager.base64_decode("+/8=").expect("decodes"), b"\xfb\xff");
    assert_eq!(manager.base32_encode(b"foo"), "MZXW6");
    assert_eq!(manager.base32_decode("MZXW6").expect("decodes"), b"foo");
    assert_eq!(manager.hex_encode(b"\x00\xff"), "00ff");
    assert_eq!(manager.hex_decode("00FF").expect("decodes"), b"\x00\xff");

    assert_eq!(manager.digest(HashAlgorithm::Sha256).hex(b"abc").len(), 64);
    assert!(manager.hmac(HashAlgorithm::Sha512).sign(b"m", b"k").is_ok());
    assert_eq!(
        manager
            .hkdf(HashAlgorithm::Sha256)
            .derive(b"ikm", 42, b"info", b"")
            .expect("derives")
            .len(),
        42
    );
    assert!(manager.constant_time_equals("abc", "abc"));
    assert!(!manager.constant_time_equals("abc", "abd"));
    let key = manager.random_bytes(32).expect("a key");
    let sealed = manager.aes256_gcm().seal(&key, b"x", b"").expect("seals");
    assert_eq!(manager.aes256_gcm().open(&key, &sealed, b"").expect("opens"), b"x");

    let secret = manager.generate_hmac_secret(48).expect("a secret");
    let hs = manager.hs(&secret, Algorithm::HS384).expect("valid");
    let token = manager
        .jws()
        .sign(&json!({}), &json!({"exp": 4_000_000_000_i64}), &hs)
        .expect("signs");
    assert!(manager.jws().verify(&token, &hs, Algorithm::HS384).is_ok());
    let rsa = manager
        .keys()
        .rsa()
        .private(text(&keys["rsa"], "private"))
        .expect("reads");
    let rs = manager.rs(rsa.clone(), Algorithm::RS512).expect("valid");
    let token = manager.jws().sign(&json!({}), &json!({"n": 1}), &rs).expect("signs");
    assert!(manager.jws().verify(&token, &rs, Algorithm::RS512).is_ok());
    let ed = manager
        .keys()
        .ed25519()
        .private(hex(&keys["ed25519"], "secret"))
        .expect("reads");
    let eddsa = manager.eddsa(ed.clone());
    let token = manager.jws().sign(&json!({}), &json!({"n": 1}), &eddsa).expect("signs");
    assert!(manager.jws().verify(&token, &eddsa, Algorithm::EdDSA).is_ok());
    let ec = manager
        .keys()
        .ec()
        .private(text(&keys["ec"]["P-256"], "private"))
        .expect("reads");
    let signature = crypto_for_rust_laravel::signature::Signer::sign(&manager.es(ec.clone()), b"m").expect("signs");
    let der = manager.ec_der().from_raw(&signature, 32).expect("DER");
    assert!(manager.ec_der().is_valid(&der));
    assert_eq!(manager.ec_der().to_raw(&der, 32).expect("raw"), signature);
    assert!(manager.verifier().verify(&PublicKey::Ec(ec.clone()), b"m", &der));
    assert!(manager.verifier().verify(&PublicKey::Ec(ec), b"m", &signature));

    let jwk = manager.jwk(&PublicKey::Rsa(rsa));
    assert_eq!(manager.jwk_from_json(&jwk.to_json()).expect("reads"), jwk);
    let members = crypto_for_rust_laravel::jose::JsonObject::parse(&jwk.to_json()).expect("an object");
    assert_eq!(manager.jwk_from_members(&members).expect("reads"), jwk);
}

#[test]
fn the_manager_reads_certificates_cbor_and_otp() {
    let manager = crypto();
    let x509 = golden("x509");
    let leaf = text(&x509["minted"], "leaf");
    let certificate = manager.certificate(leaf).expect("reads");
    assert_eq!(manager.x509().from_pem(leaf).expect("reads"), certificate);
    assert_eq!(manager.x509().from_der(certificate.der()).expect("reads"), certificate);
    assert_eq!(
        manager.x509().from_base64(&certificate.base64()).expect("reads"),
        certificate
    );
    let x5c = x509["chain"]["x5c"]
        .as_array()
        .expect("x5c")
        .iter()
        .map(|v| v.as_str().expect("text"))
        .collect::<Vec<_>>();
    let chain = manager.chain_from_x5c(&x5c).expect("a chain");
    assert!(chain.is_linked());
    assert_eq!(manager.x509().chain().from_x5c(&x5c).expect("a chain"), chain);
    assert_eq!(
        manager.chain_from_pem_bundle(chain.pem_bundle()).expect("a chain"),
        chain
    );
    assert_eq!(
        manager
            .x509()
            .chain()
            .from_pem_bundle(chain.pem_bundle())
            .expect("a chain"),
        chain
    );
    let pems: Vec<String> = chain
        .iter()
        .map(crypto_for_rust_laravel::x509::Certificate::pem)
        .collect();
    assert_eq!(manager.x509().chain().from_pems(&pems).expect("a chain"), chain);
    assert_eq!(
        manager
            .x509()
            .chain()
            .from_certificates(chain.certificates().to_vec())
            .expect("a chain"),
        chain
    );
    assert_eq!((&chain).into_iter().count(), 3);
    assert!(!chain.is_empty());
    assert_eq!(chain.get(2).expect("the root"), chain.root());

    let der = manager.der_decoder().decode(certificate.der()).expect("decodes");
    assert!(der.constructed);
    let cbor = golden("asn1-cbor");
    let cose = list(&cbor, "cose")
        .iter()
        .find(|case| case.get("jwk").is_some())
        .expect("a key");
    assert!(manager.cose_key(&hex(cose, "cose")).is_ok());
    assert!(manager.cbor().decode(&hex(cose, "cose")).is_ok());
    let data = list(&cbor, "authenticatorData")
        .iter()
        .find(|case| case.get("parsed").is_some())
        .expect("data");
    assert_eq!(
        manager
            .authenticator_data(&hex(data, "bytes"))
            .expect("parses")
            .sign_count,
        42
    );

    let totp = manager.totp_with(OtpAlgorithm::Sha256, 8, 60).expect("valid");
    assert_eq!(totp.digits(), 8);
    assert_eq!(totp.period(), 60);
    assert_eq!(totp.algorithm(), OtpAlgorithm::Sha256);
    assert_eq!(manager.totp().digits(), 6);
    assert!(
        manager
            .provisioning_uri("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "a", "b", &totp)
            .is_ok()
    );
}
