//! P-256, P-384 and P-521 in full (owner answers Q1 + Q29): ES512 signs, verifies and generates,
//! a private key without its public point gets the point derived, and certificates signed with
//! ECDSA over any hash on these curves verify, as OpenSSL (and so the PHP twin) does.

mod common;

use common::{DIR, golden, hex, list, text};
use crypto_for_rust_laravel::jose::Jws;
use crypto_for_rust_laravel::signature::keys::{EcKey, PublicKey};
use crypto_for_rust_laravel::signature::{Algorithm, Es, KeyVerifier, Signer, Verifier, ec_der};
use crypto_for_rust_laravel::x509::{Certificate, SignatureCheck};

fn fixture(path: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/tests/fixtures/{path}")).expect("a fixture")
}

#[test]
fn es512_keys_generate_sign_and_verify() {
    let key = EcKey::generate("P-521").expect("P-521 generates");
    assert!(key.is_private());
    assert_eq!(key.algorithm(), Algorithm::ES512);
    let es = Es::new(key.clone());
    let signature = es.sign(b"message").expect("ES512 signs");
    assert_eq!(signature.len(), 132);
    assert!(es.verify(b"message", &signature));
    assert!(!es.verify(b"messagE", &signature));

    let mut tampered = signature.clone();
    tampered[70] ^= 0x01;
    assert!(!es.verify(b"message", &tampered));

    // The public half alone verifies; the PEM round trip keeps the key.
    let public = EcKey::public(key.public_pem()).expect("reads");
    assert!(Es::new(public.clone()).verify(b"message", &signature));
    let reloaded = EcKey::private(key.private_pem().expect("pem").as_str()).expect("reloads");
    assert!(Es::new(public).verify(b"again", &Es::new(reloaded).sign(b"again").expect("signs")));

    // Two generated keys differ, and one's signature doesn't verify under the other.
    let other = EcKey::generate("P-521").expect("generates");
    assert_ne!(other.coordinates(), key.coordinates());
    assert!(!Es::new(other).verify(b"message", &signature));
}

#[test]
fn the_php_p521_key_signs_what_its_public_key_verifies() {
    let keys = golden("keys");
    let private = EcKey::private(text(&keys["ec"]["P-521"], "private")).expect("reads PHP's PKCS#8");
    let public = EcKey::public(text(&keys["ec"]["P-521"], "public")).expect("reads");
    let signature = Es::new(private).sign(b"payload").expect("signs");
    assert!(Es::new(public.clone()).verify(b"payload", &signature));
    // DER, as WebAuthn (COSE -36) hands it over, verifies too.
    let der = ec_der::from_raw(&signature, 66).expect("converts");
    assert!(KeyVerifier.verify(&PublicKey::Ec(public), b"payload", &der));
}

#[test]
fn a_p521_private_key_whose_point_is_not_its_own_is_refused() {
    let key = EcKey::generate("P-521").expect("generates");
    let other = EcKey::generate("P-521").expect("generates");
    let der = common_der(&key.private_pem().expect("pem"));
    let (own, foreign) = (point(&key), point(&other));
    let at = der
        .windows(own.len())
        .position(|window| window == own.as_slice())
        .expect("the point");
    let mut swapped = der.clone();
    swapped[at..at + own.len()].copy_from_slice(&foreign);
    assert!(EcKey::private(pem("PRIVATE KEY", &swapped)).is_err());
}

#[test]
fn es512_tokens_round_trip_through_jws() {
    let key = EcKey::generate("P-521").expect("generates");
    let signer = Es::new(key);
    let token = Jws
        .sign(&serde_json::json!({}), &serde_json::json!({ "sub": "alice" }), &signer)
        .expect("signs");
    let claims = Jws.verify(&token, &signer, Algorithm::ES512).expect("verifies");
    assert_eq!(claims.string("sub").expect("a sub"), "alice");
}

#[test]
fn php_es512_signatures_and_tokens_verify() {
    let keys = golden("keys");
    let public = EcKey::public(text(&keys["ec"]["P-521"], "public")).expect("reads");
    let signatures = golden("signatures");
    let cases: Vec<_> = list(&signatures, "ecdsa")
        .iter()
        .filter(|case| text(case, "curve") == "P-521")
        .collect();
    assert_eq!(cases.len(), 3);
    for case in cases {
        assert!(Es::new(public.clone()).verify(&hex(case, "message"), &hex(case, "signature")));
    }
    let jose = golden("jose");
    let tokens: Vec<_> = list(&jose, "ecdsaTokens")
        .iter()
        .filter(|case| text(case, "curve") == "P-521")
        .collect();
    assert_eq!(tokens.len(), 1);
    for case in tokens {
        let claims = Jws
            .verify(text(case, "token"), &Es::new(public.clone()), Algorithm::ES512)
            .expect("verifies");
        assert_eq!(claims.string("sub").expect("a sub"), "alice");
    }
}

#[test]
fn a_private_key_without_its_public_point_gets_it_derived() {
    for (curve, name) in [("P-256", "p256"), ("P-384", "p384"), ("P-521", "p521")] {
        let key = EcKey::private(fixture(&format!("keys/ec-{name}-no-public.pem")))
            .unwrap_or_else(|error| panic!("{curve}: {error}"));
        let expected = fixture(&format!("keys/ec-{name}-public-of-no-public.pem"));
        assert_eq!(key.curve().name(), curve);
        assert_eq!(key.public_pem(), expected, "{curve}: OpenSSL's point");
        let signature = Es::new(key.clone()).sign(b"m").expect("signs");
        assert!(Es::new(EcKey::public(&expected).expect("reads")).verify(b"m", &signature));
        // Written back out, the key carries its point.
        let reloaded = EcKey::private(key.private_pem().expect("pem").as_str()).expect("reloads");
        assert_eq!(reloaded.public_pem(), expected);
    }
    // PKCS#8 around a point-less SEC1 key, too.
    let key = EcKey::private(fixture("keys/ec-p521-no-public-pkcs8.pem")).expect("reads");
    assert_eq!(key.public_pem(), fixture("keys/ec-p521-public-of-no-public.pem"));
}

#[test]
fn certificates_signed_with_ecdsa_over_any_hash_verify() {
    // Each fixture, and another self-signed one on the same curve (a different key).
    for (name, stranger) in [
        ("ecdsa-p256-sha1", "ecdsa-p256-sha512"),
        ("ecdsa-p256-sha512", "ecdsa-p256-sha1"),
        ("ecdsa-p384-sha224", "ecdsa-p384-sha512"),
        ("ecdsa-p384-sha512", "ecdsa-p384-sha224"),
        ("ecdsa-p521-sha256", "ecdsa-p521-sha512"),
        ("ecdsa-p521-sha512", "ecdsa-p521-sha256"),
    ] {
        let certificate = Certificate::from_pem(fixture(&format!("x509/{name}.pem"))).expect("parses");
        assert_eq!(
            certificate.signature_check(&certificate),
            SignatureCheck::Valid,
            "{name}: `openssl verify` accepts it"
        );
        assert!(certificate.is_self_signed(), "{name}");
        let stranger = Certificate::from_pem(fixture(&format!("x509/{stranger}.pem"))).expect("parses");
        assert_eq!(
            certificate.signature_check(&stranger),
            SignatureCheck::Invalid,
            "{name}"
        );
    }
}

#[test]
fn rsa_with_sha224_is_still_unsupported() {
    let certificate = Certificate::from_pem(fixture("x509/rsa-sha224.pem")).expect("parses");
    assert_eq!(certificate.signature_check(&certificate), SignatureCheck::Unsupported);
}

fn common_der(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    crypto_for_rust_laravel::codec::base64::decode(&body).expect("base64")
}

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        crypto_for_rust_laravel::codec::base64::encode(der)
    )
}

fn point(key: &EcKey) -> Vec<u8> {
    let coordinates = key.coordinates();
    [vec![0x04], coordinates.x, coordinates.y].concat()
}
