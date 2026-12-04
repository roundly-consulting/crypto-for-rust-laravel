//! The test helpers: minted certificates carry the PHP twin's shape, and the assertions hold.

mod common;

use common::{golden, text};
use crypto_for_rust_laravel::codec::hex as hex_codec;
use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::jose::{Jwk, Jws};
use crypto_for_rust_laravel::signature::keys::{EcKey, PublicKey};
use crypto_for_rust_laravel::signature::{Algorithm, Es};
use crypto_for_rust_laravel::testing::{
    LeafKey, TestCertificates, TestKeys, TestLeafOptions, TestOtp, assert_jws_valid, assert_linked, assert_signed_by,
    assert_thumbprint, assert_totp_valid,
};
use crypto_for_rust_laravel::x509::Certificate;
use serde_json::{Value, json};

/// The facts of a minted certificate that don't depend on its fresh key, serial or dates.
fn shape(certificate: &Certificate) -> Value {
    let extensions: Vec<Value> = certificate
        .extensions()
        .iter()
        .map(|extension| {
            // The subject key identifier hashes the (fresh) key: only its presence is the shape.
            let der = if extension.oid == "2.5.29.14" {
                String::new()
            } else {
                hex_codec::encode(&extension.der)
            };
            json!({"oid": extension.oid, "critical": extension.critical, "der": der})
        })
        .collect();
    json!({
        "subject": certificate.subject(),
        "issuer": certificate.issuer(),
        "dnsNames": certificate.dns_names(),
        "extensions": extensions,
        "version": certificate.version(),
        "subjectIsEmpty": certificate.subject_is_empty(),
        "signatureAlgorithm": certificate.signature_algorithm(),
        "days": (certificate.not_after().as_second() - certificate.not_before().as_second()) / 86_400,
    })
}

fn php_shape(golden: &Value, name: &str) -> Value {
    let certificate = Certificate::from_pem(text(&golden["minted"], name)).expect("reads");
    shape(&certificate)
}

#[test]
fn minted_chains_have_the_php_shape() {
    let golden = golden("x509");
    let chain = TestCertificates::chain()
        .rsa_leaf()
        .dns_names(["leaf.example", "*.leaf.example"])
        .issue()
        .expect("mints");
    assert_eq!(shape(chain.leaf()), php_shape(&golden, "leaf"));
    assert_eq!(
        shape(chain.chain.get(1).expect("an intermediate")),
        php_shape(&golden, "intermediate")
    );
    assert_eq!(shape(chain.root()), php_shape(&golden, "root"));
    assert_linked(&chain.chain);

    let tpm = TestCertificates::chain()
        .length(2)
        .leaf_options(TestLeafOptions {
            raw_extensions: vec![(
                "1.2.840.113635.100.8.2".to_owned(),
                hex_codec::decode(&format!("3024a1220420{}", "ab".repeat(32))).expect("hex"),
            )],
            critical_raw_extensions: true,
            extended_key_usage_oids: vec!["2.23.133.8.3".to_owned()],
            directory_name_san: vec![
                ("2.23.133.2.1".to_owned(), "id:FFFFF1D0".to_owned()),
                ("2.23.133.2.2".to_owned(), "Model X".to_owned()),
            ],
            empty_subject: true,
            subject_organizational_unit: None,
        })
        .issue()
        .expect("mints");
    assert_eq!(shape(tpm.leaf()), php_shape(&golden, "tpmLeaf"));
    assert_eq!(shape(tpm.root()), php_shape(&golden, "tpmRoot"));

    let ou = TestCertificates::self_signed()
        .dns_names(["ou.example"])
        .ec_leaf()
        .leaf_options(TestLeafOptions {
            subject_organizational_unit: Some("Unit 7".to_owned()),
            ..TestLeafOptions::default()
        })
        .issue()
        .expect("mints");
    assert_eq!(shape(ou.leaf()), php_shape(&golden, "selfSigned"));
    assert!(ou.leaf().is_self_signed());
}

#[test]
fn chains_of_any_length_link_and_rogue_leaves_do_not() {
    for length in 1..=4 {
        let chain = TestCertificates::chain()
            .length(length)
            .days(30)
            .issue()
            .expect("mints");
        assert_eq!(chain.chain.len(), length);
        assert_linked(&chain.chain);
        assert_eq!(chain.x5c().len(), length);
        assert_eq!(chain.fingerprints(HashAlgorithm::Sha256).len(), length);
        assert_eq!(chain.pinned_fingerprints(HashAlgorithm::Sha256).len(), length - 1);
        assert_eq!(chain.pem_bundle().matches("BEGIN CERTIFICATE").count(), length);
    }
    let chain = TestCertificates::chain()
        .common_name("api.example")
        .issue()
        .expect("mints");
    assert_eq!(chain.leaf().common_name(), Some("api.example"));
    let rogue = TestCertificates::rogue_leaf(&chain).expect("mints");
    assert_eq!(rogue.common_name(), Some("api.example"));
    assert!(!rogue.is_signed_by(chain.chain.get(1).expect("an issuer")));
    assert_signed_by(chain.leaf(), chain.chain.get(1).expect("an issuer"));
}

#[test]
fn a_supplied_leaf_key_is_certified() {
    let ec = EcKey::generate("P-384").expect("generates");
    let chain = TestCertificates::chain()
        .leaf_key(LeafKey::Ec(ec.clone()))
        .issue()
        .expect("mints");
    let PublicKey::Ec(certified) = chain.leaf().public_key().expect("a key") else {
        panic!("an EC key");
    };
    assert_eq!(certified.public_pem(), ec.public_pem());
    let token = Jws
        .sign(&json!({}), &json!({"exp": 4_000_000_000_i64}), &Es::new(ec))
        .expect("signs");
    assert_jws_valid(&token, &Es::new(certified), Algorithm::ES384);

    let rsa = TestKeys::rsa(2048).expect("generates");
    let chain = TestCertificates::self_signed()
        .leaf_key(LeafKey::Rsa(rsa.clone()))
        .issue()
        .expect("mints");
    assert!(matches!(chain.leaf_key, LeafKey::Rsa(_)));
    assert!(chain.leaf().is_self_signed());
}

#[test]
fn key_and_otp_helpers_work() {
    assert!(TestKeys::ec("P-256").is_ok());
    assert!(TestKeys::ed25519().is_ok());
    let secret = TestKeys::hmac_secret();
    assert!(crypto_for_rust_laravel::crypto().hs(&secret, Algorithm::HS512).is_ok());
    let now = laravel::time::Timestamp::from_second(1_700_000_000).expect("in range");
    assert_totp_valid(&TestOtp::code_at(now), TestOtp::SECRET, Some(now));
    let rfc7638 = golden("jose")["jwkAccept"][0]["json"]
        .as_str()
        .expect("a document")
        .to_owned();
    let jwk = Jwk::from_json(&rfc7638).expect("a JWK");
    assert_thumbprint(
        &jwk,
        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
        HashAlgorithm::Sha256,
    );
}

#[test]
#[should_panic(expected = "linked")]
fn assert_linked_panics_on_a_broken_chain() {
    let chain = TestCertificates::chain().issue().expect("mints");
    let broken =
        crypto_for_rust_laravel::x509::Chain::new(vec![chain.leaf().clone(), chain.root().clone()]).expect("a chain");
    assert_linked(&broken);
}
