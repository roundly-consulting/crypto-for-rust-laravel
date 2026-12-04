//! Certificates and chains read to exactly the facts the PHP twin (OpenSSL) reports.

mod common;

use common::{DIR, assert_error, golden, list, text};
use crypto_for_rust_laravel::codec::{base64url, hex as hex_codec};
use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::jose::Jwk;
use crypto_for_rust_laravel::x509::{Certificate, Chain};
use serde_json::{Value, json};

fn parse_all(golden: &Value) -> Vec<(String, Certificate, Value)> {
    golden["certificates"]
        .as_object()
        .expect("an object")
        .iter()
        .map(|(name, case)| {
            (
                name.clone(),
                Certificate::from_pem(text(case, "input")).expect(name),
                case.clone(),
            )
        })
        .collect()
}

#[test]
fn certificates_report_the_facts_php_reports() {
    let golden = golden("x509");
    for (name, certificate, case) in parse_all(&golden) {
        let extensions: Vec<Value> = certificate
            .extensions()
            .iter()
            .map(|extension| json!({"oid": extension.oid, "critical": extension.critical, "der": hex_codec::encode(&extension.der)}))
            .collect();
        let public_key = match certificate.public_key() {
            Ok(key) => json!({"value": Jwk::from_public_key(&key)}),
            Err(error) => json!({"error": error.to_string()}),
        };
        let actual = json!({
            "input": text(&case, "input"),
            "pem": certificate.pem(),
            "der": certificate.base64(),
            "fingerprintSha256": certificate.fingerprint(HashAlgorithm::Sha256),
            "fingerprintSha1": certificate.fingerprint(HashAlgorithm::Sha1),
            "subject": certificate.subject(),
            "subjectString": certificate.subject().to_string(),
            "issuer": certificate.issuer(),
            "commonName": certificate.common_name(),
            "dnsNames": certificate.dns_names(),
            "extensions": extensions,
            "version": certificate.version(),
            "subjectIsEmpty": certificate.subject_is_empty(),
            "serialNumber": certificate.serial_number(),
            "signatureAlgorithm": certificate.signature_algorithm(),
            "notBefore": certificate.not_before().as_second(),
            "notAfter": certificate.not_after().as_second(),
            "selfSigned": certificate.is_self_signed(),
            "publicKey": public_key,
        });
        assert_eq!(actual, case, "{name}");
        assert_eq!(
            Certificate::from_der(certificate.der()).expect("reads its DER"),
            certificate
        );
        assert_eq!(
            Certificate::from_base64(&certificate.base64()).expect("reads its x5c"),
            certificate
        );
    }
}

#[test]
fn signatures_link_as_php_says() {
    let golden = golden("x509");
    let parsed = parse_all(&golden);
    let find = |name: &str| &parsed.iter().find(|(candidate, _, _)| candidate == name).expect(name).1;
    for case in list(&golden, "signedBy") {
        let (subject, issuer) = (find(text(case, "certificate")), find(text(case, "issuer")));
        assert_eq!(
            subject.is_signed_by(issuer),
            case["signed"].as_bool().expect("a bool"),
            "{case}"
        );
    }
}

#[test]
fn chains_match_php() {
    let golden = golden("x509");
    let minted = &golden["minted"];
    let chain_case = &golden["chain"];
    let linked =
        Chain::from_pems(&[text(minted, "leaf"), text(minted, "intermediate"), text(minted, "root")]).expect("a chain");
    let broken = Chain::from_pems(&[text(minted, "leaf"), text(minted, "root")]).expect("a chain");
    assert_eq!(linked.is_linked(), chain_case["linked"].as_bool().expect("a bool"));
    assert_eq!(broken.is_linked(), chain_case["broken"].as_bool().expect("a bool"));
    assert_eq!(
        json!(linked.fingerprints(HashAlgorithm::Sha256)),
        chain_case["fingerprints"]
    );
    assert_eq!(
        json!(linked.fingerprints(HashAlgorithm::Sha1)),
        chain_case["fingerprintsSha1"]
    );
    assert_eq!(linked.pem_bundle(), text(chain_case, "pemBundle"));
    let bundle = Chain::from_pem_bundle(text(chain_case, "bundle")).expect("a bundle");
    assert_eq!(json!(bundle.len()), chain_case["bundleCount"]);
    let x5c: Vec<String> = linked.iter().map(Certificate::base64).collect();
    assert_eq!(json!(x5c), chain_case["x5c"]);
    assert_eq!(Chain::from_x5c(&x5c).expect("a chain"), linked);
    assert_eq!(linked.leaf().common_name(), Some("leaf.crypto-test.example"));
    assert_eq!(linked.root().common_name(), Some("Crypto Test Root CA"));
}

#[test]
fn certificate_errors_match_php() {
    let golden = golden("x509");
    let minted = &golden["minted"];
    let leaf = Certificate::from_pem(text(minted, "leaf")).expect("reads");
    let leaf_der = leaf.der().to_vec();
    let linked =
        Chain::from_pems(&[text(minted, "leaf"), text(minted, "intermediate"), text(minted, "root")]).expect("a chain");
    let rsa_public = std::fs::read_to_string(format!("{DIR}/tests/fixtures/keys/rsa-public.pem")).expect("a key");
    for case in list(&golden, "errors") {
        let error = text(case, "error");
        match text(case, "call") {
            "pem.garbage" => assert_error(Certificate::from_pem("not a certificate"), error),
            "pem.file" => assert_error(
                Certificate::from_pem("file:///etc/hosts -----BEGIN CERTIFICATE-----"),
                error,
            ),
            "pem.key" => assert_error(Certificate::from_pem(&rsa_public), error),
            "der.trailing" => assert_error(Certificate::from_der([leaf_der.as_slice(), &[0]].concat()), error),
            "der.truncated" => assert_error(Certificate::from_der(&leaf_der[..100]), error),
            "der.notCertificate" => assert_error(Certificate::from_der([0x30, 0x03, 0x02, 0x01, 0x01]), error),
            "der.huge" => assert_error(Certificate::from_der(vec![0; 65537]), error),
            "base64.url" => assert_error(Certificate::from_base64(&base64url::encode(&leaf_der)), error),
            "base64.huge" => assert_error(Certificate::from_base64(&"A".repeat(87386)), error),
            "chain.empty" => assert_error(Chain::from_pems::<&str>(&[]), error),
            "chain.long" => assert_error(Chain::from_pems(&[text(minted, "leaf"); 11]), error),
            "chain.bundleEmpty" => assert_error(Chain::from_pem_bundle("nothing here"), error),
            "chain.outOfRange" => assert_error(linked.get(3), error),
            // The leeway is a `Duration` in Rust: a negative one doesn't compile.
            "validity.negative" => {}
            other => panic!("unknown call {other}"),
        }
    }
}

#[test]
fn validity_predicates_honour_the_leeway() {
    use std::time::Duration;

    let golden = golden("x509");
    let leaf = Certificate::from_pem(text(&golden["minted"], "leaf")).expect("reads");
    let at = |seconds: i64| Some(laravel::time::Timestamp::from_second(seconds).expect("a time"));
    let (start, end) = (leaf.not_before().as_second(), leaf.not_after().as_second());
    assert!(leaf.is_valid_at(at(start), Duration::ZERO));
    assert!(leaf.is_valid_at(at(end), Duration::ZERO));
    assert!(leaf.is_expired_at(at(end + 1), Duration::ZERO));
    assert!(!leaf.is_expired_at(at(end + 1), Duration::from_secs(1)));
    assert!(leaf.is_not_yet_valid_at(at(start - 1), Duration::ZERO));
    assert!(!leaf.is_not_yet_valid_at(at(start - 1), Duration::from_secs(1)));
}
