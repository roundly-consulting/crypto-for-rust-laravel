//! The claude.ai chat review findings (2026-12-15), pinned.

use crypto_for_rust_laravel::CryptoError;
use crypto_for_rust_laravel::codec::base64;
use crypto_for_rust_laravel::signature::keys::EcKey;
use crypto_for_rust_laravel::signature::{Es, Signer, Verifier};

/// The DER inside a PEM.
fn der(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    base64::decode(&body).expect("base64")
}

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        base64::encode(der)
    )
}

/// The private scalar of a generated key (from its OpenSSL-layout PKCS#8).
fn scalar(key: &EcKey) -> Vec<u8> {
    let der = der(&key.private_pem().expect("pem"));
    let size = key.coordinate_bytes();
    let marker = [0x02, 0x01, 0x01, 0x04, u8::try_from(size).expect("size")];
    let at = der
        .windows(5)
        .position(|window| window == marker)
        .expect("the ECPrivateKey")
        + 5;
    der[at..at + size].to_vec()
}

/// A tag-length-value with a short or one/two-byte long length.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(u8::try_from(n).expect("short")),
        n if n < 0x100 => out.extend([0x81, u8::try_from(n).expect("one byte")]),
        n => out.extend([
            0x82,
            u8::try_from(n >> 8).expect("hi"),
            u8::try_from(n & 0xff).expect("lo"),
        ]),
    }
    out.extend_from_slice(content);
    out
}

/// SEC1 `EC PRIVATE KEY` DER, with or without the public point.
fn sec1(curve_oid: &[u8], scalar: &[u8], point: Option<&[u8]>) -> Vec<u8> {
    let mut fields = tlv(0x02, &[1]);
    fields.extend(tlv(0x04, scalar));
    fields.extend(tlv(0xa0, &tlv(0x06, curve_oid)));
    if let Some(point) = point {
        let mut bits = vec![0];
        bits.extend_from_slice(point);
        fields.extend(tlv(0xa1, &tlv(0x03, &bits)));
    }
    tlv(0x30, &fields)
}

const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

fn point(key: &EcKey) -> Vec<u8> {
    let coordinates = key.coordinates();
    [vec![0x04], coordinates.x, coordinates.y].concat()
}

#[test]
fn f2_a_scalar_without_its_leading_zeros_loads_and_signs() {
    let key = loop {
        let key = EcKey::generate("P-256").expect("generates");
        if scalar(&key)[0] == 0 {
            break key;
        }
    };
    let stripped = scalar(&key)[1..].to_vec();
    let short = EcKey::private(pem("EC PRIVATE KEY", &sec1(P256, &stripped, Some(&point(&key)))))
        .expect("a 31-byte P-256 scalar loads, as OpenSSL loads it");
    let signature = Es::new(short).sign(b"message").expect("signs");
    assert!(Es::new(key.clone()).verify(b"message", &signature));

    // Longer than the curve, or all zero, is still refused.
    let long = [vec![0x00], scalar(&EcKey::generate("P-256").expect("generates"))].concat();
    assert!(EcKey::private(pem("EC PRIVATE KEY", &sec1(P256, &long, Some(&point(&key))))).is_err());
    assert!(EcKey::private(pem("EC PRIVATE KEY", &sec1(P256, &[0; 31], Some(&point(&key))))).is_err());
}

#[test]
fn f3_a_private_key_without_its_public_point_gets_it_derived() {
    // Owner answer Q29: OpenSSL derives the point, and so does this crate now.
    for (curve, oid) in [("P-256", P256), ("P-384", P384)] {
        let key = EcKey::generate(curve).expect("generates");
        let derived = EcKey::private(pem("EC PRIVATE KEY", &sec1(oid, &scalar(&key), None)))
            .unwrap_or_else(|error| panic!("{curve}: {error}"));
        assert_eq!(derived.public_pem(), key.public_pem(), "{curve}");
        assert!(Es::new(key).verify(b"m", &Es::new(derived).sign(b"m").expect("signs")));
    }
}

#[derive(serde::Serialize)]
struct Score {
    name: &'static str,
    score: f64,
}

#[test]
fn f4_a_non_finite_float_is_unencodable_not_null() {
    use crypto_for_rust_laravel::crypto;
    use crypto_for_rust_laravel::error::MalformedToken;
    use crypto_for_rust_laravel::signature::Algorithm;

    let secret = crypto().keys().hmac().generate(32).expect("a secret");
    let signer = crypto().hs(&secret, Algorithm::HS256).expect("a signer");
    for score in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let payload = Score { name: "ada", score };
        let token = crypto().jws().sign(&serde_json::json!({}), &payload, &signer);
        assert!(
            matches!(token, Err(CryptoError::MalformedToken(MalformedToken::Unencodable))),
            "{score}: {token:?}"
        );
        let flattened = crypto().jws().flattened(&payload, b"body", &signer);
        assert!(
            matches!(flattened, Err(CryptoError::MalformedToken(MalformedToken::Unencodable))),
            "{score}: {flattened:?}"
        );
    }
    let fine = crypto().jws().sign(
        &serde_json::json!({}),
        &Score {
            name: "ada",
            score: 1.5,
        },
        &signer,
    );
    assert!(fine.is_ok());
}

#[test]
fn f5_an_rsa_exponent_ring_cant_verify_is_refused_at_load() {
    use crypto_for_rust_laravel::error::WeakKey;
    use crypto_for_rust_laravel::signature::keys::RsaKey;

    let mut modulus = vec![0xff; 256];
    modulus[255] = 0xfb;
    let too_large = 8_589_934_593_u64.to_be_bytes(); // 2^33 + 1
    let result = RsaKey::from_modulus_exponent(&modulus, &too_large);
    assert!(
        matches!(result, Err(CryptoError::WeakKey(WeakKey::RsaLargeExponent))),
        "{result:?}"
    );
    let largest = 8_589_934_591_u64.to_be_bytes(); // 2^33 - 1
    assert!(RsaKey::from_modulus_exponent(&modulus, &largest).is_ok());
}

#[test]
fn f6_an_unsupported_signature_algorithm_is_told_apart_from_a_bad_signature() {
    use crypto_for_rust_laravel::testing::TestCertificates;
    use crypto_for_rust_laravel::x509::{Certificate, SignatureCheck};

    let pem = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/x509/ecdsa-p256-sha512.pem"
    ))
    .expect("the fixture");
    let certificate = Certificate::from_pem(&pem).expect("parses");
    // `openssl verify` accepts it, and so does this crate since owner answer Q29.
    assert!(certificate.is_self_signed());
    assert_eq!(certificate.signature_check(&certificate), SignatureCheck::Valid);
    // RSA with SHA-224 is still an algorithm with no verifier here.
    let pem = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/x509/rsa-sha224.pem"
    ))
    .expect("the fixture");
    let unsupported = Certificate::from_pem(&pem).expect("parses");
    assert_eq!(unsupported.signature_check(&unsupported), SignatureCheck::Unsupported);

    let chain = TestCertificates::self_signed().issue().expect("mints");
    let other = chain.leaf();
    assert_eq!(other.signature_check(other), SignatureCheck::Valid);
    // The algorithm is supported, the key isn't the issuer's: a bad signature.
    let intermediate = TestCertificates::self_signed().issue().expect("mints");
    assert_eq!(other.signature_check(intermediate.leaf()), SignatureCheck::Invalid);
}
