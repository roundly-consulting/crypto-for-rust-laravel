//! The JSON value type round-trips, and a public key of any kind verifies through one handle.

mod common;

use common::{golden, hex, text};
use crypto_for_rust_laravel::jose::{Json, JsonObject, Jws};
use crypto_for_rust_laravel::signature::keys::{EcKey, OkpKey, PublicKey, RsaKey};
use crypto_for_rust_laravel::signature::{Algorithm, EdDsa, Es, Rs, Signer};
use serde_json::json;

#[test]
fn json_values_round_trip_through_serde() {
    let value = json!({"b": 1, "a": [true, null, 2.5, "x", {"z": -3}], "empty": {}});
    let parsed = Json::from_value(&value);
    assert_eq!(parsed.to_value(), value);
    assert_eq!(Json::from_serialize(&value), Some(parsed.clone()));
    assert_eq!(
        parsed.to_php_json().as_deref(),
        Some(r#"{"b":1,"a":[true,null,2.5,"x",{"z":-3}],"empty":{}}"#)
    );
    assert_eq!(serde_json::to_value(&parsed).expect("json"), value);

    let mut object = parsed.as_object().expect("an object").clone();
    assert_eq!(object.len(), 3);
    assert!(!object.is_empty());
    assert_eq!(object.keys().collect::<Vec<_>>(), ["b", "a", "empty"]);
    assert_eq!(object.remove("b"), Some(Json::Int(1)));
    assert_eq!(object.remove("b"), None);
    object.insert("a", Json::from("replaced"));
    object.insert("n", Json::from(7_i64));
    object.insert("t", Json::from(true));
    object.insert("s", Json::from(String::from("s")));
    object.insert("o", Json::from(JsonObject::new()));
    assert_eq!(object.get("a").and_then(Json::as_str), Some("replaced"));
    assert_eq!(
        object.to_php_json().as_deref(),
        Some(r#"{"a":"replaced","empty":{},"n":7,"t":true,"s":"s","o":{}}"#)
    );
    assert!(JsonObject::new().is_empty());
    assert_eq!(JsonObject::from_serialize(&json!([1])), None);
    assert_eq!(
        JsonObject::from_serialize(&json!({"k": 1})).map(|object| object.len()),
        Some(1)
    );
    assert_eq!(Json::Int(1).as_object(), None);
    let collected: JsonObject = [("x".to_owned(), Json::Null)].into_iter().collect();
    assert!(collected.contains_key("x"));
    assert_eq!(
        Json::from_value(&json!(1e300)).to_php_json().as_deref(),
        Some("1.0e+300")
    );
    assert_eq!(Json::Float(f64::NAN).to_value(), serde_json::Value::Null);
    assert_eq!(Json::parse("[1,"), None);
}

#[test]
fn public_keys_verify_through_one_handle() {
    let keys = golden("keys");
    let rsa = RsaKey::private(text(&keys["rsa"], "private")).expect("reads");
    let ec = EcKey::private(text(&keys["ec"]["P-384"], "private")).expect("reads");
    let ed = OkpKey::from_secret_key(hex(&keys["ed25519"], "secret")).expect("reads");
    let cases: [(PublicKey, Box<dyn Signer>); 3] = [
        (PublicKey::from(rsa.clone()), Box::new(Rs::with_key(rsa))),
        (PublicKey::from(ec.clone()), Box::new(Es::new(ec))),
        (PublicKey::from(ed.clone()), Box::new(EdDsa::new(ed))),
    ];
    for (public, signer) in cases {
        assert_eq!(public.algorithm(), signer.algorithm());
        assert!(public.public_pem().starts_with("-----BEGIN PUBLIC KEY-----\n"));
        let token = Jws.sign(&json!({}), &json!({"n": 1}), signer.as_ref()).expect("signs");
        assert!(
            Jws.verify(&token, public.verifier().as_ref(), public.algorithm())
                .is_ok()
        );
        assert!(
            Jws.verify(&token, public.verifier().as_ref(), Algorithm::HS256)
                .is_err()
        );
    }
}

#[tokio::test]
async fn files_and_streams_digest_like_bytes() {
    use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};

    let digest = Digest::new(HashAlgorithm::Sha256);
    let data = vec![0xa5_u8; 200_000];
    let path = std::env::temp_dir().join(format!("crypto-digest-{}.bin", std::process::id()));
    tokio::fs::write(&path, &data).await.expect("writes");
    assert_eq!(digest.file(&path, None).await.expect("reads"), digest.hex(&data));
    assert_eq!(
        digest.file(&path, Some(b"pepper")).await.expect("reads"),
        digest.with_pepper(&data, Some(b"pepper"))
    );
    tokio::fs::remove_file(&path).await.expect("removes");
    assert!(digest.file(&path, None).await.is_err());
    assert_eq!(
        digest.stream(data.as_slice(), None).await.expect("reads"),
        digest.hex(&data)
    );
    assert_eq!(
        digest.stream(data.as_slice(), Some(b"")).await.expect("reads"),
        digest.with_pepper(&data, Some(b""))
    );
    assert_eq!(digest.reader(data.as_slice(), None).expect("reads"), digest.hex(&data));
}
