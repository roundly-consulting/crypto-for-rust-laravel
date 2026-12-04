//! DER, CBOR, COSE keys and authenticator data decode exactly as the PHP twin decodes them.

mod common;

use common::{assert_error, golden, hex, list, text};
use crypto_for_rust_laravel::asn1::{DerDecoder, DerElement, DerInteger};
use crypto_for_rust_laravel::codec::hex as hex_codec;
use crypto_for_rust_laravel::cose::{AuthenticatorData, CborDecoder, CborKey, CborValue, CoseKey};
use crypto_for_rust_laravel::jose::Jwk;
use serde_json::{Map, Value, json};

/// The PHP fixture's dump of an element.
fn der_dump(element: &DerElement) -> Value {
    let mut dump = Map::new();
    dump.insert("class".into(), json!(element.class as u8));
    dump.insert("tag".into(), json!(element.tag));
    dump.insert("constructed".into(), json!(element.constructed));
    dump.insert("contents".into(), json!(hex_codec::encode(&element.contents)));
    if element.constructed {
        let children = element.children().expect("constructed");
        dump.insert("children".into(), Value::Array(children.iter().map(der_dump).collect()));
    }
    if let Ok(oid) = element.oid() {
        dump.insert("oid".into(), json!(oid));
    }
    if let Ok(integer) = element.integer() {
        let value = match integer {
            DerInteger::Small(value) => json!(value),
            DerInteger::Big(bytes) => json!({"bytes": hex_codec::encode(bytes)}),
        };
        dump.insert("integer".into(), value);
    }
    if let Ok(boolean) = element.boolean() {
        dump.insert("boolean".into(), json!(boolean));
    }
    if let Ok(octets) = element.octet_string() {
        dump.insert("octetString".into(), json!(hex_codec::encode(octets)));
    }
    dump.insert("isNull".into(), json!(element.is_null()));
    Value::Object(dump)
}

/// The PHP fixture's dump of a CBOR value: strings as hex, and a map PHP would store as a list
/// (keys 0, 1, … in order, or no keys) as a list.
fn cbor_dump(value: &CborValue) -> Value {
    match value {
        CborValue::Integer(value) => json!(value),
        CborValue::Bytes(bytes) => json!({"string": hex_codec::encode(bytes)}),
        CborValue::Text(text) => json!({"string": hex_codec::encode(text.as_bytes())}),
        CborValue::Array(items) => Value::Array(items.iter().map(cbor_dump).collect()),
        CborValue::Map(entries) => {
            let is_list = entries
                .iter()
                .enumerate()
                .all(|(index, (key, _))| *key == CborKey::Integer(i64::try_from(index).expect("small")));
            if is_list {
                return Value::Array(entries.iter().map(|(_, value)| cbor_dump(value)).collect());
            }
            let entries = entries
                .iter()
                .map(|(key, value)| {
                    let key = match key {
                        CborKey::Integer(value) => json!(value),
                        CborKey::String(bytes) => json!({"string": hex_codec::encode(bytes)}),
                    };
                    json!([key, cbor_dump(value)])
                })
                .collect();
            json!({"map": Value::Array(entries)})
        }
        CborValue::Bool(value) => json!(value),
        CborValue::Null => Value::Null,
    }
}

#[test]
fn der_decodes_and_refuses_like_php() {
    let golden = golden("asn1-cbor");
    for case in list(&golden, "der") {
        let result = DerDecoder.decode(&hex(case, "der"));
        match case.get("error") {
            Some(error) => assert_error(result, error.as_str().unwrap_or_default()),
            None => assert_eq!(
                der_dump(&result.expect("decodes")),
                case["element"],
                "{}",
                text(case, "der")
            ),
        }
    }
    let first = &golden["derFirst"];
    let result = DerDecoder.decode_first(&hex(first, "der")).expect("decodes");
    assert_eq!(
        serde_json::to_value(result.bytes_read).expect("json"),
        first["bytesRead"]
    );
    assert_eq!(der_dump(&result.element), first["element"]);
}

#[test]
fn cbor_decodes_and_refuses_like_php() {
    let golden = golden("asn1-cbor");
    for case in list(&golden, "cbor") {
        let result = CborDecoder.decode(&hex(case, "cbor"));
        match case.get("error") {
            Some(error) => assert_error(result, error.as_str().unwrap_or_default()),
            None => assert_eq!(
                cbor_dump(&result.expect("decodes")),
                case["value"],
                "{}",
                text(case, "cbor")
            ),
        }
    }
}

#[test]
fn cose_keys_match_php() {
    let golden = golden("asn1-cbor");
    for case in list(&golden, "cose") {
        let result = CoseKey::from_cbor(&hex(case, "cose"));
        if let Some(error) = case.get("error") {
            assert_error(result, error.as_str().unwrap_or_default());
        } else {
            let jwk = Jwk::from_public_key(&result.expect("a key"));
            assert_eq!(serde_json::to_value(jwk).expect("json"), case["jwk"]);
        }
    }
}

#[test]
fn authenticator_data_matches_php() {
    let golden = golden("asn1-cbor");
    for case in list(&golden, "authenticatorData") {
        let result = AuthenticatorData::parse(&hex(case, "bytes"));
        let Some(parsed) = case.get("parsed") else {
            assert_error(result, text(case, "error"));
            continue;
        };
        let data = result.expect("parses");
        let actual = json!({
            "rpIdHash": hex_codec::encode(data.rp_id_hash),
            "flags": data.flags,
            "signCount": data.sign_count,
            "aaguid": data.aaguid.map(hex_codec::encode),
            "credentialId": data.credential_id.as_ref().map(hex_codec::encode),
            "coseKeyBytes": data.cose_key_bytes.as_ref().map(hex_codec::encode),
            "coseKey": data.cose_key.as_ref().map(Jwk::from_public_key),
        });
        assert_eq!(&actual, parsed);
    }
}
