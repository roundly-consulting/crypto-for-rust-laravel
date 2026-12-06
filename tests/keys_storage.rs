//! Keys load from a storage disk and from config, and generate once on first boot.

mod common;

use common::{DIR, golden, hex, text};
use crypto_for_rust_laravel::signature::{Algorithm, Signer, Verifier};
use crypto_for_rust_laravel::{CryptoServiceProvider, crypto};
use laravel::storage;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::config::Secret;

fn create() -> Application {
    testing_for_rust_laravel::app::configure(DIR, CryptoServiceProvider).create()
}

fn message(result: crypto_for_rust_laravel::Result<impl std::fmt::Debug>) -> String {
    result.expect_err("an error").to_string()
}

#[laravel::test(app = create)]
async fn keys_load_from_storage(_app: Application) -> laravel::Result<()> {
    let disk = storage::fake("local")?;
    let keys = golden("keys");
    let rsa = text(&keys["rsa"], "private");
    let ec = text(&keys["ec"]["P-256"], "private");
    disk.put("rsa.pem", rsa.as_bytes().to_vec()).await?;
    disk.put("rsa.pub", text(&keys["rsa"], "public").as_bytes().to_vec())
        .await?;
    disk.put("ec.pem", ec.as_bytes().to_vec()).await?;
    disk.put("ec.pub", text(&keys["ec"]["P-256"], "public").as_bytes().to_vec())
        .await?;
    disk.put("ed.key", hex(&keys["ed25519"], "secret")).await?;
    disk.put("ed.pub", hex(&keys["ed25519"], "public")).await?;
    disk.put("hmac.key", b"0123456789abcdef0123456789abcdef".to_vec())
        .await?;

    let rsa_keys = crypto().keys().rsa();
    assert!(rsa_keys.private_from_storage("local", "rsa.pem").await?.is_private());
    assert!(!rsa_keys.public_from_storage("local", "rsa.pub").await?.is_private());
    let ec_keys = crypto().keys().ec();
    assert!(ec_keys.private_from_storage("local", "ec.pem").await?.is_private());
    assert_eq!(
        ec_keys.public_from_storage("local", "ec.pub").await?.algorithm(),
        Algorithm::ES256
    );
    let okp_keys = crypto().keys().ed25519();
    assert!(okp_keys.private_from_storage("local", "ed.key").await?.is_private());
    assert!(!okp_keys.public_from_storage("local", "ed.pub").await?.is_private());
    let secret = crypto().keys().hmac().from_storage("local", "hmac.key").await?;
    assert!(crypto().hs(&secret, Algorithm::HS256).is_ok());

    assert_eq!(
        message(rsa_keys.public_from_storage("local", "missing.pem").await),
        "No key material was found on disk [local] at [missing.pem]."
    );
    assert_eq!(
        message(rsa_keys.public_from_storage("no-such-disk", "rsa.pub").await),
        "The filesystem disk [no-such-disk] is not configured."
    );
    assert_eq!(
        message(
            crypto()
                .keys()
                .hmac()
                .from_storage_or_generate("no-such-disk", "k", 32)
                .await
        ),
        "The filesystem disk [no-such-disk] is not configured."
    );
    Ok(())
}

#[laravel::test(app = create)]
async fn keys_generate_once_on_first_boot(_app: Application) -> laravel::Result<()> {
    let disk = storage::fake("local")?;

    let rsa = crypto()
        .keys()
        .rsa()
        .from_storage_or_generate("local", "rsa.pem", 2048)
        .await?;
    let again = crypto()
        .keys()
        .rsa()
        .from_storage_or_generate("local", "rsa.pem", 2048)
        .await?;
    assert_eq!(rsa.modulus(), again.modulus());
    assert_eq!(rsa.bits(), 2048);

    let ec = crypto()
        .keys()
        .ec()
        .from_storage_or_generate("local", "ec.pem", "P-384")
        .await?;
    let again = crypto()
        .keys()
        .ec()
        .from_storage_or_generate("local", "ec.pem", "P-384")
        .await?;
    assert_eq!(ec.coordinates(), again.coordinates());

    let ed = crypto()
        .keys()
        .ed25519()
        .from_storage_or_generate("local", "ed.key")
        .await?;
    let again = crypto()
        .keys()
        .ed25519()
        .from_storage_or_generate("local", "ed.key")
        .await?;
    assert_eq!(ed.public_key(), again.public_key());

    let hmac = crypto().keys().hmac();
    let (a, b, c, d) = tokio::join!(
        hmac.from_storage_or_generate("local", "hmac.key", 32),
        hmac.from_storage_or_generate("local", "hmac.key", 32),
        hmac.from_storage_or_generate("local", "hmac.key", 32),
        hmac.from_storage_or_generate("local", "hmac.key", 32),
    );
    let mut secrets = Vec::new();
    for secret in [a, b, c, d] {
        secrets.push(crypto().hs(&secret?, Algorithm::HS256)?);
    }
    disk.assert_exists("hmac.key").await;
    let stored = crypto().keys().hmac().from_storage("local", "hmac.key").await?;
    let token = crypto().jws().sign(
        &serde_json::json!({}),
        &serde_json::json!({"n": 1}),
        &crypto().hs(&stored, Algorithm::HS256)?,
    )?;
    for secret in &secrets {
        assert!(crypto().jws().verify(&token, secret, Algorithm::HS256).is_ok());
    }
    Ok(())
}

#[test]
fn keys_load_from_config() {
    let keys = golden("keys");
    let value = |text: &str| Secret::from(text);
    let rsa = crypto().keys().rsa();
    assert!(
        rsa.private_from_config("jwt.private", &value(text(&keys["rsa"], "private")))
            .expect("reads")
            .is_private()
    );
    assert!(
        !rsa.public_from_config("jwt.public", &value(text(&keys["rsa"], "public")))
            .expect("reads")
            .is_private()
    );
    let ec = crypto().keys().ec();
    assert!(
        ec.private_from_config("k", &value(text(&keys["ec"]["P-384"], "private")))
            .expect("reads")
            .is_private()
    );
    assert!(
        ec.public_from_config("k", &value(text(&keys["ec"]["P-384"], "public")))
            .is_ok()
    );
    assert!(
        crypto()
            .keys()
            .hmac()
            .from_config("k", &value("0123456789abcdef0123456789abcdef"))
            .is_ok()
    );
    assert_eq!(
        message(rsa.public_from_config("jwt.public", &value("  "))),
        "Config key [jwt.public] holds no key material (missing, blank, or not a string)."
    );
    let ed = crypto().keys().ed25519();
    assert!(ed.private_from_config("k", &value("")).is_err());
    assert!(ed.public_from_config("k", &value("short")).is_err());
}

#[test]
fn key_loaders_delegate_to_the_key_types() {
    let keys = golden("keys");
    let rsa = crypto()
        .keys()
        .rsa()
        .private(text(&keys["rsa"], "private"))
        .expect("reads");
    let rebuilt = crypto()
        .keys()
        .rsa()
        .from_modulus_exponent(rsa.modulus(), rsa.exponent())
        .expect("rebuilds");
    assert_eq!(rebuilt.public_pem(), rsa.public_pem());
    assert!(crypto().keys().rsa().public(text(&keys["rsa"], "public")).is_ok());
    let ec = crypto().keys().ec().generate("P-256").expect("generates");
    let coordinates = ec.coordinates();
    let public = crypto()
        .keys()
        .ec()
        .from_coordinates(&coordinates.x, &coordinates.y, "P-256")
        .expect("rebuilds");
    assert_eq!(public.public_pem(), ec.public_pem());
    assert!(crypto().keys().ec().public(ec.public_pem()).is_ok());
    assert!(crypto().keys().ec().private(&*ec.private_pem().expect("pem")).is_ok());
    let ed = crypto().keys().ed25519().generate().expect("generates");
    assert!(crypto().keys().ed25519().public(ed.public_key()).is_ok());
    assert!(
        crypto()
            .keys()
            .ed25519()
            .private(ed.secret_key().expect("a secret"))
            .is_ok()
    );
    assert!(crypto().keys().hmac().generate(32).is_ok());
    assert!(
        crypto()
            .keys()
            .hmac()
            .from_bytes(b"0123456789abcdef0123456789abcdef")
            .is_ok()
    );
    assert!(crypto().keys().rsa().generate(2048).is_ok());
}

#[test]
fn ed25519_keys_load_from_base64_config_values() {
    let keys = golden("keys");
    let signatures = golden("signatures");
    let encode = |bytes: &[u8]| crypto_for_rust_laravel::codec::base64::encode(bytes);
    let secret = Secret::from(format!("base64:{}", encode(&hex(&keys["ed25519"], "secret"))));
    let public = Secret::from(format!("base64:{}", encode(&hex(&keys["ed25519"], "public"))));
    let ed = crypto().keys().ed25519();

    let signing = ed.private_from_config("ED25519_SECRET", &secret).expect("reads");
    let verifying = ed.public_from_config("ED25519_PUBLIC", &public).expect("reads");
    assert_eq!(
        verifying.public_key().as_slice(),
        hex(&keys["ed25519"], "public").as_slice()
    );
    for case in common::list(&signatures, "deterministic") {
        if text(case, "alg") != "EdDSA" {
            continue;
        }
        let message = hex(case, "message");
        let signature = crypto_for_rust_laravel::signature::EdDsa::new(signing.clone())
            .sign(&message)
            .expect("signs");
        assert_eq!(
            crypto_for_rust_laravel::codec::hex::encode(&signature),
            text(case, "signature")
        );
        assert!(crypto_for_rust_laravel::signature::EdDsa::new(verifying.clone()).verify(&message, &signature));
    }

    assert_eq!(
        message(ed.public_from_config("k", &Secret::from("base64:not base64"))),
        message(ed.public(b"short"))
    );
    assert_eq!(
        message(ed.private_from_config("k", &Secret::from(format!("base64:{}", encode(&[7u8; 32]))))),
        message(ed.private(b"short"))
    );
    assert_eq!(
        message(ed.public_from_config("k", &Secret::from("base64:"))),
        message(ed.public(b"short"))
    );
}

#[test]
fn ed25519_config_values_are_not_trimmed() {
    // PHP's requireConfigString trims only to spot a blank value; the key bytes keep their
    // whitespace, so a padded value never matches the `base64:` prefix or the key length.
    let keys = golden("keys");
    let encoded = crypto_for_rust_laravel::codec::base64::encode(hex(&keys["ed25519"], "public"));
    let ed = crypto().keys().ed25519();
    for padded in [
        format!(" base64:{encoded}"),
        format!("base64:{encoded} "),
        format!("\tbase64:{encoded}\n"),
    ] {
        assert_eq!(
            message(ed.public_from_config("k", &Secret::from(padded.as_str()))),
            message(ed.public(b"short")),
            "{padded:?}"
        );
    }
    let raw = " ".repeat(32);
    assert_eq!(
        message(ed.public_from_config("k", &Secret::from(raw.as_str()))),
        "Config key [k] holds no key material (missing, blank, or not a string)."
    );
}

/// Outside a running application there is no disk: the read fails instead of panicking.
#[tokio::test]
async fn keys_from_storage_outside_an_application_fail() {
    let error = message(crypto().keys().rsa().public_from_storage("local", "rsa.pub").await);
    assert!(error.contains("needs a running Laravel Rust application"), "{error}");
    let error = message(
        crypto()
            .keys()
            .hmac()
            .from_storage_or_generate("local", "hmac.key", 32)
            .await,
    );
    assert!(error.contains("the storage disk [local]"), "{error}");
}
