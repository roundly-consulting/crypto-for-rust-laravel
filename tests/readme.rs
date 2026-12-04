//! The README's usage example, run as written.

use std::time::Duration;

use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::signature::Algorithm;
use crypto_for_rust_laravel::testing::TestOtp;
use crypto_for_rust_laravel::{CryptoManager, CryptoServiceProvider, crypto};
use laravel::storage;
use laravel::testing::prelude::*;
use serde_json::json;

fn create() -> Application {
    testing_for_rust_laravel::app::configure(env!("CARGO_MANIFEST_DIR"), CryptoServiceProvider).create()
}

#[laravel::test(app = create)]
async fn the_readme_example_works(_app: Application) -> laravel::Result<()> {
    let disk = storage::fake("local")?;

    // P-256, created on first boot
    let key = crypto()
        .keys()
        .ec()
        .from_storage_or_generate("local", "keys/jwt.pem", "P-256")
        .await?;

    let token = crypto().jws().sign(
        &json!({"kid": "k1"}),
        &json!({"sub": "alice", "exp": laravel::now().timestamp().as_second() + 3600}),
        &crypto().es(key.clone()),
    )?;

    let claims = crypto().jws().verify(&token, &crypto().es(key), Algorithm::ES256)?;
    claims.assert_temporal(Duration::from_secs(30))?; // fails once expired
    assert_eq!(claims.string("sub")?, "alice");

    disk.assert_exists("keys/jwt.pem").await;
    let again = crypto()
        .keys()
        .ec()
        .from_storage_or_generate("local", "keys/jwt.pem", "P-256")
        .await?;
    assert!(
        crypto()
            .jws()
            .verify(&token, &crypto().es(again), Algorithm::ES256)
            .is_ok()
    );

    let (body, webhook_secret) = (b"{\"event\":\"paid\"}".to_vec(), "whsec_1");
    let signature_header = format!(
        "sha256={}",
        crypto().hmac(HashAlgorithm::Sha256).sign_hex(&body, webhook_secret)?
    );
    let expected = format!(
        "sha256={}",
        crypto().hmac(HashAlgorithm::Sha256).sign_hex(&body, webhook_secret)?
    );
    assert!(crypto().constant_time_equals(expected, signature_header));

    let iban = "SK3112000000198742637541".to_owned();
    let data_key = crypto().random_bytes(32)?;
    let sealed = crypto().aes256_gcm().seal(&data_key, iban.as_bytes(), b"invoices:42")?;
    assert_eq!(
        crypto().aes256_gcm().open(&data_key, &sealed, b"invoices:42")?,
        iban.as_bytes()
    );
    assert!(crypto().aes256_gcm().open(&data_key, &sealed, b"invoices:43").is_err());

    let secret = crypto().random_secret(32)?; // base32, for an authenticator app
    let uri = crypto().provisioning_uri(&secret, "alice@example.com", "Acme Inc", &crypto().totp())?;
    assert!(uri.starts_with("otpauth://totp/Acme%20Inc:alice%40example.com?secret="));
    let code = crypto().totp().code_at(&secret, None)?;
    assert!(crypto().totp().verify(&secret, &code, 1, None)?.is_some()); // the matched time step

    let fixed = TestOtp::code_at(laravel::now().timestamp());
    assert!(crypto().totp().verify(TestOtp::SECRET, &fixed, 1, None)?.is_some());
    assert!(laravel::container::resolve::<CryptoManager>().await.is_ok());
    Ok(())
}
