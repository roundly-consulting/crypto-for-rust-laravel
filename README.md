<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/crypto-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=crypto-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/crypto-for-rust-laravel/main/art/hero.png" alt="Crypto for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/crypto-for-rust-laravel"><img src="https://img.shields.io/crates/v/crypto-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/crypto-for-rust-laravel"><img src="https://img.shields.io/docsrs/crypto-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/crypto-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/crypto-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/crypto-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/crypto-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=crypto-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Cryptographic Primitives for Rust Laravel

Native cryptographic and encoding primitives for Laravel Rust: JWS/JOSE and JWK, TOTP/HOTP,
WebAuthn signature verification, HMAC, AES-256-GCM, X.509, CSPRNG tokens and codecs. Every token,
key, ciphertext and digest is byte-identical to the PHP twin `crypto-for-laravel`, so a Rust
service and a Laravel app read each other's output.

## Installation

Requires Rust 1.99 and Laravel Rust 0.3.

```bash
cargo add crypto-for-rust-laravel
```

## Usage

Sign and verify a token. The algorithm is always pinned, never read from the token:

```rust
use std::time::Duration;

use crypto_for_rust_laravel::crypto;
use crypto_for_rust_laravel::signature::Algorithm;
use serde_json::json;

// P-256, created on first boot
let key = crypto().keys().ec().from_storage_or_generate("local", "keys/jwt.pem", "P-256").await?;

let token = crypto().jws().sign(
    &json!({"kid": "k1"}),
    &json!({"sub": "alice", "exp": laravel::now().timestamp().as_second() + 3600}),
    &crypto().es(key.clone()),
)?;

let claims = crypto().jws().verify(&token, &crypto().es(key), Algorithm::ES256)?;
claims.assert_temporal(Duration::from_secs(30))?; // fails once expired
claims.string("sub")?;                            // "alice"
```

Check a webhook, encrypt a value bound to its record, and verify a one-time password:

```rust
use crypto_for_rust_laravel::hash::HashAlgorithm;

let expected = format!("sha256={}", crypto().hmac(HashAlgorithm::Sha256).sign_hex(&body, &webhook_secret)?);
crypto().constant_time_equals(expected, signature_header);

let data_key = crypto().random_bytes(32)?;
let sealed = crypto().aes256_gcm().seal(&data_key, iban.as_bytes(), b"invoices:42")?;
let iban = crypto().aes256_gcm().open(&data_key, &sealed, b"invoices:42")?;

let secret = crypto().random_secret(32)?; // base32, for an authenticator app
crypto().provisioning_uri(&secret, "alice@example.com", "Acme Inc", &crypto().totp())?;
crypto().totp().verify(&secret, &code, 1, None)?; // the matched time step, or None
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/crypto-for-rust-laravel](https://roundly-consulting.com/open-source/docs/crypto-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=crypto-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=crypto-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=crypto-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
