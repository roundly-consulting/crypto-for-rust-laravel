# Changelog

All notable changes to `crypto-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`).
- Digests, HMAC, AES-256-GCM and RSA / ECDSA (P-256, P-384) / Ed25519 run on `aws-lc-rs`, the backend
  Laravel Rust 0.4 itself uses, instead of `ring`, which left its dependency tree. Same bytes (the PHP
  goldens and Wycheproof vectors pass unchanged) and the same exponent limit (below 2^33). Building
  needs a C compiler, as Laravel Rust 0.4's TLS does.
- RSA private keys sign, and `RsaKey::generate` makes keys, up to 8192 bits, as in PHP (0.1 stopped at
  4096, the limit `ring` set). 2048-, 3072-, 4096- and 8192-bit keys generate on `aws-lc-rs`, other
  sizes on `rsa`. `WeakKey::RsaPrivateTooLarge` is no longer returned.
- ES512 (P-521) signs, verifies and generates on `aws-lc-rs`, and so do a public point derived from a
  private scalar and X.509's ECDSA over SHA-1, SHA-224 or SHA-512: the `p256`, `p384` and `p521`
  dependencies are gone. Same bytes and verdicts (goldens, Wycheproof and the X.509 suite unchanged).

## 0.1.0 - 2026-12-16

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`).

### Added

- Codecs (base64url, base64, base32, hex), a CSPRNG for bytes, tokens and TOTP secrets, digests
  with peppers and streaming, HMAC, HKDF and AES-256-GCM, byte-identical to `crypto-for-laravel`.
- RSA, EC (P-256/P-384/P-521) and Ed25519 keys and HMAC secrets: PEM/DER import and export, generation,
  loading from a storage disk or config, and generate-once on first boot.
- HS/RS/ES/EdDSA signers and verifiers (ES512 / P-521 on `RustCrypto`'s `p521`, since `ring` has
  no P-521), the ECDSA DER ⇄ raw codec, and a verifier for any public key.
- JWS (compact and flattened) with a pinned algorithm, PHP-compatible claims and JSON, and JWKs
  with RFC 7638 thumbprints.
- `Jws::verify_with_max_bytes`: `verify` with the caller's cap on the token length, for signed
  documents past 8 KiB (the PHP twin's `maxEncodedBytes`).
- X.509 certificates and chains: parsing, distinguished names, extensions, fingerprints,
  validity, and issuer signature checks.
- DER and CBOR decoders, COSE keys and WebAuthn authenticator data.
- HOTP, TOTP and `otpauth://` provisioning URIs.
- `crypto()` and `CryptoManager`, `CryptoServiceProvider`, and a `testing` feature with fixed keys,
  OTP helpers, minted certificate chains and assertions.
- `Secret` is re-exported for the `*_from_config` key loaders.

### Fixed

- Storage key loaders return `KeyLoad::NoApplication` outside a running application instead of
  panicking.
- A validity time of `99991231235959Z` (RFC 5280's "no well-defined expiry") reads as
  `Timestamp::MAX` instead of failing the certificate parse.
- `from_storage_or_generate` no longer generates over a key the disk can't check
  (`KeyLoad::Uncheckable`), and refuses a public disk (`KeyLoad::PublicDisk`).
- The CBOR decoder checks duplicate map keys in linear time and reserves no more than it can fill.
- An infinite claim value reports the 64-bit range, as in PHP.
- PEM blocks accept a byte-order mark and trailing whitespace, as OpenSSL does.
- Floats on a shortest-digit tie print as PHP's `json_encode` prints them.
- Two-digit `UTCTime` years below 68 are 20xx, as PHP reads certificate dates.
- Certificates and keys OpenSSL refuses (malformed OIDs, BIT STRINGs, name values, non-SEQUENCE
  key containers, RSA PKCS#8 parameters other than NULL) are refused.
- The key-generation lock lives in the app's owner-only storage directory, not the shared temp
  directory, so another local user can't block or redirect it.
- JSON parse errors carry PHP's error kind (control character, UTF-16, state mismatch).
- `keys().ed25519().public_from_config` / `private_from_config` read a `base64:`-prefixed value as
  base64, so a real (binary) Ed25519 key loads from the environment.
- On a local disk the first-boot generation lock sits beside the key (`<key>.lock`), as in PHP, so
  hosts or containers sharing the key volume but not `storage/` serialise too.
- An EC private key whose scalar lost its leading zeros (older OpenSSL) loads, padded back as OpenSSL
  does; a key without its public point (`openssl ec -no_public`) gets the point derived, as OpenSSL
  does.
- Signing a payload or header with a NaN or infinite float fails with `MalformedToken::Unencodable`
  instead of writing `null`, as PHP's `json_encode` refuses it.
- An RSA key with an exponent of 2^33 or more fails to load (`WeakKey::RsaLargeExponent`) instead of
  loading a key `ring` could never verify with.
- `Certificate::signature_check` tells an unsupported signature algorithm (RSA with SHA-224, Ed448,
  DSA, …) from a bad signature; `is_signed_by` still answers `false` for both. ECDSA certificates
  verify with any hash (SHA-1/224/256/384/512) on P-256, P-384 and P-521, as OpenSSL does.
