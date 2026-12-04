# Changelog

All notable changes to `crypto-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- Codecs (base64url, base64, base32, hex), a CSPRNG for bytes, tokens and TOTP secrets, digests
  with peppers and streaming, HMAC, HKDF and AES-256-GCM, byte-identical to `crypto-for-laravel`.
- RSA, EC (P-256/P-384) and Ed25519 keys and HMAC secrets: PEM/DER import and export, generation,
  loading from a storage disk or config, and generate-once on first boot.
- HS/RS/ES/EdDSA signers and verifiers, the ECDSA DER ⇄ raw codec, and a verifier for any public key.
- JWS (compact and flattened) with a pinned algorithm, PHP-compatible claims and JSON, and JWKs
  with RFC 7638 thumbprints.
- X.509 certificates and chains: parsing, distinguished names, extensions, fingerprints,
  validity, and issuer signature checks.
- DER and CBOR decoders, COSE keys and WebAuthn authenticator data.
- HOTP, TOTP and `otpauth://` provisioning URIs.
- `crypto()` and `CryptoManager`, `CryptoServiceProvider`, and a `testing` feature with fixed keys,
  OTP helpers, minted certificate chains and assertions.
