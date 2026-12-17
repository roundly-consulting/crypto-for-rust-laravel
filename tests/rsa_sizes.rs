//! RSA key sizes: PHP's `RsaKey` takes 2048 to 8192 bits for public keys, private keys and
//! generation alike, so this crate does too.

use crypto_for_rust_laravel::CryptoError;
use crypto_for_rust_laravel::error::WeakKey;
use crypto_for_rust_laravel::signature::keys::{PublicKey, RsaKey};
use crypto_for_rust_laravel::signature::{Algorithm, KeyVerifier, Rs, Signer, Verifier};

#[test]
fn an_8192_bit_key_signs_and_verifies_as_in_php() {
    let key = RsaKey::generate(8192).expect("generates");
    assert_eq!(key.bits(), 8192);
    let key = RsaKey::private(key.private_pem().expect("a pem").as_bytes()).expect("loads");
    let public = RsaKey::public(key.public_pem()).expect("loads");
    let signature = Rs::with_key(key.clone()).sign(b"message").expect("signs");
    assert!(KeyVerifier.verify(&PublicKey::Rsa(public.clone()), b"message", &signature));
    for algorithm in [Algorithm::RS256, Algorithm::RS384, Algorithm::RS512] {
        let signer = Rs::new(key.clone(), algorithm).expect("an RSA algorithm");
        let signature = signer.sign(b"message").expect("signs");
        assert_eq!(signature.len(), 1024, "{algorithm:?}");
        let verifier = Rs::new(public.clone(), algorithm).expect("an RSA algorithm");
        assert!(verifier.verify(b"message", &signature), "{algorithm:?}");
        assert!(!verifier.verify(b"massage", &signature), "{algorithm:?}");
    }
}

#[test]
fn sizes_between_the_standard_ones_generate_too() {
    let key = RsaKey::generate(2056).expect("generates");
    assert_eq!(key.bits(), 2056);
    let signature = Rs::with_key(key.clone()).sign(b"message").expect("signs");
    assert!(KeyVerifier.verify(&PublicKey::Rsa(key), b"message", &signature));
}

#[test]
fn keys_over_8192_bits_are_refused_as_in_php() {
    assert!(matches!(
        RsaKey::generate(8193),
        Err(CryptoError::WeakKey(WeakKey::RsaTooLarge(8193)))
    ));
    assert!(matches!(
        RsaKey::from_modulus_exponent(&[0xc5; 1025], &[1, 0, 1]),
        Err(CryptoError::WeakKey(WeakKey::RsaTooLarge(8200)))
    ));
}
