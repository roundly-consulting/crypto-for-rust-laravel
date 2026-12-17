//! The crate follows the package rules.

const DIR: &str = env!("CARGO_MANIFEST_DIR");

#[test]
fn runtime_dependencies_follow_the_policy() {
    // `rsa` (D10): RSA key generation only; every sign and verify runs on `aws-lc-rs`.
    // `p384`, `p521` (owner Q1 + Q29): ES512 and the NIST-curve math on `RustCrypto`. `p256` is in
    // laravel-rust's tree already.
    testing_for_rust_laravel::deps::assert_runtime_deps_allowed(DIR, &["rsa", "p384", "p521"]);
}

#[test]
fn the_manifest_keeps_the_package_rules() {
    testing_for_rust_laravel::manifest::assert_manifest_conforms(DIR);
}

#[test]
fn the_manager_reaches_every_action() {
    testing_for_rust_laravel::api::assert_manager_reaches_every_action(DIR, 0);
}
