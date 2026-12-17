//! The crate follows the package rules.

const DIR: &str = env!("CARGO_MANIFEST_DIR");

#[test]
fn runtime_dependencies_follow_the_policy() {
    // `rsa` (D10): RSA key generation at sizes `aws-lc-rs` doesn't generate (it makes 2048, 3072,
    // 4096 and 8192); every sign and verify runs on `aws-lc-rs`, P-521 and X.509's ECDSA over any
    // hash included, so the `p384` / `p521` exceptions are gone.
    testing_for_rust_laravel::deps::assert_runtime_deps_allowed(DIR, &["rsa"]);
}

#[test]
fn the_manifest_keeps_the_package_rules() {
    testing_for_rust_laravel::manifest::assert_manifest_conforms(DIR);
}

#[test]
fn the_manager_reaches_every_action() {
    testing_for_rust_laravel::api::assert_manager_reaches_every_action(DIR, 0);
}
