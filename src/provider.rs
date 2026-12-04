use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

use crate::CryptoManager;

/// Registers the crate: the [`CryptoManager`] instance. There is no config, no migration and no
/// route; nothing registered here holds a secret.
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoServiceProvider;

impl ServiceProvider for CryptoServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(CryptoManager);
    }
}
