//! The current time: the application's clock (which tests can travel) inside an application,
//! the system clock outside one.

use laravel::time::Timestamp;

/// The current time.
pub(crate) fn now() -> Timestamp {
    if laravel::context::Context::current().is_some() {
        return laravel::now().timestamp();
    }
    Timestamp::now()
}

/// The current Unix time in seconds.
pub(crate) fn timestamp() -> i64 {
    now().as_second()
}
