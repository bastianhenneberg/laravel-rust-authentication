use laravel::config::Config;
use laravel::config::app::Environment;
use laravel::config::cache::StoreConfig;
use laravel::config::session::Driver;

use crate::AuthenticationUser;

/// What keeps the application from starting with the package: a reason in a sentence, or nothing.
pub(crate) fn problem<U: AuthenticationUser>(config: &Config) -> Option<String> {
    two_factor_problem::<U>()
        .or_else(|| cache_problem(config))
        .or_else(|| session_problem(config))
}

/// The package's sign-in never asks for the framework's own second factor, which only `Auth::attempt` and
/// `with_two_factor` do: an account enrolled there would come in with its password alone.
fn two_factor_problem<U: AuthenticationUser>() -> Option<String> {
    U::TWO_FACTOR_FIELD.map(|field| {
        format!(
            "The user type keeps the framework's two-factor credentials in `{field}`, which signing in through \
             laravel-rust-authentication doesn't ask for: whoever enrolled there would sign in with the password \
             alone. In one release, add the migration its guide shows under \"Accounts enrolled with the framework\" \
             and take the field off the user type, but keep its column; then run `laravel migrate` before the release \
             takes its first request. Without the field the application starts, whether the accounts were moved or \
             not."
        )
    })
}

/// Whether `user` has credentials of the framework's own second factor. The start refuses a user type that names their
/// field, as the derive does; one that implements `Authenticatable` by hand may hold them without naming it, so signing
/// in asks once more.
pub(crate) fn enrolled_with_the_framework<U: AuthenticationUser>(user: &U) -> bool {
    let enrolled = user.two_factor().is_some();
    if enrolled {
        tracing::error!(
            user = user.auth_id(),
            "Nobody is signed in: the account has the framework's second factor, which laravel-rust-authentication \
             doesn't ask for. Move it over as the guide shows under \"Accounts enrolled with the framework\"."
        );
    }

    enrolled
}

fn session_problem(config: &Config) -> Option<String> {
    let on_a_server = !matches!(config.app.env, Environment::Local | Environment::Testing);
    (on_a_server && config.session.driver != Driver::Database).then(|| {
        "Sessions are kept outside the database, so a session can't be listed or ended from elsewhere: not in the \
         list of devices, not when the password changes, not by `authentication:end-sessions`. Set \
         SESSION_DRIVER=database."
            .to_owned()
    })
}

fn cache_problem(config: &Config) -> Option<String> {
    let cache = &config.cache;
    // A failover store keeps what it is given in its first store; the others stand in only while that one is down.
    let name = match cache.stores.get(&cache.default) {
        Some(StoreConfig::Failover(failover)) => failover.stores.first().unwrap_or(&cache.default),
        _ => &cache.default,
    };

    match cache.stores.get(name) {
        Some(StoreConfig::Discard) => Some(format!(
            "The cache store `{name}` keeps nothing, so a password reset link could never be checked: give \
             CACHE_STORE a store that keeps what it is given, such as `database` or `redis`."
        )),
        Some(StoreConfig::Memory) if !matches!(config.app.env, Environment::Local | Environment::Testing) => {
            Some(format!(
                "The cache store `{name}` lives in one process, so a password reset link sent by one process can't \
                 be checked by another, and limits count each process apart: give CACHE_STORE a store all \
                 processes share, such as `database` or `redis`."
            ))
        }
        _ => None,
    }
}
