use laravel::config::Config;
use laravel::config::app::Environment;
use laravel::config::cache::StoreConfig;
use laravel::config::session::Driver;

/// What keeps the application from starting with the package: a reason in a sentence, or nothing.
pub(crate) fn problem(config: &Config) -> Option<String> {
    cache_problem(config).or_else(|| session_problem(config))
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
