//! The package's own cookies, with the prefixes of RFC 6265bis §4.1.3: a browser takes a cookie named `__Host-` only
//! over HTTPS, for this host and every path, and `__Secure-` only over HTTPS, so a page on a sibling subdomain or
//! plain HTTP can't plant or overwrite one.

use laravel::cookie::Cookie;

/// The cookie `name`, under the strongest prefix the configuration allows: `__Host-` over HTTPS without a session
/// domain, `__Secure-` over HTTPS with one, none over plain HTTP.
pub(crate) fn named(name: &str) -> String {
    match prefix() {
        Some(prefix) => format!("{prefix}{name}"),
        None => name.to_owned(),
    }
}

/// The cookie `name` with `value`, for every path and, under a prefix, over HTTPS only, as the prefixes ask.
pub(crate) fn new(name: &str, value: String) -> Cookie {
    let cookie = Cookie::new(named(name), value).path("/");
    if prefix().is_some() {
        cookie.secure(true)
    } else {
        cookie
    }
}

/// Over HTTPS as the framework decides it for every cookie: the session's `secure` setting, else an `APP_URL` with
/// `https`.
fn prefix() -> Option<&'static str> {
    let config = laravel::config();
    let session = &config.session;
    if !session.secure.unwrap_or_else(|| config.app.url.starts_with("https://")) {
        return None;
    }

    Some(if session.domain.is_none() {
        "__Host-"
    } else {
        "__Secure-"
    })
}
