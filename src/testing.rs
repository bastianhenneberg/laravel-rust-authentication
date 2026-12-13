//! For the application's tests, with the `testing` feature: Have I Been Pwned without the network.
//!
//! Everything the feature brings, here and as `security_log::SecurityEvent`, serves tests only and may change in any
//! release, outside semantic versioning.
//!
//! [`AuthenticationServiceProvider::fake_breach_service`](crate::AuthenticationServiceProvider::fake_breach_service)
//! answers every test from a fake that knows no password. A test that needs a hit or an outage puts its own on top
//! for as long as it holds the handle:
//!
//! ```no_run
//! # use laravel::http::client;
//! # use laravel_rust_authentication::testing;
//! let _leaked = testing::breach_service(testing::breached("a sentence everybody leaked"));
//! let _down = testing::breach_service(client::failed_connection());
//! ```

use laravel::hash::Password;
use laravel::http::client::{self, FakeHandler, HttpFake};

use crate::{breaches, password_rules};

/// Answers the application's questions to the breach service with `answer`, while the handle lives; other requests get
/// an empty `200`, as with `client::fake()`.
pub fn breach_service(answer: impl Into<FakeHandler>) -> HttpFake {
    client::fake().with("api.pwnedpasswords.com/range/*", answer)
}

/// The service's answer that lists `password` as seen in a data breach, among the padding entries it sends.
#[must_use]
pub fn breached(password: &str) -> String {
    let digest = breaches::digest(password_rules::normalized(&Password::from(password.to_owned())).as_str());

    format!(
        "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n{}:3645\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n",
        &digest[5..]
    )
}

/// The fake the provider holds: the service knows no password.
pub(crate) fn no_breaches() -> HttpFake {
    breach_service("0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n")
}
