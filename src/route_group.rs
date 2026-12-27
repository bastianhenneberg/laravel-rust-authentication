//! The route groups whose sessions the package checks.

use laravel::prelude::*;

/// The group a middleware of the package was added to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteGroup {
    /// Every request has a session.
    Web,
    /// A request has a session only once the application calls the framework's `stateful_api`, and then only when it
    /// comes from a browser with the session's cookie and without a token.
    Api,
}

impl RouteGroup {
    /// Whether the request has no session to check, as one with a token on an `api` route. On a `web` route a missing
    /// session is a mistake in the setup, which reading it reports, so a check never falls away unnoticed.
    pub(crate) fn leaves_alone(self, request: &Request) -> bool {
        self == Self::Api && request.session().is_err()
    }
}
