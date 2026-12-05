//! A second factor that an account has to have: everyone's while the settings require it, and the account managers'
//! while their rule is on. Until the account set one up, it reaches only the pages that set one up.

use std::marker::PhantomData;

use laravel::auth::Auth;
use laravel::axum::extract::FromRequestParts;
use laravel::http::{Middleware, Next};
use laravel::prelude::*;

use super::{is_on, required_for};
use crate::{AuthenticationUser, TwoFactorSetup, sessions, sudo};

/// The message for a request of an account that has to set up a second factor first.
pub const SET_UP_FIRST: &str = "Set up two-factor sign-in first.";

/// Holds back every request of a signed-in account that has to have a second factor and has none, until it set one
/// up (NIST SP 800-63B §3.1.7 for those who manage others).
///
/// The service provider adds it to the `web` group. The package's own routes for setting one up, confirming the
/// password and signing out stay open; a JSON client gets `403` with [`SET_UP_FIRST`], a browser goes to the setup
/// page the application named with
/// [`two_factor_setup`](crate::AuthenticationServiceProvider::two_factor_setup). Leave a route of the application open
/// with `without_middleware::<RequireSecondFactor<User>>()`, such as a page that explains why.
///
/// An account that becomes a manager has to set one up from its next request on.
#[derive(Debug)]
pub struct RequireSecondFactor<U> {
    user: PhantomData<fn() -> U>,
}

impl<U> RequireSecondFactor<U> {
    pub(crate) const fn new() -> Self {
        Self { user: PhantomData }
    }
}

impl<U: AuthenticationUser> Middleware for RequireSecondFactor<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if is_open::<U>(&request) {
            return Ok(next.run(request).await);
        }
        let (mut parts, body) = request.into_http().into_parts();
        let auth = Auth::<U>::from_request_parts(&mut parts, &()).await?;
        let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));

        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };
        if !required_for(&user).await? || is_on(user.auth_id()).await? {
            return Ok(next.run(request).await);
        }

        if request.wants_json() {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "message": SET_UP_FIRST, "two_factor_setup": true })),
            )
                .into_response());
        }
        match laravel::resolve::<TwoFactorSetup>().await?.url()? {
            Some(page) => Ok(Redirect::to(page).into_response()),
            None => Err(laravel::abort_with(403, SET_UP_FIRST)),
        }
    }
}

/// Whether the request goes to one of the package's routes that an account without its second factor still needs.
fn is_open<U: AuthenticationUser>(request: &Request) -> bool {
    request.route_is(super::show::<U>)
        || request.route_is(super::store::<U>)
        || request.route_is(super::update::<U>)
        || request.route_is(sudo::store::<U>)
        || request.route_is(sessions::destroy::<U>)
}
