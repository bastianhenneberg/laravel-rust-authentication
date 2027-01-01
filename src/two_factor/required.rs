//! A second factor that an account has to have: everyone's while the settings require it, and the account managers'
//! while their rule is on. Until the account set one up, it reaches only the pages that set one up.

use std::marker::PhantomData;

use laravel::auth::Auth;
use laravel::axum::extract::FromRequestParts;
use laravel::axum::http::Method;
use laravel::http::{Middleware, Next};
use laravel::lang;
use laravel::prelude::*;

use super::{factors, required_for};
use crate::route_group::RouteGroup;
use crate::{AuthenticationUser, TwoFactorSetup, sessions, sudo};

/// The message for a request of an account that has to set up a second factor first.
pub const SET_UP_FIRST: &str = "Set up two-factor sign-in first.";

/// Marks, for the next page, that a change wasn't made because the account has to set up a second factor first.
pub(crate) const HELD_BACK: &str = "authentication.held_back";

/// Holds back every request of a signed-in account that has to have a second factor and has none, until it set one
/// up (AAL2 for those who manage others, NIST SP 800-63B-4 §2.2.1).
///
/// The service provider adds it to the `web` group. The package's own routes for setting one up, confirming the
/// password and signing out stay open, and so does the setup page the application named with
/// [`two_factor_setup`](crate::AuthenticationServiceProvider::two_factor_setup). A browser that asks for a page goes to
/// that page, where the package's security page says in a toast that a change wasn't made; any other request gets `403`
/// with [`SET_UP_FIRST`] in the account's language, as its mails, a JSON
/// client as JSON, so a script or an image never gets the page's HTML in its place. Leave another route of the
/// application open with `without_middleware::<RequireSecondFactor<User>>()`, such as a page that explains why.
/// In a debug build, the developer tools under `/_devtools/` stay open as well.
///
/// It is in the `api` group, too, for an application that lets its sessions in there with the framework's
/// `stateful_api`. There it answers `403` as JSON whatever the request asks for, and leaves a request without a
/// session alone, such as one with a token.
///
/// An account that becomes a manager has to set one up from its next request on.
#[derive(Debug)]
pub struct RequireSecondFactor<U> {
    group: RouteGroup,
    user: PhantomData<fn() -> U>,
}

impl<U> RequireSecondFactor<U> {
    pub(crate) const fn on(group: RouteGroup) -> Self {
        Self {
            group,
            user: PhantomData,
        }
    }
}

impl<U: AuthenticationUser> Middleware for RequireSecondFactor<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if self.group.leaves_alone(&request) {
            return Ok(next.run(request).await);
        }
        let setup = laravel::resolve::<TwoFactorSetup>().await?.url()?;
        if is_open::<U>(&request) || setup.as_deref().is_some_and(|page| is_page(&request, page)) {
            return Ok(next.run(request).await);
        }
        let (mut parts, body) = request.into_http().into_parts();
        let auth = Auth::<U>::from_request_parts(&mut parts, &()).await?;
        let session = Session::from_request_parts(&mut parts, &()).await?;
        let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));

        let Some(user) = auth.user().await? else {
            return Ok(next.run(request).await);
        };
        if !required_for(&user).await? || factors(user.auth_id()).await?.any() {
            return Ok(next.run(request).await);
        }

        // This may run before the application's own middleware sets the request to the account's language.
        lang::set_locale(user.mail_locale().code());
        let message = lang::get!(SET_UP_FIRST);
        if self.group == RouteGroup::Api || request.wants_json() {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "message": message, "two_factor_setup": true })),
            )
                .into_response());
        }
        match setup {
            Some(page) if asks_for_a_page(&request) => Ok(to_the_setup(&request, &session, page)),
            _ => Err(laravel::abort_with(403, message)),
        }
    }
}

/// The way to the setup page: `303` after anything but a look, as a browser's `fetch`, and so Inertia, follows a `302`
/// with the method it sent, and a `DELETE` would then go to the page's address and end in `405`. The package's security
/// page then says why the change wasn't made; a toast can't be flashed here, before Inertia's middleware.
fn to_the_setup(request: &Request, session: &Session, page: String) -> Response {
    let redirect = Redirect::to(page);
    if matches!(*request.method(), Method::GET | Method::HEAD) {
        return redirect.into_response();
    }
    session.flash(HELD_BACK, true);

    redirect.status(303).into_response()
}

/// Whether the request asks for a page, as a browser does when it follows a link or Inertia when it visits one, and not
/// for a script, a style sheet or an image, which accept anything (`*/*`) or their own type.
fn asks_for_a_page(request: &Request) -> bool {
    request.header("x-inertia").is_some()
        || request.header("accept").is_none()
        || request.acceptable_types().iter().any(|kind| kind == "text/html")
}

/// Whether the request goes to one of the package's routes that an account without its second factor still needs, or,
/// in a debug build, to the developer tools, which have a sign-in of their own.
fn is_open<U: AuthenticationUser>(request: &Request) -> bool {
    if cfg!(debug_assertions) && request.uri().path().starts_with("/_devtools/") {
        return true;
    }
    #[cfg(feature = "ui")]
    if request.route_is(crate::security::show::<U>) {
        return true;
    }

    let open = request.route_is(super::show::<U>)
        || request.route_is(super::store::<U>)
        || request.route_is(super::update::<U>)
        || request.route_is(sudo::store::<U>)
        || request.route_is(crate::social::confirm::store::<U>)
        || request.route_is(crate::social::confirm::update::<U>)
        || request.route_is(crate::social::callback::<U>)
        || request.route_is(sessions::destroy::<U>);
    #[cfg(feature = "passkeys")]
    let open = open
        || request.route_is(crate::passkeys::index::<U>)
        || request.route_is(crate::passkeys::create::<U>)
        || request.route_is(crate::passkeys::store::<U>);

    open
}

/// Whether the request asks for the page at `url`, an address with or without its scheme and host: its path alone
/// counts, so the redirect to it can't lead back to itself.
fn is_page(request: &Request, url: &str) -> bool {
    let path = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest.find('/').map_or("/", |start| &rest[start..]));
    let path = path.split(['?', '#']).next().unwrap_or(path);

    request.method() == Method::GET && request.uri().path() == path
}
