use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticatable};
use laravel::axum::extract::FromRequestParts;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::prelude::Session;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Where the session keeps what the package proved when it signed the user in.
const KEY: &str = "authentication.assurance";

/// Where the framework's session guard keeps the ID of the user it signed in. The framework names it
/// `laravel::auth::USER_ID_KEY` but doesn't export it in 0.2; a test signs a user in around the package, so a change to
/// it can't go unnoticed.
const SIGNED_IN: &str = "_auth.web.id";

/// What the package proved when it signed a user in, kept in their session.
///
/// Only the package writes it. A session that is signed in without it, or for another user, was signed in around the
/// package: by `Auth::login` in application code, by another package, or by the framework's remember cookie.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Assurance {
    user: Value,
}

/// Ends every session the package didn't sign in, before the request goes on as a guest's.
///
/// `Auth::login` is public: application code, another package or the framework's remember cookie can sign a user in
/// without asking for their second factor. The package's own sign-in can't skip it, which its types make sure of; this
/// catches the rest on their next request. The service provider adds it to the `web` group, after the session starts.
///
/// A test request signed in with `acting_as` has no session login, so it passes as it is.
pub(crate) struct RequireAssurance<U>(PhantomData<fn() -> U>);

impl<U> RequireAssurance<U> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U: Authenticatable> Middleware for RequireAssurance<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let (mut parts, body) = request.into_http().into_parts();
        let auth = Auth::<U>::from_request_parts(&mut parts, &()).await?;
        let session = Session::from_request_parts(&mut parts, &()).await?;

        // Asking first loads the user, also from a remember cookie, which puts them into the session...
        if auth.check().await?
            && let Some(signed_in) = session.get::<Value>(SIGNED_IN).filter(|id| !id.is_null())
            && session
                .get::<Assurance>(KEY)
                .is_none_or(|assurance| assurance.user != signed_in)
        {
            tracing::warn!(user = %signed_in, "A session signed in around the sign-in package was ended.");
            auth.logout().await?;
        }

        let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));
        Ok(next.run(request).await)
    }
}
