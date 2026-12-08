//! The checks the administration's routes bring with them: whoever the application turns away finds no route there.

use std::marker::PhantomData;

use laravel::OrAbort;
use laravel::http::{Middleware, Next, Request, Response};

use crate::AuthenticationUser;

/// Lets only an account that [manages accounts](AuthenticationUser::manages_accounts) through, before a route of
/// [`admin_routes`](crate::admin_routes) reads its input: `404` for everyone else. Behind the framework's
/// `Authenticate`, which sends a guest to the login.
pub(crate) struct ManagesAccounts<U>(PhantomData<fn() -> U>);

impl<U> ManagesAccounts<U> {
    pub(crate) fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U: AuthenticationUser> Middleware for ManagesAccounts<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let account = request.user::<U>().await?.or_abort(404)?;
        laravel::abort_unless(account.manages_accounts().await?, 404)?;

        Ok(next.run(request).await)
    }
}

/// Lets only an account that [may change the sign-in settings](AuthenticationUser::may_change_sign_in_settings)
/// through, before a route of [`settings_routes`](crate::settings_routes) reads its input: `404` for everyone else.
/// Behind the framework's `Authenticate`, which sends a guest to the login.
pub(crate) struct ChangesSignInSettings<U>(PhantomData<fn() -> U>);

impl<U> ChangesSignInSettings<U> {
    pub(crate) fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U: AuthenticationUser> Middleware for ChangesSignInSettings<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let account = request.user::<U>().await?.or_abort(404)?;
        laravel::abort_unless(account.may_change_sign_in_settings().await?, 404)?;

        Ok(next.run(request).await)
    }
}
