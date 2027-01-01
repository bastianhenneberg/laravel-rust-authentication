use std::marker::PhantomData;

use laravel::auth::{Auth, Passwords};
use laravel::axum::extract::FromRequestParts;
use laravel::http::{Middleware, Next};
use laravel::prelude::*;
use laravel::time::{Span, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::login::Factor;
use crate::mail::SecurityContact;
use crate::remember::{self, Restored};
use crate::route_group::RouteGroup;
use crate::security_log::{self, Kind, Origin};
use crate::{AuthenticationUser, Methods, known_password, login, passwords, sessions, two_factor};

/// Where the framework's session guard keeps the ID of the user it signed in. The framework names it
/// `laravel::auth::USER_ID_KEY` but doesn't export it in 0.7; a test signs a user in around the package, so a change to
/// it can't go unnoticed.
const SIGNED_IN: &str = "_auth.web.id";

/// What the package proved when it signed a user in, kept in their session.
///
/// Only the package writes it. A session that is signed in without it, or for another user, was signed in around the
/// package: by `Auth::login` in application code, by another package, or by the framework's remember cookie.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Assurance {
    user: i64,
    signed_in_at: Timestamp,
    factors: Vec<Factor>,
    /// The remembered browser that signed the session in, whose end ends it.
    #[serde(default)]
    remembered: Option<i64>,
}

impl Assurance {
    /// Where the session keeps it.
    pub(crate) const KEY: &str = "authentication.assurance";

    pub(crate) fn new(user: i64, factors: Vec<Factor>) -> Self {
        Self {
            user,
            signed_in_at: laravel::now().into(),
            factors,
            remembered: None,
        }
    }

    /// Signed in by the remembered browser `remembered`.
    fn remembered(user: i64, remembered: i64) -> Self {
        Self {
            remembered: Some(remembered),
            ..Self::new(user, vec![Factor::RememberedDevice])
        }
    }

    fn is_for(&self, signed_in: &Value) -> bool {
        signed_in.as_i64() == Some(self.user)
    }
}

/// Ends a session the package didn't sign in, of an account that may no longer sign in, or that is older than the
/// longest a session may last, before the request goes on as a guest's.
///
/// `Auth::login` is public: application code, another package or the framework's remember cookie can sign a user in
/// without asking for their second factor. The package's own sign-in can't skip it, which its types make sure of; this
/// catches the rest on their next request. The service provider adds it to the `web` group, after the session starts,
/// and to the `api` group, whose requests have a session once the application calls the framework's `stateful_api`.
///
/// A test request signed in with `acting_as` has no session login, so it passes as it is.
pub(crate) struct RequireAssurance<U> {
    group: RouteGroup,
    longest: Span,
    user: PhantomData<fn() -> U>,
}

impl<U> RequireAssurance<U> {
    pub(crate) const fn on(group: RouteGroup, longest: Span) -> Self {
        Self {
            group,
            longest,
            user: PhantomData,
        }
    }
}

impl<U: AuthenticationUser> Middleware for RequireAssurance<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if self.group.leaves_alone(&request) {
            return Ok(next.run(request).await);
        }
        let (mut parts, body) = request.into_http().into_parts();
        let auth = Auth::<U>::from_request_parts(&mut parts, &()).await?;
        let session = Session::from_request_parts(&mut parts, &()).await?;

        // Asking first loads the user, also from a remember cookie, which puts them into the session.
        if let Some(user) = auth.user().await?
            && let Some(signed_in) = session.get::<Value>(SIGNED_IN).filter(|id| !id.is_null())
            && let Some(ended) = self
                .ended(&user, &signed_in, session.get::<Assurance>(Assurance::KEY))
                .await?
        {
            tracing::warn!(user = user.auth_id(), reason = ended.reason(), "A session was ended.");
            auth.logout().await?;
            if ended == Ended::MayNoLongerSignIn {
                session.flash(sessions::DEACTIVATED, true);
            }
            if ended == Ended::KnownPassword {
                // Ended before the remember cookie below could sign the browser in again.
                remember::forget_all(user.auth_id()).await?;
                session.flash(sessions::KNOWN_PASSWORD, true);
                let passwords = Passwords::<U>::from_request_parts(&mut parts, &()).await?;
                let contact = (*laravel::resolve::<SecurityContact>().await?).clone();
                passwords::send_known_password_link(&passwords, user.email(), contact).await?;
            }
        }

        let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));
        // A browser that stays signed in gets a new session here, also one whose session just ended; not on the way
        // to signing in anew, which replaces what it remembered.
        let mut renewed = None;
        if !signs_in::<U>(&request)
            && !auth.check().await?
            && let Restored::User {
                user,
                remembered,
                cookie,
            } = remember::restore::<U>(&request).await?
        {
            match sign_back_in(&request, &auth, &session, &user, remembered).await {
                Ok(()) => renewed = cookie,
                Err(error) if login::is_gone::<U>(user.auth_id()).await => {
                    tracing::info!(user = user.auth_id(), %error, "An account was deleted while its browser came back.");
                    auth.logout_current_device().await?;
                }
                Err(error) => return Err(error),
            }
        } else if let Some(user) = auth.user().await? {
            remember::follow(&request, user.auth_id(), &session).await?;
        }

        let response = next.run(request).await;
        Ok(match renewed {
            Some(cookie) => response.with_cookie(cookie),
            None => response,
        })
    }
}

/// Signs in `user`, whose browser stayed signed in under the key `remembered`.
async fn sign_back_in<U: AuthenticationUser>(
    request: &Request,
    auth: &Auth<U>,
    session: &Session,
    user: &U,
    remembered: i64,
) -> laravel::Result<()> {
    auth.login(user).await?;
    session.put(Assurance::KEY, Assurance::remembered(user.auth_id(), remembered));
    security_log::record(user.auth_id(), Kind::Remembered, &Origin::of(request)).await?;

    remember::follow_restored(request, user.auth_id(), &session.id()).await
}

impl<U: AuthenticationUser> RequireAssurance<U> {
    /// Why the session of `user` ends now, if it does.
    async fn ended(&self, user: &U, signed_in: &Value, assurance: Option<Assurance>) -> laravel::Result<Option<Ended>> {
        let Some(assurance) = assurance.filter(|assurance| assurance.is_for(signed_in)) else {
            return Ok(Some(Ended::AroundThePackage));
        };
        if !user.may_sign_in() {
            return Ok(Some(Ended::MayNoLongerSignIn));
        }
        // On the calendar, so a span in days works too.
        if assurance.signed_in_at < Timestamp::from(laravel::now() - self.longest) {
            return Ok(Some(Ended::TooLong));
        }
        if let Some(remembered) = assurance.remembered
            && !remember::still(remembered).await?
        {
            return Ok(Some(Ended::RememberedBrowserGone));
        }
        // Only a session just signed in asks, so the others cost nothing for it; one signed in with a passkey alone
        // or with a provider never typed the password, which then has to change on its next sign-in that does.
        if !matches!(assurance.factors[..], [Factor::Passkey] | [Factor::SocialProvider, ..])
            && assurance.signed_in_at >= Timestamp::from(laravel::now() - known_password::fresh())
            && known_password::is_marked(user).await?
            && Methods::in_effect().await?.password_reset()
        {
            return Ok(Some(Ended::KnownPassword));
        }

        Ok(None)
    }
}

/// Why a session ended at its next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    AroundThePackage,
    /// The login explains it.
    MayNoLongerSignIn,
    TooLong,
    RememberedBrowserGone,
    /// The login explains it, too, and the owner gets a link to choose a new password.
    KnownPassword,
}

impl Ended {
    /// The reason in the log.
    const fn reason(self) -> &'static str {
        match self {
            Self::AroundThePackage => "signed in around the sign-in package",
            Self::MayNoLongerSignIn => "the account may no longer sign in",
            Self::TooLong => "it lasted as long as a session may",
            Self::RememberedBrowserGone => "the remembered browser that signed it in was ended",
            Self::KnownPassword => "its password appeared in a data breach",
        }
    }
}

/// Whether the request goes to one of the package's routes that sign in.
fn signs_in<U: AuthenticationUser>(request: &Request) -> bool {
    let signs_in = request.route_is(sessions::store::<U>)
        || request.route_is(two_factor::challenge::store::<U>)
        || request.route_is(crate::social::callback::<U>)
        || request.route_is(crate::social::sign_up::store::<U>);
    #[cfg(feature = "passkeys")]
    let signs_in = signs_in
        || request.route_is(crate::passkeys::sign_in::store::<U>)
        || request.route_is(crate::passkeys::sign_in::challenge::<U>);

    signs_in
}
