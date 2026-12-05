//! Sudo: the account proves again who it is before it changes what protects it, such as its password.
//!
//! Confirming asks for the whole sign-in again (OWASP ASVS 7.5.1), counts a wrong password toward the lock like a
//! sign-in from a new device, and gives the session a new ID (ASVS 7.2.4). It then lasts 15 minutes. A [`Sudo`] is
//! bound to the account it was confirmed for: one for another account never comes out of this session.

use laravel::hash::Password;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::{Deserialize, Serialize};

use crate::security_log::Origin;
use crate::{AuthenticationUser, login, password_rules, throttle};

/// The message for a wrong password when confirming.
pub const WRONG_PASSWORD: &str = "The password is incorrect.";

/// The message for a change that needs the password confirmed first.
pub const REQUIRED: &str = "Confirm your password first.";

/// How long a confirmation lasts.
const LASTS_MINUTES: i64 = 15;

/// Where the session keeps the confirmation.
const KEY: &str = "authentication.sudo";

#[derive(Debug, Serialize, Deserialize)]
struct Confirmation {
    user: i64,
    at: Timestamp,
}

/// Proof that `user` confirmed who they are in this session, less than 15 minutes ago.
#[derive(Debug)]
pub struct Sudo<'u, U> {
    user: &'u U,
}

impl<'u, U: AuthenticationUser> Sudo<'u, U> {
    /// The confirmation `session` holds for `user`, if it is younger than 15 minutes.
    #[must_use]
    pub fn current(session: &Session, user: &'u U) -> Option<Self> {
        let confirmation = session.get::<Confirmation>(KEY)?;
        let fresh = confirmation.at >= Timestamp::from(laravel::now() - LASTS_MINUTES.minutes());

        (confirmation.user == user.auth_id() && fresh).then_some(Self { user })
    }

    /// The account that confirmed.
    #[must_use]
    pub fn user(&self) -> &'u U {
        self.user
    }
}

/// The password to confirm.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Confirm {
    #[validate(required)]
    password: Password,
}

/// `POST /confirm-password`, among the account's routes: confirms the signed-in account's password for 15 minutes.
///
/// A JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// [`WRONG_PASSWORD`] on `password`, counted toward the lock on new devices; six tries a minute per client.
pub async fn store<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    confirm: ValidRequest<Confirm>,
) -> laravel::Result<Response> {
    let request = confirm.request();
    if let Some(throttled) = throttle::client(request, "confirm-password").await? {
        return throttle::refuse(request, "password", throttled);
    }
    let matches = match user.auth_password() {
        Some(stored) => password_rules::matches(&confirm.password, stored).await,
        None => false,
    };
    if !matches {
        login::failed(&*user, true, &Origin::of(request)).await?;
        invalid!(password => WRONG_PASSWORD);
    }

    session.put(
        KEY,
        Confirmation {
            user: user.auth_id(),
            at: laravel::now().into(),
        },
    );
    session.regenerate()?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    Ok(Redirect::back().into_response())
}

/// The answer to a change that needs a confirmation the session doesn't have: `423` with [`REQUIRED`] for a JSON
/// client, as Laravel answers; a browser goes back with [`REQUIRED`] on `password`.
pub(crate) fn required(request: &Request) -> laravel::Result<Response> {
    if request.wants_json() {
        return Ok((StatusCode::LOCKED, Json(serde_json::json!({ "message": REQUIRED }))).into_response());
    }

    invalid!(password => REQUIRED)
}
