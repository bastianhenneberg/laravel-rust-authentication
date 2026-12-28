//! Sudo: the account proves again who it is before it changes what protects it, such as its password.
//!
//! Confirming asks for the whole sign-in again (OWASP ASVS 7.5.1): the password, and for an account with a second
//! factor a code too, from the app or a recovery code. A wrong password counts toward the lock like a sign-in from a
//! new device, a wrong code toward the account's wrong codes; and gives the session a new ID (ASVS 7.2.4). It then
//! lasts 15 minutes. A [`Sudo`] is bound to the account it was confirmed for: one for another account never comes out
//! of this session.

use laravel::hash::Password;
use laravel::lang;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::{Deserialize, Serialize};

use crate::passwords::{self, PasswordCheck};
use crate::throttle::{Throttled, TooMany};
use crate::two_factor::{self, CODE_REQUIRED, Checked, WRONG_CODE};
use crate::{AuthenticationUser, throttle};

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

/// The password to confirm, and for an account with a second factor a code.
#[laravel::input]
#[validate(anyone)]
pub struct Confirm {
    #[validate(required)]
    password: Password,
    code: Option<String>,
}

impl std::fmt::Debug for Confirm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Confirm(hidden)")
    }
}

/// `POST /confirm-password`, among the account's routes: confirms who the signed-in account is, for 15 minutes.
///
/// An account with a second factor sends a `code` with its password: from its app, or a recovery code. An account
/// with a passkey confirms with it instead, at `POST /confirm-password/passkey`, and one without a password with a
/// provider it is linked at, at `POST /confirm-password/social/{provider}`. A JSON client gets `204`, a browser
/// goes back. A recovery code is used up, and a new one takes its place, as when signing in: a JSON client gets `200`
/// with `recovery_code`, a browser's next page finds it with
/// [`new_recovery_code`](crate::two_factor::challenge::new_recovery_code).
///
/// # Errors
///
/// [`WRONG_PASSWORD`] on `password`, counted as [`passwords::check`] says, also for the right password of a new device
/// while new devices are locked out; too many tries
/// [`CONFIRMATIONS_THROTTLED`](crate::sessions::CONFIRMATIONS_THROTTLED). For an account with a second factor,
/// [`CODE_REQUIRED`] or [`WRONG_CODE`] on `code`, counted as on the sign-in.
pub async fn store<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    confirm: ValidRequest<Confirm>,
) -> laravel::Result<Response> {
    let request = confirm.request();
    match passwords::check(&*user, &confirm.password, request).await? {
        PasswordCheck::Right => {}
        PasswordCheck::Wrong => invalid!(password => lang::get!(WRONG_PASSWORD)),
        PasswordCheck::Throttled { seconds } => {
            return throttle::refuse(request, "password", Throttled { seconds }, TooMany::Confirmations);
        }
    }
    let mut new_recovery_code = None;
    if two_factor::has_second_factor(user.auth_id()).await? {
        let Some(code) = confirm.code.as_deref().filter(|code| !code.trim().is_empty()) else {
            invalid!(code => lang::get!(CODE_REQUIRED));
        };
        new_recovery_code = match check_code(&*user, code, request).await? {
            Ok(new_recovery_code) => new_recovery_code,
            Err(throttled) => return throttle::refuse(request, "code", throttled, TooMany::Confirmations),
        };
    }

    answer(&session, user.auth_id(), new_recovery_code, request)
}

/// Checks `code` of `user`: the new recovery code when it was one, or how long to wait after too many. A wrong one is
/// [`WRONG_CODE`] on `code`.
pub(crate) async fn check_code<U: AuthenticationUser>(
    user: &U,
    code: &str,
    request: &Request,
) -> laravel::Result<Result<Option<String>, Throttled>> {
    match two_factor::check(user, code, request).await? {
        Checked::App => Ok(Ok(None)),
        Checked::Recovery { replacement } => Ok(Ok(Some(replacement))),
        Checked::Wrong => invalid!(code => lang::get!(WRONG_CODE)),
        Checked::Throttled(throttled) => Ok(Err(throttled)),
    }
}

/// Notes the confirmation of `user_id` in `session` and answers it, with the recovery code that replaced the one used.
pub(crate) fn answer(
    session: &Session,
    user_id: i64,
    new_recovery_code: Option<String>,
    request: &Request,
) -> laravel::Result<Response> {
    confirmed(session, user_id)?;

    if request.wants_json() {
        return Ok(match new_recovery_code {
            Some(code) => Json(serde_json::json!({ "recovery_code": code })).into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        });
    }
    if let Some(code) = new_recovery_code {
        two_factor::challenge::flash_recovery_code(session, &code)?;
    }

    crate::toast::success("authentication.toasts.access_confirmed")?;
    Ok(Redirect::back().into_response())
}

/// Notes in `session` that the account `user_id` confirmed who it is now, and gives the session a new ID (ASVS 7.2.4).
pub(crate) fn confirmed(session: &Session, user_id: i64) -> laravel::Result<()> {
    session.put(
        KEY,
        Confirmation {
            user: user_id,
            at: laravel::now().into(),
        },
    );

    session.regenerate()
}

/// The answer to a change that needs a confirmation the session doesn't have, also for the application's own changes.
///
/// A JSON client gets `423` with [`REQUIRED`], as Laravel answers; a browser goes back with [`REQUIRED`] on
/// `password`.
///
/// # Errors
///
/// For a browser, always: [`REQUIRED`] on `password`.
pub fn required(request: &Request) -> laravel::Result<Response> {
    if request.wants_json() {
        let message = lang::get!(REQUIRED);
        return Ok((StatusCode::LOCKED, Json(serde_json::json!({ "message": message }))).into_response());
    }

    invalid!(password => lang::get!(REQUIRED))
}
