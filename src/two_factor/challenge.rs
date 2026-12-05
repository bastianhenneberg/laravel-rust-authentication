//! The second step of signing in: after the right password, a code from the app or a recovery code.
//!
//! Between the two steps the session holds only which account asked, for five minutes; nobody is signed in until the
//! code is right. A recovery code is used up, and the owner gets a new one in its place, shown once, and a mail
//! without it, so a stranger who used one can't go unnoticed.

use laravel::auth::Auth;
use laravel::crypt;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::{Deserialize, Serialize};

use super::{Checked, Code, WRONG_CODE, codes, is_on, notify};
use crate::events::RecoveryCodeUsed;
use crate::login::{Factor, Verified};
use crate::mail::TwoFactorNews;
use crate::security_log::{self, Kind, Origin};
use crate::{AuthenticationUser, EmailAddress, Home, device, sessions, throttle};

/// The message when no sign-in waits for a code: none started, or it is older than five minutes.
pub const EXPIRED: &str = "Sign in again.";

const NEW_RECOVERY_CODE: &str = "authentication.new_recovery_code";

/// Where the browser goes to type its code.
const PAGE: &str = "/two-factor-challenge";

const KEY: &str = "authentication.challenge";

const LASTS_MINUTES: i64 = 5;

#[derive(Debug, Serialize, Deserialize)]
struct Waiting {
    user: i64,
    email: EmailAddress,
    until: Timestamp,
    remember: bool,
}

/// An account whose password was right and that signs in only with its second factor too.
#[derive(Debug)]
#[must_use = "the account signs in only after its code: `ask` for it"]
pub struct SecondFactor<U> {
    user: U,
}

impl<U: AuthenticationUser> SecondFactor<U> {
    pub(crate) const fn new(user: U) -> Self {
        Self { user }
    }

    /// Notes in `session` that the account waits for its code, for five minutes, and whether the browser is to stay
    /// signed in once it has; gives the session a new ID.
    ///
    /// # Errors
    ///
    /// Fails when the session can't be regenerated.
    pub fn ask(self, session: &Session, stay_signed_in: bool) -> laravel::Result<()> {
        session.put(
            KEY,
            Waiting {
                user: self.user.auth_id(),
                email: EmailAddress::parse(self.user.email())?,
                until: Timestamp::from(laravel::now() + LASTS_MINUTES.minutes()),
                remember: stay_signed_in,
            },
        );

        session.regenerate()
    }
}

/// The recovery code that replaced the one this browser just signed in with, for the page after signing in only: show
/// it there, once.
#[must_use]
pub fn new_recovery_code(session: &Session) -> Option<String> {
    session
        .get::<String>(NEW_RECOVERY_CODE)
        .and_then(|sealed| crypt::decrypt_string(&sealed).ok())
}

/// Keeps `code` for the browser's next page, encrypted with `APP_KEY`: a session table without `SESSION_ENCRYPT`
/// doesn't show it.
pub(crate) fn flash_recovery_code(session: &Session, code: &str) -> laravel::Result<()> {
    session.flash(NEW_RECOVERY_CODE, crypt::encrypt_string(code)?);

    Ok(())
}

/// Where a browser goes after the right password of an account with a second factor: the application's page that
/// asks for the code and posts it to `POST /two-factor-challenge`.
pub(crate) fn page() -> String {
    laravel::url::to(PAGE)
}

/// `POST /two-factor-challenge`: signs in the account whose password was right in this session, with a code from its
/// app or a recovery code.
///
/// It answers as `POST /login` does. After a recovery code, a JSON client gets `200` with `recovery_code`, the code
/// that replaced it; a browser's next page finds it with [`new_recovery_code`].
///
/// # Errors
///
/// [`EXPIRED`] on `code` when no sign-in waits; [`WRONG_CODE`] for a code that doesn't work; too many tries
/// [`THROTTLED`](crate::sessions::THROTTLED), as on the login.
pub async fn store<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    input: ValidRequest<Code>,
) -> laravel::Result<Response> {
    let request = input.request();
    let Some((user, stay)) = waiting::<U>(&session).await? else {
        session.forget(KEY);
        invalid!(code => EXPIRED);
    };
    let origin = Origin::of(request);

    let factor = match super::check(&user, &input.code, request).await? {
        Checked::App => Factor::AuthenticatorApp,
        Checked::Recovery => Factor::RecoveryCode,
        Checked::Wrong => invalid!(code => WRONG_CODE),
        Checked::Throttled(throttled) => return throttle::refuse(request, "code", throttled),
    };
    session.forget(KEY);

    let new_recovery_code = if factor == Factor::RecoveryCode {
        Some(replace_recovery_code(&user, &origin).await?)
    } else {
        None
    };
    let device = device::known(request, Some(&user)).await?;
    let verified = Verified::new(user, vec![Factor::Password, factor], device, origin).stay_signed_in(stay);

    sessions::signed_in(verified, &auth, &session, &home, request, new_recovery_code).await
}

/// The account that waits for its code in `session`, if it still may sign in with one, and whether the browser is to
/// stay signed in.
async fn waiting<U: AuthenticationUser>(session: &Session) -> laravel::Result<Option<(U, bool)>> {
    let Some(waiting) = session.get::<Waiting>(KEY) else {
        return Ok(None);
    };
    if waiting.until < Timestamp::from(laravel::now()) {
        return Ok(None);
    }
    let Some(user) = U::find_by_email(&waiting.email).await? else {
        return Ok(None);
    };
    let still = user.auth_id() == waiting.user && user.may_sign_in() && is_on(waiting.user).await?;

    Ok(still.then_some((user, waiting.remember)))
}

/// Gives the account a new recovery code for the one it used, logs it and tells the owner, without the code.
pub(crate) async fn replace_recovery_code<U: AuthenticationUser>(user: &U, origin: &Origin) -> laravel::Result<String> {
    let user_id = user.auth_id();
    let code = codes::issue(user_id).await?;
    security_log::record(user_id, Kind::RecoveryCodeUsed, origin).await?;
    RecoveryCodeUsed { user_id }.dispatch().await?;
    notify(user, TwoFactorNews::RecoveryCodeUsed).await?;

    Ok(code)
}
