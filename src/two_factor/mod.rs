//! Two-factor sign-in: codes from an authenticator app (TOTP, RFC 6238) and recovery codes for when the phone is gone.
//!
//! The secret is 160 random bits, kept encrypted with `APP_KEY` (RFC 4226 §4 R6), and works only once a first code
//! confirmed it. Each time step counts once (RFC 6238 §5.2). Wrong codes count per account, five a minute and twenty an
//! hour, and in a row in the database: from five the owner hears of it, at 100 the app's secret or the recovery codes
//! are spent for new devices (NIST SP 800-63B-4 §3.2.2), as 100 wrong passwords lock them out, while the owner's known
//! devices go on using them; a new setup or new recovery codes bring them back. Changing anything asks for sudo, which
//! for an account with a second factor holds a code too.

mod app;
pub mod challenge;
mod codes;
mod factors;
mod failures;
mod qr;
mod recovery_sets;
mod required;
pub mod reset;

use laravel::crypt;
use laravel::db::{self, col, values};
use laravel::lang;
use laravel::mail;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::Serialize;

pub(crate) use app::{Checked, check};
use app::{app_code, new_secret, step_of, totp};
pub use codes::RecoveryCodes;
pub(crate) use factors::factors;
pub(crate) use factors::required_now;
pub use factors::{enabled_since, has_second_factor, required_for, second_factor_since};
#[cfg(feature = "passkeys")]
pub(crate) use recovery_sets::CodesForPasskey;
pub use recovery_sets::new_recovery_codes;
pub(crate) use recovery_sets::{BudgetedChange, NewSetBudget, flash_recovery_codes, missing_codes};
use recovery_sets::{hand_out, new_set, new_set_budget};
#[cfg(feature = "ui")]
pub(crate) use required::HELD_BACK;
pub use required::{RequireSecondFactor, SET_UP_FIRST};

use crate::events::{TwoFactorDisabled, TwoFactorEnabled};
use crate::mail::{SecurityContact, TwoFactorNews, TwoFactorNotice};
#[cfg(feature = "passkeys")]
use crate::passkeys;
use crate::security_log::{self, Kind, Origin};
use crate::sudo::{self, Sudo};
use crate::throttle::{self, Attempt, TooMany};
use crate::{AuthenticationUser, Methods, TwoFactor};
use crate::{account_lock, device, remember, revoke, toast};

/// The message for a code that doesn't work.
pub const WRONG_CODE: &str = "The code is invalid.";

/// The message for a change that needs a code, without one.
pub const CODE_REQUIRED: &str = "Enter a code from your authenticator app or a recovery code.";

/// The message for setting up while two-factor sign-in is on and works.
pub const ALREADY_ON: &str = "Two-factor sign-in is on already.";

/// The message for confirming without a setup that waits.
pub const NOT_PENDING: &str = "Start setting up two-factor sign-in first.";

/// The message for a change to two-factor sign-in while it is off.
pub const NOT_ON: &str = "Two-factor sign-in is off.";

/// The message for switching off a second factor the account has to have.
pub const REQUIRED_HERE: &str = "This account has to sign in with a second factor, so it can't be switched off.";

const TABLE: &str = "authentication_two_factor";

/// Where an account's two-factor sign-in stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(
    feature = "typescript",
    derive(ts_rs::TS),
    ts(rename = "AuthenticationTwoFactorState")
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum State {
    /// Off.
    Off,
    /// A secret waits for the first code from the app; until then nothing asks for one.
    Pending,
    /// On: signing in asks for a code.
    On,
}

/// What the account's two-factor sign-in looks like now: `GET /two-factor`.
#[derive(Debug, Serialize)]
#[cfg_attr(
    feature = "typescript",
    derive(ts_rs::TS),
    ts(rename = "AuthenticationTwoFactorStatus")
)]
pub struct Status {
    state: State,
    /// Whether 100 wrong codes from new devices spent the app's secret for them: set it up again.
    app_spent: bool,
    recovery_codes_left: u64,
    /// Only while a setup waits for its first code, and only for a session with sudo.
    setup: Option<Setup>,
}

/// What the authenticator app needs while setting up: a QR code, the link to open it in an app on this device, and
/// the secret to type, in groups of four.
#[derive(Serialize)]
#[cfg_attr(
    feature = "typescript",
    derive(ts_rs::TS),
    ts(rename = "AuthenticationTwoFactorSetup")
)]
pub struct Setup {
    svg: String,
    otpauth_url: String,
    secret: String,
}

impl std::fmt::Debug for Setup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Setup(hidden)")
    }
}

/// The account's row, as far as signing in needs it.
#[derive(Debug, Default)]
struct Record {
    secret: Option<String>,
    pending_secret: Option<String>,
    on: bool,
    app_spent: bool,
}

async fn record(user_id: i64) -> laravel::Result<Record> {
    let row = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .select(["secret", "pending_secret", "confirmed_at", "totp_spent_at"])
        .first::<(Option<String>, Option<String>, Option<Timestamp>, Option<Timestamp>)>()
        .await?;

    Ok(
        row.map_or_default(|(secret, pending_secret, confirmed_at, spent_at)| Record {
            secret,
            pending_secret,
            on: confirmed_at.is_some(),
            app_spent: spent_at.is_some(),
        }),
    )
}

/// Whether the account's authenticator app is set up and confirmed.
pub(crate) async fn is_on(user_id: i64) -> laravel::Result<bool> {
    Ok(record(user_id).await?.on)
}

/// The code to confirm the setup with, or to change two-factor sign-in.
#[laravel::input]
#[validate(anyone)]
pub struct Code {
    #[validate(required)]
    pub(crate) code: String,
}

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Code(hidden)")
    }
}

/// `GET /two-factor`, among the account's routes: where its two-factor sign-in stands.
///
/// While a setup waits, a session with sudo gets the QR code, the `otpauth://` link and the secret; another session of
/// the account sees only that one waits. Once confirmed, the secret never leaves the server again.
///
/// # Errors
///
/// Fails when the account's row can't be read or the secret decrypted.
pub async fn show<U: AuthenticationUser>(user: Authenticated<U>, session: Session) -> laravel::Result<Json<Status>> {
    Ok(Json(status(&*user, &session).await?))
}

/// Where the two-factor sign-in of `user` stands, as `GET /two-factor` shows it to `session`.
pub(crate) async fn status<U: AuthenticationUser>(user: &U, session: &Session) -> laravel::Result<Status> {
    status_with_setup(user, Sudo::current(session, user).is_some()).await
}

/// What the account's two-factor sign-in looks like now, without the secret of a setup that waits.
///
/// For a tool of the application that no browser uses, such as one for MCP.
///
/// # Errors
///
/// Fails when the account's row or its recovery codes can't be read.
pub async fn status_of<U: AuthenticationUser>(user: &U) -> laravel::Result<Status> {
    status_with_setup(user, false).await
}

async fn status_with_setup<U: AuthenticationUser>(user: &U, with_setup: bool) -> laravel::Result<Status> {
    let record = record(user.auth_id()).await?;
    let setup = match &record.pending_secret {
        Some(secret) if with_setup => Some(setup(user, &crypt::decrypt_string(secret)?)?),
        _ => None,
    };
    let state = match (record.on, record.pending_secret.is_some()) {
        (_, true) => State::Pending,
        (true, false) => State::On,
        (false, false) => State::Off,
    };

    Ok(Status {
        state,
        app_spent: record.app_spent,
        recovery_codes_left: codes::left(user.auth_id()).await?,
        setup,
    })
}

#[cfg(feature = "ui")]
impl Status {
    pub(crate) const fn state(&self) -> State {
        self.state
    }

    #[cfg(feature = "passkeys")]
    pub(crate) const fn recovery_codes_left(&self) -> u64 {
        self.recovery_codes_left
    }
}

fn setup<U: AuthenticationUser>(user: &U, secret: &str) -> laravel::Result<Setup> {
    let otpauth_url = totp(user, secret)?.to_url()?;
    let grouped = secret
        .as_bytes()
        .chunks(4)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect::<Vec<_>>()
        .join(" ");

    Ok(Setup {
        svg: qr::svg(&otpauth_url)?,
        otpauth_url,
        secret: grouped,
    })
}

/// `POST /two-factor`: starts setting up with a new secret.
///
/// It asks for sudo, so a stranger at an open screen can't put their own phone in. Starting again replaces a secret
/// that waits. While the app's secret is spent, this sets it up anew; the spent one stays until the new one works.
///
/// A JSON client gets `201`, a browser goes back.
///
/// # Errors
///
/// `404` while the settings offer no two-factor sign-in; [`ALREADY_ON`] while it is on and works; `423` without sudo.
pub async fn store<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    laravel::abort_if(Methods::current().await?.two_factor() == TwoFactor::Off, 404)?;
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    let current = record(user.auth_id()).await?;
    if current.on && !current.app_spent {
        invalid!(code => lang::get!(ALREADY_ON));
    }

    let pending = crypt::encrypt_string(&new_secret()?)?;
    let now = Timestamp::from(laravel::now());
    db::table(TABLE)
        .upsert(
            values! { user_id: user.auth_id(), pending_secret: &pending, created_at: now, updated_at: now },
            ["user_id"],
            values! { pending_secret: &pending, updated_at: now },
        )
        .await?;

    if request.wants_json() {
        return Ok(StatusCode::CREATED.into_response());
    }

    toast::success("authentication.toasts.two_factor_pending")?;
    Ok(Redirect::back().into_response())
}

/// Recovery codes in plain text, only in this answer.
#[derive(Debug, Serialize)]
pub struct Confirmed {
    recovery_codes: RecoveryCodes,
}

/// `PUT /two-factor`: switches two-factor sign-in on once a code shows the app holds the waiting secret.
///
/// It answers with eight recovery codes, in plain text only here. Every other session of the account and every browser
/// that stays signed in end, so none that someone else had outlasts the second factor; the owner gets a mail.
///
/// # Errors
///
/// [`NOT_PENDING`] without a waiting setup, [`WRONG_CODE`] for a code that doesn't fit it, too many tries
/// [`CONFIRMATIONS_THROTTLED`](crate::sessions::CONFIRMATIONS_THROTTLED) on `code`; after the right code, more sets
/// of recovery codes than the account's budget allows (six a minute from one client, ten an hour)
/// [`REQUESTS_THROTTLED`](crate::sessions::REQUESTS_THROTTLED) on `code`;
/// `423` without sudo.
pub async fn update<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    input: ValidRequest<Code>,
) -> laravel::Result<Response> {
    let request = input.request();
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(request);
    };
    let user_id = user.auth_id();
    let Some(pending) = record(user_id).await?.pending_secret else {
        invalid!(code => lang::get!(NOT_PENDING));
    };
    let device = device::known(request, Some(&*user)).await?;
    let attempt = Attempt::code(request, user_id, device.as_ref());
    if let Some(throttled) = attempt.count().await? {
        return throttle::refuse(request, "code", throttled, TooMany::Confirmations);
    }
    let Some(digits) = app_code(&input.code) else {
        invalid!(code => lang::get!(WRONG_CODE));
    };
    let Some(step) = step_of(&*user, &crypt::decrypt_string(&pending)?, &digits)? else {
        invalid!(code => lang::get!(WRONG_CODE));
    };
    // A right code clears the budget of codes, so switching off and on again would make new recovery codes without
    // end: they count toward the budget of new sets, which success leaves alone.
    if let Some(throttled) = new_set_budget(request, user_id).await? {
        return throttle::refuse(request, "code", throttled, TooMany::Requests);
    }

    let new_codes = codes::NewCodes::hashed().await?;
    let recovery_codes = account_lock::holding_the_account(user_id, async |_| {
        // Exactly the secret the code was checked against: a setup started meanwhile replaced it.
        let now = Timestamp::from(laravel::now());
        let confirmed = db::table(TABLE)
            .filter(col("user_id").eq(user_id))
            .filter(col("pending_secret").eq(&pending))
            .update(values! {
                secret: &pending,
                pending_secret: None::<String>,
                confirmed_at: now,
                last_step: step,
                totp_failures: 0,
                totp_spent_at: None::<Timestamp>,
                recovery_failures: 0,
                recovery_spent_at: None::<Timestamp>,
                updated_at: now,
            })
            .await?;
        if confirmed == 0 {
            invalid!(code => lang::get!(NOT_PENDING));
        }
        let recovery_codes = new_codes.store(user_id).await?;
        revoke::end_other_sessions(user_id, &session).await?;
        // A browser that stays signed in signed in without the new factor, so it has to sign in again.
        remember::forget_all(user_id).await?;
        security_log::record(user_id, Kind::TwoFactorEnabled, &Origin::of(request)).await?;
        TwoFactorEnabled { user_id }.dispatch().await?;

        Ok(recovery_codes)
    })
    .await?;
    attempt.succeeded().await?;
    notify(&*user, TwoFactorNews::Enabled).await?;

    hand_out(recovery_codes, &session, request, "authentication.toasts.two_factor_on")
}

/// `DELETE /two-factor`: switches two-factor sign-in off.
///
/// It asks for sudo, which for this account held a code. The secret, a waiting one and every recovery code go, every
/// other session and every browser that stays signed in end, and the owner gets a mail. An account with a passkey keeps
/// it as its second factor, and its recovery codes with it.
///
/// # Errors
///
/// [`NOT_ON`] while it is off; [`REQUIRED_HERE`] for an account that has to have a second factor and has no passkey;
/// as the last second factor, whose recovery codes go with it, more than the sets of recovery codes
/// the account's budget allows [`REQUESTS_THROTTLED`](crate::sessions::REQUESTS_THROTTLED) on `code`; `423` without
/// sudo.
pub async fn destroy<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    let user_id = user.auth_id();
    let budget = NewSetBudget::default();
    let throttled = budget
        .holding_the_account(&request, user_id, async |_| {
            // The account's passkeys are held, as removing one holds them, so neither counts on the other factor
            // staying.
            #[cfg(feature = "passkeys")]
            let passkeys = !passkeys::held(user_id).await?.is_empty();
            #[cfg(not(feature = "passkeys"))]
            let passkeys = false;
            if !is_on(user_id).await? {
                invalid!(code => lang::get!(NOT_ON));
            }
            if !passkeys && required_now(&*user).await? {
                invalid!(code => lang::get!(REQUIRED_HERE));
            }
            if passkeys {
                forget_app(user_id).await?;
            } else {
                // The recovery codes go with the last factor, and the next one brings a new set: counted here, where
                // they go, so going round costs a set however its requests overtake one another.
                if let Some(held_back) = budget.holds_back() {
                    return Ok(held_back);
                }
                forget(user_id).await?;
            }
            revoke::end_other_sessions(user_id, &session).await?;
            // A browser that stays signed in would come straight back with its cookie.
            remember::forget_all(user_id).await?;
            security_log::record(user_id, Kind::TwoFactorDisabled, &Origin::of(&request)).await?;
            TwoFactorDisabled { user_id }.dispatch().await?;

            Ok(BudgetedChange::Done)
        })
        .await?;
    if let Some(throttled) = throttled {
        return throttle::refuse(&request, "code", throttled, TooMany::Requests);
    }
    notify(&*user, TwoFactorNews::Disabled).await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    toast::success("authentication.toasts.two_factor_off")?;
    Ok(Redirect::back().into_response())
}

/// `POST /two-factor/recovery-codes`: eight new recovery codes in place of the old ones, after sudo.
///
/// The sudo held a code or a passkey for this account. In plain text only in this answer; the owner gets a mail.
/// Each set costs eight bcrypt hashes and a mail, so the account gets six a minute from one client and ten an hour,
/// shared with switching the app on and removing the last second factor (OWASP ASVS 2.4.1).
///
/// # Errors
///
/// [`NOT_ON`] for an account without a second factor; too many sets
/// [`REQUESTS_THROTTLED`](crate::sessions::REQUESTS_THROTTLED) on `code` (a JSON client gets `429`); `423` without
/// sudo.
pub async fn regenerate<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    let user_id = user.auth_id();
    if !has_second_factor(user_id).await? {
        invalid!(code => lang::get!(NOT_ON));
    }
    if let Some(throttled) = new_set_budget(&request, user_id).await? {
        return throttle::refuse(&request, "code", throttled, TooMany::Requests);
    }
    let recovery_codes = new_set(&*user, &Origin::of(&request)).await?;

    hand_out(
        recovery_codes,
        &session,
        &request,
        "authentication.toasts.recovery_codes_new",
    )
}

/// Takes the app's secret and a waiting one away, and its count of wrong codes; the recovery codes stay, for the
/// account's passkeys.
async fn forget_app(user_id: i64) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .update(values! {
            secret: None::<String>,
            pending_secret: None::<String>,
            confirmed_at: None::<Timestamp>,
            last_step: None::<i64>,
            totp_failures: 0,
            totp_spent_at: None::<Timestamp>,
            updated_at: Timestamp::from(laravel::now()),
        })
        .await?;

    Ok(())
}

/// Takes the secret, a waiting one and every recovery code away.
pub(crate) async fn forget(user_id: i64) -> laravel::Result<()> {
    db::transaction(async |_| {
        db::table(TABLE).filter(col("user_id").eq(user_id)).delete().await?;
        codes::forget(user_id).await
    })
    .await
}

/// Mails the owner of a change to their second factor, after it is stored: a mail that went out is not taken back when
/// the change rolls back.
pub(crate) async fn notify<U: AuthenticationUser>(user: &U, news: TwoFactorNews) -> laravel::Result<()> {
    let contact = laravel::resolve::<SecurityContact>().await?;

    mail::to(user.email())
        .queue(TwoFactorNotice::new(user.mail_locale(), news, (*contact).clone()))
        .await
}
