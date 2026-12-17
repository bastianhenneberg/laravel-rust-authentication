//! Two-factor sign-in: codes from an authenticator app (TOTP, RFC 6238) and recovery codes for when the phone is gone.
//!
//! The secret is 160 random bits, kept encrypted with `APP_KEY` (RFC 4226 §4 R6), and works only once a first code
//! confirmed it. Each time step counts once (RFC 6238 §5.2). Wrong codes count per account, five a minute and twenty an
//! hour, and in a row in the database: from five the owner hears of it, at 100 the app's secret or the recovery codes
//! are spent for new devices (NIST SP 800-63B-4 §3.2.2), as 100 wrong passwords lock them out, while the owner's known
//! devices go on using them; a new setup or new recovery codes bring them back. Changing anything asks for sudo, which
//! for an account with a second factor holds a code too.

pub mod challenge;
mod codes;
mod failures;
mod qr;
mod required;
pub mod reset;

use std::collections::HashMap;
use std::sync::OnceLock;

use laravel::crypt;
use laravel::db::{self, Transaction, col, values};
use laravel::mail;
use laravel::prelude::*;
use laravel::rate_limit::Limit;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::Serialize;
use totp_rs::{Builder, Secret, Totp};

pub use codes::RecoveryCodes;
pub use required::{RequireSecondFactor, SET_UP_FIRST};

use crate::events::{RecoveryCodesRegenerated, TwoFactorDisabled, TwoFactorEnabled};
use crate::mail::{SecurityContact, TwoFactorNews, TwoFactorNotice};
#[cfg(feature = "passkeys")]
use crate::passkeys;
use crate::security_log::{self, Kind, Origin};
use crate::sudo::{self, Sudo};
use crate::throttle::{self, Attempt, Throttled, TooMany};
use crate::{AuthenticationUser, Methods, TwoFactor};
use crate::{device, remember, revoke, toast};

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

/// Whether the account has a second factor: its authenticator app, or a passkey. Signing in asks for one, and an
/// account that has to have one has it.
///
/// # Errors
///
/// Fails when the account's second factor can't be read.
pub async fn has_second_factor(user_id: i64) -> laravel::Result<bool> {
    second_factors(&[user_id]).exists().await
}

/// The second factors of an account: whether its authenticator app is on, and how many passkeys it has.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Factors {
    pub(crate) app: bool,
    pub(crate) passkeys: u64,
}

impl Factors {
    /// Whether the account has a second factor at all.
    pub(crate) const fn any(self) -> bool {
        self.app || self.passkeys > 0
    }
}

/// The account's second factors in one query, read once for a request: the middleware that asks for one and the
/// confirmation on its page share it. A change to them is seen from the next request on, so whatever changes them reads
/// [`has_second_factor`] instead.
#[cfg(feature = "passkeys")]
#[laravel::once]
pub(crate) async fn factors(user_id: i64) -> laravel::Result<Factors> {
    let row = db::query!(
        "SELECT
            (SELECT count(*) FROM authentication_two_factor WHERE user_id = {user_id} AND confirmed_at IS NOT NULL) AS app,
            (SELECT count(*) FROM authentication_passkeys WHERE user_id = {user_id}) AS passkeys"
    )
    .select_one()
    .await?
    .or_abort(500)?;
    let app: i64 = row.try_get("app")?;
    let passkeys: i64 = row.try_get("passkeys")?;

    Ok(Factors {
        app: app > 0,
        passkeys: u64::try_from(passkeys).unwrap_or_default(),
    })
}

/// The account's second factors, read once for a request: whether its authenticator app is on, and no passkeys, as
/// the package has none.
#[cfg(not(feature = "passkeys"))]
#[laravel::once]
pub(crate) async fn factors(user_id: i64) -> laravel::Result<Factors> {
    Ok(Factors {
        app: is_on(user_id).await?,
        passkeys: 0,
    })
}

/// When each of the accounts `user_ids` got its first second factor, the authenticator app or a passkey, for those
/// that have one.
///
/// For a list of accounts: one query for all of them.
///
/// # Errors
///
/// Fails when the tables can't be read.
pub async fn second_factor_since(user_ids: &[i64]) -> laravel::Result<HashMap<i64, Timestamp>> {
    if user_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut since = HashMap::new();
    for (user_id, added) in second_factors(user_ids).get::<(i64, Timestamp)>().await? {
        since
            .entry(user_id)
            .and_modify(|earliest: &mut Timestamp| *earliest = (*earliest).min(added))
            .or_insert(added);
    }

    Ok(since)
}

/// The confirmed authenticator apps and the passkeys of the accounts `user_ids`, as `(user_id, since)`, in one query.
/// Without the `passkeys` feature, passkeys left from a build with it count for nothing: none could sign in.
fn second_factors(user_ids: &[i64]) -> db::Builder {
    let apps = db::table(TABLE)
        .filter(col("user_id").is_in(user_ids.to_vec()))
        .filter(col("confirmed_at").is_not_null())
        .select(["user_id", "confirmed_at"]);
    #[cfg(feature = "passkeys")]
    let apps = db::union_all([apps, passkeys::added(user_ids)]);

    apps
}

/// The recovery codes a new passkey brings, hashed before the transaction that adds it, so that no transaction holds
/// its connection while bcrypt works.
#[cfg(feature = "passkeys")]
pub(crate) struct CodesForPasskey(Option<codes::NewCodes>);

#[cfg(feature = "passkeys")]
impl CodesForPasskey {
    /// Eight new codes for an account that has none left, as its first passkey brings them; none for one that has.
    pub(crate) async fn made_for(user_id: i64) -> laravel::Result<Self> {
        if codes::left(user_id).await? > 0 {
            return Ok(Self(None));
        }

        Ok(Self(Some(codes::NewCodes::hashed().await?)))
    }

    /// Stores what the account's first passkey brings, as the app does when it is set up: the codes if it still has
    /// none, and the count of wrong ones, which spends them for new devices at 100. `None` when it had codes.
    ///
    /// Called in the transaction that adds the passkey, so a reset takes the codes with the passkey or neither. An
    /// account that spent its last code meanwhile keeps none, as when it spends it at any other time.
    pub(crate) async fn store(&self, user_id: i64) -> laravel::Result<Option<RecoveryCodes>> {
        let now = Timestamp::from(laravel::now());
        db::table(TABLE)
            .upsert(
                values! { user_id: user_id, created_at: now, updated_at: now },
                ["user_id"],
                values! { user_id: user_id },
            )
            .await?;
        let Some(codes) = &self.0 else {
            return Ok(None);
        };
        if codes::left(user_id).await? > 0 {
            return Ok(None);
        }

        Ok(Some(codes.store(user_id).await?))
    }
}

/// When each of the accounts `user_ids` switched its second factor on, for those that did.
///
/// For a list of accounts: one query for all of them.
///
/// # Errors
///
/// Fails when the table can't be read.
pub async fn enabled_since(user_ids: &[i64]) -> laravel::Result<HashMap<i64, Timestamp>> {
    if user_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = db::table(TABLE)
        .filter(col("user_id").is_in(user_ids.to_vec()))
        .filter(col("confirmed_at").is_not_null())
        .select(["user_id", "confirmed_at"])
        .get::<(i64, Timestamp)>()
        .await?;

    Ok(rows.into_iter().collect())
}

/// Whether the account has to have a second factor: everyone has while the settings require it, and whoever manages
/// accounts while the managers' rule is on.
///
/// # Errors
///
/// Fails when the settings or the account's permissions can't be read.
pub async fn required_for<U: AuthenticationUser>(user: &U) -> laravel::Result<bool> {
    let methods = Methods::current().await?;
    if methods.two_factor() == TwoFactor::Required {
        return Ok(true);
    }

    Ok(methods.managers_need_second_factor() && user.manages_accounts().await?)
}

/// What a code proved, if anything.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Checked {
    /// A code from the app.
    App,
    /// A recovery code, now used up.
    Recovery,
    /// Nothing.
    Wrong,
    /// Too many wrong codes for now.
    Throttled(Throttled),
}

/// Checks `code` from `request` against the account's second factor: six digits against the app, anything else as a
/// recovery code.
///
/// Counted like a password: by the known device of the account, or for new devices by IP and over all of them. A
/// wrong one from a new device counts toward spending that kind; one from a known device counts toward forgetting the
/// device. A spent kind takes no code from a new device, but still from a known one: someone who knows the password
/// can't spend what the owner needs on their own browser.
pub(crate) async fn check<U: AuthenticationUser>(user: &U, code: &str, request: &Request) -> laravel::Result<Checked> {
    let user_id = user.auth_id();
    let device = device::known(request, Some(user)).await?;
    let attempt = Attempt::code(request, user_id, device.as_ref());
    if let Some(throttled) = attempt.count().await? {
        return Ok(Checked::Throttled(throttled));
    }

    let origin = Origin::of(request);
    let digits = app_code(code);
    let kind = if digits.is_some() {
        failures::Kind::App
    } else {
        failures::Kind::Recovery
    };
    let checked = if device.is_none() && failures::spent(user_id, kind).await? {
        false
    } else if let Some(digits) = &digits {
        accept_app_code(user, digits).await?
    } else {
        codes::redeem(user_id, code).await?
    };
    if !checked {
        failures::failed(user, kind, device.as_ref(), &origin).await?;
        return Ok(Checked::Wrong);
    }

    failures::succeeded(user_id, kind).await?;
    attempt.succeeded().await?;
    if let Some(device) = &device {
        device::succeeded(device).await?;
    }

    Ok(match kind {
        failures::Kind::App => Checked::App,
        failures::Kind::Recovery => Checked::Recovery,
    })
}

/// The six digits of a code from the app, typed with or without spaces; `None` for anything else.
fn app_code(code: &str) -> Option<String> {
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();

    (digits.len() == 6 && digits.chars().all(|c| c.is_ascii_digit())).then_some(digits)
}

/// Whether `digits` is a code of the account's confirmed secret, for a time step later than the last one accepted;
/// decided in the update, so two requests can't both use one.
async fn accept_app_code<U: AuthenticationUser>(user: &U, digits: &str) -> laravel::Result<bool> {
    let record = record(user.auth_id()).await?;
    let (true, Some(secret)) = (record.on, record.secret) else {
        return Ok(false);
    };
    let Some(step) = step_of(user, &crypt::decrypt_string(&secret)?, digits)? else {
        return Ok(false);
    };
    let user_id = user.auth_id();
    let accepted = db::query!(
        "UPDATE authentication_two_factor SET last_step = {step}
            WHERE user_id = {user_id} AND (last_step IS NULL OR last_step < {step})"
    )
    .update()
    .await?;

    Ok(accepted > 0)
}

/// The time step a code of `secret` belongs to, accepting the one before and after for clocks that drift.
fn step_of<U: AuthenticationUser>(user: &U, secret: &str, digits: &str) -> laravel::Result<Option<i64>> {
    let now = u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default();

    Ok(totp(user, secret)?
        .check(digits, now)
        .and_then(|step| i64::try_from(step).ok()))
}

fn totp<U: AuthenticationUser>(user: &U, secret: &str) -> laravel::Result<Totp> {
    let secret = Secret::try_from_base32(secret)?;

    Builder::new()
        .with_secret(secret)
        .with_issuer(Some(laravel::config().app.name.replace(':', "")))
        .with_account_name(user.email())
        .build()
        .map_err(laravel::Error::from)
}

/// 160 random bits in base32, as authenticator apps take them.
fn new_secret() -> laravel::Result<String> {
    let mut bytes = [0_u8; 20];
    getrandom::fill(&mut bytes)?;

    Ok(Secret::from(bytes).to_base32())
}

/// The code to confirm the setup with, or to change two-factor sign-in.
#[laravel::input]
#[validate(anyone)]
pub struct Code {
    #[validate(required)]
    code: String,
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
        invalid!(code => ALREADY_ON);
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
        invalid!(code => NOT_PENDING);
    };
    let device = device::known(request, Some(&*user)).await?;
    let attempt = Attempt::code(request, user_id, device.as_ref());
    if let Some(throttled) = attempt.count().await? {
        return throttle::refuse(request, "code", throttled, TooMany::Confirmations);
    }
    let Some(digits) = app_code(&input.code) else {
        invalid!(code => WRONG_CODE);
    };
    let Some(step) = step_of(&*user, &crypt::decrypt_string(&pending)?, &digits)? else {
        invalid!(code => WRONG_CODE);
    };
    // A right code clears the budget of codes, so switching off and on again would make new recovery codes without
    // end: they count toward the budget of new sets, which success leaves alone.
    if let Some(throttled) = new_set_budget(request, user_id).await? {
        return throttle::refuse(request, "code", throttled, TooMany::Requests);
    }

    let new_codes = codes::NewCodes::hashed().await?;
    let recovery_codes = db::transaction(async |_| {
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
            invalid!(code => NOT_PENDING);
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
                invalid!(code => NOT_ON);
            }
            if !passkeys && required_for(&*user).await? {
                invalid!(code => REQUIRED_HERE);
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
        invalid!(code => NOT_ON);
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

/// Counts a new set of recovery codes for the account `user_id` from the client of `request`, shared by every way that
/// makes one or clears the way for one: new codes, switching the app on, and removing the last second factor, after
/// which the next one brings a set. Going round between them gains nothing (OWASP ASVS 2.4.1).
///
/// Six a minute from one client, as the other requests of the account that cost work, and [`SETS_AN_HOUR`] for the
/// account over every client, so a thief of the session gains nothing by changing addresses.
async fn new_set_budget(request: &Request, user_id: i64) -> laravel::Result<Option<Throttled>> {
    if let Some(throttled) = throttle::client(request, "recovery-codes", &user_id.to_string()).await? {
        return Ok(Some(throttled));
    }
    throttle::take(
        &format!("authentication:recovery-codes-account:{user_id}"),
        SETS_AN_HOUR,
    )
    .await
}

/// The budget for a new set of recovery codes of a change that holds the account, taken outside its transaction: a
/// transaction that starts over after a deadlock would take back what a cache in the database counted, and a cache
/// elsewhere would count again on the next try. Outside, it counts once with every cache store.
#[derive(Debug, Default)]
pub(crate) struct NewSetBudget(OnceLock<Option<Throttled>>);

/// What a change that may remove the last second factor, and with it the recovery codes, came to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BudgetedChange {
    /// It changed what it had to.
    Done,
    /// It would remove the last factor, but the budget for a new set is spent: nothing changed.
    Throttled(Throttled),
    /// It would remove the last factor, and the budget isn't taken yet: nothing changed.
    NeedsBudget,
}

impl NewSetBudget {
    /// Runs `change` holding the account, as [`holding_the_account`](crate::account_lock::holding_the_account) does.
    /// When it needs this budget, the budget is taken outside the transaction and `change` runs once more, finding it
    /// taken. `None` when it is done, or how long to wait while the budget is spent.
    pub(crate) async fn holding_the_account<F>(
        &self,
        request: &Request,
        user_id: i64,
        change: F,
    ) -> laravel::Result<Option<Throttled>>
    where
        F: AsyncFnOnce(&mut Transaction<'_>) -> laravel::Result<BudgetedChange> + Clone,
    {
        loop {
            match crate::account_lock::holding_the_account(change.clone()).await? {
                BudgetedChange::Done => return Ok(None),
                BudgetedChange::Throttled(throttled) => return Ok(Some(throttled)),
                BudgetedChange::NeedsBudget => {
                    let taken = new_set_budget(request, user_id).await?;
                    self.0.get_or_init(|| taken);
                }
            }
        }
    }

    /// For the change that removes the last second factor: what holds it back, if anything, as the spent budget or one
    /// not taken yet.
    pub(crate) fn holds_back(&self) -> Option<BudgetedChange> {
        match self.0.get() {
            None => Some(BudgetedChange::NeedsBudget),
            Some(Some(throttled)) => Some(BudgetedChange::Throttled(*throttled)),
            Some(None) => None,
        }
    }
}

/// Each set costs eight bcrypt hashes and mails the owner; a person needs two or three an hour at most.
const SETS_AN_HOUR: Limit = Limit::per_hour(10);

/// Eight new recovery codes in place of the account's old ones; logged, the owner mailed without them.
async fn new_set<U: AuthenticationUser>(user: &U, origin: &Origin) -> laravel::Result<RecoveryCodes> {
    let user_id = user.auth_id();
    let new_codes = codes::NewCodes::hashed().await?;
    let recovery_codes = db::transaction(async |_| {
        // New codes are a new authenticator: their count starts anew.
        db::table(TABLE)
            .filter(col("user_id").eq(user_id))
            .update(values! { recovery_failures: 0, recovery_spent_at: None::<Timestamp> })
            .await?;
        let recovery_codes = new_codes.store(user_id).await?;
        security_log::record(user_id, Kind::RecoveryCodesRegenerated, origin).await?;
        RecoveryCodesRegenerated { user_id }.dispatch().await?;

        Ok(recovery_codes)
    })
    .await?;
    notify(user, TwoFactorNews::NewRecoveryCodes).await?;

    Ok(recovery_codes)
}

/// A first set of recovery codes for an account whose second factor is on without any, as one that came over from
/// before the package with its secret but not its codes; `None` for every other account.
///
/// A used code is replaced and too many wrong ones only lock them, so no account the package set up runs out.
pub(crate) async fn missing_codes<U: AuthenticationUser>(
    user: &U,
    origin: &Origin,
) -> laravel::Result<Option<RecoveryCodes>> {
    if codes::left(user.auth_id()).await? > 0 {
        return Ok(None);
    }

    Ok(Some(new_set(user, origin).await?))
}

/// The answer with new recovery codes: a JSON client gets them in the body; a browser goes back, and its next page
/// finds them with [`new_recovery_codes`], once.
fn hand_out(
    recovery_codes: RecoveryCodes,
    session: &Session,
    request: &Request,
    toast: &'static str,
) -> laravel::Result<Response> {
    if request.wants_json() {
        return Ok(Json(Confirmed { recovery_codes }).into_response());
    }

    flash_recovery_codes(session, &recovery_codes)?;
    toast::success(toast)?;
    Ok(Redirect::back().into_response())
}

/// Keeps `recovery_codes` for the browser's next page, encrypted with `APP_KEY`.
pub(crate) fn flash_recovery_codes(session: &Session, recovery_codes: &RecoveryCodes) -> laravel::Result<()> {
    session.flash(
        NEW_RECOVERY_CODES,
        crypt::encrypt_string(&serde_json::to_string(recovery_codes)?)?,
    );

    Ok(())
}

const NEW_RECOVERY_CODES: &str = "authentication.new_recovery_codes";

/// The recovery codes the browser's last change handed out, for the page after it only: show them there, once.
#[must_use]
pub fn new_recovery_codes(session: &Session) -> Option<Vec<String>> {
    session
        .get::<String>(NEW_RECOVERY_CODES)
        .and_then(|sealed| crypt::decrypt_string(&sealed).ok())
        .and_then(|codes| serde_json::from_str(&codes).ok())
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

#[cfg(test)]
mod tests {
    use super::app_code;

    #[test]
    fn six_digits_are_a_code_of_the_app_with_or_without_spaces() {
        assert_eq!(app_code("123 456").as_deref(), Some("123456"));
        assert_eq!(app_code(" 123456 ").as_deref(), Some("123456"));
        assert_eq!(app_code("12345"), None);
        assert_eq!(app_code("1234567"), None);
        assert_eq!(app_code("ABCDEF"), None);
    }
}
