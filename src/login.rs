//! Signing in with a password, the way into a session through the package: [`attempt`] gives a [`Verified`] only once
//! every factor of the account was asked for, and only a `Verified` signs in.

use laravel::auth::Auth;
use laravel::cookie::Cookie;
use laravel::db::{self, col, values};
use laravel::hash::{self, Password};
use laravel::lang;
use laravel::prelude::*;
use laravel::validation::invalid;
use serde::{Deserialize, Serialize};

use laravel::mail;
use laravel::rate_limit::{self, Limit};

use crate::assurance::Assurance;
use crate::device::{self, KnownDevice};
use crate::events::{DeviceForgotten, LockedOut, SignInFailed, SignInRefused, SignedIn};
use crate::known_password;
use crate::lockout::{self, Failure};
use crate::magic_link;
use crate::mail::{ForgottenDevice, NewDeviceSignIn, NewDevicesLockedOut, SecurityContact};
use crate::password_rules;
use crate::remember;
use crate::reported::reported;
use crate::security_log::{self, Kind, Origin};
use crate::sessions::FAILED;
use crate::throttle::Attempt;
use crate::two_factor;
pub use crate::two_factor::challenge::SecondFactor;
use crate::{AuthenticationUser, EmailAddress, Methods, startup};

/// A way an account proved who it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Factor {
    /// Its password.
    Password,
    /// A code from its authenticator app.
    AuthenticatorApp,
    /// One of its recovery codes.
    RecoveryCode,
    /// A browser that stayed signed in after signing in with every factor.
    RememberedDevice,
    /// A link sent to its address, in place of its password.
    MagicLink,
    /// One of its passkeys, which proves the device and the person at it, by fingerprint, face or PIN: both factors
    /// at once (NIST SP 800-63B-4 §3.1.7).
    Passkey,
    /// A provider such as Google, where it signed in to an account linked to this one, in place of its password.
    SocialProvider,
}

/// How a try at signing in with a password ended.
#[derive(Debug)]
#[must_use = "a password that was right signs in only through `Verified::login`"]
#[non_exhaustive]
pub enum Attempted<U> {
    /// The account proved who it is with every factor it has: [`Verified::login`] signs it in.
    Verified(Verified<U>),
    /// No account with this address and password that may sign in from here. One answer for every reason, so it tells
    /// a guesser nothing about the account: an unknown address, a wrong password, and new devices locked out after 100
    /// wrong passwords alike.
    Failed,
    /// The password is right, but the account may not sign in, such as a deactivated one. Tell its owner so: whoever
    /// typed the password learns nothing by it that signing in wouldn't tell. While new devices are locked out, and for
    /// one of the most common passwords, it is [`Failed`](Self::Failed) instead: a guess is never confirmed there.
    MayNotSignIn,
    /// The password is right, but it is among the most common ones, which attackers try first. Nobody is signed in;
    /// mail the owner a link to choose a new one, as `POST /login` does. Only while resetting is switched on: without
    /// it, such a password signs in and the security log says so. A password that appeared in a data breach signs in,
    /// and its session ends on the next request once Have I Been Pwned has answered.
    KnownToAttackers(KnownPassword<U>),
    /// The password is right and the account has a second factor: [`SecondFactor::ask`] notes it in the session, and
    /// `POST /two-factor-challenge` signs it in with a code.
    SecondFactor(SecondFactor<U>),
    /// Too many tries: the next one is allowed after this many seconds.
    Throttled {
        /// How long to wait.
        seconds: u64,
    },
}

/// An account whose right password attackers know: it signs in only once it has a new one.
#[derive(Debug)]
pub struct KnownPassword<U> {
    user: U,
}

impl<U> KnownPassword<U> {
    /// The account, to mail it a link to choose a new password.
    pub fn user(&self) -> &U {
        &self.user
    }
}

/// An account that proved who it is with every factor it has, ready to be signed in.
///
/// Only the package makes one, after asking for each factor: its sign-in can't skip one.
#[must_use = "a verified account is signed in only through `login`"]
pub struct Verified<U> {
    user: U,
    factors: Vec<Factor>,
    device: Option<KnownDevice>,
    origin: Origin,
    stay: Stay,
}

impl<U> std::fmt::Debug for Verified<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verified")
            .field("factors", &self.factors)
            .field("known_device", &self.device.is_some())
            .finish_non_exhaustive()
    }
}

/// How long a browser stays signed in once the sign-in succeeds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stay {
    /// Until the session ends: 12 hours at most.
    #[default]
    ForTheSession,
    /// 30 days from now, as the box "Stay signed in" asks.
    ThirtyDays,
}

impl Stay {
    /// What the box "Stay signed in" of a sign-in form asks for, `checked` or not.
    #[must_use]
    pub const fn from_checkbox(checked: bool) -> Self {
        if checked { Self::ThirtyDays } else { Self::ForTheSession }
    }
}

/// The account a [`Verified`] signed in, and the cookie that makes this browser one of its known devices.
#[must_use = "the cookie makes the browser a known device; send it with the response"]
#[non_exhaustive]
pub struct LoggedIn<U> {
    /// The account.
    pub user: U,
    /// Send it with the response.
    pub device: Cookie,
    /// The cookie that keeps the browser signed in, if it is to stay: send it with the response, or take an earlier
    /// one off the browser.
    pub remember: Option<Cookie>,
}

/// Without the cookies, whose values sign the browser in.
impl<U> std::fmt::Debug for LoggedIn<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoggedIn")
            .field("stays_signed_in", &self.remember.is_some())
            .finish_non_exhaustive()
    }
}

/// Checks `email` and `password` from `request`, counting the try before the password is hashed.
///
/// # Errors
///
/// Fails when the account can't be looked up, or the counters can't be read or written.
pub async fn attempt<U: AuthenticationUser>(
    request: &Request,
    email: &EmailAddress,
    password: &Password,
) -> laravel::Result<Attempted<U>> {
    let user = U::find_by_email(email).await?;
    let device = device::known(request, user.as_ref()).await?;
    let attempt = Attempt::new(request, email, device.as_ref());

    if let Some(throttled) = attempt.count().await? {
        return Ok(Attempted::Throttled {
            seconds: throttled.seconds,
        });
    }

    let matches = password_rules::matches(password, user.as_ref().and_then(U::auth_password)).await?;
    let Some(user) = user else {
        return Ok(Attempted::Failed);
    };
    let user_id = user.auth_id();

    let attempted = unless_gone::<U, _>(user_id, judged(request, password, user, matches, device, attempt)).await?;
    Ok(attempted.unwrap_or(Attempted::Failed))
}

/// What `step` of signing in the account `user_id` gives, or `None` when it failed because the account was deleted
/// meanwhile: what the step stores names the account, which the database refuses then. Asked only once the step
/// failed, it costs the other sign-ins nothing.
pub(crate) async fn unless_gone<U: AuthenticationUser, T>(
    user_id: i64,
    step: impl Future<Output = laravel::Result<T>>,
) -> laravel::Result<Option<T>> {
    match step.await {
        Err(error) if matches!(U::find_by_id(user_id).await, Ok(None)) => {
            tracing::info!(user = user_id, %error, "An account was deleted while it signed in.");
            Ok(None)
        }
        done => done.map(Some),
    }
}

/// What follows for `user` from a password that `matches` its own or not.
async fn judged<U: AuthenticationUser>(
    request: &Request,
    password: &Password,
    user: U,
    matches: bool,
    device: Option<KnownDevice>,
    attempt: Attempt,
) -> laravel::Result<Attempted<U>> {
    // A known device passes the lock on new devices; the owner's own browser is never locked out.
    let new_device = device.is_none();
    let origin = Origin::of(request);
    if !matches {
        wrong_password(&user, device.as_ref(), &origin).await?;
        return Ok(Attempted::Failed);
    }
    let locked_out = new_device && lockout::is_locked(user.auth_id()).await?;
    if locked_out || !user.may_sign_in() {
        refused(&user, &origin).await?;
        let confirms_a_guess = locked_out || password_rules::is_common_password(password);
        return Ok(if confirms_a_guess {
            Attempted::Failed
        } else {
            Attempted::MayNotSignIn
        });
    }
    // Asked before anything counts as a success: a known password costs a try like a wrong one, so nothing tells it
    // apart.
    if password_rules::is_common_password(password) {
        security_log::record(user.auth_id(), Kind::KnownPassword, &origin).await?;
        if Methods::in_effect().await?.password_reset() {
            return Ok(Attempted::KnownToAttackers(KnownPassword { user }));
        }
    }
    attempt.succeeded().await?;
    lockout::succeeded(user.auth_id()).await?;
    let user = rehashed(password, user).await?;
    // Have I Been Pwned answers after the response, so an outage never slows a sign-in down; a password it knows ends
    // the session on its next request.
    if let Some(digest) = password_rules::breach_digest(password).await? {
        known_password::check_later(&user, digest, origin.clone())?;
    }
    // The device's wrong tries in a row end only with every factor: the right password alone would start them anew
    // before each wrong code.
    if two_factor::has_second_factor(user.auth_id()).await? {
        return Ok(Attempted::SecondFactor(SecondFactor::new(user)));
    }
    if let Some(device) = &device {
        device::succeeded(device).await?;
    }

    Ok(Attempted::Verified(Verified::new(
        user,
        vec![Factor::Password],
        device,
        origin,
    )))
}

/// Logs that `user` proved who it is and was refused, because new devices are locked out or it may not sign in: whoever
/// looks after the account learns that someone knows its password, also where the answer is the one to a wrong one.
pub(crate) async fn refused<U: AuthenticationUser>(user: &U, origin: &Origin) -> laravel::Result<()> {
    let user_id = user.auth_id();
    security_log::record(user_id, Kind::SignInRefused, origin).await?;
    reported(SignInRefused { user_id }.dispatch()).await;

    Ok(())
}

/// A wrong password of `user`: logged, from a new device counted toward the lock, and from a known `device` toward the
/// ten after which it counts as new. The 100th from new devices and the device's tenth tell the owner.
///
/// The entries, the count and the lock are stored together, each once, and before any listener runs: one that fails
/// takes none of them back (see [`reported`]). The entry comes first: it keeps the account's row from being held, as a
/// change of the account holds it before the count's row (see [`account_lock`](crate::account_lock)).
pub(crate) async fn wrong_password<U: AuthenticationUser>(
    user: &U,
    device: Option<&KnownDevice>,
    origin: &Origin,
) -> laravel::Result<()> {
    let user_id = user.auth_id();
    let (locked_out, forgotten) = db::transaction(async |_| {
        security_log::record(user_id, Kind::SignInFailed, origin).await?;
        if let Some(device) = device {
            return Ok((false, device_failed(user_id, device, origin).await?));
        }
        let locked_out = lockout::failed(user_id).await? == Failure::LockedNow;
        if locked_out {
            security_log::record(user_id, Kind::LockedOut, origin).await?;
        }

        Ok((locked_out, false))
    })
    .await?;

    if locked_out {
        tracing::warn!(
            user = user_id,
            "New devices are locked out after 100 wrong passwords in a row."
        );
        reported(tell_of_the_lock(user)).await;
    }
    reported(SignInFailed { user_id }.dispatch()).await;
    if locked_out {
        reported(LockedOut { user_id }.dispatch()).await;
    }
    if forgotten {
        forgot_device(user, origin).await;
    }

    Ok(())
}

/// Counts a wrong password or code from the known `device` of `user_id` and logs when that forgets it, in the
/// transaction of the caller, which then calls [`forgot_device`]. Returns whether this one did.
pub(crate) async fn device_failed(user_id: i64, device: &KnownDevice, origin: &Origin) -> laravel::Result<bool> {
    let forgotten = device::failed(user_id, device).await?;
    if forgotten {
        security_log::record(user_id, Kind::DeviceForgotten, origin).await?;
    }

    Ok(forgotten)
}

/// Mails the owner that new devices are locked out.
async fn tell_of_the_lock<U: AuthenticationUser>(user: &U) -> laravel::Result<()> {
    let contact = laravel::resolve::<SecurityContact>().await?;

    mail::to(user.email())
        .queue(NewDevicesLockedOut::new(user.mail_locale(), (*contact).clone()))
        .await
}

/// Tells the owner and the listeners that a known device of `user` typed ten wrong passwords or codes and counts as
/// new now, once that is stored.
pub(crate) async fn forgot_device<U: AuthenticationUser>(user: &U, origin: &Origin) {
    let user_id = user.auth_id();
    tracing::warn!(
        user = user_id,
        "A known device typed ten wrong passwords and counts as new now."
    );
    reported(tell_of_the_device(user, origin)).await;
    reported(DeviceForgotten { user_id }.dispatch()).await;
}

/// Mails the owner that a known device was forgotten.
async fn tell_of_the_device<U: AuthenticationUser>(user: &U, origin: &Origin) -> laravel::Result<()> {
    let contact = laravel::resolve::<SecurityContact>().await?;

    mail::to(user.email())
        .queue(ForgottenDevice::new(user.mail_locale(), origin, (*contact).clone()))
        .await
}

/// The account with its password hashed anew, when hashing got stronger since it was set, as the framework's
/// `Auth::validate` does it, but stored in `users.password` without a model event: the password stays the same, so
/// nothing that follows the account's changes, such as an audit log, takes it for a new one.
async fn rehashed<U: AuthenticationUser>(password: &Password, user: U) -> laravel::Result<U> {
    let Some(stored) = user.auth_password().filter(|stored| hash::needs_rehash(stored)) else {
        return Ok(user);
    };
    // The sign-in also takes the password in Unicode's normal form; only the password as typed is the one to hash, so
    // it is checked once more.
    if password.as_str().len() > hash::MAX_PASSWORD_BYTES || !hash::check(password, stored).await {
        return Ok(user);
    }

    let before = device::digest(&user);
    let stronger = hash::make(password).await?;
    // Only over the hash that was checked: a password set meanwhile stays, and makes the devices new itself.
    let written = db::table("users")
        .filter(col("id").eq(user.auth_id()))
        .filter(col("password").eq(stored.as_str()))
        .update(values! { password: stronger.as_str() })
        .await?;
    if written == 0 {
        return Ok(user);
    }
    let rehashed = U::find_by_id(user.auth_id()).await?.unwrap_or(user);
    device::rehashed(&rehashed, &before).await?;

    Ok(rehashed)
}

impl<U: AuthenticationUser> Verified<U> {
    pub(crate) const fn new(user: U, factors: Vec<Factor>, device: Option<KnownDevice>, origin: Origin) -> Self {
        Self {
            user,
            factors,
            device,
            origin,
            stay: Stay::ForTheSession,
        }
    }

    /// Keeps this browser signed in for as long as `stay` says, for the session unless it is called.
    pub const fn stay_signed_in(mut self, stay: Stay) -> Self {
        self.stay = stay;
        self
    }

    /// The account that proved who it is.
    pub fn user(&self) -> &U {
        &self.user
    }

    /// Signs the account in: a new session ID, and the package's note in the session that it signed it in after every
    /// factor, without which the session ends at its next request.
    ///
    /// # Errors
    ///
    /// Fails when the session can't be regenerated, and for an account with the framework's own second factor, which
    /// nothing asked for. An account deleted meanwhile fails as a wrong password does, with
    /// [`FAILED`] on `email`, and leaves the browser a guest's.
    pub async fn login(self, auth: &Auth<U>, session: &Session) -> laravel::Result<LoggedIn<U>> {
        let Some(logged_in) = self.login_unless_gone(auth, session).await? else {
            invalid!(email => lang::get!(FAILED));
        };

        Ok(logged_in)
    }

    /// Signs the account in as [`login`](Self::login) does; `None` when it was deleted meanwhile, which leaves the
    /// browser a guest's.
    pub(crate) async fn login_unless_gone(
        self,
        auth: &Auth<U>,
        session: &Session,
    ) -> laravel::Result<Option<LoggedIn<U>>> {
        let user_id = self.user.auth_id();

        let started = unless_gone::<U, _>(user_id, self.start_session(auth, session)).await?;
        if started.is_none() {
            auth.logout_current_device().await?;
        }

        Ok(started)
    }

    async fn start_session(self, auth: &Auth<U>, session: &Session) -> laravel::Result<LoggedIn<U>> {
        let user_id = self.user.auth_id();
        if startup::enrolled_with_the_framework(&self.user) {
            return Err(laravel::abort(StatusCode::INTERNAL_SERVER_ERROR));
        }
        auth.login(&self.user).await?;
        session.put(Assurance::KEY, Assurance::new(user_id, self.factors));

        let new_device = self.device.is_none();
        security_log::record(user_id, Kind::SignedIn, &self.origin).await?;
        magic_link::code::start_anew(user_id).await?;
        SignedIn { user_id, new_device }.dispatch().await?;
        if new_device {
            tell_of_new_device(&self.user, &self.origin).await?;
        }

        let remember = if self.stay == Stay::ThirtyDays {
            Some(remember::remember(&self.user, &self.origin, &session.id()).await?)
        } else {
            None
        };

        Ok(LoggedIn {
            device: device::remember(&self.user).await?,
            remember,
            user: self.user,
        })
    }
}

/// Mails the owner that `user` signed in from a new device, unless the settings say not to or a mail about one went out
/// in the last ten minutes.
async fn tell_of_new_device<U: AuthenticationUser>(user: &U, origin: &Origin) -> laravel::Result<()> {
    if !Methods::current().await?.new_device_mail() {
        return Ok(());
    }
    let key = format!("authentication:new-device-mail:{}", user.auth_id());
    if rate_limit::attempt(&key, Limit::per(1, 10.minutes())).await?.is_err() {
        return Ok(());
    }

    let contact = laravel::resolve::<SecurityContact>().await?;
    mail::to(user.email())
        .queue(NewDeviceSignIn::new(user.mail_locale(), origin, (*contact).clone()))
        .await
}
