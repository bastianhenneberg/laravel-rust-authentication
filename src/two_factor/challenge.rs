//! The second step of signing in: after the right password, a code from the app or a recovery code.
//!
//! Between the two steps the session holds only which account asked, for five minutes; nobody is signed in until the
//! code is right. A recovery code is used up, and the owner gets a new one in its place, shown once, and a mail
//! without it, so a stranger who used one can't go unnoticed.

use laravel::auth::Auth;
use laravel::crypt;
use laravel::lang;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::{Deserialize, Serialize};

use super::codes::RecoveryCodes;
use super::{Checked, Code, WRONG_CODE, codes, has_second_factor, notify};
use crate::events::RecoveryCodeUsed;
use crate::login::{Factor, Stay, Verified};
use crate::mail::TwoFactorNews;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::TooMany;
use crate::{AuthenticationUser, EmailAddress, Home, device, login, sessions, throttle};

/// The message when no sign-in waits for a code: none started, or it is older than five minutes.
pub const EXPIRED: &str = "Sign in again.";

const NEW_RECOVERY_CODE: &str = "authentication.new_recovery_code";

/// Where the browser goes to type its code, without the `ui` feature.
#[cfg(not(feature = "ui"))]
const PAGE: &str = "/two-factor-challenge";

const KEY: &str = "authentication.challenge";

const LASTS_MINUTES: i64 = 5;

#[derive(Debug, Serialize, Deserialize)]
struct Waiting {
    user: i64,
    email: EmailAddress,
    until: Timestamp,
    remember: bool,
    /// What took the password's place, if anything did.
    #[serde(default = "password")]
    first: Factor,
    /// The linked account that took the password's place, if one did.
    #[serde(default)]
    identity: Option<i64>,
}

const fn password() -> Factor {
    Factor::Password
}

/// An account whose password was right, or a link in its place, and that signs in only with its second factor too.
#[derive(Debug)]
#[must_use = "the account signs in only after its code: `ask` for it"]
pub struct SecondFactor<U> {
    user: U,
    first: Factor,
    identity: Option<i64>,
}

impl<U: AuthenticationUser> SecondFactor<U> {
    pub(crate) const fn new(user: U) -> Self {
        Self {
            user,
            first: Factor::Password,
            identity: None,
        }
    }

    /// The same, after `first` took the password's place.
    pub(crate) fn after(self, first: Factor) -> Self {
        Self { first, ..self }
    }

    /// The same, after the linked account `identity` took the password's place.
    pub(crate) fn after_identity(self, identity: i64) -> Self {
        Self {
            first: Factor::SocialProvider,
            identity: Some(identity),
            ..self
        }
    }

    /// Notes in `session` that the account waits for its code, for five minutes, and how long the browser is to `stay`
    /// signed in once it has; gives the session a new ID.
    ///
    /// # Errors
    ///
    /// Fails when the session can't be regenerated.
    pub fn ask(self, session: &Session, stay: Stay) -> laravel::Result<()> {
        session.put(
            KEY,
            Waiting {
                user: self.user.auth_id(),
                email: EmailAddress::parse(self.user.email())?,
                until: Timestamp::from(laravel::now() + LASTS_MINUTES.minutes()),
                remember: stay == Stay::ThirtyDays,
                first: self.first,
                identity: self.identity,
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

/// Recovery codes a browser sees once, right after signing in.
#[derive(Debug)]
pub(crate) enum ShowOnce {
    /// The code that replaced the recovery code it signed in with.
    Replacement(String),
    /// The first set of an account that had none.
    FirstSet(RecoveryCodes),
}

/// Where a browser that just signed in with new recovery codes goes, on its way to `to`: its next page shows them.
/// With the `ui` feature that is the package's page, which then leads on to `to`.
pub(crate) fn show_first(session: &Session, shown: &ShowOnce, to: String) -> laravel::Result<String> {
    match shown {
        ShowOnce::Replacement(code) => flash_recovery_code(session, code)?,
        ShowOnce::FirstSet(codes) => super::flash_recovery_codes(session, codes)?,
    }
    #[cfg(feature = "ui")]
    {
        session.put(AFTER_NEW_CODE, to);
        laravel::url::route(new_code, ())
    }
    #[cfg(not(feature = "ui"))]
    Ok(to)
}

/// Where the page with the new recovery code leads on to.
#[cfg(feature = "ui")]
const AFTER_NEW_CODE: &str = "authentication.after_new_code";

/// The page right after signing in with new recovery codes.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/authentication/NewRecoveryCode")]
struct NewRecoveryCodePage {
    /// The new codes, shown this once.
    codes: Vec<String>,
    /// Whether they are the account's first set rather than the one code that replaced the code used.
    first_set: bool,
    /// Where the browser was on its way to.
    next: String,
}

/// `GET /new-recovery-code`, with the `ui` feature: the recovery codes this browser got on signing in, once.
///
/// That is the code that replaced the one it signed in with, or the first set of an account that had none; then the
/// browser goes on. Without any, it goes home.
///
/// # Errors
///
/// Fails when the home page has no route.
#[cfg(feature = "ui")]
pub async fn new_code(session: Session, home: Inject<Home>) -> laravel::Result<Response> {
    let next = session.pull::<String>(AFTER_NEW_CODE).map_or_else(|| home.url(), Ok)?;
    let page = match (new_recovery_code(&session), super::new_recovery_codes(&session)) {
        (Some(code), _) => NewRecoveryCodePage {
            codes: vec![code],
            first_set: false,
            next,
        },
        (None, Some(codes)) => NewRecoveryCodePage {
            codes,
            first_set: true,
            next,
        },
        (None, None) => return Ok(Redirect::to(next).into_response()),
    };

    Ok(crate::ui::of_the_account(page.render()).into_response())
}

/// Where a browser goes after the right password of an account with a second factor: the application's page that
/// asks for the code and posts it to `POST /two-factor-challenge`.
#[cfg(not(feature = "ui"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as with the `ui` feature, where it can fail"
)]
pub(crate) fn page() -> laravel::Result<String> {
    Ok(laravel::url::to(PAGE))
}

/// Where a browser goes after the right password of an account with a second factor: the package's page that asks
/// for the code.
#[cfg(feature = "ui")]
pub(crate) fn page() -> laravel::Result<String> {
    laravel::url::route(create, ())
}

/// The page that asks for the code.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/authentication/TwoFactorChallenge")]
struct ChallengePage {
    /// Where the form sends the code, and where `DELETE` gives up.
    action: String,
    /// Whether the account's authenticator app gives codes; without it, only a recovery code fits.
    app: bool,
    /// Where one of the account's passkeys takes the code's place, if it has any.
    passkey: Option<crate::security::PasskeyLinks>,
}

/// `GET /two-factor-challenge`, with the `ui` feature: the page that asks for the code, while a sign-in waits for one;
/// otherwise the browser goes to the login.
///
/// # Errors
///
/// Fails when the routes aren't mounted.
#[cfg(feature = "ui")]
pub async fn create(session: Session, links: Inject<crate::ui::Links>) -> laravel::Result<Response> {
    let Some(waiting) = session.get::<Waiting>(KEY) else {
        return Ok(Redirect::to(links.login()?).into_response());
    };
    #[cfg(feature = "passkeys")]
    let passkey = (crate::passkeys::count(waiting.user).await? > 0 && crate::methods::passkeys_available())
        .then(|| links.challenge_passkey())
        .transpose()?;
    #[cfg(not(feature = "passkeys"))]
    let passkey = None;

    Ok(ChallengePage {
        action: links.challenge()?,
        app: super::is_on(waiting.user).await?,
        passkey,
    }
    .render()
    .into_response())
}

/// `DELETE /two-factor-challenge`: gives up the sign-in that waits for its code. A browser goes to the login, a JSON
/// client gets `204`.
///
/// # Errors
///
/// Fails when the login has no route.
pub async fn destroy<U: AuthenticationUser>(session: Session, request: Request) -> laravel::Result<Response> {
    session.forget(KEY);

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    Ok(Redirect::to(laravel::url::route(sessions::store::<U>, ())?).into_response())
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
    let Some(WaitingFor { user, stay, first }) = waiting::<U>(&session).await? else {
        give_up(&session);
        invalid!(code => lang::get!(EXPIRED));
    };
    let origin = Origin::of(request);

    let checking = async {
        let checked = super::check(&user, &input.code, request).await?;
        let first_set = if checked == Checked::App {
            super::missing_codes(&user, &origin).await?
        } else {
            None
        };
        Ok((checked, first_set))
    };
    let Some((checked, first_set)) = login::unless_gone::<U, _>(user.auth_id(), checking).await? else {
        give_up(&session);
        invalid!(code => lang::get!(EXPIRED));
    };
    let (factor, shown) = match checked {
        Checked::App => (Factor::AuthenticatorApp, first_set.map(ShowOnce::FirstSet)),
        Checked::Recovery { replacement } => (Factor::RecoveryCode, Some(ShowOnce::Replacement(replacement))),
        Checked::Wrong => invalid!(code => lang::get!(WRONG_CODE)),
        Checked::Throttled(throttled) => return throttle::refuse(request, "code", throttled, TooMany::SignIns),
    };
    give_up(&session);

    let device = device::known(request, Some(&user)).await?;
    let verified = Verified::new(user, vec![first, factor], device, origin).stay_signed_in(stay);

    sessions::signed_in(verified, &auth, &session, &home, request, shown).await
}

/// A sign-in that waits for its second factor.
pub(crate) struct WaitingFor<U> {
    pub(crate) user: U,
    /// How long the browser is to stay signed in.
    pub(crate) stay: Stay,
    /// What came before: the password, or a link in its place.
    pub(crate) first: Factor,
}

/// Forgets the sign-in that waits for its second factor in `session`.
pub(crate) fn give_up(session: &Session) {
    session.forget(KEY);
}

/// The sign-in that waits for its second factor in `session`, if its account still may sign in with one.
pub(crate) async fn waiting<U: AuthenticationUser>(session: &Session) -> laravel::Result<Option<WaitingFor<U>>> {
    let Some(waiting) = session.get::<Waiting>(KEY) else {
        return Ok(None);
    };
    if waiting.until < Timestamp::from(laravel::now()) {
        return Ok(None);
    }
    let Some(user) = U::find_by_email(&waiting.email).await? else {
        return Ok(None);
    };
    // Unlinked meanwhile, or its provider switched off: it took the password's place and no longer does.
    if let Some(identity) = waiting.identity
        && !crate::identities::still_signs_in(waiting.user, identity).await?
    {
        return Ok(None);
    }
    let still = user.auth_id() == waiting.user && user.may_sign_in() && has_second_factor(waiting.user).await?;

    Ok(still.then_some(WaitingFor {
        user,
        stay: Stay::from_checkbox(waiting.remember),
        first: waiting.first,
    }))
}

/// Spends the account's recovery code in row `spent` and gives it a new one in its place, logged and dispatched, all in
/// one transaction that holds the account: when anything of it fails, the code stays unspent. Tells the owner
/// afterwards, without the code. `None` when another request spent the code first.
pub(crate) async fn replace_recovery_code<U: AuthenticationUser>(
    user: &U,
    spent: i64,
    origin: &Origin,
) -> laravel::Result<Option<String>> {
    let user_id = user.auth_id();
    let new_code = codes::NewCode::hashed().await?;
    let replaced = crate::account_lock::holding_the_account(user_id, async |_| {
        if !codes::use_up(user_id, spent).await? {
            return Ok(None);
        }
        let code = match new_code.store(user_id).await? {
            Some(code) => code,
            None => another_code(user_id).await?,
        };
        security_log::record(user_id, Kind::RecoveryCodeUsed, origin).await?;
        RecoveryCodeUsed { user_id }.dispatch().await?;

        Ok(Some(code))
    })
    .await?;
    if replaced.is_some() {
        notify(user, TwoFactorNews::RecoveryCodeUsed).await?;
    }

    Ok(replaced)
}

/// Stores a new recovery code for the account in place of one whose selector another of its codes has.
async fn another_code(user_id: i64) -> laravel::Result<String> {
    loop {
        if let Some(code) = codes::NewCode::hashed().await?.store(user_id).await? {
            return Ok(code);
        }
    }
}
