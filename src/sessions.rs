//! `POST /login` and `POST /logout`: signing in with a password and signing out.

use laravel::auth::{Auth, Passwords};
use laravel::cookie::Cookie;
use laravel::hash::Password;
use laravel::lang;
use laravel::prelude::*;
use laravel::validation::{InvalidInput, ValidRequest, invalid};

use crate::events::SignedOut;
use crate::login::{self, Attempted, Stay};
use crate::reported::reported;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::{self, Throttled, TooMany};
use crate::two_factor::challenge::ShowOnce;
use crate::{AuthenticationUser, EmailAddress, Home, SecurityContact, passwords, remember, two_factor};

/// The message for every failed sign-in, whatever the reason.
pub const FAILED: &str = "These credentials do not match our records.";

/// The message for an account that proved who it is, such as with its password, but may not sign in.
pub const MAY_NOT_SIGN_IN: &str = "This account is deactivated. Ask whoever looks after this application.";

/// The message after too many tries to sign in, with the seconds to wait for `:seconds`: a password, a code or a
/// passkey at the login, or a link that signs in.
pub const THROTTLED: &str = "Too many login attempts. Please try again in :seconds seconds.";

/// [`THROTTLED`] when one second is left.
pub const THROTTLED_ONE_SECOND: &str = "Too many login attempts. Please try again in 1 second.";

/// The message after too many tries to confirm, with the seconds to wait for `:seconds`: the password or a passkey for
/// sudo, the first code of an authenticator app, the password that confirms a sign-up.
pub const CONFIRMATIONS_THROTTLED: &str = "Too many tries to confirm. Please try again in :seconds seconds.";

/// [`CONFIRMATIONS_THROTTLED`] when one second is left.
pub const CONFIRMATIONS_THROTTLED_ONE_SECOND: &str = "Too many tries to confirm. Please try again in 1 second.";

/// The message after too many requests that cost work or send a mail, with the seconds to wait for `:seconds`: a link
/// by mail, a sign-up, a password set with a link, a new password, new recovery codes.
pub const REQUESTS_THROTTLED: &str = "Too many requests. Please try again in :seconds seconds.";

/// [`REQUESTS_THROTTLED`] when one second is left.
pub const REQUESTS_THROTTLED_ONE_SECOND: &str = "Too many requests. Please try again in 1 second.";

/// Where the framework keeps the page a guest was sent to the login from. Private in laravel-rust 0.7.
const INTENDED: &str = "url.intended";

/// The login form.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Login {
    #[validate(required, email)]
    email: EmailAddress,
    #[validate(required)]
    password: Password,
    /// The box "Stay signed in".
    #[serde(default)]
    remember: bool,
}

/// Marks, for the next page, a browser signed out because its account may no longer sign in.
pub(crate) const DEACTIVATED: &str = "authentication.deactivated";

/// Marks, for the next page, a browser signed out because its password appeared in a data breach.
pub(crate) const KNOWN_PASSWORD: &str = "authentication.known_password";

/// The login page.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/authentication/Login")]
struct LoginPage {
    /// Whether this browser was just signed out because its account may no longer sign in, such as a deactivated one.
    deactivated: bool,
    /// Whether this browser was just signed out because its password appeared in a data breach; a link to choose a new
    /// one went out by mail.
    known_password: bool,
    /// Where the form signs in.
    action: String,
    /// The page that mails a link to choose a new password, while resetting is on.
    forgot_password: Option<String>,
    /// The page to sign up on, while registration is open.
    register: Option<String>,
    /// The page that mails a link to sign in with, while the settings allow one.
    magic_link: Option<String>,
    /// Where a passkey signs in without an address, while the settings allow it.
    passkey: Option<crate::security::PasskeyLinks>,
    /// The providers to sign in with, while the settings allow any; `POST` takes `remember` along.
    providers: Vec<crate::security::ProviderLink>,
}

/// `GET /login`, with the `ui` feature: the login page, where `Authenticate` sends guests once the application
/// discovers the package's pages.
///
/// # Errors
///
/// Fails when the settings can't be read.
#[cfg(feature = "ui")]
#[laravel::auth::page(login)]
pub async fn create(session: Session, links: Inject<crate::ui::Links>) -> laravel::Result<laravel::inertia::Page> {
    let methods = crate::Methods::in_effect().await?;
    #[cfg(feature = "passkeys")]
    let passkey = (methods.passkeys() && crate::methods::passkeys_available())
        .then(|| links.login_passkey())
        .transpose()?;
    #[cfg(not(feature = "passkeys"))]
    let passkey = None;

    Ok(LoginPage {
        deactivated: session.get::<bool>(DEACTIVATED).unwrap_or_default(),
        known_password: session.get::<bool>(KNOWN_PASSWORD).unwrap_or_default(),
        action: links.login()?,
        forgot_password: methods.password_reset().then(|| links.forgot_password()).transpose()?,
        register: methods.registration().then(|| links.register()).transpose()?,
        magic_link: (methods.magic_link() != crate::MagicLink::Off)
            .then(|| links.magic_link())
            .transpose()?,
        passkey,
        providers: crate::social::sign_in_links(&methods).await?,
    }
    .render()
    // A session ended elsewhere, by a theft or an administrator, left the key to the account's pages in this
    // browser's history; the login is where its next request lands, so the key is dropped there.
    .clear_history())
}

/// `POST /login`: signs in with an address and a password.
///
/// A browser goes on to the page it was sent to the login from, if it is one of the application's, or else home; a JSON
/// client gets `204`. A failed try puts [`FAILED`] on `email`, the right password of an account that may not sign in
/// [`MAY_NOT_SIGN_IN`], too many tries [`THROTTLED`] (a JSON client gets `429` with `Retry-After`). A right password
/// that attackers know signs nobody in and gets the same answer as a wrong one, so it confirms nothing to whoever tries
/// leaked pairs; only the owner learns why, by a mail with a link to choose a new one, sent after the answer.
///
/// # Errors
///
/// Fails as described, and when the sign-in can't be checked or stored.
pub async fn store<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    passwords: Passwords<U>,
    contact: Inject<SecurityContact>,
    login: ValidRequest<Login>,
) -> laravel::Result<Response> {
    let request = login.request();
    let verified = match login::attempt::<U>(request, &login.email, &login.password).await? {
        Attempted::Verified(verified) => verified,
        Attempted::Failed => invalid!(email => lang::get!(FAILED)),
        Attempted::MayNotSignIn => invalid!(email => lang::get!(MAY_NOT_SIGN_IN)),
        Attempted::KnownToAttackers(known) => {
            let email = known.user().email().to_owned();
            let contact = (*contact).clone();
            laravel::task::background(async move {
                passwords::send_known_password_link(&passwords, &email, contact).await
            })?;
            invalid!(email => lang::get!(FAILED));
        }
        Attempted::SecondFactor(needed) => {
            needed.ask(&session, Stay::from_checkbox(login.remember))?;
            if request.wants_json() {
                return Ok(Json(serde_json::json!({ "two_factor": true })).into_response());
            }
            return Ok(Redirect::to(two_factor::challenge::page()?).into_response());
        }
        Attempted::Throttled { seconds } => {
            return throttle::refuse(request, "email", Throttled { seconds }, TooMany::SignIns);
        }
    };

    signed_in(
        verified.stay_signed_in(Stay::from_checkbox(login.remember)),
        &auth,
        &session,
        &home,
        request,
        None,
    )
    .await
}

/// Signs `verified` in: a JSON client gets `204`, a browser goes on to the page it was sent to the login from, if it
/// is one of the application's, or else home. Both get the cookie of a known device. A recovery code that replaced
/// the one used comes to a JSON client in the answer and to a browser in the session, for the next page. An account
/// deleted meanwhile gets the answer to a wrong password, on the login page.
pub(crate) async fn signed_in<U: AuthenticationUser>(
    verified: login::Verified<U>,
    auth: &Auth<U>,
    session: &Session,
    home: &Home,
    request: &Request,
    shown: Option<ShowOnce>,
) -> laravel::Result<Response> {
    let wants_json = request.wants_json();
    let origin = request.origin();

    // A fresh sign-in replaces what this browser remembered, also for another account.
    remember::forget_this(request).await?;
    let Some(logged_in) = verified.login_unless_gone(auth, session).await? else {
        return failed::<U>(wants_json);
    };
    if wants_json {
        let answer = match shown {
            Some(ShowOnce::Replacement(code)) => Json(serde_json::json!({ "recovery_code": code })).into_response(),
            Some(ShowOnce::FirstSet(codes)) => Json(serde_json::json!({ "recovery_codes": codes })).into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        };
        return Ok(remembered(answer.with_cookie(logged_in.device), logged_in.remember));
    }
    let to = next_page(session, home, &origin, shown.as_ref())?;

    let answer = Redirect::to(to).with_cookie(logged_in.device).into_response();
    Ok(remembered(answer, logged_in.remember))
}

/// The answer to a sign-in that failed after its last step. A browser goes to the login page, which shows the message:
/// the page it comes from, such as the one for the code, has nothing left to ask.
pub(crate) fn failed<U: AuthenticationUser>(wants_json: bool) -> laravel::Result<Response> {
    let failed = InvalidInput::new().with("email", lang::get!(FAILED));
    if wants_json {
        return Err(failed.into());
    }

    Ok(Redirect::to(laravel::url::route(store::<U>, ())?)
        .with_errors(&failed)
        .into_response())
}

/// Signs `verified` in for a page's script, which asked the browser for a passkey and goes on by itself: `200` with
/// `redirect`, where it goes next, as [`signed_in`] would send a browser there, and the cookie of a known device.
#[cfg(feature = "passkeys")]
pub(crate) async fn signed_in_for_script<U: AuthenticationUser>(
    verified: login::Verified<U>,
    auth: &Auth<U>,
    session: &Session,
    home: &Home,
    request: &Request,
    shown: Option<ShowOnce>,
) -> laravel::Result<Response> {
    let origin = request.origin();
    remember::forget_this(request).await?;
    let Some(logged_in) = verified.login_unless_gone(auth, session).await? else {
        invalid!(passkey => lang::get!(crate::passkeys::FAILED));
    };
    let to = next_page(session, home, &origin, shown.as_ref())?;

    let answer = Json(serde_json::json!({ "redirect": to }))
        .into_response()
        .with_cookie(logged_in.device);
    Ok(remembered(answer, logged_in.remember))
}

/// Where a browser goes once signed in: the page it was sent to the login from, if it is one of the application's on
/// `origin`, or else home; by way of the page that shows new recovery codes, if there are any.
fn next_page(session: &Session, home: &Home, origin: &str, shown: Option<&ShowOnce>) -> laravel::Result<String> {
    let to = session
        .pull::<String>(INTENDED)
        .and_then(|url| own_page(origin, &url))
        .map_or_else(|| home.url(), Ok)?;

    match shown {
        Some(shown) => two_factor::challenge::show_first(session, shown, to),
        None => Ok(to),
    }
}

/// `answer` with the cookie that keeps the browser signed in, or without an earlier one.
fn remembered(answer: Response, cookie: Option<Cookie>) -> Response {
    match cookie {
        Some(cookie) => answer.with_cookie(cookie),
        None => answer.without_cookie(remember::removed()),
    }
}

/// `POST /logout`: signs out this browser. A browser goes to `/`, a JSON client gets `204`.
///
/// # Errors
///
/// Fails when the session can't be ended.
pub async fn destroy<U: AuthenticationUser>(auth: Auth<U>, request: Request) -> laravel::Result<Response> {
    let signed_in = auth.id().await?;
    // Only this browser: others stay signed in, also those that stay signed in.
    remember::forget_this(&request).await?;
    auth.logout().await?;
    // After it, and reported: neither the log nor a listener keeps anyone signed in who wants out.
    if let Some(user_id) = signed_in {
        reported(security_log::record(user_id, Kind::SignedOut, &Origin::of(&request))).await;
        reported(SignedOut { user_id }.dispatch()).await;
    }

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT
            .into_response()
            .without_cookie(remember::removed()));
    }

    // The pages of the account stay in the browser's history, encrypted with a key the next page drops.
    #[cfg(feature = "ui")]
    laravel::inertia::clear_history()?;
    Ok(Redirect::to("/").without_cookie(remember::removed()).into_response())
}

/// `url` when it is a page of this application, on `origin`: never another site, also not one written so a browser
/// reads it as another site, such as `//evil.example` or `/\evil.example`.
pub(crate) fn own_page(origin: &str, url: &str) -> Option<String> {
    let path = url.strip_prefix(origin)?;
    let starts_well = path.starts_with('/') && !path.starts_with("//") && !path.starts_with("/\\");

    starts_well.then(|| url.to_owned())
}

#[cfg(test)]
mod tests {
    use super::own_page;

    const ORIGIN: &str = "https://app.example";

    #[test]
    fn a_page_of_the_application_is_kept() {
        assert_eq!(
            own_page(ORIGIN, "https://app.example/users?page=2").as_deref(),
            Some("https://app.example/users?page=2")
        );
    }

    #[test]
    fn open_redirects_are_refused() {
        for url in [
            "https://evil.example/",
            "https://app.example.evil.example/",
            "https://app.example@evil.example/",
            "https://app.example//evil.example",
            "https://app.example/\\evil.example",
            "//evil.example",
            "/\\evil.example",
            "https:evil.example",
            "http://app.example/",
        ] {
            assert_eq!(own_page(ORIGIN, url), None, "{url}");
        }
    }
}
