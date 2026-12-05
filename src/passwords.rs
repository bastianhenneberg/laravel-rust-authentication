//! A new password: chosen by the signed-in owner with `PUT /password`, or after forgetting it, where
//! `POST /forgot-password` mails a link and `PUT /reset-password` sets the new password with it.
//!
//! The link carries its token and the address in the fragment, `/reset-password#token=…&email=…`, which no browser
//! sends to a server: neither request logs nor proxies see it, and the page sends both in the body. It is built from
//! `APP_URL`, never from the request's host. A reset signs nobody in, so it can't skip a second factor; it makes the
//! browser it happened in a known device, because whoever reads the mail is the owner.

use laravel::auth::{Auth, Passwords};
use laravel::db;
use laravel::hash::Password;
use laravel::mail::{self, Mailable};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::validation::{InvalidInput, ValidRequest, invalid};

use crate::events::PasswordChanged;
use crate::mail::{PasswordChangedNotice, ResetPasswordLink};
use crate::password_rules::{Context, normalized, refusal};
use crate::security_log::{self, Kind, Origin};
use crate::sudo::{self, Sudo};
use crate::{AuthenticationUser, EmailAddress, Methods, SecurityContact, device, throttle, toast};

/// How long a reset link waits at least before a new one replaces it.
const LINK_LASTS_AT_LEAST_MINUTES: i64 = 15;

/// The message for a link that doesn't work: wrong, used, replaced, older than 60 minutes, or for another address.
pub const INVALID_LINK: &str = "This link to choose a new password doesn't work any more. Ask for a new one.";

/// The address to send a link to.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Forgotten {
    #[validate(required, email)]
    email: EmailAddress,
}

/// The new password, with the token and the address from the link's fragment.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct NewPassword {
    #[validate(required)]
    token: String,
    #[validate(required, email)]
    email: EmailAddress,
    #[validate(required, password(min = 15), confirmed)]
    password: Password,
}

/// A new password for the signed-in account.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct ChangedPassword {
    #[validate(required, password(min = 15), confirmed)]
    password: Password,
}

/// `PUT /password`, among the account's routes: sets a new password for the signed-in account, after it confirmed its
/// password in the last 15 minutes.
///
/// Signs out every other session and makes every other device new; this browser stays signed in and known. Mails the
/// owner. A JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// Without a confirmation, `423` for a JSON client, or [`sudo::REQUIRED`] on `password`.
pub async fn change<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    contact: Inject<SecurityContact>,
    chosen: ValidRequest<ChangedPassword>,
) -> laravel::Result<Response> {
    let request = chosen.request();
    let Some(user) = auth.user().await? else {
        return Err(laravel::abort(401));
    };
    let Some(sudo) = Sudo::current(&session, &user) else {
        return sudo::required(request);
    };

    let origin = Origin::of(request);
    if let Some(refusal) = refusal(&chosen.password, &context_of(&user), Some(user.auth_id()), &origin).await? {
        invalid!(password => refusal);
    }
    let changed = db::transaction(async |_| {
        auth.update_password(&normalized(&chosen.password)).await?;
        let Some(changed) = auth.user().await? else {
            return Err(laravel::abort(401));
        };
        device::forget_all(&changed).await?;
        crate::revoke::drop_reset_link(changed.auth_id()).await?;
        security_log::record(sudo.user().auth_id(), Kind::PasswordChanged, &origin).await?;
        PasswordChanged {
            user_id: changed.auth_id(),
        }
        .dispatch()
        .await?;

        Ok(changed)
    })
    .await?;

    mail::to(changed.email())
        .queue(PasswordChangedNotice::new(
            changed.mail_locale(),
            &origin,
            (*contact).clone(),
        ))
        .await?;
    let known = device::remember(&changed).await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response().with_cookie(known));
    }

    toast::success("authentication.toasts.password_changed")?;
    Ok(Redirect::back().with_cookie(known).into_response())
}

/// A page for guests that sends a form to `action` and links back to the login.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/authentication/ForgotPassword")]
struct ForgotPasswordPage {
    /// Where the form asks for the link.
    action: String,
    /// The login page.
    login: String,
}

/// The page the link in the mail opens. It reads the token and the address from the fragment and sends both in the
/// body.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/authentication/ResetPassword")]
struct ResetPasswordPage {
    /// Where the form sets the new password, with `PUT`.
    action: String,
    /// The page to ask for a new link.
    forgot_password: String,
}

/// `GET /forgot-password`, with the `ui` feature: the page that mails a link to choose a new password.
///
/// # Errors
///
/// `404` while resetting is switched off.
#[cfg(feature = "ui")]
pub async fn create(links: Inject<crate::ui::Links>) -> laravel::Result<laravel::inertia::Page> {
    switched_on().await?;

    Ok(ForgotPasswordPage {
        action: links.forgot_password()?,
        login: links.login()?,
    }
    .render())
}

/// `GET /reset-password`, with the `ui` feature: the page the link in the mail opens, without the token, which stays
/// in the fragment. It sends no `Referer` anywhere.
///
/// # Errors
///
/// `404` while resetting is switched off.
#[cfg(feature = "ui")]
pub async fn edit(links: Inject<crate::ui::Links>) -> laravel::Result<Response> {
    switched_on().await?;

    Ok(ResetPasswordPage {
        action: links.reset_password()?,
        forgot_password: links.forgot_password()?,
    }
    .render()
    .into_response()
    .with_header("referrer-policy", "no-referrer"))
}

/// `POST /forgot-password`: mails a link to choose a new password, if an account that may sign in has the address.
///
/// Answers the same for every address (a JSON client gets `202`), and as fast: the account is looked up and the mail
/// queued after the answer went out, so its time tells nobody who has an account. One link a minute per account, six
/// requests a minute per client.
///
/// # Errors
///
/// `404` while resetting is switched off; fails when the mail can't be queued.
pub async fn store<U: AuthenticationUser>(
    passwords: Passwords<U>,
    contact: Inject<SecurityContact>,
    forgotten: ValidRequest<Forgotten>,
) -> laravel::Result<Response> {
    switched_on().await?;
    let request = forgotten.request();
    if let Some(throttled) = throttle::client(request, "forgot-password").await? {
        return throttle::refuse(request, "email", throttled);
    }

    // Not a queued job: the framework makes the token only in a request, and keeps it out of plain job payloads...
    let email = forgotten.email.as_str().to_owned();
    let contact = (*contact).clone();
    laravel::task::background(async move {
        send_link(&passwords, &email, |user: &U, url| {
            ResetPasswordLink::new(user.mail_locale(), url, contact.clone())
        })
        .await
    })?;

    if request.wants_json() {
        return Ok(StatusCode::ACCEPTED.into_response());
    }

    toast::success("authentication.toasts.reset_link_sent")?;
    Ok(Redirect::back().into_response())
}

/// `PUT /reset-password`: sets the new password, if the link works and the account may sign in.
///
/// Ends every session of the account, makes every other device new and lifts the lock on new devices, mails the owner, and makes this browser
/// a known device; it signs nobody in. A browser goes to the login, a JSON client gets `204`.
///
/// # Errors
///
/// [`INVALID_LINK`] on `email` for a link that doesn't work; `404` while resetting is switched off.
pub async fn update<U: AuthenticationUser>(
    passwords: Passwords<U>,
    contact: Inject<SecurityContact>,
    chosen: ValidRequest<NewPassword>,
) -> laravel::Result<Response> {
    switched_on().await?;
    let request = chosen.request();
    if let Some(throttled) = throttle::client(request, "reset-password").await? {
        return throttle::refuse(request, "email", throttled);
    }
    let email = chosen.email.as_str();
    let Some(owner) = passwords
        .validate(email, &chosen.token)
        .await?
        .filter(AuthenticationUser::may_sign_in)
    else {
        invalid!(email => INVALID_LINK);
    };

    let origin = Origin::of(request);
    if let Some(refusal) = refusal(&chosen.password, &context_of(&owner), Some(owner.auth_id()), &origin).await? {
        invalid!(password => refusal);
    }
    let user = db::transaction(async |_| {
        let user = passwords
            .reset(email, &chosen.token, &normalized(&chosen.password))
            .await?;
        device::forget_all(&user).await?;
        security_log::record(user.auth_id(), Kind::PasswordReset, &origin).await?;
        PasswordChanged {
            user_id: user.auth_id(),
        }
        .dispatch()
        .await?;

        Ok(user)
    })
    .await
    .map_err(|error| {
        // Spent by a parallel reset in the meantime; the framework's message would be another...
        if error.is::<InvalidInput>() {
            InvalidInput::new().with("email", INVALID_LINK).into()
        } else {
            error
        }
    })?;

    mail::to(user.email())
        .queue(PasswordChangedNotice::new(
            user.mail_locale(),
            &origin,
            (*contact).clone(),
        ))
        .await?;
    let known = device::remember(&user).await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response().with_cookie(known));
    }

    toast::success("authentication.toasts.password_reset")?;
    Ok(Redirect::to(laravel::url::route(crate::sessions::store::<U>, ())?)
        .with_cookie(known)
        .into_response())
}

/// The link in the mail: the page's path on `APP_URL`, with the token and the address in the fragment.
fn link(page: &str, token: &str, email: &str) -> String {
    let fragment = form_urlencoded::Serializer::new(String::new())
        .append_pair("token", token)
        .append_pair("email", email)
        .finish();

    format!("{}#{fragment}", on_app_url(page))
}

/// `url` with the scheme and host of `APP_URL` in place of the request's: a forged `Host` header never makes a link
/// in a mail point elsewhere.
pub(crate) fn on_app_url(url: &str) -> String {
    let path = url
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|slash| &rest[slash..]))
        .unwrap_or("/");

    format!("{}{path}", laravel::config().app.url.trim_end_matches('/'))
}

async fn switched_on() -> laravel::Result<()> {
    laravel::abort_unless(Methods::current().await?.password_reset(), 404)
}

/// The words a new password of `user` may not lean on.
fn context_of<U: AuthenticationUser>(user: &U) -> Context {
    Context::of(Some(user.name()), user.email(), user.context_words())
}

/// Mails the account of `email`, if it may sign in, the link to choose a new password in the mail `mail` makes.
///
/// A new link replaces a waiting one only 15 minutes after it went out: whoever asks for links for someone else's
/// address can't spoil theirs before they had time to use it. The framework replaces a link with every new one.
pub(crate) async fn send_link<U, M>(
    passwords: &Passwords<U>,
    email: &str,
    mail: impl Fn(&U, String) -> M + Send + Sync,
) -> laravel::Result<()>
where
    U: AuthenticationUser,
    M: Mailable + 'static,
{
    let page = laravel::url::route(update::<U>, ())?;
    let one_per_window = Limit::per(1, LINK_LASTS_AT_LEAST_MINUTES.minutes());
    if rate_limit::attempt(&format!("authentication:reset-link:{email}"), one_per_window)
        .await?
        .is_err()
    {
        return Ok(());
    }

    passwords
        .send_reset_link_with(email, async |user, token| {
            // A deactivated account must not get back in this way...
            if !user.may_sign_in() {
                return Ok(());
            }
            let url = link(&page, &token, email);

            mail::to(user.email()).queue(mail(&user, url)).await
        })
        .await
}
