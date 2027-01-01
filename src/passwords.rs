//! A new password: chosen by the signed-in owner with `PUT /password`, or after forgetting it, where
//! `POST /forgot-password` mails a link and `PUT /reset-password` sets the new password with it.
//!
//! The link carries its token and the address in the fragment, `/reset-password#token=…&email=…`, which no browser
//! sends to a server: neither request logs nor proxies see it, and the page sends both in the body. It is built from
//! `APP_URL`, never from the request's host. A reset signs nobody in, so it can't skip a second factor; it makes the
//! browser it happened in a known device, because whoever reads the mail is the owner.

use laravel::auth::{Auth, Passwords};
use laravel::console::Console;
use laravel::db;
use laravel::hash::Password;
use laravel::lang;
use laravel::mail::{self, Mailable};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::validation::{InvalidInput, ValidRequest, invalid};

use crate::devices::AgentAccess;
use crate::events::{FirstPasswordLinkSent, PasswordChanged};
use crate::first_password::OpenLink;
pub use crate::first_password::{CONSOLE_LINK_MINUTES, ConsoleLink};
use crate::full_page::full_page;
use crate::mail::{KnownPasswordLink, PasswordChangedNotice, ResetPasswordLink};
use crate::password_rules::{Context, normalized, refusal};
use crate::security_log::{self, Kind, Origin};
use crate::sudo::{self, Sudo};
use crate::throttle::TooMany;
use crate::{
    AuthenticationUser, EmailAddress, ManageProof, Methods, SecurityContact, account_lock, device, identities,
    own_password, throttle, toast,
};

/// How long a reset link waits at least before a new one replaces it.
const LINK_LASTS_AT_LEAST_MINUTES: i64 = 15;

/// The message for a link that doesn't work: wrong, used, replaced, older than 60 minutes, or for another address.
pub const INVALID_LINK: &str = "This link to choose a new password doesn't work any more. Ask for a new one.";

/// [`INVALID_LINK`] for a link to a first password: its owner can't make a new one, so they ask whoever gave it.
pub const INVALID_FIRST_PASSWORD_LINK: &str =
    "This link to a first password doesn't work any more. Ask for a new link.";

/// The address to send a link to.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Forgotten {
    #[validate(required, email)]
    email: EmailAddress,
}

/// The new password, with the token and the address from the link's fragment.
#[laravel::input]
#[validate(anyone)]
pub struct NewPassword {
    #[validate(required)]
    token: String,
    #[validate(required, email)]
    email: EmailAddress,
    #[validate(required, password(min = 15), confirmed)]
    password: Password,
    /// The link is one to a first password (`first=1`), which only changes the words of a refusal.
    #[serde(default)]
    first: bool,
}

/// Without the token, which sets the account's password, the password and the address.
impl std::fmt::Debug for NewPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewPassword")
            .field("first", &self.first)
            .finish_non_exhaustive()
    }
}

impl NewPassword {
    fn invalid_link(&self) -> &'static str {
        if self.first {
            INVALID_FIRST_PASSWORD_LINK
        } else {
            INVALID_LINK
        }
    }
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
/// owner. A JSON client gets `204`, a browser goes back. Each try costs a hash, a question to the breach service and a
/// mail, so one client gets six a minute for an account (OWASP ASVS 2.4.1).
///
/// # Errors
///
/// Without a confirmation, `423` for a JSON client, or [`sudo::REQUIRED`] on `password`; too many tries
/// [`REQUESTS_THROTTLED`](crate::sessions::REQUESTS_THROTTLED) on `password` (a JSON client gets `429`).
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
    let Some(_sudo) = Sudo::current(&session, &user) else {
        return sudo::required(request);
    };
    if let Some(throttled) = throttle::client(request, "password-change", &user.auth_id().to_string()).await? {
        return throttle::refuse(request, "password", throttled, TooMany::Requests);
    }

    let origin = Origin::of(request);
    if let Some(refusal) = refusal(&chosen.password, &context_of(&user), Some(user.auth_id()), &origin).await? {
        invalid!(password => lang::get!(refusal));
    }
    let changed = db::transaction(async |_| {
        auth.update_password(&normalized(&chosen.password)).await?;
        let Some(changed) = auth.user().await? else {
            return Err(laravel::abort(401));
        };
        password_set(&changed, Kind::PasswordChanged, &origin).await?;

        Ok(changed)
    })
    .await?;

    notify(&changed, &origin, &contact).await?;
    let known = device::remember(&changed).await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response().with_cookie(known));
    }

    toast::success(if laravel::resolve::<AgentAccess>().await?.ends_with_changes {
        "authentication.toasts.password_changed_and_agents_ended"
    } else {
        "authentication.toasts.password_changed"
    })?;
    Ok(Redirect::back().with_cookie(known).into_response())
}

/// Mails the owner that `user` has a new password, once it is stored.
async fn notify<U: AuthenticationUser>(user: &U, origin: &Origin, contact: &SecurityContact) -> laravel::Result<()> {
    let agents = *laravel::resolve::<AgentAccess>().await?;

    mail::to(user.email())
        .queue(PasswordChangedNotice::new(
            user.mail_locale(),
            origin,
            contact.clone(),
            identities::linked_providers(user).await?,
            agents,
        ))
        .await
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
    /// The page to ask for a new link, while resetting is switched on.
    forgot_password: Option<String>,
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

/// `GET /reset-password`, with the `ui` feature: the page the link in the mail opens.
///
/// It comes without the token, which stays in the fragment, and sends no `Referer` anywhere. It is also there while
/// resetting is switched off, for the link to a first password.
///
/// # Errors
///
/// Fails when the settings can't be read.
#[cfg(feature = "ui")]
pub async fn edit(links: Inject<crate::ui::Links>) -> laravel::Result<Response> {
    let forgot_password = if Methods::in_effect().await?.password_reset() {
        Some(links.forgot_password()?)
    } else {
        None
    };

    Ok(ResetPasswordPage {
        action: links.reset_password()?,
        forgot_password,
    }
    .render()
    .into_response()
    .with_header("referrer-policy", "no-referrer"))
}

/// `POST /forgot-password`: mails a link to choose a new password, if an account that may sign in has the address.
///
/// Answers the same for every address (a JSON client gets `202`), and as fast: the account is looked up and the mail
/// queued after the answer went out, so its time tells nobody who has an account. One link in 15 minutes per account,
/// six requests a minute per address and client, 30 per client in all.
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
    if let Some(throttled) = throttle::client(request, "forgot-password", forgotten.email.as_str()).await? {
        return throttle::refuse(request, "email", throttled, TooMany::Requests);
    }

    // Not a queued job: the framework makes the token only in a request, and keeps it out of plain job payloads.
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

/// What a new password of `user` sets off, in the transaction that stores it: every device of the account turns new,
/// every link that sets a password or signs in without one goes, and the change is logged as `kind`, the owner's own
/// change or a reset by a link, and announced.
async fn password_set<U: AuthenticationUser>(user: &U, kind: Kind, origin: &Origin) -> laravel::Result<()> {
    let user_id = user.auth_id();
    device::forget_all(user).await?;
    crate::revoke::drop_reset_link(user_id).await?;
    crate::magic_link::drop_open(user_id).await?;
    crate::first_password::drop_open(user_id).await?;
    security_log::record(user_id, kind, origin).await?;
    PasswordChanged {
        user_id,
        by_link: kind == Kind::PasswordReset,
    }
    .dispatch()
    .await
}

/// `PUT /reset-password`: sets the new password, if the link works and the account may sign in.
///
/// Ends every session of the account, makes every other device new and lifts the lock on new devices, mails the owner,
/// and makes this browser a known device; it signs nobody in. A browser goes to the login, a JSON client gets `204`.
/// The page's own Inertia visit loads the login as a new page, which leaves the token and the page's `Referrer-Policy`
/// behind.
///
/// # Errors
///
/// [`INVALID_LINK`] on `email` for a link that doesn't work, [`INVALID_FIRST_PASSWORD_LINK`] for one the page opened
/// as a first password's; `404` while resetting is switched off, unless the link is one to the first password of an
/// account that [awaits it](AuthenticationUser::awaits_first_password), mailed or
/// [made at the console](first_password_link_at_console), or the page opened it as such.
pub async fn update<U: AuthenticationUser>(
    passwords: Passwords<U>,
    contact: Inject<SecurityContact>,
    chosen: ValidRequest<NewPassword>,
) -> laravel::Result<Response> {
    let resetting = Methods::current().await?.password_reset();
    let request = chosen.request();
    if let Some(throttled) = throttle::client(request, "reset-password", chosen.email.as_str()).await? {
        return throttle::refuse(request, "email", throttled, TooMany::Requests);
    }
    let email = chosen.email.as_str();
    let mailed = passwords
        .validate(email, &chosen.token)
        .await?
        .filter(AuthenticationUser::may_sign_in);
    let mailed = match mailed {
        Some(owner) if resetting || !own_password::is_set(&owner).await? => Some(owner),
        _ => None,
    };
    let (owner, made_at_console) = if let Some(owner) = mailed {
        (owner, None)
    } else {
        let Some((link, owner)) = OpenLink::find::<U>(&chosen.token, email).await? else {
            laravel::abort_unless(resetting || chosen.first, 404)?;
            invalid!(email => lang::get!(chosen.invalid_link()));
        };
        (owner, Some(link))
    };

    let origin = Origin::of(request);
    if let Some(refusal) = refusal(&chosen.password, &context_of(&owner), Some(owner.auth_id()), &origin).await? {
        invalid!(password => lang::get!(refusal));
    }
    let user = db::transaction(async |_| {
        // Before the link's row: whoever deletes the account holds it first too, and its links after it.
        if !account_lock::hold_if_there(owner.auth_id()).await? {
            invalid!(email => lang::get!(chosen.invalid_link()));
        }
        let password = normalized(&chosen.password);
        let user = match &made_at_console {
            Some(link) => link.spend(&passwords, email, &password).await?,
            None => passwords.reset(email, &chosen.token, &password).await?,
        };
        password_set(&user, Kind::PasswordReset, &origin).await?;

        Ok(user)
    })
    .await
    .map_err(|error| {
        // Spent by a parallel reset in the meantime; the framework's message would be another, so it answers as an
        // invalid link.
        if error.is::<InvalidInput>() {
            InvalidInput::new()
                .with("email", lang::get!(chosen.invalid_link()))
                .into()
        } else {
            account_lock::busy_if_contended(error)
        }
    })?;

    notify(&user, &origin, &contact).await?;
    let known = device::remember(&user).await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response().with_cookie(known));
    }

    toast::success("authentication.toasts.password_reset")?;
    let to_login = Redirect::to(laravel::url::route(crate::sessions::store::<U>, ())?)
        .with_cookie(known)
        .into_response();

    Ok(full_page(request, to_login))
}

/// The link in the mail: the page's path on `APP_URL`, with the token, the address and, for a first password, `first=1`
/// in the fragment.
pub(crate) fn link(page: &str, token: &str, email: &str, purpose: LinkPurpose) -> String {
    let mut fragment = form_urlencoded::Serializer::new(String::new());
    fragment.append_pair("token", token).append_pair("email", email);
    if purpose == LinkPurpose::FirstPassword {
        fragment.append_pair("first", "1");
    }

    format!("{}#{}", on_app_url(page), fragment.finish())
}

/// What a link to the reset page sets: the page names a first password as such. Only its title and labels go by it;
/// the token alone decides what the link may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkPurpose {
    NewPassword,
    FirstPassword,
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
    laravel::abort_unless(Methods::in_effect().await?.password_reset(), 404)
}

/// The words a new password of `user` may not lean on.
fn context_of<U: AuthenticationUser>(user: &U) -> Context {
    Context::of(Some(user.name()), user.email(), user.context_words())
}

/// What became of a link to a first password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FirstPasswordLink {
    /// It is on its way.
    Sent,
    /// A link went out less than 15 minutes ago and still works; a new one may go out in `seconds`.
    Wait {
        /// Seconds until a new link may go out.
        seconds: u64,
    },
    /// None went out: the account has a password its owner chose, or may not sign in.
    NotAwaited,
}

/// Mails the proof's target a link to choose its first password: an account an administrator created, which
/// [awaits it](AuthenticationUser::awaits_first_password), or one made with a provider, which has none.
///
/// The mail is the one `mail` makes from the account and the link. The [`ManageProof`] says that the administrator
/// may look after the account and confirmed who they are. The link opens the page of a reset link, also while
/// resetting is switched off, and works like one: its token in the fragment, once, for 60 minutes. One link of either
/// kind goes out per account in 15 minutes. The account's log notes who sent it, and the MCP token they sent it with;
/// [`FirstPasswordLinkSent`] is dispatched in the same transaction.
///
/// Called from a writing MCP tool, it may run again for one call: the mail goes out once, after the commit, and
/// [`FirstPasswordLinkSent`]'s listeners run then, except those with `at_dispatch`. With a cache outside the database
/// a call run again finds its own window taken and answers [`FirstPasswordLink::Wait`].
///
/// Only a confirmation the session holds makes a [`Sudo`]; no code can make one up:
///
/// ```compile_fail,E0451
/// fn forge<U>(user: &U) -> laravel_rust_authentication::Sudo<'_, U> {
///     laravel_rust_authentication::Sudo { user }
/// }
/// ```
///
/// # Errors
///
/// Fails when the link can't be stored or the mail can't be queued.
pub async fn send_first_password_link<U, M>(
    proof: &ManageProof<'_, U>,
    passwords: &Passwords<U>,
    mail: impl FnOnce(&U, String) -> M + Send,
    request: &Request,
) -> laravel::Result<FirstPasswordLink>
where
    U: AuthenticationUser,
    M: Mailable + 'static,
{
    let user = proof.target();
    if !user.may_sign_in() || own_password::is_set(user).await? {
        return Ok(FirstPasswordLink::NotAwaited);
    }
    let email = user.email();
    if let Some(throttled) = throttle::take(&link_window(email), one_per_window()).await? {
        return Ok(FirstPasswordLink::Wait {
            seconds: throttled.seconds,
        });
    }

    let page = laravel::url::route(update::<U>, ())?;
    db::transaction(async |_| {
        passwords
            .send_reset_link_with(email, async |user, token| {
                let url = link(&page, &token, email, LinkPurpose::FirstPassword);

                mail::to(user.email()).queue(mail(&user, url)).await
            })
            .await?;
        security_log::record_by_token(
            user.auth_id(),
            proof.actor().auth_id(),
            proof.token(),
            Kind::FirstPasswordLinkSent,
            &Origin::of(request),
        )
        .await?;
        FirstPasswordLinkSent {
            user_id: user.auth_id(),
        }
        .dispatch()
        .await
    })
    .await?;

    Ok(FirstPasswordLink::Sent)
}

/// Makes `user`, an account that awaits its first password, a link to choose it, for a console command to show.
///
/// It is for the first account of a new installation, which has no administrator yet to send one, or for when mail
/// doesn't go out.
/// Only a console command holds a [`Console`], so no request can make a link this way: whoever runs the command holds
/// the server. The link opens the page of a reset link, also while resetting is switched off, and works once, for
/// [`CONSOLE_LINK_MINUTES`], only while the account still has the address, may sign in and awaits its first password.
/// A new one replaces the account's last; a password set by any link or by its owner and
/// [`revoke_everything`](crate::revoke_everything) drop it. The database keeps its token only as SHA-256, and the
/// account's log notes that it was made, with [`FirstPasswordLinkShown`](crate::events::FirstPasswordLinkShown) in the
/// same transaction. It is `None` for an account that awaits no first password or may not sign in.
///
/// ```no_run
/// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/account.rs"));
/// # use laravel::console::{Console, command};
/// # use laravel_rust_authentication::passwords;
/// #[command("users:first-password-link")]
/// async fn first_password_link(email: String, console: &mut Console) -> laravel::Result<u8> {
///     let Some(user) = User::query().filter(User::email.eq(email.to_lowercase())).first().await? else {
///         console.error("No account has this address.");
///         return Ok(1);
///     };
///     let Some(link) = passwords::first_password_link_at_console(console, &user).await? else {
///         console.error("This account chose its password already.");
///         return Ok(1);
///     };
///     console.line(link.expose());
///
///     Ok(0)
/// }
/// # fn main() {}
/// ```
///
/// # Errors
///
/// Fails when the link can't be stored.
pub async fn first_password_link_at_console<U: AuthenticationUser>(
    _console: &mut Console,
    user: &U,
) -> laravel::Result<Option<ConsoleLink>> {
    crate::first_password::make(user, &laravel::url::route(update::<U>, ())?).await
}

/// What [`check`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordCheck {
    /// The password is the account's.
    Right,
    /// It is not; counted toward the lock on new devices.
    Wrong,
    /// Too many tries from this client: the next may come in `seconds`.
    Throttled {
        /// Seconds until the next try.
        seconds: u64,
    },
}

/// Checks that `password` is `user`'s, before a single change that a stranger at an open screen must not make.
///
/// Counted as signing in is, before the password is hashed: five tries a minute per client, 20 an hour for the account
/// over every IP, or per known device. A wrong password counts toward the lock on new devices; while they are locked
/// out, a new device's right password is refused as at the sign-in, so a thief of the session gains nothing from
/// guessing it. Confirming with [`Sudo`] counts the same.
///
/// This asks for the password alone, for a package whose interface wants just that, such as a confirmation of the
/// permissions package. Wherever the application can, it asks for a [`Sudo`] instead: one confirmation for a while,
/// which an account with a second factor confirms with a code too. A wrong password lands in the account's log, and an
/// account without a password costs a hash all the same, so the answer takes as long.
///
/// Call it before a transaction, not inside one: when that rolls back, the wrong password no longer counts.
///
/// # Errors
///
/// Fails when the tries can't be counted.
pub async fn check<U: AuthenticationUser>(
    user: &U,
    password: &Password,
    request: &Request,
) -> laravel::Result<PasswordCheck> {
    let device = device::known(request, Some(user)).await?;
    let attempt = throttle::Attempt::confirm(request, user.auth_id(), device.as_ref());
    if let Some(throttled) = attempt.count().await? {
        return Ok(PasswordCheck::Throttled {
            seconds: throttled.seconds,
        });
    }
    let matches = crate::password_rules::matches(password, user.auth_password()).await?;
    let origin = Origin::of(request);
    if !matches {
        crate::login::wrong_password(user, device.as_ref(), &origin).await?;
        return Ok(PasswordCheck::Wrong);
    }
    if device.is_none() && crate::lockout::is_locked(user.auth_id()).await? {
        crate::login::refused(user, &origin).await?;
        return Ok(PasswordCheck::Wrong);
    }
    attempt.succeeded().await?;

    Ok(PasswordCheck::Right)
}

/// The key of the 15 minutes in which `email` gets one link.
fn link_window(email: &str) -> String {
    format!("authentication:reset-link:{email}")
}

fn one_per_window() -> Limit {
    Limit::per(1, LINK_LASTS_AT_LEAST_MINUTES.minutes())
}

/// Mails the account of `email` the link to choose a new password, since its password appeared in a data breach.
pub(crate) async fn send_known_password_link<U: AuthenticationUser>(
    passwords: &Passwords<U>,
    email: &str,
    contact: SecurityContact,
) -> laravel::Result<()> {
    send_link(passwords, email, |user: &U, url| {
        KnownPasswordLink::new(user.mail_locale(), url, contact.clone())
    })
    .await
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
    if rate_limit::attempt(&link_window(email), one_per_window())
        .await?
        .is_err()
    {
        return Ok(());
    }

    passwords
        .send_reset_link_with(email, async |user, token| {
            // A deactivated account must not get back in this way.
            if !user.may_sign_in() {
                return Ok(());
            }
            let url = link(&page, &token, email, LinkPurpose::NewPassword);

            mail::to(user.email()).queue(mail(&user, url)).await
        })
        .await
}
