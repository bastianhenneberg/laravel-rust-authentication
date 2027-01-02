//! Signing in with a link sent by mail in place of the password, while the settings allow it.
//!
//! `POST /magic-link` mails the link, `POST /magic-link/redeem` signs in with it, and
//! [`POST /magic-link/code`](code) with the code the same mail carries, for a mail read on another device.
//!
//! The link proves the mailbox, nothing more. An account with a second factor is still asked for its code, as after
//! the password; one without gets a link only while the settings let [everyone](MagicLink::Everyone) sign in this way.
//!
//! The link carries its token in the fragment, `/magic-link#token=…`, which no browser sends to a server, and opening
//! it changes nothing: mail scanners and previews that fetch it spend nothing. Only the page's button, a `POST` with
//! the token in the body, signs in. It works once, for the minutes the settings say, and only in the browser that asked
//! for it, whose cookie it was made with: a link someone else asked for, or one forwarded, signs nobody in (OWASP CSRF
//! Cheat Sheet, login CSRF). The database keeps the token and the browser's cookie only as SHA-256.

pub mod code;

use laravel::auth::Auth;
use laravel::db::{self, col, values};
use laravel::lang;
use laravel::mail;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};

use crate::device;
use crate::full_page::full_page;
use crate::login::{Factor, Stay, Verified};
use crate::mail::{MagicLinkMail, SecurityContact};
use crate::passwords::on_app_url;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::TooMany;
use crate::two_factor::{self, challenge::SecondFactor};
use crate::{
    AuthenticationUser, EmailAddress, Home, Locale, MagicLink, Methods, cookies, login, sessions, throttle, toast,
};
use code::MailCode;
use laravel_rust_support::{same_hash, sha256_hex};

/// The cookie of the browser that asked for a link: encrypted and signed like every cookie of the `web` group.
const COOKIE: &str = "authentication_magic_link";

/// How long the browser keeps its cookie: as long as the longest link works.
const COOKIE_MINUTES: i64 = 15;

const TABLE: &str = "authentication_magic_links";

/// Mails to one address: one a minute, five an hour.
const MAILS_PER_ADDRESS: [(&str, Limit); 2] = [("minute", Limit::per_minute(1)), ("hour", Limit::per_hour(5))];

/// The message for a link that doesn't sign in: wrong, used, older than its minutes, or no longer allowed.
pub const INVALID_LINK: &str = "This sign-in link doesn't work any more. Ask for a new one.";

/// The message for a link opened in another browser than the one that asked for it; it keeps working there.
pub const OTHER_BROWSER: &str = "Open this link in the browser you asked for it in.";

/// The address to mail a link to.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct LinkRequest {
    #[validate(required, email)]
    email: EmailAddress,
}

/// The token from the link's fragment.
#[laravel::input]
#[validate(anyone)]
pub struct LinkToken {
    #[validate(required)]
    token: String,
}

impl std::fmt::Debug for LinkToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkToken(hidden)")
    }
}

/// `POST /magic-link`: mails a link to sign in, if an account that may use one has the address.
///
/// Answers the same for every address (a JSON client gets `202`), and as fast: the account is looked up and the mail
/// queued after the answer went out. One mail a minute and five an hour per address, six requests a minute per client.
/// The answer gives the browser the cookie the link works with, and takes it back to the page: that page sends no
/// `Referer`, so going back would land wherever the session last was.
///
/// # Errors
///
/// `404` while the settings allow no link or mail doesn't go out; fails when the work after the answer can't start.
pub async fn store<U: AuthenticationUser>(
    contact: Inject<SecurityContact>,
    input: ValidRequest<LinkRequest>,
) -> laravel::Result<Response> {
    switched_on().await?;
    let request = input.request();
    if let Some(throttled) = throttle::client(request, "magic-link", input.email.as_str()).await? {
        return throttle::refuse(request, "email", throttled, TooMany::Requests);
    }

    // Asking again in the same browser keeps its cookie, so the link of the first mail still works there.
    let browser = match browser_of(request) {
        Some(browser) => browser,
        None => laravel_rust_support::random_token(64)?,
    };
    let asking = Asking {
        browser: browser.clone(),
        origin: Origin::of(request),
        page: laravel::url::route(store::<U>, ())?,
        locale: Locale::current(),
        contact: (*contact).clone(),
    };
    let email = input.email.clone();
    let back_to_the_page = Redirect::to(asking.page.clone());
    laravel::task::background(async move { send::<U>(&email, asking).await })?;

    let cookie = cookies::new(COOKIE, browser).max_age(COOKIE_MINUTES.minutes());
    if request.wants_json() {
        return Ok(StatusCode::ACCEPTED.into_response().with_cookie(cookie));
    }

    toast::success("authentication.toasts.magic_link_sent")?;
    Ok(back_to_the_page.into_response().with_cookie(cookie))
}

/// `POST /magic-link/redeem`: signs in with the token of a link, in the browser that asked for it.
///
/// The link is spent at once, and with it every other open link of the account; the log notes it. Either way the
/// session gets a new ID. An account with a second factor goes on to its code as after the password (a JSON client gets
/// `{"two_factor": true}`); one without is signed in as by `POST /login`. Nothing here asks for the password, so its
/// lock on new devices doesn't apply: the link proves the mailbox, as a reset does. The page's own Inertia visit loads
/// the next page as a new one, which leaves the token and the page's `Referrer-Policy` behind.
///
/// # Errors
///
/// [`INVALID_LINK`] on `token` for a link that doesn't sign in, [`OTHER_BROWSER`] for one asked for in another
/// browser, which keeps working there; `404` while the settings allow no link; six tries a minute per client for one
/// link, 30 for all.
pub async fn update<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    input: ValidRequest<LinkToken>,
) -> laravel::Result<Response> {
    switched_on().await?;
    let request = input.request();
    // A link names no address, and its 256 bits can't be guessed: a client opens one six times a minute, and an
    // office's other people open theirs from the same network meanwhile.
    if let Some(throttled) = throttle::client(request, "magic-link-redeem", &sha256_hex(&input.token)).await? {
        return throttle::refuse(request, "token", throttled, TooMany::SignIns);
    }
    let Some(link) = OpenLink::find(&input.token).await? else {
        invalid!(token => lang::get!(INVALID_LINK));
    };
    if !browser_of(request).is_some_and(|browser| same_hash(&link.browser_hash, &sha256_hex(&browser))) {
        invalid!(token => lang::get!(OTHER_BROWSER));
    }
    let Some(user) = link.spend::<U>().await? else {
        invalid!(token => lang::get!(INVALID_LINK));
    };

    signed_in(user, Kind::MagicLinkUsed, &auth, &session, &home, request).await
}

/// Signs in `user`, whose link or code from the mail was just spent and logged as `kind`: on to the second factor if
/// the account has one, as after the password.
async fn signed_in<U: AuthenticationUser>(
    user: U,
    kind: Kind,
    auth: &Auth<U>,
    session: &Session,
    home: &Home,
    request: &Request,
) -> laravel::Result<Response> {
    let origin = Origin::of(request);
    let logged = security_log::record(user.auth_id(), kind, &origin);
    if login::unless_gone::<U, _>(user.auth_id(), logged).await?.is_none() {
        return sessions::failed::<U>(request.wants_json());
    }

    let answer = if two_factor::has_second_factor(user.auth_id()).await? {
        SecondFactor::new(user)
            .after(Factor::MagicLink)
            .ask(session, Stay::ForTheSession)?;
        if request.wants_json() {
            Json(serde_json::json!({ "two_factor": true })).into_response()
        } else {
            Redirect::to(two_factor::challenge::page()?).into_response()
        }
    } else {
        let device = device::known(request, Some(&user)).await?;
        let verified = Verified::new(user, vec![Factor::MagicLink], device, origin);
        sessions::signed_in(verified, auth, session, home, request, None).await?
    };

    Ok(full_page(
        request,
        answer.without_cookie(cookies::new(COOKIE, String::new())),
    ))
}

/// A link that wasn't used and still works, found by its token.
#[derive(Debug)]
struct OpenLink {
    id: i64,
    user_id: i64,
    browser_hash: String,
    email: String,
}

impl OpenLink {
    async fn find(token: &str) -> laravel::Result<Option<Self>> {
        let found = db::table(TABLE)
            .select(["id", "user_id", "browser_hash", "email"])
            .filter(col("token_hash").eq(sha256_hex(token)))
            .filter(col("used_at").is_null())
            .filter(col("expires_at").gt(Timestamp::from(laravel::now())))
            .first::<(i64, i64, String, String)>()
            .await?;

        Ok(found.map(|(id, user_id, browser_hash, email)| Self {
            id,
            user_id,
            browser_hash,
            email,
        }))
    }

    /// Spends the link and every other open one of its account, and returns the account if it still signs in with it:
    /// it may sign in, has the address the link went to, and the settings still allow it a link. Two requests can't
    /// both spend one: the database decides in the update. Its wrong codes start counting anew: the mailbox was
    /// proven.
    async fn spend<U: AuthenticationUser>(self) -> laravel::Result<Option<U>> {
        let now = Timestamp::from(laravel::now());
        let id = self.id;
        let spent =
            db::query!("UPDATE authentication_magic_links SET used_at = {now} WHERE id = {id} AND used_at IS NULL")
                .update()
                .await?;
        if spent == 0 {
            return Ok(None);
        }
        drop_open(self.user_id).await?;
        code::start_anew(self.user_id).await?;

        let Some(user) = U::find_by_email(&EmailAddress::parse(&self.email)?).await? else {
            return Ok(None);
        };
        let allowed = user.auth_id() == self.user_id
            && user.may_sign_in()
            && may_use(Methods::in_effect().await?.magic_link(), &user).await?;

        Ok(allowed.then_some(user))
    }
}

/// Who asked for a link, for the work after the answer; without `Debug`, which would show the browser's cookie.
struct Asking {
    /// The value of the browser's cookie, the link and its code work in.
    browser: String,
    origin: Origin,
    /// The page the link opens.
    page: String,
    /// The language of the request, for an account that never chose one.
    locale: Locale,
    contact: SecurityContact,
}

/// Mails the account of `email` a link and its code, if it may use one; they work in the browser that is `asking`.
async fn send<U: AuthenticationUser>(email: &EmailAddress, asking: Asking) -> laravel::Result<()> {
    for (per, limit) in MAILS_PER_ADDRESS {
        if rate_limit::attempt(&format!("authentication:magic-link:{per}:{email}"), limit)
            .await?
            .is_err()
        {
            return Ok(());
        }
    }
    let methods = Methods::in_effect().await?;
    let Some(user) = U::find_by_email(email).await? else {
        return Ok(());
    };
    if !user.may_sign_in() || !may_use(methods.magic_link(), &user).await? {
        return Ok(());
    }

    let token = laravel_rust_support::random_token(64)?;
    let code = MailCode::new()?;
    code::count_for(user.auth_id()).await?;
    let minutes = methods.magic_link_minutes();
    let now = Timestamp::from(laravel::now());
    let expires_at = Timestamp::from(laravel::now() + i64::from(u8::from(minutes)).minutes());
    db::table(TABLE)
        .insert(values! {
            user_id: user.auth_id(),
            token_hash: sha256_hex(&token),
            browser_hash: sha256_hex(&asking.browser),
            code_hash: code.hash_for(&asking.browser),
            email: email.as_str(),
            expires_at: expires_at,
            created_at: now,
        })
        .await?;
    security_log::record(user.auth_id(), Kind::MagicLinkSent, &asking.origin).await?;

    let url = format!("{}#token={token}", on_app_url(&asking.page));
    mail::to(user.email())
        .queue(MagicLinkMail::new(
            user.chosen_mail_locale().unwrap_or(asking.locale),
            url,
            code,
            minutes,
            asking.contact,
        ))
        .await
}

/// Whether the settings let `user` sign in with a link.
async fn may_use<U: AuthenticationUser>(allowed: MagicLink, user: &U) -> laravel::Result<bool> {
    Ok(match allowed {
        MagicLink::Off => false,
        MagicLink::WithSecondFactor => two_factor::has_second_factor(user.auth_id()).await?,
        MagicLink::Everyone => true,
    })
}

/// The value of the browser's cookie, if it has one the package made.
fn browser_of(request: &Request) -> Option<String> {
    request
        .cookie(&cookies::named(COOKIE))
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

async fn switched_on() -> laravel::Result<()> {
    laravel::abort_if(Methods::in_effect().await?.magic_link() == MagicLink::Off, 404)
}

/// Deletes the open links of the account: for a new password, a new address, or an account that was shut.
pub(crate) async fn drop_open(user_id: i64) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col("used_at").is_null())
        .delete()
        .await?;

    Ok(())
}

/// Deletes the links that no longer work, used or not.
pub(crate) async fn prune() -> laravel::Result<u64> {
    db::table(TABLE)
        .filter(col("expires_at").lt(Timestamp::from(laravel::now())))
        .delete()
        .await
}

/// The page the link opens, with the `ui` feature.
#[cfg(feature = "ui")]
mod page {
    use laravel::prelude::*;

    use super::{browser_of, switched_on};

    #[derive(laravel_rust_wayfinder::Page)]
    #[page("vendor/authentication/MagicLink")]
    struct MagicLinkPage {
        /// Where the form asks for a link.
        action: String,
        /// Where the button signs in with the token from the fragment.
        redeem: String,
        /// Where the code from the mail signs in, once this browser asked for a link; else `null`.
        code: Option<String>,
        /// The login page.
        login: String,
    }

    /// `GET /magic-link`, with the `ui` feature: the page that asks for a link and that the link opens.
    ///
    /// Opened from a link, it signs in at the press of a button. It comes without the token, which stays in the
    /// fragment, and sends no `Referer` anywhere. In the browser that asked for a link it also takes the mail's code.
    ///
    /// # Errors
    ///
    /// `404` while the settings allow no link; fails when they can't be read.
    pub async fn show(links: Inject<crate::ui::Links>, request: Request) -> laravel::Result<Response> {
        switched_on().await?;
        let code = browser_of(&request).map(|_| links.magic_code()).transpose()?;

        Ok(MagicLinkPage {
            action: links.magic_link()?,
            redeem: links.redeem_magic_link()?,
            code,
            login: links.login()?,
        }
        .render()
        .into_response()
        .with_header("referrer-policy", "no-referrer"))
    }
}

#[cfg(feature = "ui")]
pub use page::show;
