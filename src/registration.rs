//! Signing up: `POST /register` and `PUT /register/confirmation`.
//!
//! A sign-up waits in a table of its own until its person confirms it, with the link from the mail and the password
//! they chose: only whoever chose it and reads the mailbox can. So an address someone else typed never holds an
//! account, and the answer to a sign-up is the same whether the address is new, waiting, or has an account (OWASP ASVS
//! 6.3.8). Sign-ups nobody confirmed go after 7 days.
//!
//! Each sign-up that gets a mail waits with its own link and password, at most three per address: a stranger who signs
//! up with someone else's address can't spoil their link. The confirmation of one drops the others.
//!
//! The link carries its token in the fragment, `/register/confirmation#token=…`, like a reset link: no log sees it,
//! and it is built from `APP_URL`. The table keeps only the token's SHA-256.

use laravel::db::{self, col, values};
use laravel::hash::{self, Password, PasswordHash};
use laravel::lang;
use laravel::mail;
use laravel::prelude::*;
use laravel::rate_limit::Limit;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};

use crate::events::Registered;
use crate::full_page::full_page;
use crate::mail::{AlreadyRegistered, ConfirmSignUp};
use crate::password_rules::{self, Context, normalized, refusal};
use crate::passwords::on_app_url;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::{Throttled, TooMany};
use crate::{AuthenticationUser, EmailAddress, Locale, Methods, SecurityContact, SignUp, throttle, toast};
use laravel_rust_support::sha256_hex;

/// The message for a name with a control character, such as NUL, which the database refuses, or a format character,
/// such as a right-to-left override, which turns a name around on an administrator's page.
pub const INVISIBLE_CHARACTERS: &str = "The :attribute field can't contain control or invisible characters.";

/// The message for a confirmation that doesn't work: a wrong password, or a sign-up that is gone.
pub const NOT_CONFIRMED: &str = "This sign-up can't be confirmed with this password.";

const TABLE: &str = "authentication_sign_ups";

/// How long a sign-up waits for its confirmation.
const KEPT_DAYS: i64 = 7;

/// How long the link in the mail works.
const LINK_MINUTES: i64 = 60;

/// At most one mail a minute and five an hour to an address, so nobody floods someone else's mailbox.
const MAILS_PER_ADDRESS: [(&str, Limit); 2] = [("minute", Limit::per_minute(1)), ("hour", Limit::per_hour(5))];

/// Sign-ups that wait for the same address at most; a newer one drops the oldest.
const MOST_WAITING: usize = 3;

/// A sign-up.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Register {
    /// Without control characters nor format characters, but for the zero width joiner and non-joiner that emoji and
    /// some scripts need (UAX #31), else [`INVISIBLE_CHARACTERS`].
    #[validate(
        required,
        max_length(255),
        not_regex(r"[\p{Cc}\p{Cf}&&[^\x{200C}\x{200D}]]")
            .message("The :attribute field can't contain control or invisible characters.")
    )]
    name: String,
    #[validate(required, email)]
    email: EmailAddress,
    #[validate(required, password(min = 15), confirmed)]
    password: Password,
}

/// The token from the link's fragment and the password chosen at the sign-up, to confirm it.
#[laravel::input]
#[validate(anyone)]
pub struct Confirmation {
    #[validate(required)]
    token: String,
    #[validate(required)]
    password: Password,
}

impl std::fmt::Debug for Confirmation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Confirmation(hidden)")
    }
}

/// The page to sign up on.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/authentication/Register")]
struct RegisterPage {
    /// Where the form signs up.
    action: String,
    /// The login page.
    login: String,
    /// The providers to sign up with, while the settings allow any.
    providers: Vec<crate::security::ProviderLink>,
}

/// The page the link in the mail opens. It reads the token from the fragment and sends it in the body, with the
/// password chosen at the sign-up.
#[cfg(feature = "ui")]
#[derive(laravel_rust_wayfinder::Page)]
#[page("vendor/authentication/ConfirmRegistration")]
struct ConfirmRegistrationPage {
    /// Where the form confirms, with `PUT`.
    action: String,
    /// The page to sign up again on, for a link that doesn't work any more.
    register: String,
}

/// `GET /register`, with the `ui` feature: the page to sign up on.
///
/// # Errors
///
/// `404` while registration is closed.
#[cfg(feature = "ui")]
pub async fn create(links: Inject<crate::ui::Links>) -> laravel::Result<laravel::inertia::Page> {
    open().await?;

    Ok(RegisterPage {
        action: links.register()?,
        login: links.login()?,
        providers: crate::social::sign_in_links(&Methods::in_effect().await?).await?,
    }
    .render())
}

/// `GET /register/confirmation`, with the `ui` feature: the page the link in the mail opens, without the token, which
/// stays in the fragment. It sends no `Referer` anywhere.
///
/// # Errors
///
/// `404` while registration is closed.
#[cfg(feature = "ui")]
pub async fn edit(links: Inject<crate::ui::Links>) -> laravel::Result<Response> {
    open().await?;

    Ok(ConfirmRegistrationPage {
        action: links.confirm_registration()?,
        register: links.register()?,
    }
    .render()
    .into_response()
    .with_header("referrer-policy", "no-referrer"))
}

/// `POST /register`: keeps the sign-up and mails a link to confirm it.
///
/// An address with an account is reminded that it has one instead. The answer is the same in every case: `202` for a
/// JSON client, back for a browser.
///
/// # Errors
///
/// `404` while registration is closed; six sign-ups a minute per address and client, 30 per client in all.
pub async fn store<U: AuthenticationUser>(
    contact: Inject<SecurityContact>,
    registration: ValidRequest<Register>,
) -> laravel::Result<Response> {
    open().await?;
    let request = registration.request();
    if let Some(throttled) = throttle::client(request, "register", registration.email.as_str()).await? {
        return throttle::refuse(request, "email", throttled, TooMany::Requests);
    }

    let email = &registration.email;
    let context = Context::of(Some(&registration.name), email.as_str(), Vec::new());
    if let Some(refusal) = refusal(&registration.password, &context, None, &Origin::of(request)).await? {
        invalid!(password => lang::get!(refusal));
    }

    // Hashed in every case, so an address with an account doesn't answer faster.
    let password = hash::make(normalized(&registration.password)).await?;
    let locale = Locale::current();
    let existing = U::find_by_email(email).await?;

    // Without a mail nothing is kept: a sign-up without a link can't be confirmed.
    if may_mail(email).await? {
        if let Some(user) = existing {
            let login = on_app_url(&laravel::url::route(crate::sessions::store::<U>, ())?);
            mail::to(user.email())
                .queue(AlreadyRegistered::new(user.mail_locale(), login, (*contact).clone()))
                .await?;
        } else {
            let token = laravel_rust_support::random_token(40)?;
            keep(&registration.name, email, &password, locale, &token).await?;
            let page = on_app_url(&laravel::url::route(update::<U>, ())?);
            mail::to(email.as_str())
                .queue(ConfirmSignUp::new(
                    locale,
                    format!("{page}#token={token}"),
                    (*contact).clone(),
                ))
                .await?;
        }
    }

    if request.wants_json() {
        return Ok(StatusCode::ACCEPTED.into_response());
    }

    toast::success("authentication.toasts.sign_up_mailed")?;
    Ok(Redirect::back().into_response())
}

/// `PUT /register/confirmation`, with the token from the link in the mail: makes an account of the sign-up with
/// [`AuthenticationUser::register`], if the password is the one chosen for it. Signs nobody in.
///
/// A JSON client gets `204`, a browser goes to the login. The page's own Inertia visit loads the login as a new page,
/// which leaves the token and the page's `Referrer-Policy` behind.
///
/// # Errors
///
/// [`NOT_CONFIRMED`] on `password` for a wrong password or a link that doesn't work; `404` while registration is
/// closed; six tries a minute per client for one link, 30 for all.
pub async fn update<U: AuthenticationUser>(confirmation: ValidRequest<Confirmation>) -> laravel::Result<Response> {
    open().await?;
    let request = confirmation.request();
    // The link names no address, and its 256 bits can't be guessed: six tries a minute for one are for typing the
    // password. An office's other people confirm theirs from the same network meanwhile.
    let link = sha256_hex(&confirmation.token);
    if let Some(throttled) = throttle::client(request, "register-confirmation", &link).await? {
        return throttle::refuse(request, "password", throttled, TooMany::Confirmations);
    }

    let Some((sign_up, name, address, password, locale)) = db::table(TABLE)
        .filter(col("token_hash").eq(&link))
        .filter(col("link_expires_at").gt(Timestamp::from(laravel::now())))
        .select(["id", "name", "email", "password", "locale"])
        .first::<(i64, String, String, String, String)>()
        .await?
    else {
        invalid!(password => lang::get!(NOT_CONFIRMED));
    };
    let password = PasswordHash::from(password);
    if !password_rules::matches(&confirmation.password, Some(&password)).await? {
        invalid!(password => lang::get!(NOT_CONFIRMED));
    }
    let Ok(email) = EmailAddress::parse(&address) else {
        invalid!(password => lang::get!(NOT_CONFIRMED));
    };

    let origin = Origin::of(request);
    db::transaction(async |_| {
        // Only one of two confirmations at the same time goes on.
        let taken = db::table(TABLE).filter(col("id").eq(sign_up)).delete().await?;
        if taken == 0 || U::find_by_email(&email).await?.is_some() {
            invalid!(password => lang::get!(NOT_CONFIRMED));
        }
        drop_waiting(&email).await?;
        let user = U::register(SignUp {
            name,
            email,
            password,
            locale: Locale::from_code(&locale),
        })
        .await?;
        security_log::record(user.auth_id(), Kind::Registered, &origin).await?;
        Registered {
            user_id: user.auth_id(),
        }
        .dispatch()
        .await?;

        Ok(())
    })
    .await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    toast::success("authentication.toasts.registered")?;
    let to_login = Redirect::to(laravel::url::route(crate::sessions::store::<U>, ())?).into_response();

    Ok(full_page(request, to_login))
}

/// Deletes the sign-ups nobody confirmed for 7 days, and returns how many.
pub(crate) async fn prune() -> laravel::Result<u64> {
    let before = Timestamp::from(laravel::now() - KEPT_DAYS.days());

    db::table(TABLE).filter(col("updated_at").lt(before)).delete().await
}

/// Whether a mail may go to `email` now: one a minute, five an hour.
async fn may_mail(email: &EmailAddress) -> laravel::Result<bool> {
    Ok(count_mail(email).await?.is_none())
}

/// Counts a mail to `email` that has it confirm a sign-up, and says how long to wait for the next one if it was one too
/// many: one a minute, five an hour.
pub(crate) async fn count_mail(email: &EmailAddress) -> laravel::Result<Option<Throttled>> {
    for (per, limit) in MAILS_PER_ADDRESS {
        let throttled = throttle::take(&format!("authentication:register-mail:{per}:{email}"), limit).await?;
        if throttled.is_some() {
            return Ok(throttled);
        }
    }

    Ok(None)
}

/// Keeps the sign-up with the link that holds `token`, and drops the oldest of the address's beyond three.
async fn keep(
    name: &str,
    email: &EmailAddress,
    password: &PasswordHash,
    locale: Locale,
    token: &str,
) -> laravel::Result<()> {
    let now = Timestamp::from(laravel::now());
    db::table(TABLE)
        .insert(values! {
            email: email.as_str(),
            name: name,
            password: password.as_str(),
            locale: locale.code(),
            token_hash: sha256_hex(token),
            link_expires_at: Timestamp::from(laravel::now() + LINK_MINUTES.minutes()),
            created_at: now,
            updated_at: now,
        })
        .await?;

    let waiting = db::table(TABLE)
        .filter(col("email").eq(email.as_str()))
        .order_by(col("id").desc())
        .pluck::<i64>("id")
        .await?;
    if let Some(oldest) = waiting.get(MOST_WAITING..) {
        db::table(TABLE)
            .filter(col("id").is_in(oldest.to_vec()))
            .delete()
            .await?;
    }

    Ok(())
}

/// Drops the sign-ups that wait for `email`, which gets its account now.
pub(crate) async fn drop_waiting(email: &EmailAddress) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("email").eq(email.as_str()))
        .delete()
        .await?;

    Ok(())
}

pub(crate) async fn open() -> laravel::Result<()> {
    laravel::abort_unless(Methods::in_effect().await?.registration(), 404)
}
