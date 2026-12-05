//! Signing up: `POST /register` and `PUT /register/confirmation`.
//!
//! A sign-up waits in a table of its own until its person confirms it, with the link from the mail and the password they
//! chose: only whoever chose it and reads the mailbox can. So an address someone else typed never holds an account,
//! and the answer to a sign-up is the same whether the address is new, waiting, or has an account (OWASP ASVS 6.3.8).
//! Sign-ups nobody confirmed go after 7 days.
//!
//! The link carries its token in the fragment, `/register/confirmation#token=…`, like a reset link: no log sees it,
//! and it is built from `APP_URL`. The table keeps only the token's SHA-256.

use laravel::db::{self, col, values};
use laravel::hash::{self, Password, PasswordHash};
use laravel::mail;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use sha2::{Digest, Sha256};

use crate::events::Registered;
use crate::mail::{AlreadyRegistered, ConfirmSignUp};
use crate::password_rules::{self, Context, hex, normalized, refusal};
use crate::passwords::on_app_url;
use crate::security_log::{self, Kind, Origin};
use crate::{AuthenticationUser, EmailAddress, Locale, Methods, SecurityContact, SignUp, throttle};

/// The message for a confirmation that doesn't work: a wrong password, or a sign-up that is gone.
pub const NOT_CONFIRMED: &str = "This sign-up can't be confirmed with this password.";

const TABLE: &str = "authentication_sign_ups";

/// How long a sign-up waits for its confirmation.
const KEPT_DAYS: i64 = 7;

/// How long the link in the mail works.
const LINK_MINUTES: i64 = 60;

/// At most one mail a minute to an address, so nobody floods someone else's mailbox.
const MAILS_PER_ADDRESS: Limit = Limit::per_minute(1);

/// A sign-up.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Register {
    #[validate(required, max_length(255))]
    name: String,
    #[validate(required, email)]
    email: EmailAddress,
    #[validate(required, password(min = 15), confirmed)]
    password: Password,
}

/// The token from the link's fragment and the password chosen at the sign-up, to confirm it.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Confirmation {
    #[validate(required)]
    token: String,
    #[validate(required)]
    password: Password,
}

/// `POST /register`: keeps the sign-up and mails a link to confirm it.
///
/// An address with an account is reminded that it has one instead. The answer is the same in every case: `202` for a JSON client, back for a browser.
///
/// # Errors
///
/// `404` while registration is closed; six sign-ups a minute per client.
pub async fn store<U: AuthenticationUser>(
    contact: Inject<SecurityContact>,
    registration: ValidRequest<Register>,
) -> laravel::Result<Response> {
    open().await?;
    let request = registration.request();
    if let Some(throttled) = throttle::client(request, "register").await? {
        return throttle::refuse(request, "email", throttled);
    }

    let email = &registration.email;
    let context = Context::of(Some(&registration.name), email.as_str(), Vec::new());
    if let Some(refusal) = refusal(&registration.password, &context, None, &Origin::of(request)).await? {
        invalid!(password => refusal);
    }

    // Hashed in every case, so an address with an account doesn't answer faster...
    let password = hash::make(normalized(&registration.password)).await?;
    let locale = Locale::of_browser(request.header("accept-language"));
    let may_mail = rate_limit::attempt(&format!("authentication:register-mail:{email}"), MAILS_PER_ADDRESS)
        .await?
        .is_ok();

    if let Some(user) = U::find_by_email(email).await? {
        if may_mail {
            let login = on_app_url(&laravel::url::route(crate::sessions::store::<U>, ())?);
            mail::to(user.email())
                .queue(AlreadyRegistered::new(user.mail_locale(), login, (*contact).clone()))
                .await?;
        }
    } else {
        // A new link only with a new mail, so a sign-up again within the minute keeps the link that went out...
        let token = may_mail.then(|| laravel::str::random(40));
        keep(&registration.name, email, &password, locale, token.as_deref()).await?;
        if let Some(token) = token {
            let page = on_app_url(&laravel::url::route(update::<U>, ())?);
            let url = format!("{page}#token={token}");
            mail::to(email.as_str())
                .queue(ConfirmSignUp::new(locale, url, (*contact).clone()))
                .await?;
        }
    }

    if request.wants_json() {
        return Ok(StatusCode::ACCEPTED.into_response());
    }

    Ok(Redirect::back().into_response())
}

/// `PUT /register/confirmation`, with the token from the link in the mail: makes an account of the sign-up with
/// [`AuthenticationUser::register`], if the password is the one chosen for it. Signs nobody in.
///
/// A JSON client gets `204`, a browser goes to the login.
///
/// # Errors
///
/// [`NOT_CONFIRMED`] on `password` for a wrong password or a link that doesn't work; `404` while registration is
/// closed; six tries a minute per client.
pub async fn update<U: AuthenticationUser>(confirmation: ValidRequest<Confirmation>) -> laravel::Result<Response> {
    open().await?;
    let request = confirmation.request();
    if let Some(throttled) = throttle::client(request, "register-confirmation").await? {
        return throttle::refuse(request, "password", throttled);
    }

    let Some((sign_up, name, email, password, locale)) = db::table(TABLE)
        .filter(col("token_hash").eq(digest(&confirmation.token)))
        .filter(col("link_expires_at").gt(Timestamp::from(laravel::now())))
        .select(["id", "name", "email", "password", "locale"])
        .first::<(i64, String, String, String, String)>()
        .await?
    else {
        invalid!(password => NOT_CONFIRMED);
    };
    if !password_rules::matches(&confirmation.password, &password).await {
        invalid!(password => NOT_CONFIRMED);
    }
    let Ok(email) = EmailAddress::parse(&email) else {
        invalid!(password => NOT_CONFIRMED);
    };

    let origin = Origin::of(request);
    db::transaction(async |_| {
        // Only one of two confirmations at the same time goes on...
        let taken = db::table(TABLE).filter(col("id").eq(sign_up)).delete().await?;
        if taken == 0 || U::find_by_email(&email).await?.is_some() {
            invalid!(password => NOT_CONFIRMED);
        }
        let user = U::register(SignUp {
            name,
            email,
            password: PasswordHash::from(password),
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

    Ok(Redirect::to(laravel::url::route(crate::sessions::store::<U>, ())?).into_response())
}

/// Deletes the sign-ups nobody confirmed for 7 days, and returns how many.
pub(crate) async fn prune() -> laravel::Result<u64> {
    let before = Timestamp::from(laravel::now() - KEPT_DAYS.days());

    db::table(TABLE).filter(col("updated_at").lt(before)).delete().await
}

/// Keeps the sign-up; a later one for the same address takes its place, and with `token` its link.
async fn keep(
    name: &str,
    email: &EmailAddress,
    password: &PasswordHash,
    locale: Locale,
    token: Option<&str>,
) -> laravel::Result<()> {
    let now = Timestamp::from(laravel::now());
    let expires = Timestamp::from(laravel::now() + LINK_MINUTES.minutes());
    // Without a new link, a sign-up never kept before gets one nobody holds...
    let token_hash = digest(token.unwrap_or(&laravel::str::random(40)));
    let mut replaced = values! { name: name, password: password.as_str(), locale: locale.code(), updated_at: now };
    if token.is_some() {
        replaced = values! {
            name: name,
            password: password.as_str(),
            locale: locale.code(),
            token_hash: &token_hash,
            link_expires_at: expires,
            updated_at: now,
        };
    }
    db::table(TABLE)
        .upsert(
            values! {
                email: email.as_str(),
                name: name,
                password: password.as_str(),
                locale: locale.code(),
                token_hash: &token_hash,
                link_expires_at: expires,
                created_at: now,
                updated_at: now,
            },
            ["email"],
            replaced,
        )
        .await?;

    Ok(())
}

fn digest(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

async fn open() -> laravel::Result<()> {
    laravel::abort_unless(Methods::current().await?.registration(), 404)
}
