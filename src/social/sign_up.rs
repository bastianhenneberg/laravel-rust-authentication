//! Signing up with a provider: an account made of an address the provider checked, once the person says so on a page
//! of its own (OWASP ASVS 7.6.2), and linked from the start.
//!
//! It needs an open registration and an address no account has. Someone whose address has one learns only that their
//! account at the provider isn't linked, as anyone else does. An address the provider checked once but doesn't host may
//! have changed hands since, so its mailbox gets a code to type on the page first. The account gets the hash of a
//! password nobody knows, so the application's `users.password` stays as it is, and counts as one without a password
//! until it chooses one.

use laravel::auth::Auth;
use laravel::auth::social::{Provider, User};
use laravel::crypt;
use laravel::db;
use laravel::lang;
use laravel::mail;
use laravel::prelude::*;
use laravel::rate_limit::Limit;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use laravel_rust_support::{same_hash, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{EXPIRED, Proven, SocialProviders, ensure_offered};
use crate::events::Registered;
use crate::login::{Factor, Stay, Verified};
use crate::magic_link::code::MailCode;
use crate::mail::{IdentityNews, SecurityContact, SocialSignUpCode};
use crate::security_log::{self, Kind, Origin};
use crate::throttle::{self, Throttled, TooMany};
use crate::{
    AuthenticationUser, EmailAddress, Home, Locale, Methods, SignUp, account_lock, identities, own_password,
    registration, sessions, toast,
};

/// The message when an account got the address, or the link, while the person was on the page.
pub const TAKEN: &str = "There is an account with this address or provider by now. Sign in with it.";

/// The message for a code that isn't the one from the mail, or was tried too often.
pub const WRONG_CODE: &str = "This code doesn't confirm your address. Check it, or have a new one sent.";

/// How often a code may be tried: its hundred million possibilities outlast that (NIST SP 800-63B-4 §3.2.2), and a new
/// one takes a mail, of which an address gets five an hour.
const TRIES_PER_CODE: Limit = Limit::per_hour(5);

/// How long the page may stay open, once more from the first mail with a code.
const LASTS_MINUTES: i64 = 10;

/// Where the session keeps the sign-up that waits for the person's word.
const KEY: &str = "authentication.social_sign_up";

/// Where the browser goes to say whether it wants the account, without the `ui` feature.
#[cfg(not(feature = "ui"))]
const PAGE: &str = "/register/social";

/// Someone a provider proved, with an address no account has.
#[derive(Clone, Serialize, Deserialize)]
struct Waiting {
    proven: Proven,
    email: EmailAddress,
    name: String,
    remember: bool,
    until: Timestamp,
    /// Whether the provider's word for the address is enough. A sign-up from before the package asked waits for a code.
    #[serde(default)]
    vouched_for: bool,
    /// The code the address last got, encrypted: a copy of the sessions tells nobody what to type.
    #[serde(default)]
    code: Option<String>,
}

impl Waiting {
    fn of(session: &Session) -> Option<Self> {
        session
            .get::<Self>(KEY)
            .filter(|waiting| waiting.until >= Timestamp::from(laravel::now()))
    }

    /// Mails the address a new code, which takes the place of the one before, or says how long to wait for it.
    async fn send_code(mut self, session: &Session) -> laravel::Result<Option<Throttled>> {
        let throttled = registration::count_mail(&self.email).await?;
        if throttled.is_some() {
            return Ok(throttled);
        }
        let code = MailCode::new()?;
        if self.code.is_none() {
            self.until = Timestamp::from(laravel::now() + LASTS_MINUTES.minutes());
        }
        self.code = Some(crypt::encrypt_string(code.as_str())?);
        let provider = laravel::resolve::<SocialProviders>()
            .await?
            .label(&self.proven.provider)
            .to_owned();
        let contact = laravel::resolve::<SecurityContact>().await?;
        mail::to(self.email.as_str())
            .queue(SocialSignUpCode::new(
                Locale::current(),
                provider,
                code,
                (*contact).clone(),
            ))
            .await?;
        session.put(KEY, self);

        Ok(None)
    }

    /// Whether `typed` is the code the address got. Each try is counted before it is checked, so parallel ones can't
    /// slip past the count.
    async fn is_confirmed_by(&self, typed: &str) -> laravel::Result<bool> {
        let (Some(sealed), Some(typed)) = (&self.code, MailCode::typed(typed)) else {
            return Ok(false);
        };
        let tries = format!("authentication:register-code:{}", sha256_hex(sealed));
        if throttle::take(&tries, TRIES_PER_CODE).await?.is_some() {
            return Ok(false);
        }
        let code = crypt::decrypt_string(sealed)?;

        Ok(same_hash(&sha256_hex(code), &sha256_hex(typed.as_str())))
    }
}

/// Whether the word of `provider`, with its `claims` about the person, proves that `email` is theirs now.
///
/// Google checks a foreign address once, when the account there is made, and calls it verified from then on, also after
/// it got another owner. It answers for the addresses it hosts itself: Gmail's, and those of an organization's
/// Workspace, whose domain it names in `hd` (Google Identity, "Verify the Google ID token on your server side").
fn vouches_for(provider: &Provider, claims: &Value, email: &EmailAddress) -> bool {
    let hosted = || {
        claims
            .get("hd")
            .and_then(Value::as_str)
            .is_some_and(|domain| !domain.is_empty())
    };

    *provider != Provider::GOOGLE || email.as_str().ends_with("@gmail.com") || hosted()
}

/// Where someone goes whom the provider proved and nobody here is linked to: to the page that asks whether they want an
/// account, or `None` when they can't get one.
pub(super) async fn offer<U: AuthenticationUser>(
    person: &User,
    stay: Stay,
    session: &Session,
) -> laravel::Result<Option<String>> {
    if !Methods::in_effect().await?.registration() {
        return Ok(None);
    }
    // Only an address the provider checked: the account is its owner's from the start.
    let Some(Ok(email)) = person.verified_email().map(EmailAddress::parse) else {
        return Ok(None);
    };
    if U::find_by_email(&email).await?.is_some() {
        return Ok(None);
    }
    session.put(
        KEY,
        Waiting {
            proven: Proven::of(person),
            vouched_for: vouches_for(&person.provider, &person.raw, &email),
            code: None,
            email,
            name: person.name.clone().unwrap_or_default(),
            remember: stay == Stay::ThirtyDays,
            until: Timestamp::from(laravel::now() + LASTS_MINUTES.minutes()),
        },
    );

    page().map(Some)
}

#[cfg(feature = "ui")]
fn page() -> laravel::Result<String> {
    laravel::url::route(create, ())
}

#[cfg(not(feature = "ui"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as with the `ui` feature, where it can fail"
)]
fn page() -> laravel::Result<String> {
    Ok(laravel::url::to(PAGE))
}

/// The page that asks whether the person wants an account.
#[cfg_attr(feature = "ui", derive(laravel_rust_wayfinder::Page))]
#[cfg_attr(feature = "ui", page("vendor/authentication/RegisterSocial"))]
#[cfg_attr(not(feature = "ui"), derive(Serialize))]
struct RegisterSocialPage {
    /// What people call the provider.
    provider: String,
    /// The address the account gets, as the provider checked it.
    email: String,
    /// The name the provider gave, to change. Not `name`, which applications share with every page as their own.
    suggested_name: String,
    /// Where the form makes the account.
    action: String,
    /// The login page.
    login: String,
    /// Whether the address got a code, which the form sends along as `code`.
    code_sent: bool,
}

async fn asked(waiting: Waiting, action: String, login: String) -> laravel::Result<RegisterSocialPage> {
    let providers = laravel::resolve::<SocialProviders>().await?;

    Ok(RegisterSocialPage {
        provider: providers.label(&waiting.proven.provider).to_owned(),
        email: waiting.email.as_str().to_owned(),
        suggested_name: waiting.name,
        action,
        login,
        code_sent: waiting.code.is_some(),
    })
}

/// `GET /register/social`, with the `ui` feature: the page that asks whether the person whom a provider just proved
/// wants an account; without one waiting, the browser goes to the login.
///
/// # Errors
///
/// `404` while registration is closed.
#[cfg(feature = "ui")]
pub async fn create(session: Session, links: Inject<crate::ui::Links>) -> laravel::Result<Response> {
    registration::open().await?;
    let Some(waiting) = Waiting::of(&session) else {
        return Ok(Redirect::to(links.login()?).into_response());
    };

    Ok(asked(waiting, links.register_social()?, links.login()?)
        .await?
        .render()
        .into_response())
}

/// `GET /register/social/waiting`, without the `ui` feature: what the application's own page at `/register/social`
/// shows, as JSON with `provider`, `email`, `suggested_name`, `action`, `login` and `code_sent`.
///
/// # Errors
///
/// `404` when nobody waits for an account in this session, or registration is closed.
#[cfg(not(feature = "ui"))]
pub async fn show<U: AuthenticationUser>(session: Session) -> laravel::Result<Json<serde_json::Value>> {
    registration::open().await?;
    let waiting = Waiting::of(&session).or_abort(404)?;
    let action = laravel::url::route(store::<U>, ())?;
    let page = asked(waiting, action, super::login_page::<U>()?).await?;

    Ok(Json(serde_json::to_value(page)?))
}

/// The name of the new account; its address is the one the provider checked.
#[laravel::input]
#[validate(anyone)]
pub struct NewAccount {
    /// As in [`Register`](crate::registration::Register).
    #[validate(
        required,
        max_length(255),
        not_regex(r"[\p{Cc}\p{Cf}&&[^\x{200C}\x{200D}]]")
            .message("The :attribute field can't contain control or invisible characters.")
    )]
    name: String,
    /// The code from the mail to the address, once it got one.
    code: Option<String>,
}

/// Without the code, which confirms the address.
impl std::fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAccount")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// `POST /register/social`: makes the account, linked to the person's account at the provider, and signs it in.
///
/// It answers as `POST /login` does. The owner gets a mail about it, as whoever has the address did not type it here.
///
/// An address Google checked but doesn't host, neither at Gmail nor in a Workspace, may be someone else's by now: the
/// first request mails it a code of eight digits and answers `202` with `{"code_needed": true}`, a browser goes back to
/// the page, and the account comes with the request that brings the `code`. Another one without it mails a new code.
///
/// # Errors
///
/// `404` while registration is closed or the settings no longer offer the provider;
/// [`EXPIRED`] on `name` when nobody waits for an account in this session; [`TAKEN`] when an account got the address or
/// the link meanwhile; [`WRONG_CODE`] on `code` for one that is wrong or was tried five times; one mail with a code a
/// minute and five an hour for an address.
pub async fn store<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    input: ValidRequest<NewAccount>,
) -> laravel::Result<Response> {
    registration::open().await?;
    let request = input.request();
    let Some(waiting) = Waiting::of(&session) else {
        invalid!(name => lang::get!(EXPIRED));
    };
    if let Some(throttled) = throttle::client(request, "register", waiting.email.as_str()).await? {
        return throttle::refuse(request, "name", throttled, TooMany::Requests);
    }
    ensure_offered(&waiting.proven.provider).await?;
    if !waiting.vouched_for {
        let Some(code) = input.code.as_deref().filter(|code| !code.trim().is_empty()) else {
            return match waiting.send_code(&session).await? {
                Some(throttled) => throttle::refuse(request, "name", throttled, TooMany::Requests),
                None => code_needed(request),
            };
        };
        if !waiting.is_confirmed_by(code).await? {
            invalid!(code => lang::get!(WRONG_CODE));
        }
    }
    let origin = Origin::of(request);

    let Some(user) = register::<U>(&waiting, &input.name, &origin).await? else {
        session.forget(KEY);
        invalid!(name => lang::get!(TAKEN));
    };
    session.forget(KEY);
    identities::notify(&user, &waiting.proven.provider, IdentityNews::Registered).await?;

    let verified = Verified::new(user, vec![Factor::SocialProvider], None, origin)
        .stay_signed_in(Stay::from_checkbox(waiting.remember));

    sessions::signed_in(verified, &auth, &session, &home, request, None).await
}

/// The answer to a request whose address got a code: the page asks for it now.
fn code_needed(request: &Request) -> laravel::Result<Response> {
    if request.wants_json() {
        let code_needed = Json(serde_json::json!({ "code_needed": true }));
        return Ok((StatusCode::ACCEPTED, code_needed).into_response());
    }
    toast::success("authentication.toasts.sign_up_code_mailed")?;

    Ok(Redirect::to(page()?).into_response())
}

/// Makes the account with its link, all in one transaction; `None` when another one got the address or the link first.
async fn register<U: AuthenticationUser>(waiting: &Waiting, name: &str, origin: &Origin) -> laravel::Result<Option<U>> {
    let password = own_password::unknown().await?;
    let locale = Locale::current();
    let registered = account_lock::started_over(async |_| {
        let taken = identities::records::find(&waiting.proven).await?.is_some()
            || U::find_by_email(&waiting.email).await?.is_some();
        if taken {
            return Ok(None);
        }
        registration::drop_waiting(&waiting.email).await?;
        let user = U::register(SignUp {
            name: name.to_owned(),
            email: waiting.email.clone(),
            password: password.clone(),
            locale,
        })
        .await?;
        let user_id = user.auth_id();
        own_password::note_unknown(&user).await?;
        security_log::record(user_id, Kind::Registered, origin).await?;
        Registered { user_id }.dispatch().await?;
        identities::store_link(user_id, &waiting.proven, origin).await?;

        Ok(Some(user))
    })
    .await;

    match registered {
        // Both read that it was free: the unique index lets only one of them have it.
        Err(error) if db::is_unique_violation(&error) => Ok(None),
        done => done,
    }
}

#[cfg(test)]
mod tests {
    use laravel::auth::social::Provider;
    use serde_json::{Value, json};

    use super::{EmailAddress, Waiting, vouches_for};

    #[test]
    fn google_answers_for_the_addresses_it_hosts_alone() -> Result<(), crate::InvalidEmail> {
        let vouches = |provider: &'static str, email: &str, claims: Value| {
            EmailAddress::parse(email).map(|email| vouches_for(&Provider::from(provider), &claims, &email))
        };

        assert!(vouches("google", "Ada@Gmail.com", json!({}))?);
        assert!(vouches("google", "ada@example.com", json!({ "hd": "example.com" }))?);
        for claims in [json!(null), json!({}), json!({ "hd": "" }), json!({ "hd": null })] {
            assert!(!vouches("google", "ada@example.com", claims)?);
        }
        assert!(!vouches("google", "ada@gmail.com.example", json!({}))?);
        assert!(!vouches("google", "ada@notgmail.com", json!({}))?);
        assert!(vouches("microsoft", "ada@example.com", json!({}))?);

        Ok(())
    }

    #[test]
    fn a_sign_up_that_waits_from_before_the_question_gets_a_code() -> serde_json::Result<()> {
        let waiting: Waiting = serde_json::from_value(json!({
            "proven": { "provider": "google", "subject_hash": "0", "shown_as": null },
            "email": "ada@example.com",
            "name": "Ada",
            "remember": false,
            "until": "2026-12-29T00:00:00Z",
        }))?;

        assert!(!waiting.vouched_for);
        Ok(())
    }
}
