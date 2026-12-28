//! Signing up with a provider: an account made of an address the provider checked, once the person says so on a page
//! of its own (OWASP ASVS 7.6.2), and linked from the start.
//!
//! It needs an open registration and an address no account has. Someone whose address has one learns only that their
//! account at the provider isn't linked, as anyone else does. The account gets the hash of a password nobody knows, so
//! the application's `users.password` stays as it is, and counts as one without a password until it chooses one.

use laravel::auth::Auth;
use laravel::auth::social::User;
use laravel::db;
use laravel::lang;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::{Deserialize, Serialize};

use super::{EXPIRED, Proven, SocialProviders, ensure_offered};
use crate::events::Registered;
use crate::login::{Factor, Stay, Verified};
use crate::mail::IdentityNews;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::{self, TooMany};
use crate::{
    AuthenticationUser, EmailAddress, Home, Locale, Methods, SignUp, account_lock, identities, own_password,
    registration, sessions,
};

/// The message when an account got the address, or the link, while the person was on the page.
pub const TAKEN: &str = "There is an account with this address or provider by now. Sign in with it.";

/// How long the page may stay open.
const LASTS_MINUTES: i64 = 10;

/// Where the session keeps the sign-up that waits for the person's word.
const KEY: &str = "authentication.social_sign_up";

/// Where the browser goes to say whether it wants the account, without the `ui` feature.
#[cfg(not(feature = "ui"))]
const PAGE: &str = "/register/social";

/// Someone a provider proved, with an address no account has.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Waiting {
    proven: Proven,
    email: EmailAddress,
    name: String,
    remember: bool,
    until: Timestamp,
}

impl Waiting {
    fn of(session: &Session) -> Option<Self> {
        session
            .get::<Self>(KEY)
            .filter(|waiting| waiting.until >= Timestamp::from(laravel::now()))
    }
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
    // Only an address the provider checked: the account is its owner's from the start, without a mail to confirm it.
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
}

async fn asked(waiting: Waiting, action: String, login: String) -> laravel::Result<RegisterSocialPage> {
    let providers = laravel::resolve::<SocialProviders>().await?;

    Ok(RegisterSocialPage {
        provider: providers.label(&waiting.proven.provider).to_owned(),
        email: waiting.email.as_str().to_owned(),
        suggested_name: waiting.name,
        action,
        login,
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
/// shows, as JSON with `provider`, `email`, `suggested_name`, `action` and `login`.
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
#[derive(Debug)]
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
}

/// `POST /register/social`: makes the account, linked to the person's account at the provider, and signs it in.
///
/// It answers as `POST /login` does. The owner gets a mail about it, as whoever has the address did not type it here.
///
/// # Errors
///
/// `404` while registration is closed or the settings no longer offer the provider;
/// [`EXPIRED`] on `name` when nobody waits for an account in this session; [`TAKEN`] when an account got the address or
/// the link meanwhile.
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
