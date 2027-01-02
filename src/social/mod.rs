//! Signing in with a provider such as Google, GitHub or Microsoft, while the settings allow it.
//!
//! The framework's [`laravel::auth::social`] talks to the provider: state and PKCE bind the way back to this browser
//! (RFC 9700 §2.1, §4.7), and each provider has a callback of its own (§4.4.2.2). What comes back here is only ever
//! used through a [linked account](crate::identities): a provider never signs in to an account by its address
//! (`OpenID` Connect Core §5.7).
//!
//! `POST /login/social/{provider}` sends the browser there, and [`callback`] takes it back. What the browser left for
//! is noted in its session, for ten minutes and one callback: a way out to sign in never links an account.

pub mod confirm;
mod providers;
pub mod sign_up;

use laravel::auth::Auth;
use laravel::auth::social::{self, Provider, User};
use laravel::lang;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{InvalidInput, ValidRequest};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(feature = "ui")]
pub(crate) use providers::ProviderChoice;
pub(crate) use providers::{Obstacle, Proven, SocialProviders};

use confirm::Confirming;

use crate::identities::{self, Linking, records};
use crate::login::{self, Factor, Stay, Verified};
#[cfg(feature = "ui")]
use crate::security::ProviderLink;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::{self, TooMany};
use crate::two_factor::{self, challenge::SecondFactor};
use crate::{AuthenticationUser, Home, Methods, SocialLogin, device, sessions, toast};

/// The message for an account at a provider that signs nobody in here, as it isn't linked. One whose account here may
/// not sign in hears [`MAY_NOT_SIGN_IN`](crate::sessions::MAY_NOT_SIGN_IN).
pub const NOT_LINKED: &str =
    "This :provider account isn't linked to an account here. Sign in another way and link it under Security.";

/// The message for whoever pressed "cancel" at the provider.
pub const CANCELED: &str = "You canceled at :provider. Nothing was changed.";

/// The message for a way back from the provider that this browser didn't start, or started over ten minutes ago.
pub const EXPIRED: &str = "That took too long, or was started in another browser. Please try again.";

/// The message when the provider's answer can't be used.
pub const PROVIDER_FAILED: &str = ":provider didn't answer as expected. Please try again.";

/// How long a browser may take at the provider.
const LASTS_MINUTES: i64 = 10;

/// What a browser left for the provider for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Purpose {
    /// To sign in, and to stay signed in or not.
    SignIn { remember: bool },
    /// To link the account there to this one, which confirmed who it is.
    Link { user: i64 },
    /// To confirm who this account is, which has no password.
    Confirm { user: i64 },
}

/// A way to the provider that waits for the browser to come back.
#[derive(Debug, Serialize, Deserialize)]
struct Journey {
    purpose: Purpose,
    started: Timestamp,
    /// The application's page the browser left from.
    from: Option<String>,
}

fn key(provider: &str) -> String {
    format!("authentication.social.{provider}")
}

/// `404` unless the settings let people sign in with `provider`, and it can work here.
pub(crate) async fn ensure_offered(provider: &str) -> laravel::Result<()> {
    laravel::abort_if(!identities::offers(&Methods::in_effect().await?, provider), 404)
}

/// Sends the browser to `provider` for `purpose`, noted in its session for the way back. A JSON client gets
/// `{"redirect": …}`.
pub(crate) fn leave(
    provider: &str,
    purpose: Purpose,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response> {
    let left = social::provider(provider.to_owned())
        .with(parameters(provider, purpose))
        .redirect()?
        .into_response();
    let from = request
        .header("referer")
        .and_then(|page| sessions::own_page(&request.origin(), page));
    session.put(
        &key(provider),
        Journey {
            purpose,
            started: laravel::now().into(),
            from,
        },
    );
    if !request.wants_json() {
        return Ok(left);
    }

    let to = left.headers().get("location").and_then(|url| url.to_str().ok());
    Ok(Json(serde_json::json!({ "redirect": to })).into_response())
}

/// What the provider is asked besides the sign-in: to let the person pick the account to link, so nobody links
/// whichever one the browser happens to be signed in to. Only the framework's own three are known to take it.
fn parameters(provider: &str, purpose: Purpose) -> Vec<(&'static str, &'static str)> {
    let known = [Provider::GOOGLE, Provider::GITHUB, Provider::MICROSOFT]
        .iter()
        .any(|one| one == provider);

    match purpose {
        // Microsoft alone has people sign in again when asked to; what it answers is checked on the way back.
        Purpose::Confirm { .. } if provider == Provider::MICROSOFT.as_str() => vec![("prompt", "login")],
        Purpose::Link { .. } | Purpose::Confirm { .. } if known => vec![("prompt", "select_account")],
        _ => Vec::new(),
    }
}

/// The providers a page lets people sign in with, each with where a `POST` leaves for it.
#[cfg(feature = "ui")]
pub(crate) async fn sign_in_links(methods: &Methods) -> laravel::Result<Vec<ProviderLink>> {
    laravel::resolve::<SocialProviders>()
        .await?
        .offered(methods)
        .into_iter()
        .map(|(provider, name)| {
            Ok(ProviderLink {
                name: name.to_owned(),
                action: laravel::url::route(store, provider)?,
            })
        })
        .collect()
}

/// How long the browser is to stay signed in once the provider sent it back.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct SignIn {
    /// The box "Stay signed in".
    #[serde(default)]
    remember: bool,
}

/// `POST /login/social/{provider}`: sends the browser to the provider to sign in there; [`callback`] takes it back.
///
/// A JSON client gets `{"redirect": …}`, where the browser goes. It is a `POST`, so no other site can start a sign-in
/// in someone's browser (OWASP ASVS 7.6.2).
///
/// # Errors
///
/// `404` for a provider the settings don't allow, or that can't work here; too many tries
/// [`THROTTLED`](crate::sessions::THROTTLED) on `social`.
pub async fn store(
    session: Session,
    Params(provider): Params<String>,
    sign_in: ValidRequest<SignIn>,
) -> laravel::Result<Response> {
    ensure_offered(&provider).await?;
    let request = sign_in.request();
    if let Some(throttled) = throttle::network(request, "social-login").await? {
        return throttle::refuse(request, "social", throttled, TooMany::SignIns);
    }

    let purpose = Purpose::SignIn {
        remember: sign_in.remember,
    };
    leave(&provider, purpose, &session, request)
}

/// `GET /auth/{provider}/callback`: where the provider sends the browser back to.
///
/// It finishes what the browser left for. Signing in goes on to the account's second factor as after the password,
/// unless the settings [trust](SocialLogin::Trusted) the provider, and to [`sign_up`] for someone new while
/// registration is open; linking and confirming go back to the page they started on. What goes wrong is said on that
/// page, on `social`, for a browser never goes back to the provider for it.
///
/// # Errors
///
/// `404` for a provider the settings don't allow; fails when the sign-in can't be checked or stored.
pub async fn callback<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    Params(provider): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    ensure_offered(&provider).await?;
    let journey = session.pull::<Journey>(&key(&provider));
    let back = match journey.as_ref().and_then(|journey| journey.from.clone()) {
        Some(page) => page,
        None => login_page::<U>()?,
    };
    let label = laravel::resolve::<SocialProviders>().await?.label(&provider).to_owned();

    // Asked even without a journey, so the framework's own note of it is used up as well.
    let person = match social::user(provider.clone()).await {
        Ok(person) => person,
        Err(social::Error::Denied) => return refuse(&request, &back, lang::get!(CANCELED, provider = label)),
        Err(social::Error::InvalidState) => return refuse(&request, &back, lang::get!(EXPIRED)),
        // Anyone can write an error into the address of a way back nobody started: it isn't logged.
        Err(social::Error::Provider(_)) if journey.is_none() => return refuse(&request, &back, lang::get!(EXPIRED)),
        Err(error @ social::Error::Provider(_)) => {
            tracing::warn!(%provider, error = %for_the_log(&error), "A provider's answer to a sign-in can't be used.");
            return refuse(&request, &back, lang::get!(PROVIDER_FAILED, provider = label));
        }
        Err(error) => return Err(error.into()),
    };
    let Some(journey) = journey.filter(|journey| is_fresh(journey.started)) else {
        return refuse(&request, &back, lang::get!(EXPIRED));
    };

    match journey.purpose {
        Purpose::SignIn { remember } => {
            let stay = Stay::from_checkbox(remember);
            match sign_in::<U>(&person, stay, &auth, &session, &home, &request).await? {
                SignedIn::Answered(answer) => Ok(answer),
                SignedIn::Unknown => match sign_up::offer::<U>(&person, stay, &session).await? {
                    Some(page) => Ok(Redirect::to(page).into_response()),
                    None => refuse(&request, &login_page::<U>()?, lang::get!(NOT_LINKED, provider = label)),
                },
                SignedIn::Gone => refuse(&request, &login_page::<U>()?, lang::get!(NOT_LINKED, provider = label)),
                SignedIn::MayNotSignIn => refuse(&request, &login_page::<U>()?, lang::get!(sessions::MAY_NOT_SIGN_IN)),
            }
        }
        Purpose::Link { user } => {
            let owner = auth.user().await?.filter(|owner| owner.auth_id() == user);
            came_back_to_link(owner, &person, &label, &back, &request).await
        }
        Purpose::Confirm { user } => {
            let owner = auth.user().await?.filter(|owner| owner.auth_id() == user);
            came_back_to_confirm(owner, &person, journey.started, &label, &back, &session, &request).await
        }
    }
}

/// Links the account `person` has at the provider to `owner`, the account that left to link one.
///
/// `None` for whoever signed in meanwhile in this browser, who didn't confirm that they want the link (NIST SP
/// 800-63C-4 §3.8.1).
async fn came_back_to_link<U: AuthenticationUser>(
    owner: Option<U>,
    person: &User,
    label: &str,
    back: &str,
    request: &Request,
) -> laravel::Result<Response> {
    let Some(owner) = owner else {
        return refuse(request, &login_page::<U>()?, lang::get!(EXPIRED));
    };

    match identities::link(&owner, &Proven::of(person), &Origin::of(request)).await? {
        Linking::Linked | Linking::Already => {
            toast::success("authentication.toasts.identity_linked")?;
            Ok(Redirect::to(back).into_response())
        }
        Linking::Elsewhere => refuse(
            request,
            back,
            lang::get!(identities::LINKED_ELSEWHERE, provider = label),
        ),
        Linking::TooMany => refuse(request, back, lang::get!(identities::TOO_MANY)),
    }
}

/// Confirms `owner`, the account that left at `left` to confirm who it is, with what the provider says of `person`;
/// `None` for whoever signed in meanwhile in this browser.
async fn came_back_to_confirm<U: AuthenticationUser>(
    owner: Option<U>,
    person: &User,
    left: Timestamp,
    label: &str,
    back: &str,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response> {
    let Some(owner) = owner else {
        return refuse(request, &login_page::<U>()?, lang::get!(EXPIRED));
    };

    match confirm::finish(&owner, person, left, session).await? {
        Confirming::Confirmed => {
            toast::success("authentication.toasts.access_confirmed")?;
            Ok(Redirect::to(back).into_response())
        }
        Confirming::CodeNeeded => Ok(Redirect::to(back).into_response()),
        Confirming::HasPassword => refuse(request, back, lang::get!(confirm::HAS_PASSWORD)),
        Confirming::NotYours => refuse(request, back, lang::get!(confirm::NOT_YOURS, provider = label)),
        Confirming::NotFresh => refuse(request, back, lang::get!(confirm::NOT_FRESH, provider = label)),
    }
}

/// How coming back to sign in ended.
enum SignedIn {
    /// The account is signed in, or asked for its second factor.
    Answered(Response),
    /// The account at the provider isn't linked to any here.
    Unknown,
    /// Its link, or the account it was linked to, is gone by now.
    Gone,
    /// It is linked to one that may not sign in.
    MayNotSignIn,
}

/// Signs in the account that `user` at the provider is linked to, or asks for its second factor.
async fn sign_in<U: AuthenticationUser>(
    user: &User,
    stay: Stay,
    auth: &Auth<U>,
    session: &Session,
    home: &Home,
    request: &Request,
) -> laravel::Result<SignedIn> {
    let proven = Proven::of(user);
    let Some(identity) = records::find(&proven).await? else {
        return Ok(SignedIn::Unknown);
    };
    let Some(owner) = U::find_by_id(identity.user_id).await? else {
        return Ok(SignedIn::Gone);
    };
    let origin = Origin::of(request);
    if !owner.may_sign_in() {
        let refused = login::unless_gone::<U, _>(identity.user_id, login::refused(&owner, &origin)).await?;
        return Ok(refused.map_or(SignedIn::Gone, |()| SignedIn::MayNotSignIn));
    }
    if !records::used(identity.id, &proven).await? {
        return Ok(SignedIn::Gone);
    }
    let logged = security_log::record(identity.user_id, Kind::IdentityUsed, &origin);
    if login::unless_gone::<U, _>(identity.user_id, logged).await?.is_none() {
        return Ok(SignedIn::Gone);
    }

    let trusted = Methods::in_effect().await?.social_login(&identity.provider) == SocialLogin::Trusted;
    let skips_second_factor = trusted && !names_no_second_factor(&user.raw);
    if !skips_second_factor && two_factor::has_second_factor(identity.user_id).await? {
        SecondFactor::new(owner)
            .after_identity(identity.id)
            .ask(session, stay)?;

        return Ok(SignedIn::Answered(
            Redirect::to(two_factor::challenge::page()?).into_response(),
        ));
    }

    // The provider proved who it is, as a link by mail or a passkey does: the lock on new devices holds up guessing of
    // passwords, and there is nothing to guess here.
    let device = device::known(request, Some(&owner)).await?;
    let verified = Verified::new(owner, vec![Factor::SocialProvider], device, origin).stay_signed_in(stay);

    sessions::signed_in(verified, auth, session, home, request, None)
        .await
        .map(SignedIn::Answered)
}

/// Whether the provider says how it signed the person in, in the claim `amr`, and names no second factor in it: `mfa`
/// is there when several were used (RFC 8176 §2). One that says nothing is trusted as the settings say.
fn names_no_second_factor(claims: &Value) -> bool {
    claims
        .get("amr")
        .and_then(Value::as_array)
        .is_some_and(|methods| !methods.iter().any(|method| method == "mfa"))
}

/// What `error` says, fit for a line of the log: a provider's error comes back in the address, where anyone who left
/// for it can write more than a line, or one that looks like another entry (OWASP ASVS 16.4.1).
fn for_the_log(error: &social::Error) -> String {
    const LONGEST: usize = 300;

    error
        .to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(LONGEST)
        .collect()
}

fn is_fresh(started: Timestamp) -> bool {
    started >= Timestamp::from(laravel::now() - LASTS_MINUTES.minutes())
}

fn login_page<U: AuthenticationUser>() -> laravel::Result<String> {
    laravel::url::route(sessions::store::<U>, ())
}

/// Sends the browser to `page` with `message` on `social`: `Redirect::back` would lead to the provider, whose page it
/// comes from.
fn refuse(request: &Request, page: &str, message: String) -> laravel::Result<Response> {
    let refused = InvalidInput::new().with("social", message);
    if request.wants_json() {
        return Err(refused.into());
    }

    Ok(Redirect::to(page).with_errors(&refused).into_response())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use laravel::auth::social::Error;

    use super::{for_the_log, names_no_second_factor};

    #[test]
    fn a_providers_error_fits_a_line_of_the_log() {
        let forged = Error::Provider("made up\r\n2026-01-01 ERROR \u{1b}[31mforged\u{85}line".to_owned());
        assert_eq!(for_the_log(&forged), "made up  2026-01-01 ERROR  [31mforged line");

        let long = Error::Provider("ä".repeat(5_000));
        assert_eq!(for_the_log(&long).chars().count(), 300);
    }

    #[test]
    fn only_a_provider_that_says_how_and_names_no_second_factor_counts_as_one_factor() {
        assert!(names_no_second_factor(&json!({ "amr": ["pwd"] })));
        assert!(names_no_second_factor(&json!({ "amr": [] })));
        assert!(!names_no_second_factor(&json!({ "amr": ["pwd", "mfa"] })));
        assert!(!names_no_second_factor(&json!({ "sub": "1" })));
        assert!(!names_no_second_factor(&json!(null)));
    }
}
