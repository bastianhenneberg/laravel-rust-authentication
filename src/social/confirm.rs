//! Sudo for an account without a password: the provider signs the person in again, and an account with a second factor
//! types a code besides (OWASP ASVS 7.5.1).
//!
//! The provider comes first and the code after it, so nobody spends a recovery code on a way that then fails.

use laravel::auth::social::{Provider, User};
use laravel::lang;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(feature = "ui")]
use super::SocialProviders;
use super::{EXPIRED, Proven, Purpose, ensure_offered, leave};
#[cfg(feature = "ui")]
use crate::Methods;
#[cfg(feature = "ui")]
use crate::identities::offers;
use crate::identities::records;
#[cfg(feature = "ui")]
use crate::security::ProviderLink;
use crate::throttle::{self, TooMany};
use crate::two_factor::{self, Code};
use crate::{AuthenticationUser, own_password, sudo};

/// The message for confirming with an account at a provider that isn't linked to the one signed in.
pub const NOT_YOURS: &str = "This :provider account isn't linked to your account. Choose the one that is.";

/// The message when the provider let someone through without signing in again.
pub const NOT_FRESH: &str = ":provider didn't ask you to sign in again. Please try again and sign in there.";

/// The message for an account that got a password while it was at the provider: from then on, only that confirms it.
pub const HAS_PASSWORD: &str = "Your account has a password now. Confirm with it.";

/// How long the code may take after the provider.
const CODE_MINUTES: i64 = 5;

/// How far the provider's clock may be off; `OpenID` Connect Core §2 allows a few minutes.
const CLOCK_SKEW_MINUTES: i64 = 2;

/// Where the session keeps that the provider confirmed the account, which now has to type its code.
const KEY: &str = "authentication.social_confirmed";

#[derive(Debug, Serialize, Deserialize)]
struct ProviderConfirmed {
    user: i64,
    until: Timestamp,
}

/// Whether `session` waits for the code of `user_id`, whom the provider just confirmed.
pub(crate) fn waits_for_code(session: &Session, user_id: i64) -> bool {
    session
        .get::<ProviderConfirmed>(KEY)
        .is_some_and(|confirmed| confirmed.user == user_id && confirmed.until >= Timestamp::from(laravel::now()))
}

/// `POST /confirm-password/social/{provider}`, among the account's routes: sends the browser to a provider the account
/// is linked at, to confirm who it is there; [`callback`](super::callback) takes it back.
///
/// Only for an account without a password: any other confirms with that, which nobody else can answer for it. Microsoft
/// is asked to have the person sign in again, and what it says about when is checked; Google and GitHub have no such
/// request, and let the person choose the account. A JSON client gets `{"redirect": …}`.
///
/// # Errors
///
/// `404` for an account with a password, for a provider the settings don't allow, and for one the account isn't linked
/// at; too many tries [`CONFIRMATIONS_THROTTLED`](crate::sessions::CONFIRMATIONS_THROTTLED) on `social`.
pub async fn store<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    Params(provider): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    ensure_offered(&provider).await?;
    let user_id = user.auth_id();
    let linked = records::providers_but(user_id, None).await?.contains(&provider);
    laravel::abort_if(!linked || own_password::is_set(&*user).await?, 404)?;
    if let Some(throttled) = throttle::client(&request, "social-confirm", &user_id.to_string()).await? {
        return throttle::refuse(&request, "social", throttled, TooMany::Confirmations);
    }

    leave(&provider, Purpose::Confirm { user: user_id }, &session, &request)
}

/// The providers `user` can confirm with: those it is linked at, while the settings offer them.
#[cfg(feature = "ui")]
pub(crate) async fn links<U: AuthenticationUser>(user: &U) -> laravel::Result<Vec<ProviderLink>> {
    let methods = Methods::in_effect().await?;
    let mut linked = records::providers_but(user.auth_id(), None).await?;
    linked.sort();
    linked.dedup();
    linked.retain(|provider| offers(&methods, provider));
    let providers = laravel::resolve::<SocialProviders>().await?;

    linked
        .iter()
        .map(|provider| {
            Ok(ProviderLink {
                name: providers.label(provider).to_owned(),
                action: laravel::url::route(store::<U>, provider)?,
            })
        })
        .collect()
}

/// How a confirmation at the provider ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Confirming {
    /// The account has sudo.
    Confirmed,
    /// Its code is asked for now.
    CodeNeeded,
    /// The account got a password meanwhile, which confirms it now.
    HasPassword,
    /// The account at the provider isn't one of its own.
    NotYours,
    /// The provider says the person signed in there before they were asked to.
    NotFresh,
}

/// Confirms `user`, who left for the provider at `left` and came back as `person`.
pub(super) async fn finish<U: AuthenticationUser>(
    user: &U,
    person: &User,
    left: Timestamp,
    session: &Session,
) -> laravel::Result<Confirming> {
    if own_password::is_set(user).await? {
        return Ok(Confirming::HasPassword);
    }
    let user_id = user.auth_id();
    let proven = Proven::of(person);
    let own = records::find(&proven).await?.filter(|link| link.user_id == user_id);
    let Some(link) = own else {
        return Ok(Confirming::NotYours);
    };
    if person.provider == Provider::MICROSOFT && signed_in_before(&person.raw, left) {
        return Ok(Confirming::NotFresh);
    }
    if !records::used(link.id, &proven).await? {
        return Ok(Confirming::NotYours);
    }
    if two_factor::has_second_factor(user_id).await? {
        session.put(
            KEY,
            ProviderConfirmed {
                user: user_id,
                until: Timestamp::from(laravel::now() + CODE_MINUTES.minutes()),
            },
        );
        return Ok(Confirming::CodeNeeded);
    }
    sudo::confirmed(session, user_id)?;

    Ok(Confirming::Confirmed)
}

/// Whether the provider says, in `auth_time`, that the person signed in there before `left`. One that says nothing is
/// taken at its word: Microsoft adds the claim only for an application that asks for it.
fn signed_in_before(claims: &Value, left: Timestamp) -> bool {
    let earliest = left.as_second() - CLOCK_SKEW_MINUTES * 60;

    claims
        .get("auth_time")
        .is_some_and(|at| at.as_i64().is_none_or(|at| at < earliest))
}

/// `POST /confirm-password/code`, among the account's routes: the code of an account with a second factor.
///
/// It is taken once the provider confirmed the account, in the five minutes after, and answered as
/// `POST /confirm-password` is.
///
/// # Errors
///
/// [`EXPIRED`] on `code` when the provider didn't confirm the account just now; [`HAS_PASSWORD`] when it got a password
/// since;
/// [`WRONG_CODE`](crate::two_factor::WRONG_CODE) for a code that doesn't work, counted as on the sign-in.
pub async fn update<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    input: ValidRequest<Code>,
) -> laravel::Result<Response> {
    let request = input.request();
    if !waits_for_code(&session, user.auth_id()) {
        invalid!(code => lang::get!(EXPIRED));
    }
    if own_password::is_set(&*user).await? {
        invalid!(code => lang::get!(HAS_PASSWORD));
    }
    let new_recovery_code = match sudo::check_code(&*user, &input.code, request).await? {
        Ok(new_recovery_code) => new_recovery_code,
        Err(throttled) => return throttle::refuse(request, "code", throttled, TooMany::Confirmations),
    };
    session.forget(KEY);

    sudo::answer(&session, user.auth_id(), new_recovery_code, request)
}

#[cfg(test)]
mod tests {
    use laravel::time::Timestamp;
    use serde_json::json;

    use super::signed_in_before;

    #[test]
    fn only_a_sign_in_before_the_request_or_an_unreadable_time_is_not_fresh() {
        let left = Timestamp::from_second(1_800_000_000).unwrap_or_default();

        assert!(!signed_in_before(&json!({ "auth_time": 1_800_000_010 }), left));
        assert!(
            !signed_in_before(&json!({ "auth_time": 1_799_999_900 }), left),
            "the clocks may differ"
        );
        assert!(signed_in_before(&json!({ "auth_time": 1_799_999_000 }), left));
        assert!(signed_in_before(&json!({ "auth_time": "yesterday" }), left));
        assert!(!signed_in_before(&json!({ "sub": "1" }), left));
    }
}
