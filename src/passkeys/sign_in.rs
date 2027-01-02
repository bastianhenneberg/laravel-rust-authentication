//! Signing in with a passkey: alone, without an address, the passkey naming the account; or as the second step after
//! the password or a link.
//!
//! Both answer a page's script, which asks the browser for the passkey between the two requests: the options come as
//! JSON, and once signed in the answer says where to go. A passkey proves both factors, so the sign-in passes the lock
//! that 100 wrong passwords put on new devices: that lock holds off guessing, and a passkey can't be guessed. It is the
//! way in the lock leaves open, as the owner's known devices are.

use laravel::auth::Auth;
use laravel::lang;
use laravel::prelude::*;
use laravel::validation::{ValidRequest, invalid};
use webauthn_rs::prelude::{PublicKeyCredential, Webauthn, WebauthnError};

use super::ceremony::{Ceremony, ensure_sessions_hold_ceremonies};
use super::records::{self, Stored};
use super::{EXPIRED, FAILED, NOT_FOR_SIGNING_IN, party};
use crate::events::PasskeyCloneSuspected;
use crate::login::{Factor, Stay, Verified};
use crate::mail::TwoFactorNews;
use crate::reported::reported;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::TooMany;
use crate::two_factor::{self, challenge};
use crate::{AuthenticationUser, Home, Methods, device, login, sessions, throttle};

/// The browser's answer with a passkey: `PublicKeyCredential.toJSON()` as `credential`.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Assertion {
    #[validate(required)]
    credential: serde_json::Value,
    /// The box "Stay signed in", when signing in without an address.
    #[serde(default)]
    remember: bool,
}

impl Assertion {
    /// The answer as WebAuthn has it: [`FAILED`] on `passkey` when it isn't one.
    pub(super) fn credential(&self) -> laravel::Result<PublicKeyCredential> {
        let Ok(credential) = serde_json::from_value::<PublicKeyCredential>(self.credential.clone()) else {
            invalid!(passkey => lang::get!(FAILED));
        };
        // WebAuthn leaves the check to the relying party, and webauthn-rs makes it only when a passkey is added: a page
        // of another site that frames this one doesn't sign in with it.
        let framed = serde_json::from_slice::<serde_json::Value>(&credential.response.client_data_json)
            .is_ok_and(|client_data| client_data["crossOrigin"] == true);
        if framed {
            invalid!(passkey => lang::get!(FAILED));
        }

        Ok(credential)
    }

    /// The passkey the answer names, as its budget counts it: one person's tries don't use up an office's.
    fn named(&self) -> String {
        self.credential["id"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(64)
            .collect()
    }
}

/// The routes that sign in with a passkey, among the guests' [`routes`](crate::routes).
pub(crate) fn routes<U: AuthenticationUser>(route: &mut Router) {
    route.post("/login/passkey/options", create);
    route.post("/login/passkey", store::<U>);
    route.post("/two-factor-challenge/passkey/options", challenge_options::<U>);
    route.post("/two-factor-challenge/passkey", challenge::<U>);
}

/// The relying party while the settings let passkeys sign in; `404` otherwise.
async fn signing_in() -> laravel::Result<Webauthn> {
    let on = Methods::in_effect().await?.passkeys();
    match party() {
        Some(webauthn) if on => Ok(webauthn),
        _ => Err(laravel::abort(StatusCode::NOT_FOUND)),
    }
}

/// `POST /login/passkey/options`: what the browser needs to sign in with any passkey of this application, offered in
/// the address field's autofill or at a button.
///
/// The answer is WebAuthn's `PublicKeyCredentialRequestOptions` under `publicKey`, for
/// `PublicKeyCredential.parseRequestOptionsFromJSON`. The request waits five minutes for the answer to
/// `POST /login/passkey`.
///
/// # Errors
///
/// `404` while passkeys are off; `409` with [`NEED_SERVER_SESSIONS`](super::NEED_SERVER_SESSIONS) while sessions are
/// kept in their cookie.
pub async fn create(session: Session) -> laravel::Result<Response> {
    let webauthn = signing_in().await?;
    ensure_sessions_hold_ceremonies()?;
    let (options, state) = webauthn.start_discoverable_authentication()?;
    Ceremony::SignIn(state).begin(&session);

    Ok(Json(options).into_response())
}

/// `POST /login/passkey`: signs in the account whose passkey answered the options of `POST /login/passkey/options`.
///
/// The passkey has to be one of the account its user handle names (WebAuthn Level 3 §7.2 step 6), and the account
/// one that may sign in. Once signed in, the answer is `200` with `redirect`, where the browser goes next, and the
/// cookie of a known device. A passkey the application doesn't know gets `unknown_credential`, so the page can tell the
/// browser's password manager to forget it (WebAuthn Level 3 §5.1.10), unless the application
/// [uses it for something else](AuthenticationUser::uses_passkey_elsewhere).
///
/// # Errors
///
/// `404` while passkeys are off; [`EXPIRED`] on `passkey` when no request waits; [`NOT_FOR_SIGNING_IN`] for a passkey
/// the application uses for something else; [`FAILED`] for every other one that doesn't sign in, whatever the reason;
/// too many tries [`THROTTLED`](crate::sessions::THROTTLED).
pub async fn store<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    input: ValidRequest<Assertion>,
) -> laravel::Result<Response> {
    let webauthn = signing_in().await?;
    let request = input.request();
    if let Some(throttled) = throttle::client(request, "passkey-sign-in", &input.named()).await? {
        return throttle::refuse(request, "passkey", throttled, TooMany::SignIns);
    }
    let Some(Ceremony::SignIn(state)) = Ceremony::take(&session) else {
        invalid!(passkey => lang::get!(EXPIRED));
    };
    let credential = input.credential()?;
    let stored = records::find(credential.get_credential_id()).await?;
    // Before the user handle is read: the application gives its other passkeys handles in a form of its own.
    if stored.is_none() && U::uses_passkey_elsewhere(credential.get_credential_id()).await? {
        invalid!(passkey => lang::get!(NOT_FOR_SIGNING_IN));
    }
    let Ok((handle, _)) = webauthn.identify_discoverable_authentication(&credential) else {
        invalid!(passkey => lang::get!(FAILED));
    };
    let Some(stored) = stored else {
        return Ok(unknown());
    };
    // The handle the passkey carries must be its own account's: one account's passkey never signs in another.
    if records::owner_of(handle).await? != Some(stored.user_id) {
        invalid!(passkey => lang::get!(FAILED));
    }
    let Some(user) = U::find_by_id(stored.user_id).await? else {
        invalid!(passkey => lang::get!(FAILED));
    };
    let origin = Origin::of(request);
    let result = webauthn.finish_discoverable_authentication_v2(&credential, state, &stored.passkey);
    checked(&user, &stored, result, &origin).await?;
    // Only after the passkey signed, so an answer nobody signed never fills the account's log.
    if !user.may_sign_in() {
        let refused = login::unless_gone::<U, _>(user.auth_id(), login::refused(&user, &origin)).await?;
        let message = if refused.is_some() {
            sessions::MAY_NOT_SIGN_IN
        } else {
            FAILED
        };
        invalid!(passkey => lang::get!(message));
    }

    let device = device::known(request, Some(&user)).await?;
    let verified =
        Verified::new(user, vec![Factor::Passkey], device, origin).stay_signed_in(Stay::from_checkbox(input.remember));
    sessions::signed_in_for_script(verified, &auth, &session, &home, request, None).await
}

/// The answer for a passkey the application doesn't know, such as one whose account removed it.
fn unknown() -> Response {
    let message = lang::get!(FAILED);

    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(serde_json::json!({
            "message": message,
            "errors": { "passkey": [message] },
            "unknown_credential": true,
        })),
    )
        .into_response()
}

/// Notes the sign-in with `stored` when the crate found its answer right: [`FAILED`] when it didn't, and for a counter
/// that went back the owner learns that the passkey may have been copied (WebAuthn Level 3 §6.1.1, §13.4.5). A counter
/// that another request with the same passkey passed meanwhile went back too.
pub(super) async fn checked<U: AuthenticationUser>(
    user: &U,
    stored: &Stored,
    result: Result<webauthn_rs::prelude::AuthenticationResult, WebauthnError>,
    origin: &Origin,
) -> laravel::Result<()> {
    let user_id = user.auth_id();
    let counted_on = match result {
        Ok(result) => records::used(stored, &result).await?,
        Err(WebauthnError::CredentialPossibleCompromise) => false,
        Err(error) => {
            tracing::info!(user = user_id, passkey = stored.id, %error, "A passkey was refused.");
            invalid!(passkey => lang::get!(FAILED))
        }
    };
    if counted_on {
        return Ok(());
    }

    tracing::warn!(
        user = user_id,
        passkey = stored.id,
        "A passkey signed with a counter no higher than before: it may have been copied."
    );
    // Each on its own: the owner has to hear of a copy even when the log can't be written or a listener fails.
    reported(security_log::record(user_id, Kind::PasskeyCloneSuspected, origin)).await;
    reported(two_factor::notify(user, TwoFactorNews::PasskeyCloneSuspected)).await;
    let suspected = PasskeyCloneSuspected {
        user_id,
        passkey_id: stored.id,
    };
    reported(suspected.dispatch()).await;
    invalid!(passkey => lang::get!(FAILED))
}

/// The account's passkey that answered, if the answer came from one of its own.
pub(super) async fn own_passkey(user_id: i64, credential: &PublicKeyCredential) -> laravel::Result<Option<Stored>> {
    Ok(records::find(credential.get_credential_id())
        .await?
        .filter(|stored| stored.user_id == user_id))
}

/// `POST /two-factor-challenge/passkey/options`: what the browser needs for the second step of signing in with one of
/// the account's passkeys, while a sign-in waits for it.
///
/// Only the account's own passkeys are allowed. The request waits five minutes for the answer to
/// `POST /two-factor-challenge/passkey`.
///
/// # Errors
///
/// [`EXPIRED`](crate::two_factor::challenge::EXPIRED) on `passkey` when no sign-in waits or the account has no passkey;
/// `404` when `APP_URL` can't have passkeys; `409` with [`NEED_SERVER_SESSIONS`](super::NEED_SERVER_SESSIONS) while
/// sessions are kept in their cookie.
pub async fn challenge_options<U: AuthenticationUser>(session: Session) -> laravel::Result<Response> {
    let Some(webauthn) = party() else {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    };
    ensure_sessions_hold_ceremonies()?;
    let Some(waiting) = challenge::waiting::<U>(&session).await? else {
        invalid!(passkey => lang::get!(challenge::EXPIRED));
    };
    let passkeys = records::of_account(waiting.user.auth_id()).await?;
    if passkeys.is_empty() {
        invalid!(passkey => lang::get!(challenge::EXPIRED));
    }
    let (options, state) = webauthn.start_passkey_authentication(&passkeys)?;
    Ceremony::SecondFactor {
        user: waiting.user.auth_id(),
        state,
    }
    .begin(&session);

    Ok(Json(options).into_response())
}

/// `POST /two-factor-challenge/passkey`: signs in the account whose password was right in this session, or whose link
/// was, with one of its passkeys in place of a code.
///
/// It answers as `POST /login/passkey` does.
///
/// # Errors
///
/// [`EXPIRED`](crate::two_factor::challenge::EXPIRED) on `passkey` when no sign-in waits, [`EXPIRED`] when no request
/// of `POST /two-factor-challenge/passkey/options` does; [`FAILED`] for a passkey that doesn't confirm; too many tries
/// [`THROTTLED`](crate::sessions::THROTTLED).
pub async fn challenge<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    input: ValidRequest<Assertion>,
) -> laravel::Result<Response> {
    let Some(webauthn) = party() else {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    };
    let request = input.request();
    let Some(waiting) = challenge::waiting::<U>(&session).await? else {
        challenge::give_up(&session);
        invalid!(passkey => lang::get!(challenge::EXPIRED));
    };
    let user_id = waiting.user.auth_id();
    if let Some(throttled) = throttle::client(request, "passkey-second-factor", &user_id.to_string()).await? {
        return throttle::refuse(request, "passkey", throttled, TooMany::SignIns);
    }
    let state = match Ceremony::take(&session) {
        Some(Ceremony::SecondFactor { user, state }) if user == user_id => state,
        _ => invalid!(passkey => lang::get!(EXPIRED)),
    };
    let credential = input.credential()?;
    let Some(stored) = own_passkey(user_id, &credential).await? else {
        invalid!(passkey => lang::get!(FAILED));
    };
    let origin = Origin::of(request);
    let result = webauthn.finish_passkey_authentication(&credential, &state);
    checked(&waiting.user, &stored, result, &origin).await?;
    challenge::give_up(&session);

    let device = device::known(request, Some(&waiting.user)).await?;
    let verified =
        Verified::new(waiting.user, vec![waiting.first, Factor::Passkey], device, origin).stay_signed_in(waiting.stay);
    sessions::signed_in_for_script(verified, &auth, &session, &home, request, None).await
}
