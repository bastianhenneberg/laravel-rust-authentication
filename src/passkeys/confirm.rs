//! Sudo with a passkey: one of the account's own passkeys proves both factors again, in place of the password and a
//! code (OWASP ASVS 5.0 chapter 6, re-authentication with the strongest factor the account has).

use laravel::lang;
use laravel::prelude::*;
use laravel::validation::{ValidRequest, invalid};

use super::ceremony::{Ceremony, ensure_sessions_hold_ceremonies};
use super::sign_in::{Assertion, checked, own_passkey};
use super::{EXPIRED, FAILED, party, records};
use crate::security_log::Origin;
use crate::throttle::TooMany;
use crate::{AuthenticationUser, sudo, throttle};

/// `POST /confirm-password/passkey/options`, among the account's routes: what the browser needs to confirm who the
/// account is with one of its passkeys.
///
/// Only the account's own passkeys are allowed. The request waits five minutes for the answer to
/// `POST /confirm-password/passkey`. Passkeys switched off in the settings still confirm: switching them off never
/// takes a factor away.
///
/// # Errors
///
/// `404` for an account without a passkey, and when `APP_URL` can't have passkeys; `409` with
/// [`NEED_SERVER_SESSIONS`](super::NEED_SERVER_SESSIONS) while sessions are kept in their cookie, for every account.
pub async fn confirm_options<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
) -> laravel::Result<Response> {
    let Some(webauthn) = party() else {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    };
    ensure_sessions_hold_ceremonies()?;
    let passkeys = records::of_account(user.auth_id()).await?;
    laravel::abort_if(passkeys.is_empty(), 404)?;
    let (options, state) = webauthn.start_passkey_authentication(&passkeys)?;
    Ceremony::Confirm {
        user: user.auth_id(),
        state,
    }
    .begin(&session);

    Ok(Json(options).into_response())
}

/// `POST /confirm-password/passkey`: confirms who the signed-in account is for 15 minutes, with one of its passkeys,
/// and gives the session a new ID, as `POST /confirm-password` does.
///
/// A JSON client gets `204`; the page's script reloads and finds the toast.
///
/// # Errors
///
/// [`EXPIRED`] on `passkey` when no request waits; [`FAILED`] for a passkey that doesn't confirm, also one of another
/// account; too many tries [`CONFIRMATIONS_THROTTLED`](crate::sessions::CONFIRMATIONS_THROTTLED); `404` when `APP_URL`
/// can't have passkeys.
pub async fn confirm<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    input: ValidRequest<Assertion>,
) -> laravel::Result<Response> {
    let Some(webauthn) = party() else {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    };
    let request = input.request();
    let user_id = user.auth_id();
    if let Some(throttled) = throttle::client(request, "passkey-confirm", &user_id.to_string()).await? {
        return throttle::refuse(request, "passkey", throttled, TooMany::Confirmations);
    }
    let state = match Ceremony::take(&session) {
        Some(Ceremony::Confirm { user, state }) if user == user_id => state,
        _ => invalid!(passkey => lang::get!(EXPIRED)),
    };
    let credential = input.credential()?;
    let Some(stored) = own_passkey(user_id, &credential).await? else {
        invalid!(passkey => lang::get!(FAILED));
    };
    let result = webauthn.finish_passkey_authentication(&credential, &state);
    checked(&*user, &stored, result, &Origin::of(request)).await?;
    sudo::confirmed(&session, user_id)?;

    crate::toast::success("authentication.toasts.access_confirmed")?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
