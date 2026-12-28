//! Passkeys (WebAuthn Level 3): signing in without a password, with a key the device keeps and unlocks by
//! fingerprint, face or PIN.
//!
//! A passkey proves the device and the person at it, so it counts as both factors at once (NIST SP 800-63B-4
//! §3.1.7): it signs in alone, takes the place of the code after a password or a link, and confirms who one is for
//! sudo. It answers only to the application's own address, so a page that imitates it gets nothing it could use
//! (phishing resistance, NIST SP 800-63B-4 §3.2.5). User verification is required on every use; synced passkeys
//! are welcome, without a check of the vendor (attestation `none`).
//!
//! Adding and removing one asks for sudo, goes into the security log and mails the owner (NIST SP 800-63B-4 §4.1.2.1,
//! §4.5, §4.6); renaming one changes nothing about security and asks for nothing. The first passkey of an account
//! without a second factor brings recovery codes, as the app does, and ends its other sessions. A passkey whose counter
//! goes back may have been copied: it is refused and the owner mailed (WebAuthn Level 3 §6.1.1).

mod ceremony;
mod confirm;
mod records;
mod relying;
pub mod sign_in;

use laravel::lang;
use laravel::prelude::*;
use laravel::validation::{ValidRequest, invalid};
use serde::Serialize;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};
use webauthn_rs::prelude::{CreationChallengeResponse, Passkey, RegisterPublicKeyCredential};

pub use crate::passkey_entry::PasskeyEntry;
pub use confirm::{confirm, confirm_options};

use crate::events::{PasskeyAdded, PasskeyRemoved, PasskeyRenamed};
use crate::identities::{self, Leaving};
use crate::mail::TwoFactorNews;
use crate::security_log::{self, Kind, Origin};
use crate::sudo::{self, Sudo};
use crate::throttle::{self, Throttled, TooMany};
use crate::two_factor::{self, BudgetedChange, NewSetBudget, RecoveryCodes};
use crate::{AuthenticationUser, Methods, account_lock, remember, revoke, toast};
pub use ceremony::NEED_SERVER_SESSIONS;
pub(crate) use ceremony::sessions_hold_ceremonies;
use ceremony::{Ceremony, ensure_sessions_hold_ceremonies};
#[cfg(feature = "ui")]
pub(crate) use records::count;
pub(crate) use records::{added, held};
#[cfg(feature = "ui")]
pub(crate) use records::{encoded, handle_of};
pub(crate) use relying::party;
#[cfg(feature = "ui")]
pub(crate) use relying::rp_id;

/// The message for a passkey that didn't sign in or confirm, whatever the reason, so a stranger learns nothing about
/// the account.
pub const FAILED: &str = "The passkey didn't work. Try again, or sign in another way.";

/// The message for signing in with a passkey the application uses for something else, as
/// [`uses_passkey_elsewhere`](AuthenticationUser::uses_passkey_elsewhere) says.
pub const NOT_FOR_SIGNING_IN: &str = "This passkey isn't for signing in. Choose another one, or sign in another way.";

/// The message for an answer that came too late, or without its request.
pub const EXPIRED: &str = "That took too long. Try again.";

/// The message for adding a passkey to an account that has as many as it may.
pub const TOO_MANY: &str = "An account has at most 20 passkeys. Remove one first.";

/// The message for a name that isn't one.
pub const INVALID_NAME: &str =
    "Give the passkey a name of at most 100 characters, without control or invisible characters.";

/// The message for removing the last second factor of an account that has to have one.
pub const LAST_ONE: &str = "This account has to sign in with a second factor, and this passkey is its last one.";

/// How many passkeys an account may have: enough for every device of a person, too few to hide a stranger's among them.
pub(crate) const MOST: usize = 20;

/// The longest credential ID WebAuthn lets a relying party take, in bytes (Level 3 §7.1, step 22).
const MOST_ID_BYTES: usize = 1023;

/// The name of a passkey, such as "MacBook": trimmed, 1 to 100 characters, no control characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyName(String);

impl PasskeyName {
    /// The longest name, in characters.
    pub const MAX: usize = 100;

    /// `name` trimmed, if it is one.
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        let name = name.trim();
        let fits = !name.is_empty() && name.chars().count() <= Self::MAX && !name.chars().any(Self::hides);

        fits.then(|| Self(name.to_owned()))
    }

    /// A control character, or one of Unicode's category Format, which shows nothing or turns the name around, such as
    /// a right-to-left override. The zero width joiner and non-joiner stay, as emoji and Persian and Indic names need
    /// them (UAX #31).
    fn hides(c: char) -> bool {
        c.is_control() || (c.general_category() == GeneralCategory::Format && !matches!(c, '\u{200C}' | '\u{200D}'))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The account's passkey routes, among [`account_routes`](crate::account_routes).
pub(crate) fn account_routes<U: AuthenticationUser>(route: &mut Router) {
    route.get("/passkeys", index::<U>);
    route.post("/passkeys", store::<U>);
    route.post("/passkeys/options", create::<U>);
    route.patch("/passkeys/{passkey}", update::<U>);
    route.delete("/passkeys/{passkey}", destroy::<U>);
    route.post("/confirm-password/passkey/options", confirm_options::<U>);
    route.post("/confirm-password/passkey", confirm::<U>);
}

/// The passkeys of `user`, oldest first: for a tool of the application that no browser uses, such as one for MCP.
///
/// # Errors
///
/// Fails when they can't be read.
pub async fn of<U: AuthenticationUser>(user: &U) -> laravel::Result<Vec<PasskeyEntry>> {
    records::entries(user.auth_id()).await
}

/// Gives the passkey `id` of `user` the name `name`, for a tool of the application that no browser uses, such as one
/// for MCP; logged without a browser.
///
/// # Errors
///
/// `404` when `user` has no such passkey; fails when it can't be stored.
pub async fn rename<U: AuthenticationUser>(user: &U, id: i64, name: &PasskeyName) -> laravel::Result<()> {
    renamed(user, id, name, &Origin::default()).await
}

/// Removes the passkey `id` of the account that confirmed with `sudo` for `request` in `session`, and ends its other
/// sessions and every browser of it that stays signed in: `404` when it has no such passkey, [`LAST_ONE`] for the last
/// second factor of an account that has to have one. As the last second factor it spends a set of recovery codes, or
/// says how long to wait instead.
async fn remove<U: AuthenticationUser>(
    sudo: &Sudo<'_, U>,
    id: i64,
    session: &Session,
    request: &Request,
) -> laravel::Result<Option<Throttled>> {
    let user = sudo.user();
    let user_id = user.auth_id();
    let budget = NewSetBudget::default();
    let throttled = budget
        .holding_the_account(request, user_id, async |_| {
            // Held first, as switching the app off holds them too, so neither counts on the other factor staying.
            let held = records::held(user_id).await?;
            if !held.contains(&id) {
                return Err(laravel::abort(StatusCode::NOT_FOUND));
            }
            let last_factor = !two_factor::is_on(user_id).await? && held.len() <= 1;
            if last_factor && two_factor::required_now(user).await? {
                invalid!(passkey => lang::get!(LAST_ONE));
            }
            // A passkey also signs in on its own: an account without a password and without another way in keeps it.
            if held.len() <= 1 && !identities::signs_in_without(user, Leaving::LastPasskey).await? {
                invalid!(passkey => lang::get!(identities::LAST_WAY_IN));
            }
            // Without a second factor its recovery codes stand for nothing, and the next passkey brings a new set:
            // counted here, where they go, so adding and removing costs a set however the requests overtake one
            // another.
            if last_factor && let Some(held_back) = budget.holds_back() {
                return Ok(held_back);
            }
            records::delete(user_id, id).await?;
            if last_factor {
                two_factor::forget(user_id).await?;
            }
            revoke::end_other_sessions(user_id, session).await?;
            // A browser that stays signed in may have signed in with it, as one with a copy of it would.
            remember::forget_all(user_id).await?;
            security_log::record(user_id, Kind::PasskeyRemoved, &Origin::of(request)).await?;
            PasskeyRemoved {
                user_id,
                passkey_id: id,
                by: None,
            }
            .dispatch()
            .await?;

            Ok(BudgetedChange::Done)
        })
        .await?;
    if throttled.is_some() {
        return Ok(throttled);
    }

    two_factor::notify(user, TwoFactorNews::PasskeyRemoved).await?;
    Ok(None)
}

/// Removes every passkey of `user` for the manager `by`, or from the console without anyone, and gives their names:
/// what resetting the second factor does with them.
pub(crate) async fn reset<U: AuthenticationUser>(user: &U, by: Option<i64>) -> laravel::Result<Vec<String>> {
    let user_id = user.auth_id();
    let mut names = Vec::new();
    for (passkey_id, name) in records::forget_all(user_id).await? {
        PasskeyRemoved {
            user_id,
            passkey_id,
            by,
        }
        .dispatch()
        .await?;
        names.push(name);
    }

    Ok(names)
}

async fn renamed<U: AuthenticationUser>(user: &U, id: i64, name: &PasskeyName, origin: &Origin) -> laravel::Result<()> {
    let user_id = user.auth_id();
    account_lock::holding_the_account(user_id, async |_| {
        if !records::rename(user_id, id, name.as_str()).await? {
            return Err(laravel::abort(StatusCode::NOT_FOUND));
        }
        security_log::record(user_id, Kind::PasskeyRenamed, origin).await?;
        PasskeyRenamed {
            user_id,
            passkey_id: id,
        }
        .dispatch()
        .await
    })
    .await
}

/// Whether passkeys can be added and used to sign in now: switched on, and `APP_URL` can have them.
#[cfg(feature = "ui")]
pub(crate) async fn offered() -> laravel::Result<bool> {
    Ok(Methods::current().await?.passkeys() && party().is_some())
}

/// `GET /passkeys`, among the account's routes: the account's passkeys, oldest first.
///
/// # Errors
///
/// Fails when they can't be read.
pub async fn index<U: AuthenticationUser>(user: Authenticated<U>) -> laravel::Result<Json<Vec<PasskeyEntry>>> {
    Ok(Json(of(&*user).await?))
}

/// `POST /passkeys/options`: what the browser needs to make a new passkey for the account, after sudo.
///
/// The answer is WebAuthn's `PublicKeyCredentialCreationOptions` under `publicKey`, for
/// `PublicKeyCredential.parseCreationOptionsFromJSON`; the account's passkeys are excluded, so a device holds one per
/// account. The request waits five minutes for the answer to `POST /passkeys`.
///
/// # Errors
///
/// `404` while passkeys are off; `409` with [`NEED_SERVER_SESSIONS`] while sessions are kept in their cookie; `423`
/// without sudo; [`TOO_MANY`] on `name` for an account with 20.
pub async fn create<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let Some(webauthn) = party() else {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    };
    laravel::abort_if(!Methods::current().await?.passkeys(), 404)?;
    ensure_sessions_hold_ceremonies()?;
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    let user_id = user.auth_id();
    if records::count(user_id).await? >= MOST as u64 {
        invalid!(name => lang::get!(TOO_MANY));
    }
    let excluded = records::of_account(user_id)
        .await?
        .iter()
        .map(|passkey| passkey.cred_id().clone())
        .collect();
    let (options, state): (CreationChallengeResponse, _) = webauthn.start_passkey_registration(
        records::handle_for(user_id).await?,
        user.email(),
        user.name(),
        Some(excluded),
    )?;
    Ceremony::Register { user: user_id, state }.begin(&session);

    Ok(Json(discoverable(options)?).into_response())
}

/// `options` asking for a passkey the authenticator keeps, as WebAuthn calls it a discoverable credential.
///
/// webauthn-rs leaves that to the authenticator ("discouraged"), and a security key or Windows Hello then keeps none:
/// signing in without an address, the only way a passkey signs in here, would never find it. Finishing the
/// registration doesn't read this part of the options, so it stays the one webauthn-rs started.
fn discoverable(options: CreationChallengeResponse) -> laravel::Result<serde_json::Value> {
    let mut options = serde_json::to_value(options)?;
    if let Some(selection) = options.pointer_mut("/publicKey/authenticatorSelection") {
        selection["residentKey"] = "required".into();
        selection["requireResidentKey"] = true.into();
    }

    Ok(options)
}

/// A new passkey: the browser's answer to the options of `POST /passkeys/options`, and the name it is to have.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct NewPasskey {
    name: String,
    /// `PublicKeyCredential.toJSON()` of the new passkey.
    #[validate(required)]
    credential: serde_json::Value,
}

/// The answer to adding a passkey.
#[derive(Debug, Serialize)]
struct Added {
    id: i64,
    /// The account's first recovery codes, if this passkey is its first second factor: in plain text only here.
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_codes: Option<RecoveryCodes>,
}

/// `POST /passkeys`: adds the passkey the browser made with the options of `POST /passkeys/options`, after sudo.
///
/// The owner gets a mail, and the security log an entry. A first second factor ends every other session of the
/// account and brings eight recovery codes, as the authenticator app does; they are in the answer, and a browser's next
/// page finds them with [`new_recovery_codes`](crate::two_factor::new_recovery_codes). The answer is `201` with the new
/// passkey's `id`.
///
/// # Errors
///
/// `404` while passkeys are off; `423` without sudo; [`INVALID_NAME`] on `name`; [`EXPIRED`] on `passkey` when no
/// request waits, or a reset of the account's second factor took the passkeys since, [`FAILED`] for an answer that
/// doesn't fit it; [`TOO_MANY`] on `name`.
pub async fn store<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    input: ValidRequest<NewPasskey>,
) -> laravel::Result<Response> {
    let request = input.request();
    let Some(webauthn) = party() else {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    };
    laravel::abort_if(!Methods::current().await?.passkeys(), 404)?;
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(request);
    };
    // Checked before the request is taken, so a name to correct doesn't spend the passkey the device just made.
    let Some(name) = PasskeyName::new(&input.name) else {
        invalid!(name => lang::get!(INVALID_NAME));
    };
    let user_id = user.auth_id();
    let state = match Ceremony::take(&session) {
        Some(Ceremony::Register { user, state }) if user == user_id => state,
        _ => invalid!(passkey => lang::get!(EXPIRED)),
    };
    let Ok(credential) = serde_json::from_value::<RegisterPublicKeyCredential>(input.credential.clone()) else {
        invalid!(passkey => lang::get!(FAILED));
    };
    let passkey = match webauthn.finish_passkey_registration(&credential, &state) {
        Ok(passkey) => passkey,
        Err(error) => {
            tracing::info!(user = user_id, %error, "A new passkey was refused.");
            invalid!(passkey => lang::get!(FAILED));
        }
    };
    // WebAuthn's longest credential ID; a longer one would only fill the session of the account's every sudo.
    if passkey.cred_id().len() > MOST_ID_BYTES || records::find(passkey.cred_id()).await?.is_some() {
        invalid!(passkey => lang::get!(FAILED));
    }

    let codes = two_factor::CodesForPasskey::made_for(user_id).await?;
    let (id, recovery_codes) = account_lock::holding_the_account(user_id, async |_| {
        // The options made the handle this passkey was made for; a reset since took it along with every passkey, and
        // a passkey stored now would be the account's second factor again, without a handle to sign in by.
        if !records::hold_handle(user_id).await? {
            invalid!(passkey => lang::get!(EXPIRED));
        }
        let first_factor = !two_factor::has_second_factor(user_id).await?;
        if records::count(user_id).await? >= MOST as u64 {
            invalid!(name => lang::get!(TOO_MANY));
        }
        let id = records::insert(user_id, &passkey, &described(&name, &credential, &passkey)).await?;
        let recovery_codes = codes.store(user_id).await?;
        if first_factor {
            revoke::end_other_sessions(user_id, &session).await?;
            // A browser that stays signed in signed in without the new factor, so it has to sign in again.
            remember::forget_all(user_id).await?;
        }
        security_log::record(user_id, Kind::PasskeyAdded, &Origin::of(request)).await?;
        PasskeyAdded {
            user_id,
            passkey_id: id,
        }
        .dispatch()
        .await?;

        Ok((id, recovery_codes))
    })
    .await?;
    two_factor::notify(&*user, TwoFactorNews::PasskeyAdded).await?;

    if let Some(codes) = &recovery_codes {
        two_factor::flash_recovery_codes(&session, codes)?;
    }
    toast::success("authentication.toasts.passkey_added")?;
    Ok((StatusCode::CREATED, Json(Added { id, recovery_codes })).into_response())
}

/// What the browser said about a new passkey: whether it stays on the device, from the `credProps` extension, and
/// whether it is synced and where its counter starts, from the authenticator data the crate checked.
fn described<'a>(
    name: &'a PasskeyName,
    credential: &RegisterPublicKeyCredential,
    passkey: &Passkey,
) -> records::Described<'a> {
    // The crate keeps the flags and the counter of the passkey it checked to itself; its stored form, which it keeps
    // stable for every database, has them.
    let stored = serde_json::to_value(passkey).unwrap_or_default();
    let flag = |name: &str| stored["cred"][name].as_bool().unwrap_or_default();

    records::Described {
        name: name.as_str(),
        discoverable: credential.extensions.cred_props.as_ref().and_then(|props| props.rk),
        backup_eligible: flag("backup_eligible"),
        backup_state: flag("backup_state"),
        counter: stored["cred"]["counter"].as_i64().unwrap_or_default(),
    }
}

/// The new name of a passkey.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Rename {
    name: String,
}

/// `PATCH /passkeys/{passkey}`: gives one of the account's passkeys a new name; asks for no sudo, as a name changes
/// nothing about who signs in. A JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// `404` for a passkey of another account, as for one that doesn't exist; [`INVALID_NAME`] on `name`.
pub async fn update<U: AuthenticationUser>(
    user: Authenticated<U>,
    Params(id): Params<i64>,
    input: ValidRequest<Rename>,
) -> laravel::Result<Response> {
    let request = input.request();
    if !records::owns(user.auth_id(), id).await? {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    }
    let Some(name) = PasskeyName::new(&input.name) else {
        invalid!(name => lang::get!(INVALID_NAME));
    };
    renamed(&*user, id, &name, &Origin::of(request)).await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    toast::success("authentication.toasts.passkey_renamed")?;
    Ok(Redirect::back().into_response())
}

/// `DELETE /passkeys/{passkey}`: removes one of the account's passkeys, after sudo.
///
/// Every other session of the account ends, and no browser stays signed in, so none that signed in with it outlasts it;
/// the owner gets a mail. The last second factor of an account takes its recovery codes with it. A JSON client gets
/// `204`, a browser goes back.
///
/// # Errors
///
/// `404` for a passkey of another account, as for one that doesn't exist; `423` without sudo; [`LAST_ONE`] on
/// `passkey` for the last second factor of an account that has to have one; as the last second factor, whose recovery
/// codes go with it, more sets of recovery codes than the account's budget allows
/// [`REQUESTS_THROTTLED`](crate::sessions::REQUESTS_THROTTLED) on `passkey`.
pub async fn destroy<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    Params(id): Params<i64>,
    request: Request,
) -> laravel::Result<Response> {
    if !records::owns(user.auth_id(), id).await? {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    }
    let Some(sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    if let Some(throttled) = remove(&sudo, id, &session, &request).await? {
        return throttle::refuse(&request, "passkey", throttled, TooMany::Requests);
    }

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    toast::success("authentication.toasts.passkey_removed")?;
    Ok(Redirect::back().into_response())
}
