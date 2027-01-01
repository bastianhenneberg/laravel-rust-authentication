//! The account's devices: the browsers signed in now and those that stay signed in.
//!
//! Each is ended on its own, or all but this one (OWASP ASVS 7.5.2). Ending one asks for sudo, so whoever took over a
//! session can't throw the owner out.
//!
//! Sessions are found with `SESSION_DRIVER=database`, which the package requires outside development.

use laravel::config::session::Driver;
use laravel::db::{self, col};
use laravel::lang;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::invalid;
use serde::Serialize;

use crate::events::{Sessions, SessionsEnded};
use crate::mail::describe;
use crate::security_log::{self, Kind, Origin};
use crate::sudo::{self, Sudo};
use crate::{AuthenticationUser, account_lock, remember, revoke, toast};
use laravel_rust_support::{same_hash, sha256_hex};

/// The message for ending this browser's own session here instead of signing out.
pub const THIS_DEVICE: &str = "Sign out to end the session of this browser.";

const REMEMBERED: &str = "authentication_remembered_devices";

/// The account's devices: `GET /devices`.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "AuthenticationDevices"))]
pub struct Devices {
    sessions: Vec<SignedIn>,
    remembered: Vec<Remembered>,
}

/// A browser signed in now. Its key names it for ending it; it is no session ID.
#[derive(Debug, Serialize)]
#[cfg_attr(
    feature = "typescript",
    derive(ts_rs::TS),
    ts(rename = "AuthenticationSignedInDevice")
)]
struct SignedIn {
    key: String,
    browser: String,
    ip: Option<String>,
    #[cfg_attr(feature = "typescript", ts(as = "String"))]
    last_active_at: Timestamp,
    this_browser: bool,
    /// Where `DELETE` signs it out.
    end: String,
}

/// A browser that stays signed in.
#[derive(Debug, Serialize)]
#[cfg_attr(
    feature = "typescript",
    derive(ts_rs::TS),
    ts(rename = "AuthenticationRememberedDevice")
)]
struct Remembered {
    id: i64,
    browser: String,
    ip: Option<String>,
    #[cfg_attr(feature = "typescript", ts(as = "Option<String>"))]
    last_used_at: Option<Timestamp>,
    #[cfg_attr(feature = "typescript", ts(as = "String"))]
    expires_at: Timestamp,
    this_browser: bool,
    /// Where `DELETE` ends it.
    forget: String,
}

/// `GET /devices`, among the account's routes: the browsers signed in now, the latest first, and those that stay
/// signed in, with browser, IP and when they were last used.
///
/// # Errors
///
/// Fails when the sessions can't be read.
pub async fn index<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Json<Devices>> {
    Ok(Json(of::<U>(&*user, &session, &request).await?))
}

/// The devices of `user`, as `GET /devices` lists them, seen from the browser of `session` and `request`.
pub(crate) async fn of<U: AuthenticationUser>(
    user: &U,
    session: &Session,
    request: &Request,
) -> laravel::Result<Devices> {
    listed(user, Some(sha256_hex(session.id())), remember::selector_of(request)).await
}

/// The devices of `user`, as `GET /devices` lists them, none of them this browser.
///
/// For a tool of the application that no browser uses, such as one for MCP. Ending them stays with the owner in the
/// browser, after sudo.
///
/// # Errors
///
/// Fails when the sessions or the remembered browsers can't be read.
pub async fn list<U: AuthenticationUser>(user: &U) -> laravel::Result<Devices> {
    listed(user, None, None).await
}

async fn listed<U: AuthenticationUser>(
    user: &U,
    this_session: Option<String>,
    this_remembered: Option<String>,
) -> laravel::Result<Devices> {
    let sessions = sessions(user.auth_id())
        .await?
        .into_iter()
        .map(|(id, ip, user_agent, last_active_at)| {
            let key = sha256_hex(&id);
            Ok(SignedIn {
                this_browser: this_session.as_deref() == Some(key.as_str()),
                end: laravel::url::route(destroy::<U>, &key)?,
                key,
                browser: describe(user_agent.as_deref()),
                ip,
                last_active_at,
            })
        })
        .collect::<laravel::Result<_>>()?;

    let remembered = db::table(REMEMBERED)
        .filter(col("user_id").eq(user.auth_id()))
        .filter(col("expires_at").gt(Timestamp::from(laravel::now())))
        .order_by(col("created_at").desc())
        .select(["id", "selector", "user_agent", "ip", "last_used_at", "expires_at"])
        .get::<(
            i64,
            String,
            Option<String>,
            Option<String>,
            Option<Timestamp>,
            Timestamp,
        )>()
        .await?
        .into_iter()
        .map(|(id, selector, user_agent, ip, last_used_at, expires_at)| {
            Ok(Remembered {
                id,
                browser: describe(user_agent.as_deref()),
                ip,
                last_used_at,
                expires_at,
                this_browser: this_remembered.as_deref() == Some(selector.as_str()),
                forget: laravel::url::route(forget::<U>, id)?,
            })
        })
        .collect::<laravel::Result<_>>()?;

    Ok(Devices { sessions, remembered })
}

/// The stored sessions of the account: ID, IP, browser and last activity.
async fn sessions(user_id: i64) -> laravel::Result<Vec<(String, Option<String>, Option<String>, Timestamp)>> {
    let config = laravel::config();
    if !matches!(config.session.driver, Driver::Database) {
        return Ok(Vec::new());
    }

    db::table(config.session.table.as_str())
        .filter(col("user_id").eq(user_id))
        .order_by(col("last_activity").desc())
        .select(["id", "ip_address", "user_agent", "last_activity"])
        .get()
        .await
}

/// `DELETE /devices/{key}`: signs out the browser whose session has this key, after sudo.
///
/// It also ends the browser's staying signed in, so its cookie doesn't sign it straight back in (OWASP ASVS 7.5.2). A
/// JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// [`THIS_DEVICE`] for this browser's own session; `404` for no session of the account; `423` without sudo.
pub async fn destroy<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    Params(key): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    if same_hash(&key, &sha256_hex(session.id())) {
        invalid!(key => lang::get!(THIS_DEVICE));
    }
    let Some((id, ..)) = sessions(user.auth_id())
        .await?
        .into_iter()
        .find(|(id, ..)| same_hash(&key, &sha256_hex(id)))
    else {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    };

    let config = laravel::config();
    account_lock::holding_the_account(user.auth_id(), async |_| {
        db::table(config.session.table.as_str())
            .filter(col("id").eq(&id))
            .delete()
            .await?;
        remember::forget_session(user.auth_id(), &id).await?;
        security_log::record(user.auth_id(), Kind::DevicesEnded, &Origin::of(&request)).await
    })
    .await?;

    answered(&request, "authentication.toasts.device_ended")
}

/// `DELETE /remembered-devices/{id}`: ends a browser that stays signed in, after sudo; a session it has now stays,
/// for 12 hours at most. A JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// `404` for no such browser of the account; `423` without sudo.
pub async fn forget<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    Params(id): Params<i64>,
    request: Request,
) -> laravel::Result<Response> {
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    account_lock::holding_the_account(user.auth_id(), async |_| {
        let deleted = db::table(REMEMBERED)
            .filter(col("id").eq(id))
            .filter(col("user_id").eq(user.auth_id()))
            .delete()
            .await?;
        if deleted == 0 {
            return Err(laravel::abort(StatusCode::NOT_FOUND));
        }
        security_log::record(user.auth_id(), Kind::DevicesEnded, &Origin::of(&request)).await
    })
    .await?;

    answered(&request, "authentication.toasts.device_forgotten")
}

/// When the access of an account's agents ends, as the application says on the service provider.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AgentAccess {
    /// Signing out everywhere else offers to end it, too
    /// ([`offer_ending_agent_access`](crate::AuthenticationServiceProvider::offer_ending_agent_access)).
    pub(crate) offered: bool,
    /// A new password and unlinking an account at a provider end it
    /// ([`ends_agent_access`](crate::AuthenticationServiceProvider::ends_agent_access)).
    pub(crate) ends_with_changes: bool,
}

/// What signing out everywhere else is asked to end besides the browsers.
#[laravel::query]
struct EndOthers {
    /// The access of the account's agents too, where the application offers it.
    #[default]
    end_agent_access: bool,
}

/// `DELETE /devices`: signs out every other browser of the account and ends every other one that stays signed in,
/// after sudo; this one stays as it is.
///
/// With `?end_agent_access=1`, where the application
/// [offers it](crate::AuthenticationServiceProvider::offer_ending_agent_access), it announces [`SessionsEnded`] for the
/// account in the same transaction, for the application's listeners to end its agents' tokens and grants. A JSON
/// client gets `204`, a browser goes back.
///
/// # Errors
///
/// `423` without sudo.
pub async fn destroy_others<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    let asked = request.query::<EndOthers>().await?;
    let end_agent_access = asked.end_agent_access && laravel::resolve::<AgentAccess>().await?.offered;
    account_lock::holding_the_account(user.auth_id(), async |_| {
        let ended = revoke::end_other_sessions(user.auth_id(), &session).await?;
        let mut others = db::table(REMEMBERED).filter(col("user_id").eq(user.auth_id()));
        if let Some(selector) = remember::selector_of(&request) {
            others = others.filter(col("selector").ne(selector));
        }
        others.delete().await?;
        security_log::record(user.auth_id(), Kind::DevicesEnded, &Origin::of(&request)).await?;
        if end_agent_access {
            SessionsEnded {
                of: Sessions::Account(user.auth_id()),
                ended,
            }
            .dispatch()
            .await?;
        }

        Ok(())
    })
    .await?;

    if end_agent_access {
        answered(&request, "authentication.toasts.other_devices_and_agents_ended")
    } else {
        answered(&request, "authentication.toasts.other_devices_ended")
    }
}

fn answered(request: &Request, toast: &'static str) -> laravel::Result<Response> {
    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    toast::success(toast)?;
    Ok(Redirect::back().into_response())
}
