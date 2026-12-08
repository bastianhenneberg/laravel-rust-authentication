//! Switching off someone else's second factor, for an owner who lost their phone and their recovery codes: by a
//! manager who may, or from the console.
//!
//! Before resetting, make sure who asks: call them back on a number you know, or see them in person. Whoever resets
//! for a stranger hands the account to anyone who knows its password.

use std::pin::Pin;
use std::sync::Arc;

use laravel::db;
use laravel::prelude::*;
use laravel::validation::invalid;

use super::{NOT_ON, forget, has_second_factor, is_on};
use crate::events::{TwoFactorDisabled, TwoFactorReset};
use crate::mail::TwoFactorNews;
use crate::security_log::{self, Kind, Origin};
use crate::sudo::{self, Sudo};
use crate::{AuthenticationUser, EmailAddress, ManageProof};

/// `DELETE /users/{user}/two-factor`, among the administration's routes: switches off the second factor of another
/// account, after the manager's own sudo.
///
/// The secret, the recovery codes and every passkey go; the owner sets it up again after signing in with the password,
/// and gets a mail. The log names who did it. A JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// `404` for no such account and one [hidden](AuthenticationUser::hidden_accounts) from the manager; `403` when
/// [`ManageProof::confirmed`] gives none, also for the manager's own account;
/// `423` without sudo; [`NOT_ON`] while the account has none.
pub async fn destroy<U: AuthenticationUser>(
    manager: Authenticated<U>,
    session: Session,
    Params(user): Params<i64>,
    request: Request,
) -> laravel::Result<Response> {
    let Some(sudo) = Sudo::current(&session, &*manager) else {
        return sudo::required(&request);
    };
    // An account hidden from the manager answers as one that doesn't exist, so trying keys tells nothing...
    let target = match U::find_by_id(user).await? {
        Some(target) if !crate::account::hides(&*manager, user).await? => target,
        _ => return Err(laravel::abort(StatusCode::NOT_FOUND)),
    };
    let Some(proof) = ManageProof::confirmed(&sudo, &target).await? else {
        return Err(laravel::abort(StatusCode::FORBIDDEN));
    };

    if !reset(&proof, &Origin::of(&request)).await? {
        invalid!(code => NOT_ON);
    }

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    crate::toast::success("authentication.toasts.two_factor_reset")?;
    Ok(Redirect::back().into_response())
}

/// Switches off the second factor of the proof's target, if it has one; `false` if it had none.
async fn reset<U: AuthenticationUser>(proof: &ManageProof<'_, U>, origin: &Origin) -> laravel::Result<bool> {
    let target = proof.target();
    let by = proof.actor().auth_id();
    if !has_something_to_reset(target.auth_id()).await? {
        return Ok(false);
    }
    tracing::warn!(user = target.auth_id(), by, "A manager switched off a second factor.");

    reset_unchecked(target, Some(by), origin).await?;

    Ok(true)
}

/// Switches off the second factor of `user` for `by`, or from the console without anyone: all of it or nothing, and
/// the owner is mailed once it is done.
pub(crate) async fn reset_unchecked<U: AuthenticationUser>(
    user: &U,
    by: Option<i64>,
    origin: &Origin,
) -> laravel::Result<()> {
    let user_id = user.auth_id();
    db::transaction(async |_| {
        // Held first, as adding or removing a passkey and switching the app off hold them first: in another order the
        // owner removing the last passkey meanwhile would wait for the reset while the reset waits for the owner...
        #[cfg(feature = "passkeys")]
        crate::passkeys::held(user_id).await?;
        let authenticator_app = is_on(user_id).await?;
        forget(user_id).await?;
        // A lost phone usually takes its passkeys along, and one left behind would sign the stranger in...
        #[cfg(feature = "passkeys")]
        let passkeys = crate::passkeys::reset(user, by).await?;
        #[cfg(not(feature = "passkeys"))]
        let passkeys = left_behind::forget(user_id).await?;
        // ...and whoever signed in with what was lost, or stays signed in since, goes with it.
        let sessions_ended = crate::revoke::end_sessions(user_id).await?;
        crate::remember::forget_all(user_id).await?;
        security_log::record_by(user_id, by, Kind::TwoFactorReset, origin).await?;
        TwoFactorDisabled { user_id }.dispatch().await?;
        TwoFactorReset {
            user_id,
            authenticator_app,
            passkeys,
            sessions_ended,
        }
        .dispatch()
        .await
    })
    .await?;

    super::notify(user, TwoFactorNews::Reset).await
}

/// Whether the account has a second factor to reset, or, without the feature, passkeys left behind.
async fn has_something_to_reset(user_id: i64) -> laravel::Result<bool> {
    let something = has_second_factor(user_id).await?;
    #[cfg(not(feature = "passkeys"))]
    let something = something || left_behind::any(user_id).await?;

    Ok(something)
}

/// Passkeys a build with the feature left behind: without it they sign no one in, but they would again once it is
/// switched back on, so a reset takes them along.
#[cfg(not(feature = "passkeys"))]
mod left_behind {
    use laravel::db::{self, col};

    const PASSKEYS: &str = "authentication_passkeys";
    const HANDLES: &str = "authentication_passkey_handles";

    pub(super) async fn any(user_id: i64) -> laravel::Result<bool> {
        Ok(db::table(PASSKEYS).filter(col("user_id").eq(user_id)).count().await? > 0)
    }

    /// Deletes them, and gives their names.
    pub(super) async fn forget(user_id: i64) -> laravel::Result<Vec<String>> {
        let names = db::table(PASSKEYS)
            .filter(col("user_id").eq(user_id))
            .order_by(col("id").asc())
            .pluck::<String>("name")
            .await?;
        for table in [PASSKEYS, HANDLES] {
            db::table(table).filter(col("user_id").eq(user_id)).delete().await?;
        }

        Ok(names)
    }
}

/// What resetting from the console found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Console {
    Reset,
    NoAccount,
    NoSecondFactor,
}

type Resetting = Pin<Box<dyn Future<Output = laravel::Result<Console>> + Send>>;

/// Resets the second factor of the account with an address, for the console command, which can't know the
/// application's user type: the service provider registers it for that type.
#[derive(Clone)]
pub(crate) struct ConsoleReset(Arc<dyn Fn(EmailAddress) -> Resetting + Send + Sync>);

impl ConsoleReset {
    pub(crate) fn of<U: AuthenticationUser>() -> Self {
        Self(Arc::new(|email| {
            Box::pin(async move {
                let Some(user) = U::find_by_email(&email).await? else {
                    return Ok(Console::NoAccount);
                };
                if !has_something_to_reset(user.auth_id()).await? {
                    return Ok(Console::NoSecondFactor);
                }
                reset_unchecked(&user, None, &Origin::default()).await?;

                Ok(Console::Reset)
            })
        }))
    }

    pub(crate) async fn run(&self, email: EmailAddress) -> laravel::Result<Console> {
        (self.0)(email).await
    }
}

impl std::fmt::Debug for ConsoleReset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConsoleReset")
    }
}
