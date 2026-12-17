//! New sets of recovery codes: the budget every way to one shares, and handing them out.

use std::sync::OnceLock;

use laravel::crypt;
use laravel::db::{self, Transaction, col, values};
use laravel::prelude::*;
use laravel::rate_limit::Limit;
use laravel::time::Timestamp;

use super::{Confirmed, RecoveryCodes, TABLE, codes, notify};
use crate::events::RecoveryCodesRegenerated;
use crate::mail::TwoFactorNews;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::{self, Throttled};
use crate::{AuthenticationUser, toast};

/// The recovery codes a new passkey brings, hashed before the transaction that adds it, so that no transaction holds
/// its connection while bcrypt works.
#[cfg(feature = "passkeys")]
pub(crate) struct CodesForPasskey(Option<codes::NewCodes>);

#[cfg(feature = "passkeys")]
impl CodesForPasskey {
    /// Eight new codes for an account that has none left, as its first passkey brings them; none for one that has.
    pub(crate) async fn made_for(user_id: i64) -> laravel::Result<Self> {
        if codes::left(user_id).await? > 0 {
            return Ok(Self(None));
        }

        Ok(Self(Some(codes::NewCodes::hashed().await?)))
    }

    /// Stores what the account's first passkey brings, as the app does when it is set up: the codes if it still has
    /// none, and the count of wrong ones, which spends them for new devices at 100. `None` when it had codes.
    ///
    /// Called in the transaction that adds the passkey, so a reset takes the codes with the passkey or neither. An
    /// account that spent its last code meanwhile keeps none, as when it spends it at any other time.
    pub(crate) async fn store(&self, user_id: i64) -> laravel::Result<Option<RecoveryCodes>> {
        let now = Timestamp::from(laravel::now());
        db::table(TABLE)
            .upsert(
                values! { user_id: user_id, created_at: now, updated_at: now },
                ["user_id"],
                values! { user_id: user_id },
            )
            .await?;
        let Some(codes) = &self.0 else {
            return Ok(None);
        };
        if codes::left(user_id).await? > 0 {
            return Ok(None);
        }

        Ok(Some(codes.store(user_id).await?))
    }
}

/// Counts a new set of recovery codes for the account `user_id` from the client of `request`, shared by every way that
/// makes one or clears the way for one: new codes, switching the app on, and removing the last second factor, after
/// which the next one brings a set. Going round between them gains nothing (OWASP ASVS 2.4.1).
///
/// Six a minute from one client, as the other requests of the account that cost work, and [`SETS_AN_HOUR`] for the
/// account over every client, so a thief of the session gains nothing by changing addresses.
pub(super) async fn new_set_budget(request: &Request, user_id: i64) -> laravel::Result<Option<Throttled>> {
    if let Some(throttled) = throttle::client(request, "recovery-codes", &user_id.to_string()).await? {
        return Ok(Some(throttled));
    }
    throttle::take(
        &format!("authentication:recovery-codes-account:{user_id}"),
        SETS_AN_HOUR,
    )
    .await
}

/// The budget for a new set of recovery codes of a change that holds the account, taken outside its transaction: a
/// transaction that starts over after a deadlock would take back what a cache in the database counted, and a cache
/// elsewhere would count again on the next try. Outside, it counts once with every cache store.
#[derive(Debug, Default)]
pub(crate) struct NewSetBudget(OnceLock<Option<Throttled>>);

/// What a change that may remove the last second factor, and with it the recovery codes, came to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BudgetedChange {
    /// It changed what it had to.
    Done,
    /// It would remove the last factor, but the budget for a new set is spent: nothing changed.
    Throttled(Throttled),
    /// It would remove the last factor, and the budget isn't taken yet: nothing changed.
    NeedsBudget,
}

impl NewSetBudget {
    /// Runs `change` holding the account, as [`holding_the_account`](crate::account_lock::holding_the_account) does.
    /// When it needs this budget, the budget is taken outside the transaction and `change` runs once more, finding it
    /// taken. `None` when it is done, or how long to wait while the budget is spent.
    pub(crate) async fn holding_the_account<F>(
        &self,
        request: &Request,
        user_id: i64,
        change: F,
    ) -> laravel::Result<Option<Throttled>>
    where
        F: AsyncFnOnce(&mut Transaction<'_>) -> laravel::Result<BudgetedChange> + Clone,
    {
        loop {
            match crate::account_lock::holding_the_account(user_id, change.clone()).await? {
                BudgetedChange::Done => return Ok(None),
                BudgetedChange::Throttled(throttled) => return Ok(Some(throttled)),
                BudgetedChange::NeedsBudget => {
                    let taken = new_set_budget(request, user_id).await?;
                    self.0.get_or_init(|| taken);
                }
            }
        }
    }

    /// For the change that removes the last second factor: what holds it back, if anything, as the spent budget or one
    /// not taken yet.
    pub(crate) fn holds_back(&self) -> Option<BudgetedChange> {
        match self.0.get() {
            None => Some(BudgetedChange::NeedsBudget),
            Some(Some(throttled)) => Some(BudgetedChange::Throttled(*throttled)),
            Some(None) => None,
        }
    }
}

/// Each set costs eight bcrypt hashes and mails the owner; a person needs two or three an hour at most.
const SETS_AN_HOUR: Limit = Limit::per_hour(10);

/// Eight new recovery codes in place of the account's old ones; logged, the owner mailed without them.
pub(super) async fn new_set<U: AuthenticationUser>(user: &U, origin: &Origin) -> laravel::Result<RecoveryCodes> {
    let user_id = user.auth_id();
    let new_codes = codes::NewCodes::hashed().await?;
    let recovery_codes = crate::account_lock::holding_the_account(user_id, async |_| {
        // New codes are a new authenticator: their count starts anew.
        db::table(TABLE)
            .filter(col("user_id").eq(user_id))
            .update(values! { recovery_failures: 0, recovery_spent_at: None::<Timestamp> })
            .await?;
        let recovery_codes = new_codes.store(user_id).await?;
        security_log::record(user_id, Kind::RecoveryCodesRegenerated, origin).await?;
        RecoveryCodesRegenerated { user_id }.dispatch().await?;

        Ok(recovery_codes)
    })
    .await?;
    notify(user, TwoFactorNews::NewRecoveryCodes).await?;

    Ok(recovery_codes)
}

/// A first set of recovery codes for an account whose second factor is on without any, as one that came over from
/// before the package with its secret but not its codes; `None` for every other account.
///
/// A used code is replaced and too many wrong ones only lock them, so no account the package set up runs out.
pub(crate) async fn missing_codes<U: AuthenticationUser>(
    user: &U,
    origin: &Origin,
) -> laravel::Result<Option<RecoveryCodes>> {
    if codes::left(user.auth_id()).await? > 0 {
        return Ok(None);
    }

    Ok(Some(new_set(user, origin).await?))
}

/// The answer with new recovery codes: a JSON client gets them in the body; a browser goes back, and its next page
/// finds them with [`new_recovery_codes`], once.
pub(super) fn hand_out(
    recovery_codes: RecoveryCodes,
    session: &Session,
    request: &Request,
    toast: &'static str,
) -> laravel::Result<Response> {
    if request.wants_json() {
        return Ok(Json(Confirmed { recovery_codes }).into_response());
    }

    flash_recovery_codes(session, &recovery_codes)?;
    toast::success(toast)?;
    Ok(Redirect::back().into_response())
}

/// Keeps `recovery_codes` for the browser's next page, encrypted with `APP_KEY`.
pub(crate) fn flash_recovery_codes(session: &Session, recovery_codes: &RecoveryCodes) -> laravel::Result<()> {
    session.flash(
        NEW_RECOVERY_CODES,
        crypt::encrypt_string(&serde_json::to_string(recovery_codes)?)?,
    );

    Ok(())
}

const NEW_RECOVERY_CODES: &str = "authentication.new_recovery_codes";

/// The recovery codes the browser's last change handed out, for the page after it only: show them there, once.
#[must_use]
pub fn new_recovery_codes(session: &Session) -> Option<Vec<String>> {
    session
        .get::<String>(NEW_RECOVERY_CODES)
        .and_then(|sealed| crypt::decrypt_string(&sealed).ok())
        .and_then(|codes| serde_json::from_str(&codes).ok())
}
