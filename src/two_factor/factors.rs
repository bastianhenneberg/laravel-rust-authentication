//! Which second factors an account has, the authenticator app or passkeys, and whether it has to have one.

use std::collections::HashMap;

use laravel::db::{self, col};
use laravel::prelude::*;
use laravel::time::Timestamp;

use super::TABLE;
#[cfg(feature = "passkeys")]
use crate::passkeys;
use crate::{AuthenticationUser, Methods, TwoFactor};

/// Whether the account has a second factor: its authenticator app, or a passkey. Signing in asks for one, and an
/// account that has to have one has it.
///
/// # Errors
///
/// Fails when the account's second factor can't be read.
pub async fn has_second_factor(user_id: i64) -> laravel::Result<bool> {
    second_factors(&[user_id]).exists().await
}

/// The second factors of an account: whether its authenticator app is on, and how many passkeys it has.
///
/// The confirmation on a page also asks whether the account has a password, and its security page whether anything is
/// linked to it, so both come along without a query of their own.
#[derive(Clone, Debug)]
pub(crate) struct Factors {
    pub(crate) app: bool,
    pub(crate) passkeys: u64,
    /// The digest of a password nobody knows, if the account got one, for [`own_password::is_known`].
    #[cfg_attr(
        not(feature = "ui"),
        expect(dead_code, reason = "only the confirmation on a page asks")
    )]
    pub(crate) unknown_password: Option<String>,
    /// How many accounts at providers are linked to it, also at one the settings no longer offer.
    #[cfg_attr(not(feature = "ui"), expect(dead_code, reason = "only the pages ask"))]
    pub(crate) identities: u64,
}

impl Factors {
    /// Whether the account has a second factor at all.
    pub(crate) const fn any(&self) -> bool {
        self.app || self.passkeys > 0
    }
}

/// The account's second factors in one query, read once for a request: the middleware that asks for one and the
/// confirmation on its page share it. A change to them is seen from the next request on, so whatever changes them reads
/// [`has_second_factor`] instead.
#[cfg(feature = "passkeys")]
#[laravel::once]
pub(crate) async fn factors(user_id: i64) -> laravel::Result<Factors> {
    let row = db::query!(
        "SELECT
            (SELECT count(*) FROM authentication_two_factor
                WHERE user_id = {user_id} AND confirmed_at IS NOT NULL) AS app,
            (SELECT count(*) FROM authentication_passkeys WHERE user_id = {user_id}) AS passkeys,
            (SELECT unknown_password_digest FROM authentication_accounts WHERE user_id = {user_id}) AS unknown_password,
            (SELECT count(*) FROM authentication_identities WHERE user_id = {user_id}) AS identities"
    )
    .select_one()
    .await?
    .or_abort(500)?;
    let app: i64 = row.try_get("app")?;
    let passkeys: i64 = row.try_get("passkeys")?;
    let identities: i64 = row.try_get("identities")?;

    Ok(Factors {
        app: app > 0,
        passkeys: u64::try_from(passkeys).unwrap_or_default(),
        unknown_password: row.try_get("unknown_password")?,
        identities: u64::try_from(identities).unwrap_or_default(),
    })
}

/// The account's second factors, read once for a request: whether its authenticator app is on, and no passkeys, as
/// the package has none.
#[cfg(not(feature = "passkeys"))]
#[laravel::once]
pub(crate) async fn factors(user_id: i64) -> laravel::Result<Factors> {
    let row = db::query!(
        "SELECT
            (SELECT count(*) FROM authentication_two_factor
                WHERE user_id = {user_id} AND confirmed_at IS NOT NULL) AS app,
            (SELECT unknown_password_digest FROM authentication_accounts WHERE user_id = {user_id}) AS unknown_password,
            (SELECT count(*) FROM authentication_identities WHERE user_id = {user_id}) AS identities"
    )
    .select_one()
    .await?
    .or_abort(500)?;
    let app: i64 = row.try_get("app")?;
    let identities: i64 = row.try_get("identities")?;

    Ok(Factors {
        app: app > 0,
        passkeys: 0,
        unknown_password: row.try_get("unknown_password")?,
        identities: u64::try_from(identities).unwrap_or_default(),
    })
}

/// When each of the accounts `user_ids` got its first second factor, the authenticator app or a passkey, for those
/// that have one.
///
/// For a list of accounts: one query for all of them.
///
/// # Errors
///
/// Fails when the tables can't be read.
pub async fn second_factor_since(user_ids: &[i64]) -> laravel::Result<HashMap<i64, Timestamp>> {
    if user_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut since = HashMap::new();
    for (user_id, added) in second_factors(user_ids).get::<(i64, Timestamp)>().await? {
        since
            .entry(user_id)
            .and_modify(|earliest: &mut Timestamp| *earliest = (*earliest).min(added))
            .or_insert(added);
    }

    Ok(since)
}

/// The confirmed authenticator apps and the passkeys of the accounts `user_ids`, as `(user_id, since)`, in one query.
/// Without the `passkeys` feature, passkeys left from a build with it count for nothing: none could sign in.
fn second_factors(user_ids: &[i64]) -> db::Builder {
    let apps = db::table(TABLE)
        .filter(col("user_id").is_in(user_ids.to_vec()))
        .filter(col("confirmed_at").is_not_null())
        .select(["user_id", "confirmed_at"]);
    #[cfg(feature = "passkeys")]
    let apps = db::union_all([apps, passkeys::added(user_ids)]);

    apps
}

/// When each of the accounts `user_ids` switched its second factor on, for those that did.
///
/// For a list of accounts: one query for all of them.
///
/// # Errors
///
/// Fails when the table can't be read.
pub async fn enabled_since(user_ids: &[i64]) -> laravel::Result<HashMap<i64, Timestamp>> {
    if user_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = db::table(TABLE)
        .filter(col("user_id").is_in(user_ids.to_vec()))
        .filter(col("confirmed_at").is_not_null())
        .select(["user_id", "confirmed_at"])
        .get::<(i64, Timestamp)>()
        .await?;

    Ok(rows.into_iter().collect())
}

/// Whether the account has to have a second factor: everyone has while the settings require it, and whoever manages
/// accounts while the managers' rule is on.
///
/// # Errors
///
/// Fails when the settings or the account's permissions can't be read.
pub async fn required_for<U: AuthenticationUser>(user: &U) -> laravel::Result<bool> {
    required_by(Methods::current().await?, user).await
}

/// As [`required_for`], by the settings as stored at this moment: for a transaction that may be started over, which
/// mustn't decide by what an earlier attempt remembered.
pub(crate) async fn required_now<U: AuthenticationUser>(user: &U) -> laravel::Result<bool> {
    required_by(Methods::stored_now().await?, user).await
}

async fn required_by<U: AuthenticationUser>(methods: Methods, user: &U) -> laravel::Result<bool> {
    if methods.two_factor() == TwoFactor::Required {
        return Ok(true);
    }

    Ok(methods.managers_need_second_factor() && user.manages_accounts().await?)
}
