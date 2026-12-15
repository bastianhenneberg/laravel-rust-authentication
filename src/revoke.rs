//! Ending everything an account holds, for an account that is deactivated or deleted.

use laravel::config::session::Driver;
use laravel::db::{self, col};

use crate::security_log::{self, Kind, Origin};
use crate::{AuthenticationUser, device};

/// Ends every session of `user`, makes all its devices new and drops the links that let someone in.
///
/// The links are its reset link, its links to sign in and the link to its first password made at the console. Call it
/// when the account is deactivated or deleted, in the same transaction.
///
/// A lock on new devices stays, so an account that is turned on again is no easier to guess. Even without this call,
/// an account that may no longer sign in is signed out on its next request; with it, nothing is left over that works
/// again once it may. Sessions are found with `SESSION_DRIVER=database`, which the package requires outside
/// development.
///
/// ```no_run
/// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/account.rs"));
/// # use laravel::db;
/// # use laravel::model::update;
/// # async fn deactivate(mut user: User) -> laravel::Result<()> {
/// db::transaction(async |_| {
///     update!(user { is_active: false }).await?;
///     laravel_rust_authentication::revoke_everything(&user).await
/// })
/// .await?;
/// # Ok(())
/// # }
/// # fn main() {}
/// ```
///
/// # Errors
///
/// Fails when the database or the cache fails.
pub async fn revoke_everything<U: AuthenticationUser>(user: &U) -> laravel::Result<()> {
    end_sessions(user.auth_id()).await?;
    device::renew(user).await?;
    drop_reset_link(user.auth_id()).await?;
    crate::magic_link::drop_open(user.auth_id()).await?;
    crate::first_password::drop_open(user.auth_id()).await?;

    security_log::record(user.auth_id(), Kind::Revoked, &Origin::default()).await
}

/// Deletes the stored sessions of the account and returns how many; only the database driver keeps them findable.
pub(crate) async fn end_sessions(user_id: i64) -> laravel::Result<u64> {
    let config = laravel::config();
    if !matches!(config.session.driver, Driver::Database) {
        return Ok(0);
    }

    db::table(config.session.table.as_str())
        .filter(col("user_id").eq(user_id))
        .delete()
        .await
}

/// Deletes the stored sessions of the account but the one of `session`, which stays signed in.
pub(crate) async fn end_other_sessions(user_id: i64, session: &laravel::session::Session) -> laravel::Result<u64> {
    let config = laravel::config();
    if !matches!(config.session.driver, Driver::Database) {
        return Ok(0);
    }

    db::table(config.session.table.as_str())
        .filter(col("user_id").eq(user_id))
        .filter(col("id").ne(session.id()))
        .delete()
        .await
}

/// Drops the account's link to reset its password, if one waits: for a password set some other way, or an account that
/// is shut. The framework keeps its token under this key.
pub(crate) async fn drop_reset_link(user_id: i64) -> laravel::Result<()> {
    laravel::cache::forget(&format!("password_reset:web:{user_id}")).await?;

    Ok(())
}
