//! Changes to an account that hold it until they end, so two of them at the same moment take turns.
//!
//! They are the changes to its second factors, devices and remembered browsers, its sessions ended at the console, and
//! the sign-in settings an administrator saves.

use laravel::db::{self, DatabaseError, ErrorKind, Transaction, col};
use laravel::prelude::*;

/// The message when another request kept changing the account at the same moment.
pub const BUSY: &str = "This account was changed by another request at the same moment. Try again.";

/// Runs `change` in a transaction that holds the account `user_id` first, from the start again up to three times in
/// all when the database cancels it for another request that changes the account at the same moment, after a pause
/// that grows, and answers `409` with [`BUSY`] after the third.
///
/// Postgres and MySQL hold the account with row locks, so the later request waits; SQLite has none, and cancels the
/// later of two writers at once instead, so the pause gives the other time to finish. `change` may only write to the
/// database: the framework holds back events until the commit (only a listener registered with `at_dispatch` runs on
/// every attempt), but anything else would happen once for every attempt. Nor may it decide by anything the request
/// remembers once read, such as the feature store's values, the session or the cache: what an attempt wrote there stays
/// after its rollback, and the next attempt would find it.
pub(crate) async fn holding_the_account<T, F>(user_id: i64, change: F) -> laravel::Result<T>
where
    F: AsyncFnOnce(&mut Transaction<'_>) -> laravel::Result<T> + Clone,
{
    let held = async move |transaction: &mut Transaction<'_>| {
        hold(user_id).await?;
        change(transaction).await
    };
    for pause in [100, 400] {
        match db::transaction(held.clone()).await {
            Err(error) if is_contention(&error) => laravel::task::sleep(pause.milliseconds()).await,
            done => return done,
        }
    }

    db::transaction(held).await.map_err(|error| {
        if is_contention(&error) {
            laravel::abort_with(
                StatusCode::CONFLICT,
                crate::translated("authentication_account_busy", BUSY),
            )
        } else {
            error
        }
    })
}

/// Whether `error` is the answer of [`holding_the_account`] that the account stayed busy, for the console to say so in
/// its own words. It tells it by its `409`: the console's changes answer no other.
pub(crate) fn kept_busy(error: &laravel::Error) -> bool {
    error.status() == StatusCode::CONFLICT
}

/// Holds the account's row in `users`, by its primary key, until the transaction ends.
///
/// It comes before anything else the transaction reads or writes, in every change of the package that holds the
/// account: then two changes of one account take turns at their first statement, and never each hold a row the other
/// waits for. An ordinary read after it sees what the last change of the account committed, also on MySQL and MariaDB,
/// whose snapshot starts with the first ordinary read; one before it could read an older state. The other writers keep
/// the same order without it: signing in writes each row in a statement of its own, setting a password writes the
/// account's row first, and deleting the account deletes that row first and the package's rows with it. Ending every
/// account's sessions at the console holds no account and writes none of their rows: it deletes sessions before
/// remembered browsers, as the changes here do.
///
/// Answers `404` when the account is gone, such as deleted while the change waited for it: nothing is left to change.
pub(crate) async fn hold(user_id: i64) -> laravel::Result<()> {
    let held = db::table("users")
        .filter(col("id").eq(user_id))
        .select(["id"])
        .lock_for_update()
        .get::<(i64,)>()
        .await?;
    if held.is_empty() {
        return Err(laravel::abort(StatusCode::NOT_FOUND));
    }

    Ok(())
}

/// Whether the database canceled the transaction for another one at the same moment: a deadlock, a serialization
/// failure, a lock it couldn't get, or SQLite's busy database.
fn is_contention(error: &laravel::Error) -> bool {
    error
        .downcast_ref::<DatabaseError>()
        .and_then(DatabaseError::as_server_error)
        .is_some_and(|server| {
            matches!(
                server.kind,
                ErrorKind::Deadlock | ErrorKind::SerializationFailure | ErrorKind::Busy | ErrorKind::Locked
            ) || matches!(server.mysql_errno, Some(1020 | 1205 | 1213))
        })
}
