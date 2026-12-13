//! Changes to an account's second factors that hold the account until they end, so two requests at the same moment
//! take turns.

use laravel::db::{self, DatabaseError, ErrorKind, Transaction};
use laravel::prelude::*;

/// The message when another request kept changing the account at the same moment.
pub const BUSY: &str = "This account was changed by another request at the same moment. Try again.";

/// Runs `change` in a transaction, from the start again up to three times in all when the database cancels it for
/// another request that changes the account at the same moment, after a pause that grows, and answers `409` with
/// [`BUSY`] after the third.
///
/// Postgres and MySQL hold the account with row locks, so the later request waits; SQLite has none, and cancels the
/// later of two writers at once instead, so the pause gives the other time to finish. `change` may only write to the
/// database: the framework holds back events until the commit (only a listener registered with `at_dispatch` runs on
/// every attempt), but anything else would happen once for every attempt.
pub(crate) async fn holding_the_account<T, F>(change: F) -> laravel::Result<T>
where
    F: AsyncFnOnce(&mut Transaction<'_>) -> laravel::Result<T> + Clone,
{
    for pause in [100, 400] {
        match db::transaction(change.clone()).await {
            Err(error) if is_contention(&error) => laravel::task::sleep(pause.milliseconds()).await,
            done => return done,
        }
    }

    db::transaction(change).await.map_err(|error| {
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
