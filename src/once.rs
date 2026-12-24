//! Writes that a lost connection can't repeat.

use laravel::db;

/// Runs `write` in a transaction of its own, or in the one already open, so that it is stored once or not at all.
///
/// laravel-rust runs a statement outside a transaction once more on a new connection when the old one drops. If only
/// the reply was lost, the database had already done it: an entry of the log would stand twice, and a wrong password
/// would count twice. Inside a transaction nothing is run again; the lost connection ends in an error.
pub(crate) async fn at_most_once<T, F>(write: F) -> laravel::Result<T>
where
    F: AsyncFnOnce() -> laravel::Result<T>,
{
    if db::in_transaction()? {
        return write().await;
    }

    Box::pin(db::transaction(async |_| write().await)).await
}
