//! What follows a guess once it is stored: the events for the application's listeners and the mails to the owner.

/// Awaits `step`, an event dispatched or a mail queued, and reports its error instead of handing it on.
///
/// A wrong password or code counts, and an account gets locked, whatever the application's listeners do. So the count
/// is stored first, each step after it runs on its own, and none keeps the next from running: the hundredth wrong
/// password comes once, and with it the only mail about the lock. The answer stays the same too: a `500` only for an
/// account that exists, or only for the right password of a locked one, would tell a guesser what the message hides.
pub(crate) async fn reported(step: impl Future<Output = laravel::Result<()>>) {
    if let Err(error) = step.await {
        laravel::report(error);
    }
}
