//! What follows a guess or an attack once it is stored or ended: the events for the application's listeners and the
//! mails to the owner.

use std::any::Any;
use std::panic::{self, AssertUnwindSafe};
use std::pin::Pin;
use std::task::{Context, Poll};

/// Awaits `step`, an event dispatched or a mail queued, and reports its error or its panic instead of handing it on.
///
/// A wrong password or code counts, and an account gets locked, whatever the application's listeners do. So the count
/// is stored first, each step after it runs on its own, and none keeps the next from running: the hundredth wrong
/// password comes once, and with it the only mail about the lock. The answer stays the same too: a `500` only for an
/// account that exists, or only for the right password of a locked one, would tell a guesser what the message hides.
pub(crate) async fn reported(step: impl Future<Output = laravel::Result<()>>) {
    if let Err(error) = Unwinding(Box::pin(step)).await {
        laravel::report(error);
    }
}

/// A step that ends with an error where it panics.
struct Unwinding<F>(Pin<Box<F>>);

impl<F: Future<Output = laravel::Result<()>>> Future for Unwinding<F> {
    type Output = laravel::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let step = self.0.as_mut();

        panic::catch_unwind(AssertUnwindSafe(|| step.poll(cx)))
            .unwrap_or_else(|panicked| Poll::Ready(Err(laravel::Error::msg(told(&*panicked)))))
    }
}

/// What a panic said, for the report.
fn told(panicked: &(dyn Any + Send)) -> String {
    let message = panicked
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panicked.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message");

    format!("A step after a sign-in panicked: {message}")
}
