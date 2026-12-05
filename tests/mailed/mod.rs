use laravel::mail::{MailFake, Mailable};
use laravel::testing::prelude::*;

/// Waits, five seconds at most, until `times` mails of type `M` are queued: a reset link goes out after the answer.
pub async fn mailed<M: Mailable>(mail: &MailFake, times: usize) {
    for _ in 0..500 {
        if mail.queued::<M>().len() >= times {
            return;
        }
        laravel::task::sleep(10.milliseconds()).await;
    }
}
