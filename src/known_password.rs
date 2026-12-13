//! A password that appeared in a data breach, found after it signed in.
//!
//! Have I Been Pwned answers after the response, in a task of this process (OWASP ASVS 6.2.12, NIST SP 800-63B-4
//! §3.1.1.2): an outage of the service never slows a sign-in down. The SHA-1 it is asked with never leaves the process,
//! not even into a queue, since it gives the password away to anyone who tries the common ones. Should the process go
//! down while it waits for the answer, that sign-in goes unchecked, as during an outage.
//!
//! A password the service knows is logged and marked in the cache. While resetting is on, the session it signed in
//! ends on its next request, the browser is no longer remembered, and the owner gets a link to choose a new one.

use laravel::prelude::*;
use laravel::time::Span;

use crate::AuthenticationUser;
use crate::breaches;
use crate::device;
use crate::password_rules;
use crate::security_log::{self, Kind, Origin};
use laravel_rust_support::same_hash;

/// How long after signing in a session asks whether its password turned out to be known: the service answers within
/// 1.5 seconds, so later requests cost nothing for it.
pub(crate) fn fresh() -> Span {
    5.minutes()
}

fn key(user_id: i64) -> String {
    format!("authentication_known_password:{user_id}")
}

/// Asks Have I Been Pwned about the password of SHA-1 `digest` that `user` just signed in with, after the response.
///
/// # Errors
///
/// Fails while the application shuts down.
pub(crate) fn check_later<U: AuthenticationUser>(user: &U, digest: String, origin: Origin) -> laravel::Result<()> {
    let user_id = user.auth_id();
    // The mark holds the password's fingerprint, so a new password sets it aside.
    let fingerprint = device::digest(user);

    laravel::task::background(async move {
        let answer = breaches::check_digest(&digest).await;
        if password_rules::judge(answer, Some(user_id), &origin).await? {
            tracing::warn!(user = user_id, "A password that appeared in a data breach signed in.");
            security_log::record(user_id, Kind::KnownPassword, &origin).await?;
            // A later sign-in with the same password is checked anew anyway.
            laravel::cache::put(&key(user_id), fingerprint, 24.hours()).await?;
        }

        Ok(())
    })
}

/// Whether the password `user` has now turned out to be known.
pub(crate) async fn is_marked<U: AuthenticationUser>(user: &U) -> laravel::Result<bool> {
    let marked = laravel::cache::get::<String>(&key(user.auth_id())).await?;

    Ok(marked.is_some_and(|fingerprint| same_hash(&fingerprint, &device::digest(user))))
}
