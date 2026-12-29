//! Whether an account has a password its owner knows. One made with a provider gets the hash of a random password
//! nobody knows, so an application's `users.password` stays required; a digest of that hash tells it from a real one.

use laravel::db::{self, col, values};
use laravel::hash::{self, Password, PasswordHash};
use laravel::time::Timestamp;

use crate::{AuthenticationUser, device};
use laravel_rust_support::same_hash;

const TABLE: &str = "authentication_accounts";

/// The hash of a password nobody knows, for an account that signs in without one.
pub(crate) async fn unknown() -> laravel::Result<PasswordHash> {
    hash::make(&Password::from(laravel_rust_support::random_token(64)?)).await
}

/// Notes that nobody knows the password `user` has now, until it gets another one.
pub(crate) async fn note_unknown<U: AuthenticationUser>(user: &U) -> laravel::Result<()> {
    let now = Timestamp::from(laravel::now());
    let digest = device::digest(user);
    db::table(TABLE)
        .upsert(
            values! { user_id: user.auth_id(), unknown_password_digest: &digest, created_at: now, updated_at: now },
            ["user_id"],
            values! { unknown_password_digest: &digest, updated_at: now },
        )
        .await?;

    Ok(())
}

/// Whether `user` has a password its owner knows; without one stored, or while it waits for its first, no query.
pub(crate) async fn is_set<U: AuthenticationUser>(user: &U) -> laravel::Result<bool> {
    if !may_be_known(user) {
        return Ok(false);
    }
    let unknown = db::table(TABLE)
        .filter(col("user_id").eq(user.auth_id()))
        .value::<Option<String>>("unknown_password_digest")
        .await?
        .flatten();

    Ok(is_known(user, unknown.as_deref()))
}

/// Whether the owner of `user` knows its password, when `unknown` is the digest of one nobody does.
pub(crate) fn is_known<U: AuthenticationUser>(user: &U, unknown: Option<&str>) -> bool {
    may_be_known(user) && !unknown.is_some_and(|unknown| same_hash(unknown, &device::digest(user)))
}

/// Whether the account itself allows that its owner knows its password: one is stored, and it is no stand-in for the
/// first.
fn may_be_known<U: AuthenticationUser>(user: &U) -> bool {
    user.auth_password().is_some() && !user.awaits_first_password()
}
