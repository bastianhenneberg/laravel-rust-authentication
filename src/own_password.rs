//! Whether an account has a password its owner knows. One made with a provider gets the hash of a random password
//! nobody knows, so an application's `users.password` stays required; a digest of that hash tells it from a real one.

use laravel::db::{self, col};

use crate::{AuthenticationUser, device};
use laravel_rust_support::same_hash;

const TABLE: &str = "authentication_accounts";

/// Whether `user` has a password its owner knows.
pub(crate) async fn is_set<U: AuthenticationUser>(user: &U) -> laravel::Result<bool> {
    let unknown = db::table(TABLE)
        .filter(col("user_id").eq(user.auth_id()))
        .value::<Option<String>>("unknown_password_digest")
        .await?
        .flatten();

    Ok(is_known(user, unknown.as_deref()))
}

/// Whether the owner of `user` knows its password, when `unknown` is the digest of one nobody does.
pub(crate) fn is_known<U: AuthenticationUser>(user: &U, unknown: Option<&str>) -> bool {
    user.auth_password().is_some()
        && !user.awaits_first_password()
        && !unknown.is_some_and(|unknown| same_hash(unknown, &device::digest(user)))
}
