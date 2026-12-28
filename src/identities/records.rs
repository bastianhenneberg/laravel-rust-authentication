//! The linked accounts as stored, one row each.

use laravel::db::{self, col, values};
use laravel::time::Timestamp;

use crate::social::Proven;

const TABLE: &str = "authentication_identities";

/// A linked account, as signing in needs it.
#[derive(Debug, Clone)]
pub(crate) struct Identity {
    pub(crate) id: i64,
    pub(crate) user_id: i64,
    pub(crate) provider: String,
}

/// A linked account, as a list shows it.
pub(super) struct Listed {
    pub(super) id: i64,
    pub(super) provider: String,
    pub(super) shown_as: Option<String>,
    pub(super) created_at: Timestamp,
    pub(super) last_used_at: Option<Timestamp>,
}

/// The link of the account someone just proved at a provider, to whichever account here.
pub(crate) async fn find(proven: &Proven) -> laravel::Result<Option<Identity>> {
    let row = db::table(TABLE)
        .filter(col("subject_hash").eq(&proven.subject_hash))
        .select(["id", "user_id", "provider"])
        .first::<(i64, i64, String)>()
        .await?;

    Ok(row.map(|(id, user_id, provider)| Identity { id, user_id, provider }))
}

/// The provider of the link `id`, if it is one of the account's.
pub(crate) async fn provider_of(user_id: i64, id: i64) -> laravel::Result<Option<String>> {
    db::table(TABLE)
        .filter(col("id").eq(id))
        .filter(col("user_id").eq(user_id))
        .value("provider")
        .await
}

/// The providers of the account's links but `left_out`.
pub(crate) async fn providers_but(user_id: i64, left_out: Option<i64>) -> laravel::Result<Vec<String>> {
    db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .when_some(left_out, |links, id| links.filter(col("id").ne(id)))
        .order_by(col("id").asc())
        .pluck("provider")
        .await
}

/// The account's links, oldest first.
pub(super) async fn of_account(user_id: i64) -> laravel::Result<Vec<Listed>> {
    let rows = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .order_by(col("id").asc())
        .select(["id", "provider", "shown_as", "created_at", "last_used_at"])
        .get::<(i64, String, Option<String>, Timestamp, Option<Timestamp>)>()
        .await?;

    Ok(rows
        .into_iter()
        .map(|(id, provider, shown_as, created_at, last_used_at)| Listed {
            id,
            provider,
            shown_as,
            created_at,
            last_used_at,
        })
        .collect())
}

/// Stores the link and gives its key.
pub(crate) async fn insert(user_id: i64, proven: &Proven) -> laravel::Result<i64> {
    db::table(TABLE)
        .insert_get_id(
            values! {
                user_id: user_id,
                provider: &proven.provider,
                subject_hash: &proven.subject_hash,
                shown_as: &proven.shown_as,
                created_at: Timestamp::from(laravel::now()),
            },
            "id",
        )
        .await
}

/// Notes that the link `id` was just used, under the address the provider gives it now; `false` when it is gone.
pub(crate) async fn used(id: i64, proven: &Proven) -> laravel::Result<bool> {
    let now = Timestamp::from(laravel::now());
    db::table(TABLE)
        .filter(col("id").eq(id))
        .update(values! { last_used_at: now, shown_as: &proven.shown_as })
        .await?;

    // Not the number of changed rows, which MySQL and MariaDB give as 0 for a second use in the same second.
    db::table(TABLE).filter(col("id").eq(id)).exists().await
}

pub(super) async fn delete(id: i64) -> laravel::Result<()> {
    db::table(TABLE).filter(col("id").eq(id)).delete().await?;

    Ok(())
}
