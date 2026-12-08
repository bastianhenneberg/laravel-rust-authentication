//! The passkeys as stored: one row each, and one random user handle per account that has any.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::db::{self, col, values};
use laravel::time::Timestamp;
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{AuthenticationResult, Passkey, Uuid};

use super::PasskeyEntry;
use crate::password_rules::hex;

const TABLE: &str = "authentication_passkeys";
const HANDLES: &str = "authentication_passkey_handles";

/// A stored passkey, as checking an answer needs it.
pub(super) struct Stored {
    pub(super) id: i64,
    pub(super) user_id: i64,
    pub(super) passkey: Passkey,
}

/// The key a credential ID is found by.
fn hash_of(credential_id: &[u8]) -> String {
    hex(&Sha256::digest(credential_id))
}

/// The account's user handle, made with its first passkey.
pub(crate) async fn handle_of(user_id: i64) -> laravel::Result<Option<Uuid>> {
    let stored = db::table(HANDLES)
        .filter(col("user_id").eq(user_id))
        .value::<String>("handle")
        .await?;

    Ok(stored.and_then(|handle| Uuid::parse_str(&handle).ok()))
}

/// The account's user handle, made now if it has none: random, never its key or address (WebAuthn Level 3 §14.6.1).
pub(super) async fn handle_for(user_id: i64) -> laravel::Result<Uuid> {
    if let Some(handle) = handle_of(user_id).await? {
        return Ok(handle);
    }
    let handle = Uuid::new_v4();
    // Two requests at once keep whichever came first...
    db::table(HANDLES)
        .upsert(
            values! { user_id: user_id, handle: handle.to_string() },
            ["user_id"],
            values! { user_id: user_id },
        )
        .await?;

    Ok(handle_of(user_id).await?.unwrap_or(handle))
}

/// The account whose user handle is `handle`.
pub(super) async fn owner_of(handle: Uuid) -> laravel::Result<Option<i64>> {
    db::table(HANDLES)
        .filter(col("handle").eq(handle.to_string()))
        .value::<i64>("user_id")
        .await
}

/// The passkey with the credential ID `credential_id`, of any account.
pub(super) async fn find(credential_id: &[u8]) -> laravel::Result<Option<Stored>> {
    let row = db::table(TABLE)
        .filter(col("credential_hash").eq(hash_of(credential_id)))
        .select(["id", "user_id", "passkey"])
        .first::<(i64, i64, String)>()
        .await?;
    let Some((id, user_id, passkey)) = row else {
        return Ok(None);
    };

    Ok(Some(Stored {
        id,
        user_id,
        passkey: serde_json::from_str(&passkey)?,
    }))
}

/// The account's passkeys, for an answer that may come from any of them.
pub(super) async fn of_account(user_id: i64) -> laravel::Result<Vec<Passkey>> {
    let rows = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .select(["passkey"])
        .get::<(String,)>()
        .await?;

    rows.into_iter()
        .map(|(passkey,)| serde_json::from_str(&passkey).map_err(laravel::Error::from))
        .collect()
}

/// How many passkeys the account has.
pub(crate) async fn count(user_id: i64) -> laravel::Result<u64> {
    db::table(TABLE).filter(col("user_id").eq(user_id)).count().await
}

/// The passkeys of the accounts `user_ids` as `(user_id, added)`, to read together with the other second factor.
pub(crate) fn added(user_ids: &[i64]) -> db::Builder {
    db::table(TABLE)
        .filter(col("user_id").is_in(user_ids.to_vec()))
        .select(["user_id", "created_at"])
}

/// What a browser said about a new passkey, beyond the passkey itself.
pub(super) struct Described<'a> {
    pub(super) name: &'a str,
    pub(super) discoverable: Option<bool>,
    pub(super) backup_eligible: bool,
    pub(super) backup_state: bool,
    pub(super) counter: i64,
}

/// Stores a new passkey of the account and gives its key.
pub(super) async fn insert(user_id: i64, passkey: &Passkey, described: &Described<'_>) -> laravel::Result<i64> {
    db::table(TABLE)
        .insert_get_id(
            values! {
                user_id: user_id,
                credential_hash: hash_of(passkey.cred_id()),
                passkey: serde_json::to_string(passkey)?,
                counter: described.counter,
                name: described.name,
                discoverable: described.discoverable,
                backup_eligible: described.backup_eligible,
                backup_state: described.backup_state,
                created_at: Timestamp::from(laravel::now()),
            },
            "id",
        )
        .await
}

/// Notes a sign-in with `stored`: its counter and backup flags as the answer had them, and when it was used; `false`
/// when the counter isn't past the stored one any more.
///
/// The counter only ever goes up, decided in the update: two sign-ins at once each pass the check against the counter
/// they read, and only the first past the stored one counts (WebAuthn Level 3 §6.1.1). A passkey that counts nothing
/// counts while the stored counter is still 0 too.
pub(super) async fn used(stored: &Stored, result: &AuthenticationResult) -> laravel::Result<bool> {
    let mut passkey = stored.passkey.clone();
    passkey.update_credential(result);
    let counter = i64::from(result.counter());
    let now = Timestamp::from(laravel::now());
    let this = db::table(TABLE).filter(col("id").eq(stored.id));
    let newer = if counter > 0 {
        this.filter(col("counter").lt(counter))
    } else {
        this.filter(col("counter").eq(0))
    };
    let updated = newer
        .update(values! {
            passkey: serde_json::to_string(&passkey)?,
            counter: counter,
            backup_eligible: result.backup_eligible(),
            backup_state: result.backup_state(),
            last_used_at: now,
        })
        .await?;

    Ok(updated > 0)
}

/// The account's passkeys as a list shows them, oldest first.
pub(super) async fn entries(user_id: i64) -> laravel::Result<Vec<PasskeyEntry>> {
    let rows = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .order_by(col("created_at").asc())
        .order_by(col("id").asc())
        .select(["id", "name", "created_at", "last_used_at", "backup_state", "passkey"])
        .get::<(i64, String, Timestamp, Option<Timestamp>, bool, String)>()
        .await?;

    rows.into_iter()
        .map(|(id, name, created_at, last_used_at, synced, passkey)| {
            let passkey: Passkey = serde_json::from_str(&passkey)?;
            Ok(PasskeyEntry {
                id,
                name,
                created_at,
                last_used_at,
                synced,
                credential_id: URL_SAFE_NO_PAD.encode(passkey.cred_id()),
            })
        })
        .collect()
}

/// Gives the account's passkey `id` the name `name`; `false` when the account has no such passkey.
pub(super) async fn rename(user_id: i64, id: i64, name: &str) -> laravel::Result<bool> {
    Ok(db::table(TABLE)
        .filter(col("id").eq(id))
        .filter(col("user_id").eq(user_id))
        .update(values! { name: name })
        .await?
        > 0)
}

/// Whether the account has the passkey `id`.
pub(super) async fn owns(user_id: i64, id: i64) -> laravel::Result<bool> {
    db::table(TABLE)
        .filter(col("id").eq(id))
        .filter(col("user_id").eq(user_id))
        .exists()
        .await
}

/// The keys of the account's passkeys, held until the transaction ends: whoever adds or removes one, or switches the
/// app off, at the same time waits and then sees what changed.
///
/// The account's handle is what's locked, as every account with passkeys has one: a lock on the passkeys alone
/// wouldn't hold back one being added.
pub(crate) async fn held(user_id: i64) -> laravel::Result<Vec<i64>> {
    hold_handle(user_id).await?;
    let rows = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .select(["id"])
        .get::<(i64,)>()
        .await?;

    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Holds the account's user handle until the transaction ends, and says whether it has one: a reset that held it
/// first and deleted it leaves nothing to hold once it ends.
pub(super) async fn hold_handle(user_id: i64) -> laravel::Result<bool> {
    let held = db::table(HANDLES)
        .filter(col("user_id").eq(user_id))
        .select(["user_id"])
        .lock_for_update()
        .get::<(i64,)>()
        .await?;

    Ok(!held.is_empty())
}

/// Deletes the account's passkey `id`.
pub(super) async fn delete(user_id: i64, id: i64) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("id").eq(id))
        .filter(col("user_id").eq(user_id))
        .delete()
        .await?;

    Ok(())
}

/// Deletes every passkey of the account, and its user handle, and gives the keys and names they had, oldest first.
pub(crate) async fn forget_all(user_id: i64) -> laravel::Result<Vec<(i64, String)>> {
    let passkeys = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .select(["id", "name"])
        .order_by(col("id").asc())
        .get::<(i64, String)>()
        .await?;
    db::table(TABLE).filter(col("user_id").eq(user_id)).delete().await?;
    db::table(HANDLES).filter(col("user_id").eq(user_id)).delete().await?;

    Ok(passkeys)
}

/// The user handle in base64url, as the browser's password manager names the account.
#[cfg(feature = "ui")]
pub(crate) fn encoded(handle: Uuid) -> String {
    URL_SAFE_NO_PAD.encode(handle.as_bytes())
}
