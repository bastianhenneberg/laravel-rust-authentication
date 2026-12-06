//! A browser the account signed in from: it keeps a cookie that names it, for the account and its current password
//! (OWASP, "Slow Down Online Guessing Attacks with Device Cookies"). Such a device counts its wrong passwords in
//! budgets of its own and passes the lock on new devices, so a stranger can't lock the owner out.
//!
//! The cookie holds a key of the account that changes with each new password, not with the same password hashed
//! anew: a stronger hash at sign-in keeps every device known.
//!
//! A known device that types a wrong password ten times in a row is forgotten and counts as new from then on, so a
//! stolen cookie can't guess without end (NIST SP 800-63B §3.2.2: at most 100 failures for the account).

use laravel::cookie::Cookie;
use laravel::db::{self, col, values};
use laravel::prelude::*;
use laravel::time::Timestamp;
use sha2::{Digest, Sha256};

use crate::password_rules::hex;
use crate::{AuthenticationUser, cookies, lockout};

/// Encrypted and signed like every cookie of the `web` group, so nobody makes one up for an account of their choice.
const COOKIE: &str = "authentication_device";

const TABLE: &str = "authentication_accounts";

const DEVICES: &str = "authentication_devices";

/// Wrong passwords in a row after which a known device is forgotten.
const MOST_FAILURES: i64 = 10;

/// A device the account signed in from before, under its random name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KnownDevice(String);

impl KnownDevice {
    pub(crate) fn name(&self) -> &str {
        &self.0
    }
}

/// The device this request comes from, if its cookie was made for `user` and the password they have now.
pub(crate) async fn known<U: AuthenticationUser>(
    request: &Request,
    user: Option<&U>,
) -> laravel::Result<Option<KnownDevice>> {
    let (Some(user), Some(cookie)) = (user, request.cookie(&cookies::named(COOKIE))) else {
        return Ok(None);
    };
    let mut parts = cookie.splitn(3, ':');
    let (Some(device), Some(id), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(None);
    };
    if id != user.auth_id().to_string() || key != key_of(user).await? {
        return Ok(None);
    }
    let forgotten = db::table(DEVICES)
        .filter(col("device").eq(hex_of(device)))
        .filter(col("forgotten_at").is_not_null())
        .exists()
        .await?;

    Ok((!forgotten).then(|| KnownDevice(device.to_owned())))
}

/// Counts a wrong password from the known `device` of `user_id`; the tenth in a row forgets it. Returns whether this
/// one did. Parallel guesses each count: the database adds one at a time.
pub(crate) async fn failed(user_id: i64, device: &KnownDevice) -> laravel::Result<bool> {
    let now = Timestamp::from(laravel::now());
    let name = hex_of(device.name());
    db::table(DEVICES)
        .upsert(
            values! { user_id: user_id, device: &name, failures: 1, created_at: now, updated_at: now },
            ["device"],
            values! { failures: col("authentication_devices.failures") + 1, updated_at: now },
        )
        .await?;

    // Only one request forgets it, so the owner hears of it once...
    let forgotten = db::table(DEVICES)
        .filter(col("device").eq(&name))
        .filter(col("failures").ge(MOST_FAILURES))
        .filter(col("forgotten_at").is_null())
        .update(values! { forgotten_at: now })
        .await?;

    Ok(forgotten > 0)
}

/// Starts the count of the known `device` anew after the right password.
pub(crate) async fn succeeded(device: &KnownDevice) -> laravel::Result<()> {
    db::table(DEVICES)
        .filter(col("device").eq(hex_of(device.name())))
        .filter(col("forgotten_at").is_null())
        .delete()
        .await?;

    Ok(())
}

/// The cookie that makes this browser a known device for `user`, once it signed in. Each one starts fresh budgets.
pub(crate) async fn remember<U: AuthenticationUser>(user: &U) -> laravel::Result<Cookie> {
    let device = laravel::str::random(40);
    let key = key_of(user).await?;

    Ok(cookies::new(COOKIE, format!("{device}:{}:{key}", user.auth_id())).forever())
}

/// Keeps the devices of the account known after its password, unchanged, was hashed anew from `before`.
pub(crate) async fn rehashed<U: AuthenticationUser>(user: &U, before: &str) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("user_id").eq(user.auth_id()))
        .filter(col("password_digest").eq(before))
        .update(values! { password_digest: digest(user), updated_at: Timestamp::from(laravel::now()) })
        .await?;

    Ok(())
}

/// Makes every device of the account new and lifts the lock on new devices: for a new password.
pub(crate) async fn forget_all<U: AuthenticationUser>(user: &U) -> laravel::Result<()> {
    renew(user).await?;
    lockout::lift(user.auth_id()).await
}

/// Makes every device of the account new; a lock stays.
pub(crate) async fn renew<U: AuthenticationUser>(user: &U) -> laravel::Result<()> {
    new_key(user).await?;
    crate::remember::forget_all(user.auth_id()).await?;

    Ok(())
}

/// The account's current device key. A password set around the package, such as by an administrator, shows as another
/// digest and counts as new: every device turns new and the lock lifts. An account without a key yet gets one, and a
/// lock it has stays.
pub(crate) async fn key_of<U: AuthenticationUser>(user: &U) -> laravel::Result<String> {
    let stored = db::table(TABLE)
        .filter(col("user_id").eq(user.auth_id()))
        .select(["device_key", "password_digest"])
        .first::<(Option<String>, Option<String>)>()
        .await?;

    match stored {
        Some((Some(key), Some(stored))) if stored == digest(user) => Ok(key),
        Some((Some(_), Some(_))) => {
            lockout::lift(user.auth_id()).await?;
            new_key(user).await
        }
        _ => new_key(user).await,
    }
}

async fn new_key<U: AuthenticationUser>(user: &U) -> laravel::Result<String> {
    // Every cookie of the old key is void now, the forgotten ones too...
    db::table(DEVICES)
        .filter(col("user_id").eq(user.auth_id()))
        .delete()
        .await?;
    let now = Timestamp::from(laravel::now());
    let key = laravel::str::random(40);
    let digest = digest(user);
    db::table(TABLE)
        .upsert(
            values! { user_id: user.auth_id(), device_key: &key, password_digest: &digest, created_at: now, updated_at: now },
            ["user_id"],
            values! { device_key: &key, password_digest: &digest, updated_at: now },
        )
        .await?;

    Ok(key)
}

/// A digest of the password's hash: it tells whether the password changed since the key was made.
pub(crate) fn digest<U: AuthenticationUser>(user: &U) -> String {
    hex_of(user.auth_password().map_or("", |hash| hash.as_str()))
}

/// The SHA-256 of `text` in hex.
pub(crate) fn hex_of(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}
