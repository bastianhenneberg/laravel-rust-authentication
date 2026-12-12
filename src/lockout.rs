//! At most 100 wrong passwords in a row for an account from devices it never signed in from (NIST SP 800-63B-4 §3.2.2,
//! OWASP ASVS 6.3.1). Then the password signs in only on a device the account knows, until a new password is set from
//! the account's mail: a stranger can lock out new devices, never the owner's own.

use laravel::db::{self, col, values};

/// Wrong passwords in a row from new devices after which they are locked out.
pub(crate) const MOST_FAILURES: i64 = 100;

const TABLE: &str = "authentication_accounts";

/// How a wrong password left the account.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Still open to new devices.
    Counted,
    /// This one was the last: new devices are locked out from now on, and the owner is to hear of it.
    LockedNow,
    /// Locked out before.
    Locked,
}

/// Whether new devices are locked out of the account.
pub(crate) async fn is_locked(user_id: i64) -> laravel::Result<bool> {
    let locked = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col("password_locked_at").is_not_null())
        .exists()
        .await?;

    Ok(locked)
}

/// Counts a wrong password from a new device. Parallel guesses each count: the database adds one at a time.
pub(crate) async fn failed(user_id: i64) -> laravel::Result<Failure> {
    let now = laravel::time::Timestamp::from(laravel::now());
    db::table(TABLE)
        .upsert(
            values! { user_id: user_id, password_failures: 1, created_at: now, updated_at: now },
            ["user_id"],
            values! {
                password_failures: col("authentication_accounts.password_failures") + 1,
                updated_at: now,
            },
        )
        .await?;

    // Only one request turns the lock on, so the owner hears of it once...
    let locked_now = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col("password_failures").ge(MOST_FAILURES))
        .filter(col("password_locked_at").is_null())
        .update(values! { password_locked_at: now })
        .await?;
    if locked_now > 0 {
        return Ok(Failure::LockedNow);
    }

    Ok(if is_locked(user_id).await? {
        Failure::Locked
    } else {
        Failure::Counted
    })
}

/// Starts the count anew after the right password. A lock stays: only a new password lifts it.
pub(crate) async fn succeeded(user_id: i64) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col("password_failures").gt(0))
        .filter(col("password_locked_at").is_null())
        .update(values! { password_failures: 0, updated_at: laravel::now() })
        .await?;

    Ok(())
}

/// Lifts the lock and starts the count anew: for a new password.
pub(crate) async fn lift(user_id: i64) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .update(values! { password_failures: 0, password_locked_at: None::<laravel::time::Timestamp>, updated_at: laravel::now() })
        .await?;

    Ok(())
}
