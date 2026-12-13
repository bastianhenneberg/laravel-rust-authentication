//! Wrong codes in a row from new devices, of the app and of the recovery codes apart (NIST SP 800-63B-4 §3.2.2 counts
//! per authenticator). From five the owner gets a mail, at most one an hour: someone who knows the password is trying.
//! At 100 that kind is spent for new devices, as 100 wrong passwords lock them out: they get no further with it, while
//! the owner's known devices still sign in with it. Only a code of the same kind that works starts the count anew; a
//! new password doesn't, or each reset would bring 100 more tries.
//!
//! A wrong code from a known device counts toward forgetting the device, as a wrong password does, not toward spending:
//! someone who knows the password can't spend what the owner needs on their own browser.

use laravel::db::{self, col, values};
use laravel::prelude::*;
use laravel::time::Timestamp;

use super::{TABLE, notify};
use crate::device::{self, KnownDevice};
use crate::events::{SecondFactorFailed, SecondFactorSpent};
use crate::mail::TwoFactorNews;
use crate::security_log::{self, Origin};
use crate::{AuthenticationUser, login};

/// Wrong codes in a row after which the owner hears of them.
const WARN_FROM: i64 = 5;

/// Wrong codes in a row that spend a kind (NIST SP 800-63B-4 §3.2.2).
const MOST: i64 = 100;

/// Which kind of code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    App,
    Recovery,
}

impl Kind {
    const fn failures(self) -> &'static str {
        match self {
            Self::App => "totp_failures",
            Self::Recovery => "recovery_failures",
        }
    }

    const fn spent_at(self) -> &'static str {
        match self {
            Self::App => "totp_spent_at",
            Self::Recovery => "recovery_spent_at",
        }
    }
}

/// Whether 100 wrong codes of `kind` from new devices spent it for them.
pub(super) async fn spent(user_id: i64, kind: Kind) -> laravel::Result<bool> {
    Ok(db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .value::<Option<Timestamp>>(kind.spent_at())
        .await?
        .flatten()
        .is_some())
}

/// Counts a wrong code of `kind` from `device`, or from a new device; the database adds one at a time, so parallel
/// guesses each count.
pub(super) async fn failed<U: AuthenticationUser>(
    user: &U,
    kind: Kind,
    device: Option<&KnownDevice>,
    origin: &Origin,
) -> laravel::Result<()> {
    let user_id = user.auth_id();
    if let Some(device) = device {
        security_log::record(user_id, security_log::Kind::SecondFactorFailed, origin).await?;
        SecondFactorFailed {
            user_id,
            consecutive: None,
        }
        .dispatch()
        .await?;
        if device::failed(user_id, device).await? {
            login::forgot_device(user, origin).await?;
        }
        return Ok(());
    }

    let failures = kind.failures();
    let now = Timestamp::from(laravel::now());
    let counted = match kind {
        Kind::App => values! { totp_failures: col("authentication_two_factor.totp_failures") + 1, updated_at: now },
        Kind::Recovery => {
            values! { recovery_failures: col("authentication_two_factor.recovery_failures") + 1, updated_at: now }
        }
    };
    db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .update(counted)
        .await?;
    let consecutive = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .value::<i64>(failures)
        .await?
        .unwrap_or_default();

    security_log::record(user_id, security_log::Kind::SecondFactorFailed, origin).await?;
    SecondFactorFailed {
        user_id,
        consecutive: Some(consecutive),
    }
    .dispatch()
    .await?;

    // Only one request sends the warning of the hour, and only one spends the codes.
    let an_hour_ago = Timestamp::from(laravel::now() - 1.hours());
    let warned = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col(failures).ge(WARN_FROM))
        .filter(db::any([col("warned_at").is_null(), col("warned_at").lt(an_hour_ago)]))
        .update(values! { warned_at: now })
        .await?;
    if warned > 0 {
        notify(user, TwoFactorNews::WrongCodes).await?;
    }

    let spent = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col(failures).ge(MOST))
        .filter(col(kind.spent_at()).is_null())
        .update(match kind {
            Kind::App => values! { totp_spent_at: now },
            Kind::Recovery => values! { recovery_spent_at: now },
        })
        .await?;
    if spent > 0 {
        spend(user, kind, origin).await?;
    }

    Ok(())
}

async fn spend<U: AuthenticationUser>(user: &U, kind: Kind, origin: &Origin) -> laravel::Result<()> {
    let user_id = user.auth_id();
    tracing::warn!(
        user = user_id,
        kind = ?kind,
        "100 wrong codes in a row spent a second factor for new devices."
    );
    security_log::record(user_id, security_log::Kind::SecondFactorSpent, origin).await?;
    SecondFactorSpent { user_id }.dispatch().await?;

    notify(
        user,
        match kind {
            Kind::App => TwoFactorNews::AppSpent,
            Kind::Recovery => TwoFactorNews::RecoveryCodesSpent,
        },
    )
    .await
}

/// Starts the count of `kind` anew after a code of it worked.
pub(super) async fn succeeded(user_id: i64, kind: Kind) -> laravel::Result<()> {
    let failures = kind.failures();
    db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col(failures).gt(0))
        .update(match kind {
            Kind::App => values! { totp_failures: 0 },
            Kind::Recovery => values! { recovery_failures: 0 },
        })
        .await?;

    Ok(())
}
