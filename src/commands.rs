//! Console commands, to look after sign-ins without any page.

use laravel::config::session::Driver;
use laravel::console::{Console, command};
use laravel::db::{self, col};
use laravel::schedule::{self, Schedule};

use crate::EmailAddress;
use crate::security_log::{self, Kind, Origin};

/// Delete the security log's entries older than 90 days and sign-ups nobody confirmed for 7; runs every day.
#[command("authentication:prune")]
pub async fn prune(console: &mut Console) -> laravel::Result<()> {
    let deleted = security_log::prune().await?;
    let sign_ups = crate::registration::prune().await?;
    console.success(format!(
        "Deleted {deleted} entries of the security log and {sign_ups} unconfirmed sign-ups."
    ));

    Ok(())
}

#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule.command("authentication:prune").daily();
}

/// Sign an account out everywhere, or every account: for a stolen device, or after a breach.
#[command("authentication:end-sessions")]
pub async fn end_sessions(
    /// The account's address.
    #[arg(required_unless_present = "all")]
    email: Option<String>,
    /// Every account.
    #[arg(long, conflicts_with = "email")]
    all: bool,
    console: &mut Console,
) -> laravel::Result<()> {
    let config = laravel::config();
    if !matches!(config.session.driver, Driver::Database) {
        console.error("Ending sessions needs SESSION_DRIVER=database: other stores can't find a user's sessions.");
        return Err(laravel::abort(1));
    }
    let sessions = db::table(config.session.table.as_str());

    if all {
        let ended = sessions.filter(col("user_id").is_not_null()).delete().await?;
        console.success(format!("Ended {ended} sessions."));
        return Ok(());
    }

    let Ok(email) = EmailAddress::parse(email.as_deref().unwrap_or_default()) else {
        console.error("That is no email address.");
        return Err(laravel::abort(1));
    };
    let Some(user_id) = db::table("users")
        .filter(col("email").eq(email.as_str()))
        .value::<i64>("id")
        .await?
    else {
        console.error(format!("No account has the address {email}."));
        return Err(laravel::abort(1));
    };

    let ended = sessions.filter(col("user_id").eq(user_id)).delete().await?;
    security_log::record(user_id, Kind::SessionsEnded, &Origin::default()).await?;
    console.success(format!("Ended {ended} sessions of {email}."));

    Ok(())
}
