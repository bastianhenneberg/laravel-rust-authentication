//! Console commands, to look after sign-ins without any page.

use laravel::config::session::Driver;
use laravel::console::{Console, command};
use laravel::container::Inject;
use laravel::db::{self, col};
use laravel::schedule::{self, Schedule};

use crate::EmailAddress;
use crate::security_log::{self, Kind, Origin};
use crate::two_factor::reset::{self, ConsoleReset};

/// Delete the security log's entries older than 90 days and sign-ups nobody confirmed for 7; runs every day.
#[command("authentication:prune")]
pub async fn prune(console: &mut Console) -> laravel::Result<()> {
    let deleted = security_log::prune().await?;
    let sign_ups = crate::registration::prune().await?;
    let links = crate::magic_link::prune().await?;
    console.success(format!(
        "Deleted {deleted} entries of the security log, {sign_ups} unconfirmed sign-ups and {links} links to sign in that \
         no longer work."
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

    let ended = crate::revoke::end_sessions(user_id).await?;
    security_log::record(user_id, Kind::SessionsEnded, &Origin::default()).await?;
    console.success(format!("Ended {ended} sessions of {email}."));

    Ok(())
}

/// Switch off an account's second factor, for an owner who lost their phone and their recovery codes; the owner sets it
/// up again after signing in with the password. Make sure who asks first, by calling them back or in person.
#[command("authentication:reset-two-factor")]
pub async fn reset_two_factor(
    /// The account's address.
    email: String,
    reset: Inject<ConsoleReset>,
    console: &mut Console,
) -> laravel::Result<()> {
    let Ok(email) = EmailAddress::parse(&email) else {
        console.error("That is no email address.");
        return Err(laravel::abort(1));
    };

    match reset.run(email.clone()).await? {
        reset::Console::Reset => {
            console.success(format!(
                "Switched off the second factor of {email}; they set it up again after signing in."
            ));
            Ok(())
        }
        reset::Console::NoAccount => {
            console.error(format!("No account has the address {email}."));
            Err(laravel::abort(1))
        }
        reset::Console::NoSecondFactor => {
            console.error(format!("{email} has no second factor."));
            Err(laravel::abort(1))
        }
    }
}
