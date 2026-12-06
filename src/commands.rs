//! Console commands, to look after sign-ins without any page.

use laravel::config::session::Driver;
use laravel::console::{Console, command};
use laravel::container::Inject;
use laravel::db::{self, col};
use laravel::schedule::{self, Schedule};

use crate::EmailAddress;
use crate::first_password::{CONSOLE_LINK_MINUTES, ConsoleMaker, Made};
use crate::security_log::{self, Kind, Origin};
use crate::two_factor::reset::{self, ConsoleReset};

/// Delete the security log's entries older than 90 days and sign-ups nobody confirmed for 7; runs every day.
#[command("authentication:prune")]
pub async fn prune(console: &mut Console) -> laravel::Result<()> {
    let deleted = security_log::prune().await?;
    let sign_ups = crate::registration::prune().await?;
    let links = crate::magic_link::prune().await?;
    let first_password_links = crate::first_password::prune().await?;
    console.success(format!(
        "Deleted {deleted} entries of the security log, {sign_ups} unconfirmed sign-ups, {links} links to sign in and \
         {first_password_links} links to a first password that no longer work."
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

/// Show a link to an account's first password, for the first account of a new installation or when mail doesn't go
/// out; it works once, for 60 minutes, and replaces the account's last. Only for an account that awaits its first
/// password: hand the link only to its owner.
#[command("authentication:first-password-link")]
pub async fn first_password_link(
    /// The account's address.
    email: String,
    maker: Inject<ConsoleMaker>,
    console: &mut Console,
) -> laravel::Result<()> {
    let Ok(email) = EmailAddress::parse(&email) else {
        console.error("That is no email address.");
        return Err(laravel::abort(1));
    };

    match maker.run(email.clone()).await? {
        Made::Link(link) => {
            console.line(link.expose());
            console.success(format!(
                "The link above chooses the first password of {email}, once, for {CONSOLE_LINK_MINUTES} minutes."
            ));
            Ok(())
        }
        Made::NoAccount => {
            console.error(format!("No account has the address {email}."));
            Err(laravel::abort(1))
        }
        Made::NotAwaited => {
            console.error(format!("{email} awaits no first password, or may not sign in."));
            Err(laravel::abort(1))
        }
    }
}
