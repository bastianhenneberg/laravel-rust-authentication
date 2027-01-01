//! Console commands, to look after sign-ins without any page. They answer in the installation's language
//! (`APP_LOCALE`), German or English.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;

use laravel::config::session::Driver;
use laravel::console::{Console, command};
use laravel::container::{Inject, Registrar};
use laravel::db::{self, col};
use laravel::http::StatusCode;

use crate::account::said;
use crate::account_lock;
use crate::events::{Sessions, SessionsEnded};
use crate::first_password::{self, CONSOLE_LINK_MINUTES, Made};
use crate::security_log::{self, Kind, Origin};
use crate::two_factor::reset;
use crate::{AuthenticationUser, EmailAddress};

type Working<T> = Pin<Box<dyn Future<Output = laravel::Result<Option<T>>> + Send>>;

/// Work on the account with an address, for a console command, which can't know the application's user type: the
/// service provider registers it for that type, and it finds the account as signing in does, with
/// [`AuthenticationUser::find_by_email`].
pub(crate) struct ConsoleWork<T>(Arc<dyn Fn(EmailAddress) -> Working<T> + Send + Sync>);

impl<T: Send + 'static> ConsoleWork<T> {
    fn of<U, Work, Done>(work: Work) -> Self
    where
        U: AuthenticationUser,
        Work: Fn(U) -> Done + Copy + Send + Sync + 'static,
        Done: Future<Output = laravel::Result<T>> + Send + 'static,
    {
        Self(Arc::new(move |email| {
            Box::pin(async move {
                let Some(user) = U::find_by_email(&email).await? else {
                    return Ok(None);
                };
                match work(user).await {
                    // Deleted while the work waited for it: then there is no such account either.
                    Err(error)
                        if error.status() == StatusCode::NOT_FOUND && U::find_by_email(&email).await?.is_none() =>
                    {
                        Ok(None)
                    }
                    done => done.map(Some),
                }
            })
        }))
    }

    /// What the work on the account with `email` came to, or `None` when no account has it.
    async fn run(&self, email: EmailAddress) -> laravel::Result<Option<T>> {
        (self.0)(email).await
    }
}

impl<T> Clone for ConsoleWork<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> fmt::Debug for ConsoleWork<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsoleWork")
    }
}

/// [`AuthenticationUser::hold_everyone`] of the application's user type, for the console command that changes every
/// account, which can't know the type.
#[derive(Clone, Copy)]
pub(crate) struct HoldEveryone(fn() -> Holding);

type Holding = Pin<Box<dyn Future<Output = laravel::Result<()>> + Send>>;

/// How many sessions the console ended for an account.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ended(u64);

/// Registers the console commands' work on accounts of the application's user type `U`.
pub(crate) fn register<U: AuthenticationUser>(app: &mut Registrar) {
    app.instance(ConsoleWork::of(end_sessions_of::<U>));
    app.instance(ConsoleWork::of(reset::reset_at_console::<U>));
    app.instance(ConsoleWork::of(first_password::make_at_console::<U>));
    app.instance(HoldEveryone(|| Box::pin(U::hold_everyone())));
}

/// Ends every session of `user` and every browser of it that stays signed in, logged and announced, in one
/// transaction that holds the account, as every change to it does: a listener that fails leaves them.
async fn end_sessions_of<U: AuthenticationUser>(user: U) -> laravel::Result<Ended> {
    let user_id = user.auth_id();
    account_lock::holding_the_account(user_id, async |_| {
        let ended = crate::revoke::end_sessions(user_id).await?;
        crate::remember::forget_all(user_id).await?;
        security_log::record(user_id, Kind::SessionsEnded, &Origin::default()).await?;
        SessionsEnded {
            of: Sessions::Account(user_id),
            ended,
        }
        .dispatch()
        .await?;
        Ok(Ended(ended))
    })
    .await
}

/// Delete the security log's entries older than 90 days, sign-ups nobody confirmed for 7, and links to sign in or to a
/// first password that no longer work. Scheduled daily by the package.
#[command("authentication:prune")]
pub async fn prune(console: &mut Console) -> laravel::Result<()> {
    let Pruned {
        security_log_entries,
        sign_ups,
        links,
        first_password_links,
    } = prune_all().await?;
    console.success(said(
        format!(
            "Gelöscht, was nicht mehr gilt. Einträge im Sicherheitsprotokoll: {security_log_entries}, unbestätigte \
             Registrierungen: {sign_ups}, Anmelde-Links: {links}, Links zum ersten Passwort: {first_password_links}."
        ),
        format!(
            "Deleted what no longer holds. Security log entries: {security_log_entries}, unconfirmed sign-ups: \
             {sign_ups}, links to sign in: {links}, links to a first password: {first_password_links}."
        ),
    ));

    Ok(())
}

/// How many entries and links of each kind the pruning deleted.
struct Pruned {
    security_log_entries: u64,
    sign_ups: u64,
    links: u64,
    first_password_links: u64,
}

/// Deletes what no longer holds, kind by kind; the command runs it in a task of its own.
async fn prune_all() -> laravel::Result<Pruned> {
    Ok(Pruned {
        security_log_entries: security_log::prune().await?,
        sign_ups: crate::registration::prune().await?,
        links: crate::magic_link::prune().await?,
        first_password_links: crate::first_password::prune().await?,
    })
}

/// Sign an account out everywhere, or every account: for a stolen device, or after a breach. Browsers that stay signed
/// in are ended too, so none signs in again with its cookie.
#[command("authentication:end-sessions")]
pub async fn end_sessions(
    /// The account's address.
    #[arg(required_unless_present = "all")]
    email: Option<String>,
    /// Every account.
    #[arg(long, conflicts_with = "email")]
    all: bool,
    work: Inject<ConsoleWork<Ended>>,
    everyone: Inject<HoldEveryone>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let config = laravel::config();
    if !matches!(config.session.driver, Driver::Database) {
        console.error(said(
            "Sitzungen zu beenden braucht SESSION_DRIVER=database: Andere Speicher finden die Sitzungen eines Kontos nicht.",
            "Ending sessions needs SESSION_DRIVER=database: other stores can't find a user's sessions.",
        ));
        return Ok(1);
    }
    let sessions = db::table(config.session.table.as_str());

    if all {
        let HoldEveryone(hold_everyone) = *everyone;
        let ended = account_lock::started_over(async |_| {
            hold_everyone().await?;
            let ended = sessions.filter(col("user_id").is_not_null()).delete().await?;
            crate::remember::forget_everyone().await?;
            SessionsEnded {
                of: Sessions::Everyone,
                ended,
            }
            .dispatch()
            .await?;
            Ok(ended)
        })
        .await;
        let ended = match ended {
            Err(error) if account_lock::kept_busy(&error) => {
                console.error(said(
                    "Dreimal hintereinander änderten andere Anfragen gleichzeitig dieselben Sitzungen; es ist nichts \
                     geschehen. Bitte noch einmal ausführen.",
                    "Other requests changed the same sessions at the same moment three times running; nothing was \
                     done. Run it again.",
                ));
                return Ok(1);
            }
            done => done?,
        };
        console.success(said(
            format!("Beendete Sitzungen: {ended}."),
            format!("Sessions ended: {ended}."),
        ));
        return Ok(0);
    }

    let Ok(email) = EmailAddress::parse(email.as_deref().unwrap_or_default()) else {
        console.error(not_an_address());
        return Ok(1);
    };
    let ended = match work.run(email.clone()).await {
        Ok(Some(Ended(ended))) => ended,
        Ok(None) => {
            console.error(no_account(&email));
            return Ok(1);
        }
        Err(error) if account_lock::kept_busy(&error) => {
            console.error(busy(&email));
            return Ok(1);
        }
        Err(error) => return Err(error),
    };
    console.success(said(
        format!("Beendete Sitzungen von {email}: {ended}."),
        format!("Sessions of {email} ended: {ended}."),
    ));

    Ok(0)
}

/// Switch off an account's second factor, for an owner who lost their phone and their recovery codes; the owner sets it
/// up again after signing in with the password. Make sure who asks first, by calling them back or in person.
#[command("authentication:reset-two-factor")]
pub async fn reset_two_factor(
    /// The account's address.
    email: String,
    reset: Inject<ConsoleWork<reset::Console>>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Ok(email) = EmailAddress::parse(&email) else {
        console.error(not_an_address());
        return Ok(1);
    };

    let reset = match reset.run(email.clone()).await {
        Err(error) if account_lock::kept_busy(&error) => {
            console.error(busy(&email));
            return Ok(1);
        }
        done => done?,
    };
    match reset {
        Some(reset::Console::Reset) => {
            console.success(said(
                format!("Der zweite Faktor von {email} ist aus; nach der Anmeldung richtet die Person ihn neu ein."),
                format!("Switched off the second factor of {email}; they set it up again after signing in."),
            ));
            Ok(0)
        }
        None => {
            console.error(no_account(&email));
            Ok(1)
        }
        Some(reset::Console::NoSecondFactor) => {
            console.error(said(
                format!("{email} hat keinen zweiten Faktor."),
                format!("{email} has no second factor."),
            ));
            Ok(1)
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
    maker: Inject<ConsoleWork<Made>>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Ok(email) = EmailAddress::parse(&email) else {
        console.error(not_an_address());
        return Ok(1);
    };

    let made = match maker.run(email.clone()).await {
        Err(error) if account_lock::kept_busy(&error) => {
            console.error(busy(&email));
            return Ok(1);
        }
        done => done?,
    };
    match made {
        Some(Made::Link(link)) => {
            console.line(link.expose());
            console.success(said(
                format!(
                    "Mit dem Link oben wird das erste Passwort von {email} gewählt, einmal, innerhalb von \
                     {CONSOLE_LINK_MINUTES} Minuten."
                ),
                format!(
                    "The link above chooses the first password of {email}, once, for {CONSOLE_LINK_MINUTES} minutes."
                ),
            ));
            Ok(0)
        }
        None => {
            console.error(no_account(&email));
            Ok(1)
        }
        Some(Made::NotAwaited) => {
            console.error(said(
                format!("{email} wartet auf kein erstes Passwort oder darf sich nicht anmelden."),
                format!("{email} awaits no first password, or may not sign in."),
            ));
            Ok(1)
        }
    }
}

fn busy(email: &EmailAddress) -> String {
    said(
        format!(
            "{email} wurde dreimal hintereinander im selben Moment anders geändert; es ist nichts geschehen. Bitte \
             gleich noch einmal versuchen."
        ),
        format!(
            "{email} was changed otherwise at the same moment three times running; nothing was done. Please try again \
             in a moment."
        ),
    )
}

fn not_an_address() -> String {
    said("Das ist keine E-Mail-Adresse.", "That is no email address.")
}

fn no_account(email: &EmailAddress) -> String {
    said(
        format!("Kein Konto hat die Adresse {email}."),
        format!("No account has the address {email}."),
    )
}
