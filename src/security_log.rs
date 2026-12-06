//! The security log: what happened to each account's sign-in, kept for 90 days (OWASP ASVS 16.3.1). The owner sees
//! their own entries, whoever the application lets look after accounts sees everyone's.

use laravel::model::{create, model};
use laravel::pagination::Paginator;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::AuthenticationUser;
use crate::sudo::Sudo;

/// How long the log keeps an entry.
pub const KEPT_DAYS: i64 = 90;

const PER_PAGE: u64 = 25;

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[cfg_attr(feature = "ui", derive(ts_rs::TS), ts(rename = "AuthenticationEventKind"))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Kind {
    /// The account signed in.
    SignedIn,
    /// A wrong password for the account.
    SignInFailed,
    /// New devices are locked out after 100 wrong passwords in a row.
    LockedOut,
    /// The account signed out.
    SignedOut,
    /// Its sessions were ended from the console.
    SessionsEnded,
    /// It was shut: its sessions, devices and reset link ended.
    Revoked,
    /// A new password was let through unchecked against data breaches, because the service didn't answer.
    BreachCheckFailed,
    /// It signed in with a password attackers know: among the most common ones, or from a data breach.
    KnownPassword,
    /// Its right password was refused: new devices were locked out, or it might not sign in.
    SignInRefused,
    /// A known device of it typed a wrong password ten times in a row, and counts as new now.
    DeviceForgotten,
    /// Its password was reset with a link from its mail.
    PasswordReset,
    /// Its owner changed its password.
    PasswordChanged,
    /// The account was made from a confirmed sign-up.
    Registered,
    /// Two-factor sign-in was switched on.
    TwoFactorEnabled,
    /// Two-factor sign-in was switched off.
    TwoFactorDisabled,
    /// Two-factor sign-in was switched off by whoever looks after accounts.
    TwoFactorReset,
    /// The account got new recovery codes in place of the old ones.
    RecoveryCodesRegenerated,
    /// It signed in with a recovery code and got a new one in its place.
    RecoveryCodeUsed,
    /// A wrong code from the app or a wrong recovery code.
    SecondFactorFailed,
    /// 100 wrong codes in a row spent the app's secret or the recovery codes.
    SecondFactorSpent,
    /// A browser stayed signed in with its remember cookie.
    Remembered,
    /// An old remember cookie came back: every remembered browser was ended.
    RememberCookieStolen,
    /// Its owner ended one of its devices, or every other one.
    DevicesEnded,
    /// It saved a sign-in setting that opens something, after confirming who it is.
    SettingLoosened,
    /// Whoever looks after accounts mailed it a link to choose its first password.
    FirstPasswordLinkSent,
    /// Its address changed, by its owner or by whoever looks after accounts.
    AddressChanged,
}

/// One entry of the log.
#[model(table = "authentication_events")]
pub struct SecurityEvent {
    /// Its key.
    pub id: i64,
    /// The account it happened to.
    pub user_id: i64,
    /// Someone else who did it, such as an administrator.
    pub by_user_id: Option<i64>,
    /// The MCP token they did it with, if not in the browser.
    pub by_token_id: Option<i64>,
    /// What happened.
    pub kind: Kind,
    /// Where the request came from.
    pub ip: Option<String>,
    /// The browser it came from, shortened to 255 characters.
    pub user_agent: Option<String>,
    /// When.
    pub created_at: Timestamp,
}

/// Where a request came from, for the log.
#[derive(Debug, Clone, Default)]
pub(crate) struct Origin {
    ip: Option<String>,
    user_agent: Option<String>,
}

impl Origin {
    pub(crate) fn of(request: &Request) -> Self {
        Self {
            ip: Some(request.ip().to_string()),
            user_agent: request
                .header("user-agent")
                .map(|agent| agent.chars().take(255).collect()),
        }
    }

    pub(crate) fn ip(&self) -> Option<&str> {
        self.ip.as_deref()
    }

    pub(crate) fn user_agent(&self) -> Option<&str> {
        self.user_agent.as_deref()
    }
}

/// Logs that `account` signs in with another address now, by the account that confirmed with `sudo`.
///
/// That is its owner, or whoever looks after it, whom the entry then names. An application that changes an address
/// calls it, as the address leads to the password through a reset link (OWASP ASVS 6.3.7).
///
/// # Errors
///
/// Fails when the entry can't be stored.
pub async fn address_changed<U: AuthenticationUser>(
    account: &U,
    sudo: &Sudo<'_, U>,
    request: &Request,
) -> laravel::Result<()> {
    let by = sudo.user().auth_id();
    let by = (by != account.auth_id()).then_some(by);

    record_by(account.auth_id(), by, Kind::AddressChanged, &Origin::of(request)).await
}

/// Writes an entry for `user_id`.
pub(crate) async fn record(user_id: i64, kind: Kind, origin: &Origin) -> laravel::Result<()> {
    record_by(user_id, None, kind, origin).await
}

/// Logs what `by`, someone else such as an administrator, did to the account.
pub(crate) async fn record_by(user_id: i64, by: Option<i64>, kind: Kind, origin: &Origin) -> laravel::Result<()> {
    store(user_id, by, None, kind, origin).await
}

/// Notes `kind` for `user_id`, done by `by` with the MCP token `token`, or in the browser without one.
pub(crate) async fn record_by_token(
    user_id: i64,
    by: i64,
    token: Option<i64>,
    kind: Kind,
    origin: &Origin,
) -> laravel::Result<()> {
    store(user_id, Some(by), token, kind, origin).await
}

async fn store(user_id: i64, by: Option<i64>, token: Option<i64>, kind: Kind, origin: &Origin) -> laravel::Result<()> {
    create!(SecurityEvent {
        user_id: user_id,
        by_user_id: by,
        by_token_id: token,
        kind: kind,
        ip: origin.ip.clone(),
        user_agent: origin.user_agent.clone(),
        created_at: Timestamp::from(laravel::now()),
    })
    .await?;

    Ok(())
}

/// Deletes the entries older than [`KEPT_DAYS`]; the package runs it every day. How many it deleted.
///
/// # Errors
///
/// Fails when the entries can't be deleted.
pub async fn prune() -> laravel::Result<u64> {
    let before = Timestamp::from(laravel::now() - KEPT_DAYS.days());

    SecurityEvent::query()
        .filter(SecurityEvent::created_at.lt(before))
        .delete()
        .await
}

/// `GET /security-log` among the account's routes: the signed-in user's own entries, newest first, 25 a page.
///
/// # Errors
///
/// Fails when the log can't be read.
pub async fn mine<U: AuthenticationUser>(
    user: Authenticated<U>,
    #[cfg_attr(
        not(feature = "ui"),
        expect(unused_variables, reason = "only a page answers differently")
    )]
    request: Request,
) -> laravel::Result<Response> {
    let entries = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(user.auth_id()))
        .order_by(SecurityEvent::id.desc())
        .paginate(PER_PAGE)
        .await?;

    #[cfg(feature = "ui")]
    if !request.wants_json() {
        return Ok(crate::ui::of_the_account(page::Mine::of(entries)?.render()).into_response());
    }

    Ok(Json(seen(entries, user.hidden_accounts()).await?).into_response())
}

/// An entry as its reader may see it: whether someone else caused it, and who, unless that account is hidden from them.
#[derive(Debug, Serialize)]
struct Seen {
    #[serde(flatten)]
    event: SecurityEvent,
    by_someone_else: bool,
}

/// The entries of `found` with whoever caused them left unnamed where `hidden` holds them, in one query.
async fn seen(
    found: Paginator<SecurityEvent>,
    hidden: Option<laravel::db::Builder>,
) -> laravel::Result<Paginator<Seen>> {
    let acting: Vec<i64> = found.items().iter().filter_map(|event| event.by_user_id).collect();
    let unnamed: Vec<i64> = match hidden {
        Some(hidden) if !acting.is_empty() => {
            SecurityEvent::query()
                .filter(SecurityEvent::id.is_in(found.items().iter().map(|event| event.id).collect::<Vec<_>>()))
                .filter(SecurityEvent::by_user_id.is_in(hidden))
                .pluck(SecurityEvent::id)
                .await?
        }
        _ => Vec::new(),
    };

    Ok(found.map(|mut event| {
        let by_someone_else = event.by_user_id.is_some_and(|by| by != event.user_id);
        if unnamed.contains(&event.id) {
            event.by_user_id = None;
            event.by_token_id = None;
        }
        Seen { event, by_someone_else }
    }))
}

/// Which account's entries to list.
#[derive(Debug)]
#[laravel::query]
pub struct Filter {
    user: Option<i64>,
}

/// `GET /security-log` among the administration's routes: everyone's entries, newest first, 25 a page.
///
/// `?user=` lists one account's. Only for an account that [manages accounts](AuthenticationUser::manages_accounts),
/// and without the accounts [hidden](AuthenticationUser::hidden_accounts) from it.
///
/// # Errors
///
/// Fails with `403` for any other account, `404` for `?user=` of a hidden account or of none, and when the log can't
/// be read.
pub async fn index<U: AuthenticationUser>(
    user: Authenticated<U>,
    filter: Query<Filter>,
    #[cfg_attr(
        not(feature = "ui"),
        expect(unused_variables, reason = "only a page answers differently")
    )]
    request: Request,
) -> laravel::Result<Response> {
    if !user.manages_accounts().await? {
        return Err(laravel::abort(StatusCode::FORBIDDEN));
    }
    let hidden = user.hidden_accounts();
    // A key without an account answers as a hidden one does, so nobody tells the hidden apart by trying keys...
    let account = match filter.user {
        Some(id) => match U::find_by_id(id).await? {
            Some(account) => Some(account),
            None => return Err(laravel::abort(StatusCode::NOT_FOUND)),
        },
        None => None,
    };
    let mut entries = SecurityEvent::query();
    if let Some(hidden) = &hidden {
        if let Some(account) = &account {
            laravel::abort_if(crate::account::hides(&*user, account.auth_id()).await?, 404)?;
        }
        entries = entries.filter(SecurityEvent::user_id.is_not_in(hidden.clone()));
    }
    if let Some(account) = &account {
        entries = entries.filter(SecurityEvent::user_id.eq(account.auth_id()));
    }
    let entries = entries.order_by(SecurityEvent::id.desc()).paginate(PER_PAGE).await?;

    #[cfg(feature = "ui")]
    if !request.wants_json() {
        let account = account.map(|account| account.email().to_owned());
        let mut ids: Vec<i64> = entries.items().iter().map(|entry| entry.user_id).collect();
        ids.sort_unstable();
        ids.dedup();
        let emails = U::emails_of(&ids).await?;
        return Ok(crate::ui::of_the_account(page::Everyone::of(entries, account, &emails)?.render()).into_response());
    }

    Ok(Json(seen(entries, hidden).await?).into_response())
}

/// The pages of the log, with the `ui` feature.
#[cfg(feature = "ui")]
mod page {
    use std::collections::HashMap;

    use laravel::pagination::Paginator;
    use serde::Serialize;

    use super::{Kind, SecurityEvent};
    use crate::mail::describe;

    /// One entry as a page lists it.
    #[derive(Debug, Serialize, ts_rs::TS)]
    #[ts(rename = "AuthenticationLoggedEvent")]
    struct Entry {
        id: i64,
        user_id: i64,
        /// The account's address, on the list of everyone's entries while the account is there.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        email: Option<String>,
        /// Whether someone else did it, such as an administrator.
        by_someone_else: bool,
        kind: Kind,
        browser: String,
        ip: Option<String>,
        created_at: String,
    }

    /// Where the list stands among its pages, with the links to the one before and after.
    #[derive(Debug, Serialize, ts_rs::TS)]
    #[ts(rename = "AuthenticationLogPages")]
    struct Pages {
        current: u64,
        last: u64,
        total: u64,
        previous: Option<String>,
        next: Option<String>,
    }

    fn listed(found: Paginator<SecurityEvent>, emails: &HashMap<i64, String>) -> laravel::Result<(Pages, Vec<Entry>)> {
        laravel::abort_if(found.current_page() > found.last_page().max(1), 404)?;
        let found = found.with_query_string();
        let pages = Pages {
            current: found.current_page(),
            last: found.last_page(),
            total: found.total(),
            previous: found.previous_page_url(),
            next: found.next_page_url(),
        };
        let entries = found
            .into_items()
            .into_iter()
            .map(|event| Entry {
                id: event.id,
                user_id: event.user_id,
                email: emails.get(&event.user_id).cloned(),
                by_someone_else: event.by_user_id.is_some_and(|by| by != event.user_id),
                kind: event.kind,
                browser: describe(event.user_agent.as_deref()),
                ip: event.ip,
                created_at: event.created_at.to_string(),
            })
            .collect();

        Ok((pages, entries))
    }

    /// The account's own log.
    #[derive(laravel_rust_wayfinder::Page)]
    #[page("vendor/authentication/SecurityLog")]
    pub(super) struct Mine {
        entries: Vec<Entry>,
        pages: Pages,
    }

    impl Mine {
        pub(super) fn of(found: Paginator<SecurityEvent>) -> laravel::Result<Self> {
            let (pages, entries) = listed(found, &HashMap::new())?;

            Ok(Self { entries, pages })
        }
    }

    /// Everyone's log, or one account's.
    #[derive(laravel_rust_wayfinder::Page)]
    #[page("vendor/authentication/admin/SecurityLog")]
    pub(super) struct Everyone {
        entries: Vec<Entry>,
        pages: Pages,
        /// The address of the account the list is filtered to.
        account: Option<String>,
    }

    impl Everyone {
        pub(super) fn of(
            found: Paginator<SecurityEvent>,
            account: Option<String>,
            emails: &HashMap<i64, String>,
        ) -> laravel::Result<Self> {
            let (pages, entries) = listed(found, emails)?;

            Ok(Self {
                entries,
                pages,
                account,
            })
        }
    }
}
