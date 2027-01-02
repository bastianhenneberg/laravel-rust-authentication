//! Staying signed in, per browser: for 30 days from signing in, never longer, each browser on its own and ended on its
//! own (OWASP ASVS 7.3.2).
//!
//! The cookie holds a selector, which finds the browser's row, and a verifier, which the database keeps only as its
//! SHA-256. Each time the cookie signs in, the verifier is renewed. An old verifier that comes back means two browsers
//! hold the cookie, one of them a thief's: every remembered browser and every session of the account is ended, and the
//! owner hears of it (OWASP Session Management). The one before stays good for a minute, but only from the address and
//! with the user agent that renewed it, so requests of the same browser that crossed don't count as a theft and a
//! thief's in that minute does.
//!
//! A session that a remembered browser signed in knows the browser's row, and ends once the row is gone: a browser
//! ended in the list of devices, or by a theft, is signed out at its next request.
//!
//! A remembered browser signs in only while the account may and its password is the one it was remembered with. The
//! framework's own remember cookie, one token for every browser of an account, is never used.

use laravel::cookie::Cookie;
use laravel::db::{self, col, values};
use laravel::mail;
use laravel::prelude::*;
use laravel::time::Timestamp;

use crate::account_lock::holding_the_account;
use crate::device::key_of;
use crate::events::RememberedDeviceStolen;
use crate::mail::{SecurityContact, StolenRememberCookie};
use crate::reported::reported;
use crate::security_log::{self, Kind, Origin};
use crate::{AuthenticationUser, cookies, revoke, startup};
use laravel_rust_support::{same_hash, sha256_hex};

/// Encrypted and signed like every cookie of the `web` group.
const COOKIE: &str = "authentication_remember";

const TABLE: &str = "authentication_remembered_devices";

/// How long a browser stays signed in, counted from signing in, not from its last use.
const LASTS_DAYS: i64 = 30;

/// How long the verifier before the last renewal still signs in, for requests that crossed.
const CROSSING_SECONDS: i64 = 60;

/// Remembers this browser, signed in with the session `session_id`, for `user`, for 30 days, and returns the cookie for
/// the answer.
pub(crate) async fn remember<U: AuthenticationUser>(
    user: &U,
    origin: &Origin,
    session_id: &str,
) -> laravel::Result<Cookie> {
    let selector = laravel_rust_support::random_token(40)?;
    let verifier = laravel_rust_support::random_token(64)?;
    let now = Timestamp::from(laravel::now());
    let expires_at = Timestamp::from(laravel::now() + LASTS_DAYS.days());
    let password_key = key_of(user).await?;
    // The account first: on MySQL and MariaDB the new row waits for an account the console holds to end everyone's
    // sessions, and the console then for that row, so the database would cancel the sign-in.
    holding_the_account(user.auth_id(), async |_| {
        db::table(TABLE)
            .insert(values! {
                user_id: user.auth_id(),
                selector: &selector,
                verifier_hash: sha256_hex(&verifier),
                password_key: &password_key,
                session_id: session_id,
                user_agent: origin.user_agent(),
                ip: origin.ip(),
                expires_at: expires_at,
                created_at: now,
                updated_at: now,
            })
            .await
    })
    .await?;

    Ok(cookie(&selector, &verifier, expires_at))
}

/// The removal of the cookie, with the path it was set with.
pub(crate) fn removed() -> Cookie {
    cookies::new(COOKIE, String::new())
}

fn cookie(selector: &str, verifier: &str, expires_at: Timestamp) -> Cookie {
    cookies::new(COOKIE, format!("{selector}:{verifier}")).expires(expires_at)
}

/// What the browser's remember cookie came to.
pub(crate) enum Restored<U> {
    /// No cookie, or one that no longer signs in.
    Nobody,
    /// It signs `user` in, as the remembered browser `remembered`; send `cookie`, the renewed one, with the answer, if
    /// there is one.
    User {
        user: U,
        remembered: i64,
        cookie: Option<Cookie>,
    },
}

/// Without the renewed cookie, whose value signs the browser in.
impl<U> std::fmt::Debug for Restored<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nobody => f.write_str("Nobody"),
            Self::User { remembered, .. } => f
                .debug_struct("User")
                .field("remembered", remembered)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(db::FromRow)]
struct Row {
    id: i64,
    user_id: i64,
    verifier_hash: String,
    previous_verifier_hash: Option<String>,
    renewed_at: Option<Timestamp>,
    renewed_by_user_agent: Option<String>,
    renewed_by_ip: Option<String>,
    password_key: String,
    expires_at: Timestamp,
}

/// Signs the browser of `request` in with its remember cookie, if it has a good one.
pub(crate) async fn restore<U: AuthenticationUser>(request: &Request) -> laravel::Result<Restored<U>> {
    let Some((selector, verifier)) = request.cookie(&cookies::named(COOKIE)).and_then(|value| split(&value)) else {
        return Ok(Restored::Nobody);
    };
    let Some(row) = find(&selector).await? else {
        return Ok(Restored::Nobody);
    };
    let now = Timestamp::from(laravel::now());
    if row.expires_at <= now {
        delete(row.id).await?;
        return Ok(Restored::Nobody);
    }

    let presented = sha256_hex(&verifier);
    let origin = Origin::of(request);
    let crossed = row
        .previous_verifier_hash
        .as_deref()
        .is_some_and(|previous| same_hash(previous, &presented))
        && row
            .renewed_at
            .is_some_and(|renewed| renewed >= Timestamp::from(laravel::now() - CROSSING_SECONDS.seconds()))
        && row.renewed_by_user_agent.as_deref() == origin.user_agent()
        && row.renewed_by_ip.as_deref() == origin.ip();
    if !same_hash(&row.verifier_hash, &presented) && !crossed {
        stolen::<U>(&row, &origin).await?;
        return Ok(Restored::Nobody);
    }

    let Some(user) = U::find_by_id(row.user_id).await? else {
        return Ok(Restored::Nobody);
    };
    if !user.may_sign_in() || !same_hash(&row.password_key, &key_of(&user).await?) {
        delete(row.id).await?;
        return Ok(Restored::Nobody);
    }
    // Before the cookie is renewed, so it signs the browser in again once the account has moved over.
    if startup::enrolled_with_the_framework(&user) {
        return Ok(Restored::Nobody);
    }
    if crossed {
        return Ok(Restored::User {
            user,
            remembered: row.id,
            cookie: None,
        });
    }

    let renewed = laravel_rust_support::random_token(64)?;
    // Only one of two requests with the same cookie renews it; the other still signs in, with the verifier from before.
    let won = db::table(TABLE)
        .filter(col("id").eq(row.id))
        .filter(col("verifier_hash").eq(&presented))
        .update(values! {
            verifier_hash: sha256_hex(&renewed),
            previous_verifier_hash: &presented,
            renewed_at: now,
            renewed_by_user_agent: origin.user_agent(),
            renewed_by_ip: origin.ip(),
            last_used_at: now,
            updated_at: now,
        })
        .await?;
    let cookie = (won > 0).then(|| cookie(&selector, &renewed, row.expires_at));

    Ok(Restored::User {
        user,
        remembered: row.id,
        cookie,
    })
}

fn split(value: &str) -> Option<(String, String)> {
    let (selector, verifier) = value.split_once(':')?;

    Some((selector.to_owned(), verifier.to_owned()))
}

async fn find(selector: &str) -> laravel::Result<Option<Row>> {
    db::table(TABLE)
        .filter(col("selector").eq(selector))
        .select([
            "id",
            "user_id",
            "verifier_hash",
            "previous_verifier_hash",
            "renewed_at",
            "renewed_by_user_agent",
            "renewed_by_ip",
            "password_key",
            "expires_at",
        ])
        .first()
        .await
}

/// Whether the remembered browser `id` is still remembered.
pub(crate) async fn still(id: i64) -> laravel::Result<bool> {
    db::table(TABLE).filter(col("id").eq(id)).exists().await
}

async fn delete(id: i64) -> laravel::Result<()> {
    db::table(TABLE).filter(col("id").eq(id)).delete().await?;

    Ok(())
}

/// Ends every session and every remembered browser of the account whose old cookie came back, logs it and tells the
/// owner.
///
/// The ending is committed on its own, before the log entry, the mail and the event, each of which runs whatever
/// becomes of the others, once however many requests bring the old cookie at the same moment: a later one finds the
/// browser forgotten once it holds the account, so the owner gets one mail and keeps a new sign-in. Here the
/// package answers an attack, and nobody stands in front of it to try again. The thief has to be out and the owner has
/// to hear of it even when the log can't be written or a listener fails; every other change keeps its log entry in its
/// own transaction, where someone sees the error and tries again.
async fn stolen<U: AuthenticationUser>(row: &Row, origin: &Origin) -> laravel::Result<()> {
    let user_id = row.user_id;
    let ended = holding_the_account(user_id, async |_| {
        if !still(row.id).await? {
            return Ok(false);
        }
        revoke::end_sessions(user_id).await?;
        forget_all(user_id).await?;

        Ok(true)
    })
    .await?;
    if !ended {
        return Ok(());
    }
    tracing::warn!(
        user = user_id,
        "An old remember cookie came back; every remembered browser and session was ended."
    );
    reported(security_log::record(user_id, Kind::RememberCookieStolen, origin)).await;
    reported(tell_of_the_theft::<U>(user_id, origin)).await;
    reported(RememberedDeviceStolen { user_id }.dispatch()).await;

    Ok(())
}

/// Mails the owner that an old remember cookie came back.
async fn tell_of_the_theft<U: AuthenticationUser>(user_id: i64, origin: &Origin) -> laravel::Result<()> {
    let Some(user) = U::find_by_id(user_id).await? else {
        return Ok(());
    };
    let contact = laravel::resolve::<SecurityContact>().await?;

    mail::to(user.email())
        .queue(StolenRememberCookie::new(
            user.mail_locale(),
            origin,
            (*contact).clone(),
        ))
        .await
}

/// Ends every remembered browser of the account: for a new password, a new second factor, a stolen cookie, or its
/// sessions ended at the console.
pub(crate) async fn forget_all(user_id: i64) -> laravel::Result<()> {
    db::table(TABLE).filter(col("user_id").eq(user_id)).delete().await?;

    Ok(())
}

/// Ends every remembered browser of every account: for signing everyone out after a breach.
pub(crate) async fn forget_everyone() -> laravel::Result<()> {
    db::table(TABLE).delete().await?;

    Ok(())
}

/// Ends the remembered browser of `request`, if it has one: for signing out here.
pub(crate) async fn forget_this(request: &Request) -> laravel::Result<()> {
    if let Some((selector, _)) = request.cookie(&cookies::named(COOKIE)).and_then(|value| split(&value)) {
        db::table(TABLE).filter(col("selector").eq(selector)).delete().await?;
    }

    Ok(())
}

/// The session key that holds the remembered browser and session [`follow`] last noted, so the next request of the same
/// session writes nothing.
const FOLLOWED: &str = "authentication.remember_followed";

/// Notes the session of `session` as the session of the remembered browser of `request`, if it is one of `user_id`'s,
/// once: a new ID, as signing in or confirming with sudo gives one, is noted at the browser's next request, and a
/// request of a session already noted writes nothing.
pub(crate) async fn follow(request: &Request, user_id: i64, session: &Session) -> laravel::Result<()> {
    let Some(selector) = selector_of(request) else {
        return Ok(());
    };
    let noted = (selector, session.id());
    if session.get::<(String, String)>(FOLLOWED).as_ref() == Some(&noted) {
        return Ok(());
    }
    note(&noted.0, user_id, &noted.1).await?;
    session.put(FOLLOWED, noted);

    Ok(())
}

/// Notes `session_id` as the session of the remembered browser of `request`, if it is one of `user_id`'s, without
/// keeping in the session that it did: for the request that signed the browser in again with its cookie. Two such
/// requests that crossed each start a session, and the browser goes on with the one whose answer came last, which then
/// notes itself at its next request.
pub(crate) async fn follow_restored(request: &Request, user_id: i64, session_id: &str) -> laravel::Result<()> {
    match selector_of(request) {
        Some(selector) => note(&selector, user_id, session_id).await,
        None => Ok(()),
    }
}

async fn note(selector: &str, user_id: i64, session_id: &str) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("selector").eq(selector))
        .filter(col("user_id").eq(user_id))
        .filter(db::any([col("session_id").is_null(), col("session_id").ne(session_id)]))
        .update(values! { session_id: session_id })
        .await?;

    Ok(())
}

/// Ends the remembered browser of `user_id` whose session was `session_id`, if one was: a session ended on its own
/// doesn't come back through the browser's cookie.
pub(crate) async fn forget_session(user_id: i64, session_id: &str) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col("session_id").eq(session_id))
        .delete()
        .await?;

    Ok(())
}

/// The selector of the remembered browser of `request`, if it has a cookie.
pub(crate) fn selector_of(request: &Request) -> Option<String> {
    request
        .cookie(&cookies::named(COOKIE))
        .and_then(|value| split(&value))
        .map(|(selector, _)| selector)
}
