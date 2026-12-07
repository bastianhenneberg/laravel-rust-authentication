//! The link to an account's first password made at the console, for the first account of a new installation: nobody
//! may send one in the browser yet, as there is no administrator.
//!
//! The framework makes reset tokens only during a request, so this link holds a token of the package's own, kept only
//! as SHA-256 like a sign-in link's. It goes to the page of a reset link, whose `PUT /reset-password` spends it for an
//! account that still awaits its first password, and sets the password through the framework's reset with a token it
//! makes and spends in that request: the password is set the one way every reset sets it.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;

use laravel::auth::Passwords;
use laravel::db::{self, col, values};
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::InvalidInput;

use crate::device::hex_of;
use crate::events::FirstPasswordLinkShown;
use crate::passwords::INVALID_LINK;
use crate::security_log::{self, Kind, Origin};
use crate::{AuthenticationUser, EmailAddress};

const TABLE: &str = "authentication_first_password_links";

/// How long a link made at the console works: as long as a reset link (OWASP Forgot Password Cheat Sheet).
pub const CONSOLE_LINK_MINUTES: i64 = 60;

/// A link to the first password, made at the console, to be shown to whoever runs it. Its `Debug` doesn't show it, so
/// it lands in no log by accident; [`expose`](Self::expose) gives it out.
pub struct ConsoleLink(String);

impl ConsoleLink {
    /// The link, with its token in the fragment.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ConsoleLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsoleLink(…)")
    }
}

/// Makes `user` a link to its first password in place of any it had, if it awaits one and may sign in.
pub(crate) async fn make<U: AuthenticationUser>(user: &U, page: &str) -> laravel::Result<Option<ConsoleLink>> {
    if !user.awaits_first_password() || !user.may_sign_in() {
        return Ok(None);
    }

    let token = laravel::str::random(64);
    let now = laravel::now();
    db::transaction(async |_| {
        drop_open(user.auth_id()).await?;
        db::table(TABLE)
            .insert(values! {
                user_id: user.auth_id(),
                token_hash: hex_of(&token),
                email: user.email(),
                expires_at: Timestamp::from(&now + CONSOLE_LINK_MINUTES.minutes()),
                created_at: Timestamp::from(now),
            })
            .await?;
        security_log::record(user.auth_id(), Kind::FirstPasswordLinkMade, &Origin::default()).await?;
        FirstPasswordLinkShown {
            user_id: user.auth_id(),
        }
        .dispatch()
        .await
    })
    .await?;

    Ok(Some(ConsoleLink(crate::passwords::link(
        page,
        &token,
        user.email(),
        crate::passwords::LinkPurpose::FirstPassword,
    ))))
}

/// What the console command found for an address.
#[derive(Debug)]
pub(crate) enum Made {
    Link(ConsoleLink),
    NoAccount,
    NotAwaited,
}

type Making = Pin<Box<dyn Future<Output = laravel::Result<Made>> + Send>>;

/// Makes the link for the account with an address, for the console command, which can't know the application's user
/// type: the service provider registers it for that type.
#[derive(Clone)]
pub(crate) struct ConsoleMaker(Arc<dyn Fn(EmailAddress) -> Making + Send + Sync>);

impl ConsoleMaker {
    pub(crate) fn of<U: AuthenticationUser>() -> Self {
        Self(Arc::new(|email| {
            Box::pin(async move {
                let Some(user) = U::find_by_email(&email).await? else {
                    return Ok(Made::NoAccount);
                };
                let page = laravel::url::route(crate::passwords::update::<U>, ())?;

                Ok(make(&user, &page).await?.map_or(Made::NotAwaited, Made::Link))
            })
        }))
    }

    pub(crate) async fn run(&self, email: EmailAddress) -> laravel::Result<Made> {
        (self.0)(email).await
    }
}

impl fmt::Debug for ConsoleMaker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsoleMaker")
    }
}

/// A link made at the console that still works, with the account it is for.
#[derive(Debug)]
pub(crate) struct OpenLink {
    id: i64,
    user_id: i64,
}

impl OpenLink {
    /// The link of `token` for `email`, if it still works and its account still has that address, may sign in and
    /// awaits its first password.
    pub(crate) async fn find<U: AuthenticationUser>(token: &str, email: &str) -> laravel::Result<Option<(Self, U)>> {
        let found = db::table(TABLE)
            .select(["id", "user_id"])
            .filter(col("token_hash").eq(hex_of(token)))
            .filter(col("email").eq(email))
            .filter(col("expires_at").gt(Timestamp::from(laravel::now())))
            .first::<(i64, i64)>()
            .await?;
        let Some((id, user_id)) = found else {
            return Ok(None);
        };
        let Ok(address) = EmailAddress::parse(email) else {
            return Ok(None);
        };

        let owner = U::find_by_email(&address)
            .await?
            .filter(|owner| owner.auth_id() == user_id && owner.may_sign_in() && owner.awaits_first_password());

        Ok(owner.map(|owner| (Self { id, user_id }, owner)))
    }

    /// Spends the link and sets `password` with a reset token made for it; in a transaction, so of two requests with
    /// one link only the first goes on. The token in the framework's store goes first, so a reset link mailed a moment
    /// ago doesn't keep the framework from making one.
    pub(crate) async fn spend<U: AuthenticationUser>(
        &self,
        passwords: &Passwords<U>,
        email: &str,
        password: &Password,
    ) -> laravel::Result<U> {
        let spent = db::table(TABLE)
            .filter(col("id").eq(self.id))
            .filter(col("expires_at").gt(Timestamp::from(laravel::now())))
            .delete()
            .await?;
        if spent == 0 {
            return Err(invalid_link());
        }

        // The framework's reset tokens live in the cache, which this transaction doesn't roll back: should a later step
        // fail, a reset link mailed earlier stays dropped and its owner asks for a new one. Nothing opens by that.
        crate::revoke::drop_reset_link(self.user_id).await?;
        let mut made = None;
        passwords
            .send_reset_link_with(email, async |_, token| {
                made = Some(token);
                Ok(())
            })
            .await?;
        let Some(token) = made else {
            return Err(invalid_link());
        };

        passwords.reset(email, &token, password).await
    }
}

fn invalid_link() -> laravel::Error {
    InvalidInput::new().with("email", INVALID_LINK).into()
}

/// Deletes the account's links made at the console: for a password set, a new link, or an account that was shut.
pub(crate) async fn drop_open(user_id: i64) -> laravel::Result<()> {
    db::table(TABLE).filter(col("user_id").eq(user_id)).delete().await?;

    Ok(())
}

/// Deletes the links that no longer work.
pub(crate) async fn prune() -> laravel::Result<u64> {
    db::table(TABLE)
        .filter(col("expires_at").lt(Timestamp::from(laravel::now())))
        .delete()
        .await
}
