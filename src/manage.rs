//! What one account may do to another: the proof that a manager who confirmed who they are may act on this account.

use crate::{AuthenticationUser, Sudo};

/// Proof that a manager who confirmed who they are may act on an account.
///
/// Such as to send it the link to its first password. The manager confirmed with [`Sudo`] in the browser, or, with the
/// `mcp` feature, with an MCP token that may write.
///
/// It holds for another account than its own, while the actor [manages accounts](AuthenticationUser::manages_accounts)
/// and the application lets it [manage this one](AuthenticationUser::may_manage). Only [`confirmed`](Self::confirmed)
/// and [`by_token`] make one, so a function that takes it can't be reached around either check:
///
/// ```compile_fail,E0451
/// fn forge<'a, U>(actor: &'a U, target: &'a U) -> laravel_rust_authentication::ManageProof<'a, U> {
///     laravel_rust_authentication::ManageProof { actor, target, token: None }
/// }
/// ```
#[cfg_attr(feature = "mcp", doc = "[`by_token`]: Self::by_token")]
#[cfg_attr(
    not(feature = "mcp"),
    doc = "[`by_token`]: https://docs.rs/laravel-rust-authentication/latest/laravel_rust_authentication/struct.ManageProof.html#method.by_token"
)]
#[derive(Debug)]
pub struct ManageProof<'a, U> {
    actor: &'a U,
    target: &'a U,
    token: Option<i64>,
}

impl<'a, U: AuthenticationUser> ManageProof<'a, U> {
    /// The proof, if the account that confirmed with `sudo` may act on `target`.
    ///
    /// # Errors
    ///
    /// Fails when the permissions can't be looked up.
    pub async fn confirmed(sudo: &Sudo<'a, U>, target: &'a U) -> laravel::Result<Option<Self>> {
        Self::of(sudo.user(), target, None).await
    }

    /// The proof, if `request` came with `actor`'s own token, the token may write in `area`, and `actor` may act on
    /// `target`.
    ///
    /// Only the MCP package makes an [`McpRequest`](laravel_rust_mcp_access::McpRequest), from a token it checked;
    /// the token keeps only the abilities its holder may still give. The log notes the token with the change. An agent
    /// that calls through one of the application's [entrances](laravel_rust_mcp_access::McpEntrance) has no token, so
    /// it never gets the proof, whoever it acts as.
    ///
    /// # Errors
    ///
    /// Fails when the permissions can't be looked up.
    #[cfg(feature = "mcp")]
    pub async fn by_token(
        request: &laravel_rust_mcp_access::McpRequest,
        area: U::Area,
        actor: &'a U,
        target: &'a U,
    ) -> laravel::Result<Option<Self>>
    where
        U: laravel_rust_mcp_access::McpHolder,
    {
        let Some(token) = writing_token(request, area, actor) else {
            return Ok(None);
        };

        Self::of(actor, target, Some(token)).await
    }

    async fn of(actor: &'a U, target: &'a U, token: Option<i64>) -> laravel::Result<Option<Self>> {
        let may =
            actor.auth_id() != target.auth_id() && actor.manages_accounts().await? && actor.may_manage(target).await?;

        Ok(may.then_some(Self { actor, target, token }))
    }

    /// The account that acts.
    #[must_use]
    pub const fn actor(&self) -> &'a U {
        self.actor
    }

    /// The account it acts on.
    #[must_use]
    pub const fn target(&self) -> &'a U {
        self.target
    }

    /// The MCP token the actor confirmed with, if not with [`Sudo`].
    #[must_use]
    pub const fn token(&self) -> Option<i64> {
        self.token
    }
}

/// The key of the token `request` came with, if it is `actor`'s own and may write in `area`. An agent that calls through
/// one of the application's entrances has none.
#[cfg(feature = "mcp")]
pub(crate) fn writing_token<U: laravel_rust_mcp_access::McpHolder>(
    request: &laravel_rust_mcp_access::McpRequest,
    area: U::Area,
    actor: &U,
) -> Option<i64> {
    use laravel_rust_mcp_access::{McpArea, WRITE};

    let token = request.token()?;
    let own =
        token.holder_type == actor.holder_kind() && actor.token_holder_id().try_into().ok() == Some(token.holder_id);

    (own && token.can(WRITE) && token.can(area.ability())).then_some(token.id)
}
