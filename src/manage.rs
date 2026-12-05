//! What one account may do to another: the proof that a manager may weaken this account.

use crate::AuthenticationUser;

/// Proof that `actor` may weaken `target`.
///
/// It holds for another account than its own, while it [manages accounts](AuthenticationUser::manages_accounts) and
/// the application lets it [manage this one](AuthenticationUser::may_manage). Only [`ManageProof::of`] makes one, so
/// a function that takes it can't be reached around the check.
#[derive(Debug)]
pub struct ManageProof<'a, U> {
    actor: &'a U,
    target: &'a U,
}

impl<'a, U: AuthenticationUser> ManageProof<'a, U> {
    /// The proof, if `actor` may weaken `target`.
    ///
    /// # Errors
    ///
    /// Fails when the permissions can't be looked up.
    pub async fn of(actor: &'a U, target: &'a U) -> laravel::Result<Option<Self>> {
        let may =
            actor.auth_id() != target.auth_id() && actor.manages_accounts().await? && actor.may_manage(target).await?;

        Ok(may.then_some(Self { actor, target }))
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
}
