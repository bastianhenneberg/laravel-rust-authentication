//! Sign-in for Laravel for Rust applications, as Laravel Fortify brings it to Laravel: login, registration, password
//! reset, email verification and two-factor authentication, and passkeys and magic links besides.
//!
//! The package signs users in only after every factor their account has: its types leave no way into a session
//! that skips one. What signs someone in around it, such as `Auth::login` in application code, ends at the next
//! request. Which methods an installation offers, its super admin switches in [`Methods`].
#![warn(
    missing_docs,
    missing_debug_implementations,
    clippy::clone_on_ref_ptr,
    clippy::missing_errors_doc,
    clippy::must_use_candidate
)]

mod assurance;
mod email;
mod methods;
mod startup;
mod switch;

use std::marker::PhantomData;

use laravel::auth::Authenticatable;
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use email::{EmailAddress, InvalidEmail};
pub use methods::{LinkLifetime, Loosening, MagicLink, Methods, TwoFactor};
pub use switch::pages;

/// The messages of the package's own errors, each with a name to translate it under, such as
/// `validation.authentication_wrong_code`.
///
/// Translate them by these names, not by their English text, which may change in a patch release; a message added
/// later joins the list.
pub const MESSAGES: &[(&str, &str)] = &[];

/// Registers the package for users of type `U`; add it in the app's `with_providers`.
///
/// It adds the check that ends sessions the package didn't sign in to the `web` group, after the session starts. Keep
/// it there: an application that removes it lets `Auth::login` in its own code sign users in without their second
/// factor.
pub struct AuthenticationServiceProvider<U: Authenticatable + 'static> {
    user: PhantomData<fn() -> U>,
}

impl<U: Authenticatable + 'static> AuthenticationServiceProvider<U> {
    /// The provider for an application whose users are of type `U`.
    #[must_use]
    pub fn new() -> Self {
        Self { user: PhantomData }
    }
}

impl<U: Authenticatable + 'static> Default for AuthenticationServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: Authenticatable + 'static> std::fmt::Debug for AuthenticationServiceProvider<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticationServiceProvider").finish_non_exhaustive()
    }
}

impl<U: Authenticatable + 'static> ServiceProvider for AuthenticationServiceProvider<U> {
    fn register(&self, app: &mut Registrar) {
        app.middleware().web(|web| {
            web.append(assurance::RequireAssurance::<U>::new());
        });
    }

    fn boot(&self, app: &Container) -> impl Future<Output = laravel::Result<()>> + Send {
        let checked = match startup::problem(app.config()) {
            Some(problem) => Err(laravel::abort_with(500, problem)),
            None => Ok(()),
        };

        std::future::ready(checked)
    }
}
