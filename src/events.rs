//! Events the package dispatches, for the application's listeners. The package writes its own log; listen with
//! `#[listener(at_dispatch)]` to act in the same transaction.

use laravel::event::Event;

/// An account signed in through the package.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct SignedIn {
    /// The account.
    pub user_id: i64,
    /// Whether it signed in from a browser it never signed in from before.
    pub new_device: bool,
}

/// A wrong password for an account.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct SignInFailed {
    /// The account.
    pub user_id: i64,
}

/// New devices are locked out of an account after 100 wrong passwords in a row, until a new password is set from its
/// mail.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct LockedOut {
    /// The account.
    pub user_id: i64,
}

/// An account signed out through the package.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct SignedOut {
    /// The account.
    pub user_id: i64,
}
