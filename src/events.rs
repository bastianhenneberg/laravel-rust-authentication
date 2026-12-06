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

/// The right password for an account was refused: new devices are locked out, or it may not sign in. Someone knows the
/// password.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct SignInRefused {
    /// The account.
    pub user_id: i64,
}

/// A known device of an account typed a wrong password ten times in a row, and counts as new now.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct DeviceForgotten {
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

/// An account has a new password, by a link from its mail or changed by its owner; not when the same password is
/// hashed anew. Listen to it to end what the old password let in, such as API tokens.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct PasswordChanged {
    /// The account.
    pub user_id: i64,
    /// Whether it came by a link from the account's mail, which proves that its owner reads that mailbox.
    pub by_link: bool,
}

/// A person confirmed their sign-up, and the application made an account of it.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct Registered {
    /// The new account.
    pub user_id: i64,
}

/// Two-factor sign-in was switched on for an account.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct TwoFactorEnabled {
    /// The account.
    pub user_id: i64,
}

/// Two-factor sign-in was switched off for an account, by its owner or by whoever looks after accounts.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct TwoFactorDisabled {
    /// The account.
    pub user_id: i64,
}

/// An account got new recovery codes in place of the old ones.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct RecoveryCodesRegenerated {
    /// The account.
    pub user_id: i64,
}

/// An account signed in with a recovery code.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct RecoveryCodeUsed {
    /// The account.
    pub user_id: i64,
}

/// A wrong code from the app or a wrong recovery code for an account whose password was right.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct SecondFactorFailed {
    /// The account.
    pub user_id: i64,
    /// Wrong codes of this kind in a row from new devices, toward spending it; none for a code from a known device.
    pub consecutive: Option<i64>,
}

/// 100 wrong codes in a row spent an account's app secret or its recovery codes.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct SecondFactorSpent {
    /// The account.
    pub user_id: i64,
}

/// An old remember cookie of an account came back, so two browsers held it: every remembered browser of the account
/// was ended.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct RememberedDeviceStolen {
    /// The account.
    pub user_id: i64,
}

/// Someone saved a sign-in setting that opens something, after confirming who they are.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct SettingLoosened {
    /// What it opens.
    pub what: crate::Loosening,
    /// The account that saved it.
    pub by: i64,
}

/// An account got a new passkey.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct PasskeyAdded {
    /// The account.
    pub user_id: i64,
    /// The passkey.
    pub passkey_id: i64,
}

/// One of an account's passkeys got a new name.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct PasskeyRenamed {
    /// The account.
    pub user_id: i64,
    /// The passkey.
    pub passkey_id: i64,
}

/// One of an account's passkeys was removed, by its owner or, with every other one, by whoever looks after accounts.
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct PasskeyRemoved {
    /// The account.
    pub user_id: i64,
    /// The passkey.
    pub passkey_id: i64,
    /// Whoever removed it, when not the owner.
    pub by: Option<i64>,
}

/// One of an account's passkeys signed with a counter lower than before, so it may have been copied: the sign-in was
/// refused and the owner mailed (WebAuthn Level 3 §6.1.1).
#[derive(Debug, Clone, Event)]
#[non_exhaustive]
pub struct PasskeyCloneSuspected {
    /// The account.
    pub user_id: i64,
    /// The passkey.
    pub passkey_id: i64,
}
