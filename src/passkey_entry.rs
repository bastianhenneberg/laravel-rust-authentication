//! A passkey as a list shows it, for [`passkeys::of`](crate::passkeys::of) and the security page. It lives apart from
//! the `passkeys` feature, as the pages that `authentication:ui` writes name its type in every build.

use laravel::time::Timestamp;
use serde::Serialize;

/// A passkey of an account, as a list shows it; never its key.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "AuthenticationPasskey"))]
pub struct PasskeyEntry {
    pub(crate) id: i64,
    pub(crate) name: String,
    #[cfg_attr(feature = "typescript", ts(as = "String"))]
    pub(crate) created_at: Timestamp,
    #[cfg_attr(feature = "typescript", ts(as = "Option<String>"))]
    pub(crate) last_used_at: Option<Timestamp>,
    /// Whether the passkey is synced to the owner's other devices, as it said the last time.
    pub(crate) synced: bool,
    /// Its credential ID in base64url, which the browser's password manager knows it by.
    pub(crate) credential_id: String,
}

#[cfg(feature = "passkeys")]
impl PasskeyEntry {
    /// Its key.
    #[must_use]
    pub const fn id(&self) -> i64 {
        self.id
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// When it was added.
    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// When it last signed in or confirmed, if ever.
    #[must_use]
    pub const fn last_used_at(&self) -> Option<Timestamp> {
        self.last_used_at
    }

    /// Whether it is synced to the owner's other devices, as it said the last time.
    #[must_use]
    pub const fn synced(&self) -> bool {
        self.synced
    }
}
