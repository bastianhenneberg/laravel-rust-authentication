//! How a password is stored and compared.
//!
//! A password is set in Unicode's NFC form, so one that looks the same signs in whichever keyboard typed it: an umlaut
//! comes as one character or as a letter with a combining mark (NIST SP 800-63B §3.1.1.2). It is compared as typed
//! first, so a hash set without normalisation before still matches.

use laravel::hash::{self, Password};
use unicode_normalization::UnicodeNormalization;

/// `password` in NFC, as the package stores every password it sets.
pub(crate) fn normalized(password: &Password) -> Password {
    Password::from(password.as_str().nfc().collect::<String>())
}

/// Whether `password` is the one `stored` is the hash of, typed as it was set or in NFC.
pub(crate) async fn matches(password: &Password, stored: impl AsRef<str>) -> bool {
    let stored = stored.as_ref();
    if hash::check(password, stored).await {
        return true;
    }
    let normalized = normalized(password);

    normalized.as_str() != password.as_str() && hash::check(&normalized, stored).await
}
