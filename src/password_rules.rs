//! What a new password has to be, and how passwords are stored and compared.
//!
//! A new password may not be one of the most common ones, nor mostly the name of the application, the person or their
//! address, nor one that appeared in a data breach (NIST SP 800-63B §3.1.1.2, OWASP ASVS 6.2.11, 6.2.12). The message
//! says which, and what to do instead.
//!
//! A password is set in Unicode's NFKC form, so one that looks the same signs in whichever keyboard typed it: an umlaut
//! comes as one character or as a letter with a combining mark, a letter in full width as the plain one (NIST SP
//! 800-63B §3.1.1.2). It is compared as typed first, so a hash set without normalisation before still matches. The
//! lists of common passwords and context words see it in NFKC and also without spaces and punctuation, so
//! `password password` or `p.e.p.p.e.r` don't slip through.

use std::collections::HashSet;
use std::fmt::Write;
use std::sync::LazyLock;

use laravel::hash::{self, Password};
use unicode_normalization::UnicodeNormalization;

use crate::breaches::{self, BreachCheck, Breached};
use crate::security_log::{self, Kind, Origin};

/// `password` in NFKC, as the package stores every password it sets.
pub(crate) fn normalized(password: &Password) -> Password {
    Password::from(password.as_str().nfkc().collect::<String>())
}

/// `password`, normalised and in lower case, without anything but letters and digits.
fn squashed(lower: &str) -> String {
    lower.chars().filter(|c| c.is_alphanumeric()).collect()
}

/// Whether `lower`, a normalised password in lower case, is among the common ones, with or without its separators.
fn is_common(lower: &str) -> bool {
    COMMON_PASSWORDS.contains(lower) || COMMON_PASSWORDS.contains(squashed(lower).as_str())
}

/// Whether `password` is the one `stored` is the hash of, typed as it was set or in NFKC.
pub(crate) async fn matches(password: &Password, stored: impl AsRef<str>) -> bool {
    let stored = stored.as_ref();
    if hash::check(password, stored).await {
        return true;
    }
    let normalized = normalized(password);

    normalized.as_str() != password.as_str() && hash::check(&normalized, stored).await
}

/// The message for a password among the most common ones.
pub const COMMON: &str = "This password is one of the most common ones. Use a sentence of several words instead.";

/// The message for a password that is mostly the name of the application, the person or their address.
pub const CONTEXT: &str = "Without the name of this application, your name and your address, this password is too short. Use a sentence of several words instead.";

/// The message for a password that appeared in a data breach.
pub const BREACHED: &str =
    "This password appeared in a data breach, so attackers try it first. Use a sentence of several words instead.";

/// The message for a new password while the breach service doesn't answer, when the application refuses unchecked
/// ones.
pub const UNCHECKED: &str = "This password can't be checked against data breaches right now. Try again in a moment.";

/// Common passwords of 15 characters or more, in lower case: from the million most common in the `SecLists`
/// collection (MIT).
static COMMON_PASSWORDS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| include_str!("common_passwords.txt").lines().collect());

/// Why `password` may not be set, if it may not: the message for the `password` field. `context` names the
/// application's, the person's and the address's words, which don't count toward the 15 characters.
///
/// A breach service that doesn't answer lets the password through, logged for `user` if there is one, unless the
/// application refuses unchecked passwords.
pub(crate) async fn refusal(
    password: &Password,
    context: &Context,
    user: Option<i64>,
    origin: &Origin,
) -> laravel::Result<Option<&'static str>> {
    let password = normalized(password);
    let lower = password.as_str().to_lowercase();

    if is_common(&lower) {
        return Ok(Some(COMMON));
    }
    if context.left_of(&lower) < MIN_LENGTH {
        return Ok(Some(CONTEXT));
    }

    breach_refusal(&password, user, origin).await
}

/// Whether the password someone just signed in with is among the most common ones, which attackers try first.
pub(crate) fn is_common_password(password: &Password) -> bool {
    is_common(&normalized(password).as_str().to_lowercase())
}

/// The SHA-1 to ask Have I Been Pwned about `password` with, or `None` when the application doesn't ask it.
pub(crate) async fn breach_digest(password: &Password) -> laravel::Result<Option<String>> {
    if !laravel::resolve::<BreachCheck>().await?.asks {
        return Ok(None);
    }

    Ok(Some(breaches::digest(normalized(password).as_str())))
}

/// Why Have I Been Pwned's answer refuses `password`, if it does.
async fn breach_refusal(
    password: &Password,
    user: Option<i64>,
    origin: &Origin,
) -> laravel::Result<Option<&'static str>> {
    let Some(digest) = breach_digest(password).await? else {
        return Ok(None);
    };
    let answer = breaches::check_digest(&digest).await;

    if answer == Breached::Unknown && laravel::resolve::<BreachCheck>().await?.refuses_unchecked {
        tracing::warn!(user, "Have I Been Pwned didn't answer; the new password was refused.");
        return Ok(Some(UNCHECKED));
    }

    Ok(judge(answer, user, origin).await?.then_some(BREACHED))
}

/// Whether the service's answer counts a password as breached; an outage lets it through and is logged.
pub(crate) async fn judge(breach: Breached, user: Option<i64>, origin: &Origin) -> laravel::Result<bool> {
    match breach {
        Breached::No => Ok(false),
        Breached::Yes => Ok(true),
        Breached::Unknown => {
            tracing::warn!(user, "Have I Been Pwned didn't answer; the password was let through.");
            if let Some(user) = user {
                security_log::record(user, Kind::BreachCheckFailed, origin).await?;
            }
            Ok(false)
        }
    }
}

/// The words a password of a person may not lean on.
#[derive(Debug, Default)]
pub(crate) struct Context(Vec<String>);

impl Context {
    /// The application's name, `name`'s words, `email`'s local part and domain, and `more`.
    pub(crate) fn of(name: Option<&str>, email: &str, more: Vec<String>) -> Self {
        let application = laravel::config().app.name.clone();
        let (local, domain) = email.split_once('@').unwrap_or((email, ""));
        let domain = domain.rsplit_once('.').map_or(domain, |(rest, _)| rest);

        let mut words: Vec<String> = [application.as_str(), name.unwrap_or_default(), local, domain]
            .into_iter()
            .flat_map(|part| {
                let whole = part.to_lowercase().replace(|c: char| !c.is_alphanumeric(), "");
                part.split(|c: char| !c.is_alphanumeric())
                    .map(str::to_lowercase)
                    .chain([whole])
                    .collect::<Vec<_>>()
            })
            .chain(more.into_iter().map(|word| word.to_lowercase()))
            .filter(|word| word.chars().count() >= 3)
            .collect();
        // Longest first, so a word inside another one leaves nothing of it behind...
        words.sort_by_key(|word| std::cmp::Reverse(word.chars().count()));
        words.dedup();

        Self(words)
    }

    /// How many characters of `password`, in lower case, are left without the words. The words are looked for with
    /// the spaces and punctuation taken out, which count as characters still.
    fn left_of(&self, password: &str) -> usize {
        let letters = squashed(password);
        let separators = password.chars().count() - letters.chars().count();
        let left = self
            .0
            .iter()
            .fold(letters, |left, word| left.replace(word.as_str(), ""));

        left.chars().count() + separators
    }
}

/// The shortest password: 15 characters (NIST SP 800-63B §3.1.1.2 for a password that may be the only factor).
const MIN_LENGTH: usize = 15;

/// Lower-case hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}
