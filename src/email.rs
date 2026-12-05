use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

/// An email address as the package compares and stores it: without surrounding spaces and in lower case, so
/// `Ada@Example.com ` and `ada@example.com` are one account.
///
/// Every address the package reads goes through it, from a form, a command or JSON; give it the addresses your
/// application stores, too, so that an administrator who creates an account writes it the same way.
///
/// ```
/// use laravel_rust_authentication::EmailAddress;
///
/// let address = EmailAddress::parse(" Ada@Example.com ")?;
/// assert_eq!(address.as_str(), "ada@example.com");
/// # Ok::<(), laravel_rust_authentication::InvalidEmail>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, laravel::Newtype)]
#[serde(transparent)]
pub struct EmailAddress(String);

/// The text given for an [`EmailAddress`] was none: empty, without an `@`, or with spaces or line breaks inside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidEmail;

impl EmailAddress {
    /// The address in `text`, trimmed, in lower case and with its domain in ASCII (`xn--…` for an international one),
    /// so each mailbox has one way of writing it.
    ///
    /// It takes what the framework sends mail to (the `email` rule's check, which a mail runs again before it goes
    /// out) and refuses besides what would let one mailbox have two accounts or hide what an address is: a quoted
    /// local part, a domain ending in a dot, and invisible characters such as zero-width spaces, soft hyphens and
    /// direction marks. Whether the mailbox exists, the confirmation mail tells.
    ///
    /// # Errors
    ///
    /// [`InvalidEmail`] when `text` holds no address, or more than one.
    pub fn parse(text: &str) -> Result<Self, InvalidEmail> {
        let text = text.trim();
        if text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_invisible(c))
        {
            return Err(InvalidEmail);
        }
        let Some((local, domain)) = text.rsplit_once('@') else {
            return Err(InvalidEmail);
        };
        if local.is_empty() || local.starts_with('"') {
            return Err(InvalidEmail);
        }
        let Ok(domain) = idna::domain_to_ascii_strict(domain) else {
            return Err(InvalidEmail);
        };
        let local = local.to_lowercase();
        // As the framework checks it: non-ASCII letters are allowed (RFC 6531) and stand in as one ASCII letter...
        let checked: String = local.chars().map(|c| if c.is_ascii() { c } else { 'a' }).collect();
        if local.len() > 64
            || local.len() + 1 + domain.len() > 254
            || !email_address::EmailAddress::is_valid_local_part(&checked)
        {
            return Err(InvalidEmail);
        }

        Ok(Self(format!("{local}@{domain}")))
    }

    /// The address, as stored.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A character of Unicode's category Format, which shows nothing or turns the text around it: two addresses that look
/// alike would be two mailboxes.
fn is_invisible(c: char) -> bool {
    c.general_category() == GeneralCategory::Format
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for InvalidEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an email address")
    }
}

impl std::error::Error for InvalidEmail {}

impl<'de> Deserialize<'de> for EmailAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}
