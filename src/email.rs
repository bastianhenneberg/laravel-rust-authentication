use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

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
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct EmailAddress(String);

/// The text given for an [`EmailAddress`] was none: empty, without an `@`, or with spaces or line breaks inside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidEmail;

impl EmailAddress {
    /// The address in `text`, trimmed and in lower case.
    ///
    /// It checks only what keeps one account from having two addresses and an address from adding a line to a mail's
    /// headers. Whether a mailbox exists, the framework's `email` rule on the form and the confirmation mail tell.
    ///
    /// # Errors
    ///
    /// [`InvalidEmail`] when `text` holds no address.
    pub fn parse(text: &str) -> Result<Self, InvalidEmail> {
        let address = text.trim().to_lowercase();
        let Some((local, domain)) = address.rsplit_once('@') else {
            return Err(InvalidEmail);
        };
        if local.is_empty() || domain.is_empty() || address.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(InvalidEmail);
        }

        Ok(Self(address))
    }

    /// The address, as stored.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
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
