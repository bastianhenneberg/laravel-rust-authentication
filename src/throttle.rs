//! How often a password or a code of the second factor may be guessed (OWASP ASVS 6.3.1, NIST SP 800-63B-4 §3.2.2),
//! counted before it is checked, so parallel guesses can't all slip through while the first one is still hashing.
//!
//! Four budgets: per address (for a code, per account) and IP, so one client can't hammer an account; per IP over
//! every address, a minute's and an hour's, so one client can't try leaked pairs on account after account (credential
//! stuffing); per address
//! over every IP, so a guesser who changes addresses still runs out; and per known device, so a stranger who spends
//! the address's or the IP's budget, even from the owner's own IP, holds up new devices only.

use std::time::Duration;

use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};

use laravel::validation::InvalidInput;
use laravel_rust_localization::trans_with;
use laravel_rust_support::ClientKey;

use crate::EmailAddress;
use crate::device::KnownDevice;
use crate::sessions;

const PER_CLIENT: Limit = Limit::per_minute(5);

/// Far below ASVS's 100 an hour.
const PER_ADDRESS: Limit = Limit::per_hour(20);

/// As many as a new device gets, so a stolen device cookie buys a guesser no more than a new device.
const PER_DEVICE: Limit = Limit::per_hour(20);

/// What a client did too often, which the message after it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TooMany {
    /// Tries to sign in.
    SignIns,
    /// Tries to confirm who one is or what one set up.
    Confirmations,
    /// Requests that cost work or send a mail.
    Requests,
}

impl TooMany {
    /// The message's name among the validation messages and its English text, in the singular for one second.
    const fn message(self, seconds: u64) -> (&'static str, &'static str) {
        match (self, seconds) {
            (Self::SignIns, 1) => ("authentication_throttled_one_second", sessions::THROTTLED_ONE_SECOND),
            (Self::SignIns, _) => ("authentication_throttled", sessions::THROTTLED),
            (Self::Confirmations, 1) => (
                "authentication_confirmations_throttled_one_second",
                sessions::CONFIRMATIONS_THROTTLED_ONE_SECOND,
            ),
            (Self::Confirmations, _) => (
                "authentication_confirmations_throttled",
                sessions::CONFIRMATIONS_THROTTLED,
            ),
            (Self::Requests, 1) => (
                "authentication_requests_throttled_one_second",
                sessions::REQUESTS_THROTTLED_ONE_SECOND,
            ),
            (Self::Requests, _) => ("authentication_requests_throttled", sessions::REQUESTS_THROTTLED),
        }
    }
}

/// A budget ran out: how long until the next try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Throttled {
    pub(crate) seconds: u64,
}

/// One try at a password for an address, or at a code for an account, from this request.
#[derive(Debug)]
pub(crate) struct Attempt {
    client: String,
    budget: Budget,
}

#[derive(Debug)]
enum Budget {
    Address {
        address: String,
        every_address: String,
        every_address_hour: String,
    },
    Device(String),
}

impl Attempt {
    pub(crate) fn new(request: &Request, email: &EmailAddress, device: Option<&KnownDevice>) -> Self {
        Self::of("login", "address", email.as_str(), request, device)
    }

    /// A code of the second factor for the account `user_id`: a stranger who knows the password spends the budget of
    /// new devices, never the one of the owner's known device.
    pub(crate) fn code(request: &Request, user_id: i64, device: Option<&KnownDevice>) -> Self {
        Self::of("code", "account", &user_id.to_string(), request, device)
    }

    /// The password of the signed-in account `user_id`, confirmed again: as strictly counted as signing in, so a thief
    /// of the session guesses no faster by changing addresses.
    pub(crate) fn confirm(request: &Request, user_id: i64, device: Option<&KnownDevice>) -> Self {
        Self::of("confirm", "account", &user_id.to_string(), request, device)
    }

    fn of(what: &str, whose: &str, subject: &str, request: &Request, device: Option<&KnownDevice>) -> Self {
        // Counted by the device alone, so a stranger behind the same IP (an office, a shared Wi-Fi) can't hold it up,
        // and a thief with the cookie gains nothing by changing addresses.
        if let Some(device) = device {
            return Self {
                client: format!("authentication:{what}:{}", device.name()),
                budget: Budget::Device(format!("authentication:{what}-device:{}", device.name())),
            };
        }

        let client = ClientKey::from(request.ip());
        Self {
            client: format!("authentication:{what}:{subject}|{client}"),
            budget: Budget::Address {
                address: format!("authentication:{what}-{whose}:{subject}"),
                every_address: format!("authentication:{what}-client:{client}"),
                every_address_hour: format!("authentication:{what}-client-hour:{client}"),
            },
        }
    }

    /// Counts the try; a budget that ran out says how long to wait.
    pub(crate) async fn count(&self) -> laravel::Result<Option<Throttled>> {
        if let Some(throttled) = take(&self.client, PER_CLIENT).await? {
            return Ok(Some(throttled));
        }

        match &self.budget {
            // The client's budget first: once it ran out, its tries no longer spend the budgets of the addresses it
            // goes through, which their owners need on a new device.
            Budget::Address {
                address,
                every_address,
                every_address_hour,
            } => {
                if let Some(throttled) = take(every_address, CLIENT_ALL_PER_MINUTE).await? {
                    return Ok(Some(throttled));
                }
                if let Some(throttled) = take(every_address_hour, CLIENT_ALL_PER_HOUR).await? {
                    return Ok(Some(throttled));
                }
                take(address, PER_ADDRESS).await
            }
            Budget::Device(key) => take(key, PER_DEVICE).await,
        }
    }

    /// Forgets this client's and this device's tries once the password was right. The address's budget stays spent:
    /// a guesser shares it, and the owner signs in from here as a known device from now on. So does the client's over
    /// every address: among leaked pairs some are right, and each of them would buy a guesser a fresh budget.
    pub(crate) async fn succeeded(&self) -> laravel::Result<()> {
        rate_limit::clear(&self.client).await?;
        if let Budget::Device(key) = &self.budget {
            rate_limit::clear(key).await?;
        }

        Ok(())
    }
}

/// How often one client may ask for a mail or try a link for one address: enough for typing errors, too few for
/// guessing.
const CLIENT_PER_MINUTE: Limit = Limit::per_minute(6);

/// How often one client may ask for or sign in to any address: an office or a shared network sends many people's
/// requests from one.
const CLIENT_ALL_PER_MINUTE: Limit = Limit::per_minute(30);

/// How often one client may try a password or a code for any address in an hour: ten minutes at the most the minute
/// allows, so a client that keeps to it gets about 7,200 a day instead of 43,200.
const CLIENT_ALL_PER_HOUR: Limit = Limit::per_hour(300);

/// Counts a request of `what` for `subject`, such as a reset link for an address, from the client of `request`: six a
/// minute for one subject, so someone behind the same IP holds up nobody else, and 30 a minute for all of them.
pub(crate) async fn client(request: &Request, what: &str, subject: &str) -> laravel::Result<Option<Throttled>> {
    let client = ClientKey::from(request.ip());
    if let Some(throttled) = take(&format!("authentication:{what}:{subject}|{client}"), CLIENT_PER_MINUTE).await? {
        return Ok(Some(throttled));
    }

    take(&format!("authentication:{what}:{client}"), CLIENT_ALL_PER_MINUTE).await
}

/// The answer to a request that has to wait after `too_many`: a JSON client gets `429` with `Retry-After`, a browser
/// the message on `field`, both in the request's language.
pub(crate) fn refuse(
    request: &Request,
    field: &'static str,
    throttled: Throttled,
    too_many: TooMany,
) -> laravel::Result<Response> {
    let message = in_language(too_many, throttled.seconds);
    if request.wants_json() {
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", throttled.seconds.to_string())],
            Json(serde_json::json!({ "message": message })),
        )
            .into_response());
    }

    Err(InvalidInput::new().with(field, message).into())
}

/// The message after `too_many`, under its name among the validation messages. An application that doesn't translate
/// the names 0.5.5 added yet gets its translation of the message every limit had before, so it keeps speaking its
/// language; English where neither is translated.
fn in_language(too_many: TooMany, seconds: u64) -> String {
    let (name, english) = too_many.message(seconds);
    [name, BEFORE_0_5_5]
        .iter()
        .map(|name| format!("validation.{name}"))
        .find_map(|key| {
            let translated = trans_with(&key, [("seconds", seconds)]);
            (translated != key).then_some(translated)
        })
        .unwrap_or_else(|| english.replace(":seconds", &seconds.to_string()))
}

/// The name of the message for signing in, which was the message of every limit up to 0.5.4.
const BEFORE_0_5_5: &str = "authentication_throttled";

pub(crate) async fn take(key: &str, limit: Limit) -> laravel::Result<Option<Throttled>> {
    Ok(rate_limit::attempt(key, limit).await?.err().map(|throttled| Throttled {
        seconds: whole_seconds(throttled.retry_after()),
    }))
}

/// Rounded up, as in the `Retry-After` header, and at least one, so the message never invites a try that is still
/// refused.
fn whole_seconds(wait: impl Into<Duration>) -> u64 {
    let seconds = wait.into().as_millis().div_ceil(1_000);

    u64::try_from(seconds).unwrap_or(u64::MAX).max(1)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{TooMany, whole_seconds};
    use crate::sessions;

    #[test]
    fn the_wait_is_rounded_up_so_the_next_try_is_allowed() {
        assert_eq!(whole_seconds(Duration::from_millis(1)), 1);
        assert_eq!(whole_seconds(Duration::from_millis(1_001)), 2);
        assert_eq!(whole_seconds(Duration::ZERO), 1);
        assert_eq!(whole_seconds(Duration::from_secs(60)), 60);
    }

    #[test]
    fn one_second_is_said_in_the_singular() {
        assert_eq!(
            TooMany::Requests.message(1),
            (
                "authentication_requests_throttled_one_second",
                sessions::REQUESTS_THROTTLED_ONE_SECOND
            )
        );
        assert_eq!(
            TooMany::Requests.message(2),
            ("authentication_requests_throttled", sessions::REQUESTS_THROTTLED)
        );
        assert_eq!(TooMany::SignIns.message(1).1, sessions::THROTTLED_ONE_SECOND);
        assert_eq!(TooMany::SignIns.message(59).1, sessions::THROTTLED);
        assert_eq!(
            TooMany::Confirmations.message(1).1,
            sessions::CONFIRMATIONS_THROTTLED_ONE_SECOND
        );
        assert_eq!(TooMany::Confirmations.message(0).1, sessions::CONFIRMATIONS_THROTTLED);
    }
}
