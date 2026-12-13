//! Asking Have I Been Pwned whether a password appeared in a data breach, without telling it the password.
//!
//! Only the first five hex characters of the password's SHA-1 leave the server (k-anonymity), and the answer is padded
//! to a fixed size, so not even its length tells which suffix was asked for. When the service doesn't answer in 1.5
//! seconds, the check lets a new password through, unless the application refuses unchecked ones: by default an
//! outage never stops anyone from setting one, and the local list of common passwords still applies.

use std::fmt::Write as _;

use laravel::http::client;
use laravel::prelude::*;
use sha1::{Digest, Sha1};

const RANGE: &str = "https://api.pwnedpasswords.com/range/";

const USER_AGENT: &str = concat!("laravel-rust-authentication/", env!("CARGO_PKG_VERSION"));

/// Whether the application asks the service, off for one without internet access, and whether a new password waits for
/// its answer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BreachCheck {
    pub(crate) asks: bool,
    pub(crate) refuses_unchecked: bool,
}

/// What the service said about a password.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Breached {
    Yes,
    No,
    /// It didn't answer.
    Unknown,
}

/// The SHA-1 of `password` in upper-case hex, as the service lists it; kept in memory only, since it gives the password
/// away to anyone who tries the common ones.
pub(crate) fn digest(password: &str) -> String {
    Sha1::digest(password.as_bytes())
        .iter()
        .fold(String::with_capacity(40), |mut hex, byte| {
            let _ = write!(hex, "{byte:02X}");
            hex
        })
}

/// Asks whether the password of the SHA-1 `digest` appeared in a breach.
pub(crate) async fn check_digest(digest: &str) -> Breached {
    let (prefix, suffix) = digest.split_at(5);

    let response = client::get(format!("{RANGE}{prefix}"))
        .header("add-padding", "true")
        .header("user-agent", USER_AGENT)
        .timeout(1500.milliseconds())
        .ensure_successful()
        .await;
    let Ok(response) = response else {
        return Breached::Unknown;
    };

    // Padding lines count 0, so only a count above it is a breach.
    let found = response.text().lines().any(|line| {
        line.split_once(':').is_some_and(|(candidate, count)| {
            candidate.eq_ignore_ascii_case(suffix) && count.trim().parse::<u64>().is_ok_and(|count| count > 0)
        })
    });

    if found { Breached::Yes } else { Breached::No }
}
