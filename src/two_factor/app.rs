//! The authenticator app: its secret, and checking a code, from the app or a recovery code.

use laravel::crypt;
use laravel::db;
use laravel::prelude::*;
use totp_rs::{Builder, Secret, Totp};

use super::{codes, failures, record};
use crate::AuthenticationUser;
use crate::device;
use crate::security_log::Origin;
use crate::throttle::{Attempt, Throttled};

/// What a code proved, if anything. Without `Debug`, which would show the new recovery code.
#[derive(PartialEq, Eq)]
pub(crate) enum Checked {
    /// A code from the app.
    App,
    /// A recovery code, now used up, and the new one given in its place.
    Recovery { replacement: String },
    /// Nothing.
    Wrong,
    /// Too many wrong codes for now.
    Throttled(Throttled),
}

/// Checks `code` from `request` against the account's second factor: six digits against the app, anything else as a
/// recovery code.
///
/// Counted like a password: by the known device of the account, or for new devices by IP and over all of them. A
/// wrong one from a new device counts toward spending that kind; one from a known device counts toward forgetting the
/// device. A spent kind takes no code from a new device, but still from a known one: someone who knows the password
/// can't spend what the owner needs on their own browser.
pub(crate) async fn check<U: AuthenticationUser>(user: &U, code: &str, request: &Request) -> laravel::Result<Checked> {
    let user_id = user.auth_id();
    let device = device::known(request, Some(user)).await?;
    let attempt = Attempt::code(request, user_id, device.as_ref());
    if let Some(throttled) = attempt.count().await? {
        return Ok(Checked::Throttled(throttled));
    }

    let origin = Origin::of(request);
    let digits = app_code(code);
    let kind = if digits.is_some() {
        failures::Kind::App
    } else {
        failures::Kind::Recovery
    };
    let checked = if device.is_none() && failures::spent(user_id, kind).await? {
        Checked::Wrong
    } else if let Some(digits) = &digits {
        if accept_app_code(user, digits).await? {
            Checked::App
        } else {
            Checked::Wrong
        }
    } else {
        recovery(user, code, &origin).await?
    };
    if checked == Checked::Wrong {
        failures::failed(user, kind, device.as_ref(), &origin).await?;
        return Ok(Checked::Wrong);
    }

    failures::succeeded(user_id, kind).await?;
    attempt.succeeded().await?;
    if let Some(device) = &device {
        device::succeeded(device).await?;
    }

    Ok(checked)
}

/// Spends `code` if it is one of the account's recovery codes, and gives it a new one in its place.
async fn recovery<U: AuthenticationUser>(user: &U, code: &str, origin: &Origin) -> laravel::Result<Checked> {
    let Some(spent) = codes::matching(user.auth_id(), code).await? else {
        return Ok(Checked::Wrong);
    };

    Ok(
        match super::challenge::replace_recovery_code(user, spent, origin).await? {
            Some(replacement) => Checked::Recovery { replacement },
            None => Checked::Wrong,
        },
    )
}

/// The six digits of a code from the app, typed with or without spaces; `None` for anything else.
pub(super) fn app_code(code: &str) -> Option<String> {
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();

    (digits.len() == 6 && digits.chars().all(|c| c.is_ascii_digit())).then_some(digits)
}

/// Whether `digits` is a code of the account's confirmed secret, for a time step later than the last one accepted;
/// decided in the update, so two requests can't both use one.
async fn accept_app_code<U: AuthenticationUser>(user: &U, digits: &str) -> laravel::Result<bool> {
    let record = record(user.auth_id()).await?;
    let (true, Some(secret)) = (record.on, record.secret) else {
        return Ok(false);
    };
    let Some(step) = step_of(user, &crypt::decrypt_string(&secret)?, digits)? else {
        return Ok(false);
    };
    let user_id = user.auth_id();
    let accepted = db::query!(
        "UPDATE authentication_two_factor SET last_step = {step}
            WHERE user_id = {user_id} AND (last_step IS NULL OR last_step < {step})"
    )
    .update()
    .await?;

    Ok(accepted > 0)
}

/// The time step a code of `secret` belongs to, accepting the one before and after for clocks that drift.
pub(super) fn step_of<U: AuthenticationUser>(user: &U, secret: &str, digits: &str) -> laravel::Result<Option<i64>> {
    let now = u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default();

    Ok(totp(user, secret)?
        .check(digits, now)
        .and_then(|step| i64::try_from(step).ok()))
}

pub(super) fn totp<U: AuthenticationUser>(user: &U, secret: &str) -> laravel::Result<Totp> {
    let secret = Secret::try_from_base32(secret)?;

    Builder::new()
        .with_secret(secret)
        .with_issuer(Some(laravel::config().app.name.replace(':', "")))
        .with_account_name(user.email())
        .build()
        .map_err(laravel::Error::from)
}

/// 160 random bits in base32, as authenticator apps take them.
pub(super) fn new_secret() -> laravel::Result<String> {
    let mut bytes = [0_u8; 20];
    getrandom::fill(&mut bytes)?;

    Ok(Secret::from(bytes).to_base32())
}

#[cfg(test)]
mod tests {
    use super::app_code;

    #[test]
    fn six_digits_are_a_code_of_the_app_with_or_without_spaces() {
        assert_eq!(app_code("123 456").as_deref(), Some("123456"));
        assert_eq!(app_code(" 123456 ").as_deref(), Some("123456"));
        assert_eq!(app_code("12345"), None);
        assert_eq!(app_code("1234567"), None);
        assert_eq!(app_code("ABCDEF"), None);
    }
}
