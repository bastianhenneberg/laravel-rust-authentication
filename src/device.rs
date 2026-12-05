//! A browser the account signed in from: it keeps a cookie that names it, for the account and its current password
//! (OWASP, "Slow Down Online Guessing Attacks with Device Cookies"). Such a device counts its wrong passwords in
//! budgets of its own and passes the lock on new devices, so a stranger can't lock the owner out.

use std::fmt::Write;

use laravel::cookie::Cookie;
use laravel::prelude::*;
use sha2::{Digest, Sha256};

use crate::AuthenticationUser;

/// Encrypted and signed like every cookie of the `web` group, so nobody makes one up for an account of their choice.
const COOKIE: &str = "authentication_device";

/// A device the account signed in from before, under its random name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KnownDevice(String);

impl KnownDevice {
    pub(crate) fn name(&self) -> &str {
        &self.0
    }
}

/// The device this request comes from, if its cookie was made for `user` and the password they have now.
pub(crate) fn known<U: AuthenticationUser>(request: &Request, user: Option<&U>) -> Option<KnownDevice> {
    let user = user?;
    let cookie = request.cookie(COOKIE)?;
    let mut parts = cookie.splitn(3, ':');
    let (device, id, password) = (parts.next()?, parts.next()?, parts.next()?);

    (id == user.auth_id().to_string() && password == fingerprint(user)).then(|| KnownDevice(device.to_owned()))
}

/// The cookie that makes this browser a known device for `user`, once it signed in. Each one starts fresh budgets.
pub(crate) fn remember<U: AuthenticationUser>(user: &U) -> Cookie {
    let device = laravel::str::random(40);

    Cookie::new(COOKIE, format!("{device}:{}:{}", user.auth_id(), fingerprint(user))).forever()
}

/// A digest of the password's hash, which changes with the password: a new password makes every device new.
fn fingerprint<U: AuthenticationUser>(user: &U) -> String {
    let hash = user.auth_password().map_or("", |hash| hash.as_str());

    Sha256::digest(hash.as_bytes())
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}
