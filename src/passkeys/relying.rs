//! The application as passkeys know it, the relying party: built from `APP_URL` each time it is needed, so a passkey
//! answers only to the address the application lives at.

use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder};

/// The relying party of `APP_URL`: its host is the RP ID, its origin the only one a passkey's answer may come from
/// (WebAuthn Level 3 §7.1 steps 9 and 13, §13.4.9). `None` when `APP_URL` can't be one.
pub(crate) fn party() -> Option<Webauthn> {
    let (rp_id, origin) = of_app_url()?;

    WebauthnBuilder::new(&rp_id, &origin)
        .ok()?
        .rp_name(&laravel::config().app.name)
        .build()
        .ok()
}

/// The RP ID passkeys of this application are bound to: the host of `APP_URL`.
#[cfg(feature = "ui")]
pub(crate) fn rp_id() -> Option<String> {
    of_app_url().map(|(rp_id, _)| rp_id)
}

/// The host and the origin of `APP_URL`, if passkeys can be used there: a browser offers them only on HTTPS, or on
/// `localhost` while developing, and only to a domain name, never an IP address.
fn of_app_url() -> Option<(String, Url)> {
    let url = Url::parse(&laravel::config().app.url).ok()?;
    let host = url.domain()?.to_owned();
    let local = host == "localhost" || host.ends_with(".localhost");
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        return None;
    }
    let origin = Url::parse(&url.origin().ascii_serialization()).ok()?;

    Some((host, origin))
}
