//! `POST /login` and `POST /logout`: signing in with a password and signing out.

use laravel::auth::{Auth, Passwords};
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::validation::{ValidRequest, invalid};

use crate::events::SignedOut;
use crate::login::{self, Attempted};
use crate::mail::KnownPasswordLink;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::{self, Throttled};
use crate::{AuthenticationUser, EmailAddress, Home, SecurityContact, passwords};

/// The message for every failed sign-in, whatever the reason.
pub const FAILED: &str = "These credentials do not match our records.";

/// The message for a right password that attackers know; nobody is signed in, the owner gets a link by mail.
pub const KNOWN_PASSWORD: &str = "This password is known to attackers from a data breach or a list of common ones. To sign in, choose a new one with the link we just sent to your address.";

/// The message after too many tries, with the seconds to wait for `:seconds`.
pub const THROTTLED: &str = "Too many login attempts. Please try again in :seconds seconds.";

/// Where the framework keeps the page a guest was sent to the login from. Private in laravel-rust 0.2.
const INTENDED: &str = "url.intended";

/// The login form.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Login {
    #[validate(required, email)]
    email: EmailAddress,
    #[validate(required)]
    password: Password,
}

/// `POST /login`: signs in with an address and a password.
///
/// A browser goes on to the page it was sent to the login from, if it is one of the application's, or else home; a
/// JSON client gets `204`. A failed try puts [`FAILED`] on `email`, too many tries [`THROTTLED`] (a JSON client gets
/// `429` with `Retry-After`). A right password that attackers know signs nobody in: it puts [`KNOWN_PASSWORD`] on
/// `password` and mails the owner a link to choose a new one.
///
/// # Errors
///
/// Fails as described, and when the sign-in can't be checked or stored.
pub async fn store<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    passwords: Passwords<U>,
    contact: Inject<SecurityContact>,
    login: ValidRequest<Login>,
) -> laravel::Result<Response> {
    let request = login.request();
    let verified = match login::attempt(&auth, request, &login.email, &login.password).await? {
        Attempted::Verified(verified) => verified,
        Attempted::Failed => invalid!(email => FAILED),
        Attempted::KnownToAttackers(known) => {
            passwords::send_link(&passwords, known.user().email(), |user: &U, url| {
                KnownPasswordLink::new(user.mail_locale(), url, (*contact).clone())
            })
            .await?;
            invalid!(password => KNOWN_PASSWORD);
        }
        Attempted::Throttled { seconds } => return throttle::refuse(request, "email", Throttled { seconds }),
    };
    let wants_json = request.wants_json();
    let origin = request.origin();

    let signed_in = verified.login(&auth, &session).await?;
    if wants_json {
        return Ok(StatusCode::NO_CONTENT.into_response().with_cookie(signed_in.device));
    }

    let to = session
        .pull::<String>(INTENDED)
        .and_then(|url| own_page(&origin, &url))
        .map_or_else(|| home.url(), Ok)?;

    Ok(Redirect::to(to).with_cookie(signed_in.device).into_response())
}

/// `POST /logout`: signs out this browser. A browser goes to `/`, a JSON client gets `204`.
///
/// # Errors
///
/// Fails when the session can't be ended.
pub async fn destroy<U: AuthenticationUser>(auth: Auth<U>, request: Request) -> laravel::Result<Response> {
    if let Some(user_id) = auth.id().await? {
        security_log::record(user_id, Kind::SignedOut, &Origin::of(&request)).await?;
        SignedOut { user_id }.dispatch().await?;
    }
    auth.logout().await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    Ok(Redirect::to("/").into_response())
}

/// `url` when it is a page of this application, on `origin`: never another site, also not one written so a browser
/// reads it as another site, such as `//evil.example` or `/\evil.example`.
fn own_page(origin: &str, url: &str) -> Option<String> {
    let path = url.strip_prefix(origin)?;
    let starts_well = path.starts_with('/') && !path.starts_with("//") && !path.starts_with("/\\");

    starts_well.then(|| url.to_owned())
}

#[cfg(test)]
mod tests {
    use super::own_page;

    const ORIGIN: &str = "https://app.example";

    #[test]
    fn a_page_of_the_application_is_kept() {
        assert_eq!(
            own_page(ORIGIN, "https://app.example/users?page=2").as_deref(),
            Some("https://app.example/users?page=2")
        );
    }

    #[test]
    fn open_redirects_are_refused() {
        for url in [
            "https://evil.example/",
            "https://app.example.evil.example/",
            "https://app.example@evil.example/",
            "https://app.example//evil.example",
            "https://app.example/\\evil.example",
            "//evil.example",
            "/\\evil.example",
            "https:evil.example",
            "http://app.example/",
        ] {
            assert_eq!(own_page(ORIGIN, url), None, "{url}");
        }
    }
}
