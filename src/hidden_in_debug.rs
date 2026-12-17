//! Every type that carries a token, code, password or cookie value leaves it out of its `Debug` output, where a log
//! line or an error report would show it.

use laravel::cookie::Cookie;
use serde_json::json;

use crate::login::LoggedIn;
use crate::magic_link::LinkToken;
use crate::magic_link::code::MailCode;
use crate::mail::{ConfirmSignUp, KnownPasswordLink, MagicLinkMail, ResetPasswordLink, SecurityContact};
use crate::passwords::NewPassword;
use crate::registration::Confirmation;
use crate::remember::Restored;
use crate::sudo::Confirm;
use crate::two_factor::Code;
use crate::{LinkLifetime, Locale};

const SECRET: &str = "s3cret-value-from-the-link";

fn assert_hidden(debug: &str) {
    assert!(!debug.contains(SECRET), "{debug}");
}

#[test]
fn inputs_hide_their_tokens_codes_and_passwords() -> laravel::Result<()> {
    let token: LinkToken = serde_json::from_value(json!({ "token": SECRET }))?;
    assert_hidden(&format!("{token:?}"));
    let code: Code = serde_json::from_value(json!({ "code": SECRET }))?;
    assert_hidden(&format!("{code:?}"));
    let confirm: Confirm = serde_json::from_value(json!({ "password": SECRET, "code": SECRET }))?;
    assert_hidden(&format!("{confirm:?}"));
    let confirmation: Confirmation = serde_json::from_value(json!({ "token": SECRET, "password": SECRET }))?;
    assert_hidden(&format!("{confirmation:?}"));
    let new_password: NewPassword = serde_json::from_value(json!({
        "token": SECRET,
        "email": "ada@example.com",
        "password": SECRET,
        "password_confirmation": SECRET,
    }))?;
    let debug = format!("{new_password:?}");
    assert_hidden(&debug);
    assert!(!debug.contains("ada@example.com"), "{debug}");

    Ok(())
}

#[test]
fn mails_hide_their_links_and_codes() -> laravel::Result<()> {
    let url = format!("https://example.com/reset-password#token={SECRET}");
    assert_hidden(&format!(
        "{:?}",
        ResetPasswordLink::new(Locale::English, url.clone(), SecurityContact::default())
    ));
    assert_hidden(&format!(
        "{:?}",
        KnownPasswordLink::new(Locale::English, url.clone(), SecurityContact::default())
    ));
    assert_hidden(&format!(
        "{:?}",
        ConfirmSignUp::new(Locale::English, url.clone(), SecurityContact::default())
    ));
    let code = MailCode::new()?;
    let shown = code.as_str().to_owned();
    let debug = format!(
        "{:?}",
        MagicLinkMail::new(
            Locale::English,
            url,
            code,
            LinkLifetime::default(),
            SecurityContact::default()
        )
    );
    assert_hidden(&debug);
    assert!(!debug.contains(&shown), "{debug}");

    Ok(())
}

#[test]
fn a_sign_in_hides_its_cookies() {
    let logged_in = LoggedIn {
        user: (),
        device: Cookie::new("authentication_device", SECRET),
        remember: Some(Cookie::new("authentication_remember", SECRET)),
    };
    assert_hidden(&format!("{logged_in:?}"));

    let restored = Restored::User {
        user: (),
        remembered: 1,
        cookie: Some(Cookie::new("authentication_remember", SECRET)),
    };
    assert_hidden(&format!("{restored:?}"));
}
