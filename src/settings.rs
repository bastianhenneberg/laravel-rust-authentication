//! The installation's sign-in settings, for its super admin: `GET` and `PUT /authentication` among the routes the
//! application mounts behind its own check of who that is.

use std::collections::BTreeMap;

use laravel::prelude::*;
use laravel::validation::ValidRequest;

use crate::methods::{Saved, Saver};
use crate::security_log::Origin;
use crate::sudo::{self, Sudo};
use crate::{AuthenticationUser, LinkLifetime, MagicLink, Methods, SocialLogin, TwoFactor, toast};

/// The settings as a form sends them, each as [`Methods`] names it.
///
/// Those of the sign-in links may be left out, as a client written for 0.1.0 does, and so may passkeys, as one written
/// for 0.3.0 does: they then stay as they are. So does each provider that `social` doesn't name.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a setting of its own, as in `Methods`, not states of one thing"
)]
pub struct Settings {
    registration: bool,
    email_verification: bool,
    password_reset: bool,
    two_factor: TwoFactor,
    managers_need_second_factor: bool,
    magic_link: Option<MagicLink>,
    #[validate(between(5, 15))]
    magic_link_minutes: Option<u8>,
    new_device_mail: bool,
    passkeys: Option<bool>,
    #[serde(default)]
    social: BTreeMap<String, SocialLogin>,
}

impl Settings {
    fn methods(&self, stored: &Methods) -> Methods {
        let methods = Methods::default()
            .with_email_verification(self.email_verification)
            .with_registration(self.registration)
            .with_password_reset(self.password_reset)
            .with_two_factor(self.two_factor)
            .with_managers_need_second_factor(self.managers_need_second_factor)
            .with_magic_link(self.magic_link.unwrap_or(stored.magic_link()))
            // `between(5, 15)` lets only a lifetime through, so the fallback is never taken.
            .with_magic_link_minutes(self.magic_link_minutes.map_or(stored.magic_link_minutes(), |minutes| {
                LinkLifetime::minutes(minutes).unwrap_or(LinkLifetime::RECOMMENDED)
            }))
            .with_new_device_mail(self.new_device_mail)
            .with_passkeys(self.passkeys.unwrap_or(stored.passkeys()));
        let named = self.social.iter().map(|(name, login)| (name.as_str(), *login));

        stored
            .social_logins()
            .chain(named)
            .fold(methods, |methods, (name, login)| methods.with_social_login(name, login))
    }
}

/// `GET /authentication`: the settings, as [`Methods`] in JSON, or with the `ui` feature the page that changes them.
///
/// # Errors
///
/// Fails when the settings can't be read.
pub async fn edit<U: AuthenticationUser>(
    #[cfg_attr(
        not(feature = "ui"),
        expect(unused_variables, reason = "only the page needs the user")
    )]
    user: Authenticated<U>,
    #[cfg_attr(
        not(feature = "ui"),
        expect(unused_variables, reason = "only the page needs the session")
    )]
    session: Session,
    #[cfg_attr(
        not(feature = "ui"),
        expect(unused_variables, reason = "only a page answers differently")
    )]
    request: Request,
) -> laravel::Result<Response> {
    let methods = Methods::current().await?;

    #[cfg(feature = "ui")]
    if !request.wants_json() {
        let page = page::Settings {
            action: laravel::url::route(update::<U>, ())?,
            confirmation: crate::security::Confirmation::of(&*user, &session).await?,
            mail_works: crate::MailWorks::now().await?,
            passkeys_built: cfg!(feature = "passkeys"),
            passkeys_available: crate::methods::passkeys_available(),
            social_providers: laravel::resolve::<crate::social::SocialProviders>()
                .await?
                .choices(&methods),
            methods,
        };
        return Ok(crate::ui::of_the_account(page.render()).into_response());
    }
    Ok(Json(methods).into_response())
}

/// `PUT /authentication`: saves the settings.
///
/// Opening something, such as no longer requiring a second factor, asks for sudo and goes into the saver's security
/// log; making sign-in stricter doesn't. A JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// `423` for a change that opens something, without sudo; fails when the settings can't be stored.
pub async fn update<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    settings: ValidRequest<Settings>,
) -> laravel::Result<Response> {
    let request = settings.request();
    let saver = match Sudo::current(&session, &*user) {
        Some(sudo) => Saver::Confirmed {
            by: sudo.user().auth_id(),
            origin: Origin::of(request),
        },
        None => Saver::Unconfirmed,
    };
    // Laid onto the settings as stored once held, so that what the form leaves out stays as another saved it.
    if Methods::save_onto(|stored| settings.methods(&stored), saver).await? == Saved::OpensWithoutSudo {
        return sudo::required(request);
    }

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    toast::success("authentication.toasts.settings_saved")?;
    Ok(Redirect::back().into_response())
}

/// The settings page, with the `ui` feature.
#[cfg(feature = "ui")]
mod page {
    use crate::Methods;
    use crate::security::Confirmation;
    use crate::social::ProviderChoice;

    /// The installation's sign-in settings.
    #[derive(laravel_rust_wayfinder::Page)]
    #[page("vendor/authentication/admin/Settings")]
    pub(super) struct Settings {
        pub(super) methods: Methods,
        /// Where `PUT` saves them.
        pub(super) action: String,
        /// Opening something asks for it first.
        pub(super) confirmation: Confirmation,
        /// Whether mail goes out now; while it doesn't, resetting and registering are off whatever they say.
        pub(super) mail_works: bool,
        /// Whether the package was built with its `passkeys` feature; without it the page offers no passkeys at all.
        pub(super) passkeys_built: bool,
        /// Whether passkeys can work here: built in, and `APP_URL` on HTTPS with a domain name, or on localhost.
        pub(super) passkeys_available: bool,
        /// The providers with a client ID and secret, and those switched on without: the others can't be switched on.
        pub(super) social_providers: Vec<ProviderChoice>,
    }
}
