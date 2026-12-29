//! The installation's sign-in settings, for its super admin: `GET` and `PUT /authentication` among the routes the
//! application mounts behind its own check of who that is.

use std::collections::BTreeMap;

use laravel::lang;
use laravel::prelude::*;
use laravel::validation::{ValidRequest, invalid};

use crate::methods::{Saved, Saver};
use crate::security_log::Origin;
use crate::sudo::{self, Sudo};
use crate::{AuthenticationUser, LinkLifetime, MagicLink, Methods, SocialLogin, TwoFactor, toast};

/// The message for a choice made while the page showed a setting as it no longer is: laid onto what another saved
/// meanwhile, it could open what they just closed.
pub const CHANGED_MEANWHILE: &str =
    "Someone else changed this setting meanwhile. Look at what it says now, and choose again.";

/// The settings a form changes, each as [`Methods`] names it.
///
/// Whatever is left out stays as it is stored, and so does each provider that `social` doesn't name. So a page sends
/// only what someone changed on it, and never puts back what another super admin saved since it was opened.
///
/// A setting with more than two states may come with the one the page showed, such as `two_factor_seen`: when neither
/// that nor the new one is stored by now, the choice is refused with [`CHANGED_MEANWHILE`]. A switch needs none, as
/// whoever turned it saw the other of its two states.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct Settings {
    registration: Option<bool>,
    email_verification: Option<bool>,
    password_reset: Option<bool>,
    two_factor: Option<TwoFactor>,
    two_factor_seen: Option<TwoFactor>,
    managers_need_second_factor: Option<bool>,
    magic_link: Option<MagicLink>,
    magic_link_seen: Option<MagicLink>,
    #[validate(between(5, 15))]
    magic_link_minutes: Option<u8>,
    magic_link_minutes_seen: Option<u8>,
    new_device_mail: Option<bool>,
    passkeys: Option<bool>,
    #[serde(default)]
    social: BTreeMap<String, SocialLogin>,
    #[serde(default)]
    social_seen: BTreeMap<String, SocialLogin>,
}

impl Settings {
    /// The settings `stored` by now with the changes of the form.
    fn onto(&self, stored: &Methods) -> laravel::Result<Methods> {
        self.refuse_choices_on_an_older_state(stored)?;
        // `between(5, 15)` lets only a lifetime through.
        let minutes = self.magic_link_minutes.and_then(LinkLifetime::minutes);
        let confirms_addresses = self.email_verification.unwrap_or(stored.email_verification());
        // Whoever opens registration gets the confirmation of addresses with it. Whoever only switches that off closes
        // registration, also when another opened it meanwhile.
        let open = self.registration.unwrap_or(stored.registration() && confirms_addresses);
        let methods = Methods::default()
            .with_email_verification(confirms_addresses)
            .with_registration(open)
            .with_password_reset(self.password_reset.unwrap_or(stored.password_reset()))
            .with_two_factor(self.two_factor.unwrap_or(stored.two_factor()))
            .with_managers_need_second_factor(
                self.managers_need_second_factor
                    .unwrap_or(stored.managers_need_second_factor()),
            )
            .with_magic_link(self.magic_link.unwrap_or(stored.magic_link()))
            .with_magic_link_minutes(minutes.unwrap_or(stored.magic_link_minutes()))
            .with_new_device_mail(self.new_device_mail.unwrap_or(stored.new_device_mail()))
            .with_passkeys(self.passkeys.unwrap_or(stored.passkeys()));
        let named = self.social.iter().map(|(name, login)| (name.as_str(), *login));

        Ok(stored
            .social_logins()
            .chain(named)
            .fold(methods, |methods, (name, login)| methods.with_social_login(name, login)))
    }

    fn refuse_choices_on_an_older_state(&self, stored: &Methods) -> laravel::Result<()> {
        if overtaken(self.two_factor, self.two_factor_seen, stored.two_factor()) {
            invalid!(two_factor => lang::get!(CHANGED_MEANWHILE));
        }
        if overtaken(self.magic_link, self.magic_link_seen, stored.magic_link()) {
            invalid!(magic_link => lang::get!(CHANGED_MEANWHILE));
        }
        let minutes = stored.magic_link_minutes().as_minutes();
        if overtaken(self.magic_link_minutes, self.magic_link_minutes_seen, minutes) {
            invalid!(magic_link_minutes => lang::get!(CHANGED_MEANWHILE));
        }
        let overtaken_provider = self.social.iter().any(|(provider, login)| {
            let seen = self.social_seen.get(provider).copied();
            overtaken(Some(*login), seen, stored.social_login(provider))
        });
        if overtaken_provider {
            invalid!(social => lang::get!(CHANGED_MEANWHILE));
        }

        Ok(())
    }
}

/// Whether what is `stored` by now is neither what was `seen` when someone made the choice, nor the choice itself.
fn overtaken<T: PartialEq + Copy>(chosen: Option<T>, seen: Option<T>, stored: T) -> bool {
    let is_another = |state: Option<T>| state.is_some_and(|state| state != stored);

    is_another(chosen) && is_another(seen)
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

/// `PUT /authentication`: saves the settings it names, and leaves the others as they are stored.
///
/// Opening something, such as no longer requiring a second factor, asks for sudo and goes into the saver's security
/// log; making sign-in stricter doesn't. A JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// `423` for a change that opens something, without sudo; [`CHANGED_MEANWHILE`] on a setting that reads otherwise by
/// now than its `…_seen` says; fails when the settings can't be stored.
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
    if Methods::save_onto(|stored| settings.onto(&stored), saver).await? == Saved::OpensWithoutSudo {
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
