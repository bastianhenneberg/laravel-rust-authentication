//! The account's security page, with the `ui` feature: its password, its second factor, its linked accounts and its
//! devices, each in a section of its own, and the link to its log.

use laravel::prelude::*;
use laravel_rust_wayfinder::Page;
use serde::Serialize;

use crate::devices::{self, Devices};
use crate::identities::{self, IdentityEntry};
use crate::passkey_entry::PasskeyEntry;
#[cfg(feature = "passkeys")]
use crate::passkeys;
use crate::social::{self, SocialProviders};
use crate::two_factor::{self, Status, challenge};
use crate::{AuthenticationUser, Methods, TwoFactor, own_password, passwords, security_log, sudo, toast};

/// Where a page asks the browser for a passkey: `options` gives what the browser needs, `verify` takes its answer.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationPasskeyLinks")]
pub struct PasskeyLinks {
    options: String,
    verify: String,
}

#[cfg(feature = "passkeys")]
impl PasskeyLinks {
    pub(crate) const fn new(options: String, verify: String) -> Self {
        Self { options, verify }
    }
}

/// Confirming who one is, which the changes on a page ask for first: a prop for the `ConfirmAccess` component that
/// `authentication:ui` writes, on the application's own pages too.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationConfirmation")]
pub struct Confirmation {
    /// Where the password, and the code of an account with a second factor, confirm it.
    action: String,
    /// Whether this session confirmed it in the last 15 minutes.
    confirmed: bool,
    /// Whether a code is asked for besides the password.
    needs_code: bool,
    /// Where one of the account's passkeys confirms it instead, if it has any.
    passkey: Option<PasskeyLinks>,
    /// The providers that confirm it, for an account without a password; `null` for one that has a password.
    providers: Option<Vec<ProviderLink>>,
    /// Where the code goes that is asked for now, once one of the providers confirmed the account.
    code: Option<String>,
}

/// A provider to sign in with, or to confirm who one is: a `POST` to `action` leads there.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationProviderLink")]
pub struct ProviderLink {
    pub(crate) name: String,
    pub(crate) action: String,
}

impl Confirmation {
    /// How `user` confirms who they are in `session`, with the account's second factors as the request first read
    /// them: one query for a request, shared with the check of the `web` group for a second factor the account has to
    /// have.
    ///
    /// # Errors
    ///
    /// Fails when the route to confirm has no URL or the second factor can't be looked up.
    pub async fn of<U: AuthenticationUser>(user: &U, session: &Session) -> laravel::Result<Self> {
        let factors = two_factor::factors(user.auth_id()).await?;
        #[cfg(feature = "passkeys")]
        let passkey = if factors.passkeys > 0 && passkeys::party().is_some() {
            Some(PasskeyLinks::new(
                laravel::url::route(passkeys::confirm_options::<U>, ())?,
                laravel::url::route(passkeys::confirm::<U>, ())?,
            ))
        } else {
            None
        };
        #[cfg(not(feature = "passkeys"))]
        let passkey = None;

        let has_password = own_password::is_known(user, factors.unknown_password.as_deref());
        let providers = match (has_password, factors.identities) {
            (true, _) => None,
            (false, 0) => Some(Vec::new()),
            (false, _) => Some(social::confirm::links(user).await?),
        };
        let code = (!has_password && social::confirm::waits_for_code(session, user.auth_id()))
            .then(|| laravel::url::route(social::confirm::update::<U>, ()))
            .transpose()?;

        Ok(Self {
            action: laravel::url::route(sudo::store::<U>, ())?,
            confirmed: sudo::Sudo::current(session, user).is_some(),
            needs_code: factors.any(),
            passkey,
            providers,
            code,
        })
    }
}

/// The section on two-factor sign-in.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationTwoFactorSection")]
struct TwoFactorSection {
    status: Status,
    /// Whether the account has to have a second factor and has no passkey, so the app can't be switched off.
    required: bool,
    /// Where `POST` starts the setup, `PUT` confirms it and `DELETE` switches it off.
    action: String,
    /// Where `POST` replaces the recovery codes.
    recovery_codes: String,
    /// The recovery codes the last change handed out, shown this once, while the app is on.
    new_recovery_codes: Option<Vec<String>>,
}

/// The section on passkeys.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationPasskeySection")]
struct PasskeySection {
    passkeys: Vec<PasskeyEntry>,
    /// Where `POST` gives what the browser needs to make a new one.
    options: String,
    /// Where `POST` adds one, and `PATCH` and `DELETE` at `{action}/{id}` rename and remove one.
    action: String,
    /// Whether a new one may be added now: passkeys are on, and the account has fewer than 20.
    can_add: bool,
    /// Whether the account has to keep a second factor, so its last one can't go.
    required: bool,
    /// Whether the authenticator app is on too, so a passkey isn't the account's last second factor.
    app: bool,
    /// How many recovery codes the account has left, while its passkeys are its only second factor.
    recovery_codes_left: Option<u64>,
    /// Where `POST` replaces the recovery codes.
    recovery_codes: String,
    /// The recovery codes the last change handed out, shown this once, while its passkeys are its only second factor.
    new_recovery_codes: Option<Vec<String>>,
    /// What the browser's password manager learns: which passkeys still count, and the account's name (WebAuthn Level 3
    /// §5.1.10–5.1.12).
    signal: Option<PasskeySignal>,
}

/// The section on accounts at providers.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationIdentitySection")]
struct IdentitySection {
    identities: Vec<IdentityEntry>,
    /// Where `POST` with a `provider` leaves to link an account there, and `DELETE` at `{action}/{id}` unlinks one.
    action: String,
    /// The providers to link an account at.
    providers: Vec<LinkableProvider>,
    /// Whether another one may be linked now: a provider is on, and the account has fewer than 10.
    can_add: bool,
}

/// A provider to link an account at.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationLinkableProvider")]
struct LinkableProvider {
    provider: String,
    name: String,
}

/// The account as the browser's password manager knows it.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationPasskeySignal")]
struct PasskeySignal {
    rp_id: String,
    /// The account's user handle in base64url.
    user_id: String,
    name: String,
    display_name: String,
}

/// The account's security page.
#[derive(Page)]
#[page("vendor/authentication/Security")]
struct SecurityPage {
    /// Where `PUT` sets a new password.
    password: String,
    confirmation: Confirmation,
    /// While the installation offers it, or the account has it.
    two_factor: Option<TwoFactorSection>,
    /// While the installation offers them, or the account has any.
    passkeys: Option<PasskeySection>,
    /// While the installation offers a provider, or the account has any linked.
    identities: Option<IdentitySection>,
    /// The recovery code that replaced the one used to confirm, shown this once.
    new_recovery_code: Option<String>,
    devices: Devices,
    /// Where `DELETE` ends every device but this one.
    end_other_devices: String,
    /// Whether ending them offers to end the agents' access too.
    offers_ending_agent_access: bool,
    /// Whether a new password and unlinking an account end the agents' access too.
    ends_agent_access: bool,
    /// The account's log.
    security_log: String,
}

/// `GET /security`, among the account's routes: the account's security page.
///
/// # Errors
///
/// Fails when the account's state can't be read.
pub async fn show<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    request: Request,
) -> laravel::Result<laravel::inertia::Page> {
    let status = two_factor::status(&*user, &session).await?;
    let required = two_factor::required_for(&*user).await?;
    let app_on = status.state() == two_factor::State::On;
    #[cfg(feature = "passkeys")]
    let app = App {
        on: app_on,
        recovery_codes_left: status.recovery_codes_left(),
        required,
    };
    #[cfg(feature = "passkeys")]
    let list = passkeys::of(&*user).await?;
    #[cfg(not(feature = "passkeys"))]
    let list: Vec<PasskeyEntry> = Vec::new();
    let has_one = status.state() != two_factor::State::Off;
    let offered = Methods::current().await?.two_factor() != TwoFactor::Off;
    let two_factor = if offered || has_one {
        Some(TwoFactorSection {
            status,
            required: required && list.is_empty(),
            action: laravel::url::route(two_factor::store::<U>, ())?,
            recovery_codes: laravel::url::route(two_factor::regenerate::<U>, ())?,
            new_recovery_codes: if app_on {
                two_factor::new_recovery_codes(&session)
            } else {
                None
            },
        })
    } else {
        None
    };

    #[cfg(feature = "passkeys")]
    let passkeys = passkey_section(&*user, list, &app, &session).await?;
    #[cfg(not(feature = "passkeys"))]
    let passkeys = None;
    let agents = *laravel::resolve::<devices::AgentAccess>().await?;
    let page = SecurityPage {
        password: laravel::url::route(passwords::change::<U>, ())?,
        confirmation: Confirmation::of(&*user, &session).await?,
        two_factor,
        passkeys,
        identities: identity_section(&*user).await?,
        new_recovery_code: challenge::new_recovery_code(&session),
        devices: devices::of(&*user, &session, &request).await?,
        end_other_devices: laravel::url::route(devices::destroy_others::<U>, ())?,
        offers_ending_agent_access: agents.offered,
        ends_agent_access: agents.ends_with_changes,
        security_log: laravel::url::route(security_log::mine::<U>, ())?,
    };

    let page = crate::ui::of_the_account(page.render());
    if session.get::<bool>(two_factor::HELD_BACK).unwrap_or_default() {
        return Ok(toast::error_on(page, "authentication.toasts.set_up_first"));
    }

    Ok(page)
}

/// The section on the accounts linked to `user`, while the installation offers a provider or the account has any.
async fn identity_section<U: AuthenticationUser>(user: &U) -> laravel::Result<Option<IdentitySection>> {
    let identities = if two_factor::factors(user.auth_id()).await?.identities > 0 {
        identities::of(user).await?
    } else {
        Vec::new()
    };
    let providers: Vec<LinkableProvider> = laravel::resolve::<SocialProviders>()
        .await?
        .offered(&Methods::in_effect().await?)
        .into_iter()
        .map(|(provider, name)| LinkableProvider {
            provider: provider.to_owned(),
            name: name.to_owned(),
        })
        .collect();
    if providers.is_empty() && identities.is_empty() {
        return Ok(None);
    }

    Ok(Some(IdentitySection {
        can_add: !providers.is_empty() && identities.len() < identities::MOST,
        action: laravel::url::route(identities::store::<U>, ())?,
        identities,
        providers,
    }))
}

/// What the page knows of the account's authenticator app, read once for both sections.
#[cfg(feature = "passkeys")]
struct App {
    on: bool,
    recovery_codes_left: u64,
    required: bool,
}

/// The section on the passkeys of `user`, those in `list`, while the installation offers them or the account has any.
///
/// The recovery codes belong to the factor that is on: the section on the app shows them while the app is on, this one
/// while the passkeys are the account's only second factor.
#[cfg(feature = "passkeys")]
async fn passkey_section<U: AuthenticationUser>(
    user: &U,
    list: Vec<PasskeyEntry>,
    app: &App,
    session: &Session,
) -> laravel::Result<Option<PasskeySection>> {
    let user_id = user.auth_id();
    let offered = passkeys::offered().await?;
    if !offered && list.is_empty() {
        return Ok(None);
    }
    let signal = match (passkeys::rp_id(), passkeys::handle_of(user_id).await?) {
        (Some(rp_id), Some(handle)) => Some(PasskeySignal {
            rp_id,
            user_id: passkeys::encoded(handle),
            name: user.email().to_owned(),
            display_name: user.name().to_owned(),
        }),
        _ => None,
    };

    let shows_codes = !app.on && !list.is_empty();
    Ok(Some(PasskeySection {
        can_add: offered && list.len() < passkeys::MOST,
        required: app.required,
        app: app.on,
        recovery_codes_left: shows_codes.then_some(app.recovery_codes_left),
        recovery_codes: laravel::url::route(two_factor::regenerate::<U>, ())?,
        new_recovery_codes: if shows_codes {
            two_factor::new_recovery_codes(session)
        } else {
            None
        },
        options: laravel::url::route(passkeys::create::<U>, ())?,
        action: laravel::url::route(passkeys::store::<U>, ())?,
        passkeys: list,
        signal,
    }))
}
