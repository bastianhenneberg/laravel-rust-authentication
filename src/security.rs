//! The account's security page, with the `ui` feature: its password, its second factor and its devices, each in a
//! section of its own, and the link to its log.

use laravel::prelude::*;
use laravel_rust_wayfinder::Page;
use serde::Serialize;

use crate::devices::{self, Devices};
use crate::two_factor::{self, Status, challenge};
use crate::{AuthenticationUser, Methods, TwoFactor, passwords, security_log, sudo};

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
}

impl Confirmation {
    /// How `user` confirms who they are in `session`.
    ///
    /// # Errors
    ///
    /// Fails when the route to confirm has no URL or the second factor can't be looked up.
    pub async fn of<U: AuthenticationUser>(user: &U, session: &Session) -> laravel::Result<Self> {
        Ok(Self {
            action: laravel::url::route(sudo::store::<U>, ())?,
            confirmed: sudo::Sudo::current(session, user).is_some(),
            needs_code: two_factor::is_on(user.auth_id()).await?,
        })
    }
}

/// The section on two-factor sign-in.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationTwoFactorSection")]
struct TwoFactorSection {
    status: Status,
    /// Whether the account has to have a second factor, so it can't be switched off.
    required: bool,
    /// Where `POST` starts the setup, `PUT` confirms it and `DELETE` switches it off.
    action: String,
    /// Where `POST` replaces the recovery codes.
    recovery_codes: String,
    /// The recovery codes the last change handed out, shown this once.
    new_recovery_codes: Option<Vec<String>>,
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
    /// The recovery code that replaced the one used to confirm, shown this once.
    new_recovery_code: Option<String>,
    devices: Devices,
    /// Where `DELETE` ends every device but this one.
    end_other_devices: String,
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
    let has_one = status.state() != two_factor::State::Off;
    let offered = Methods::current().await?.two_factor() != TwoFactor::Off;
    let two_factor = if offered || has_one {
        Some(TwoFactorSection {
            status,
            required: two_factor::required_for(&*user).await?,
            action: laravel::url::route(two_factor::store::<U>, ())?,
            recovery_codes: laravel::url::route(two_factor::regenerate::<U>, ())?,
            new_recovery_codes: two_factor::new_recovery_codes(&session),
        })
    } else {
        None
    };

    let page = SecurityPage {
        password: laravel::url::route(passwords::change::<U>, ())?,
        confirmation: Confirmation::of(&*user, &session).await?,
        two_factor,
        new_recovery_code: challenge::new_recovery_code(&session),
        devices: devices::of(&*user, &session, &request).await?,
        end_other_devices: laravel::url::route(devices::destroy_others::<U>, ())?,
        security_log: laravel::url::route(security_log::mine::<U>, ())?,
    };

    Ok(crate::ui::of_the_account(page.render()))
}
