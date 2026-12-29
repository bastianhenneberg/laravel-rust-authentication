//! The package's pages and components for the application's frontend. They come with the crate, so `cargo update`
//! brings the pages that belong to the handlers; `laravel authentication:ui` writes them into the application, where
//! Vite builds them with its own pages.
//!
//! The pages are built from the application's shadcn/ui components, which shadcn puts at `@/components/ui/<name>` in
//! every application, so they look like the rest of it. The command checks they are there before it writes anything.

use std::path::Path;

use laravel::config::Section;
use laravel::config::app::App;
use laravel::console::{Console, command};
use laravel_rust_support::{Action, Obstacle, Pages, Refusal};

use crate::account::said;
#[cfg(feature = "passkeys")]
use crate::passkeys;
#[cfg(feature = "passkeys")]
use crate::security::PasskeyLinks;
use crate::{AuthenticationUser, magic_link, passwords, registration, sessions, social, two_factor};

/// A page of the account: kept encrypted in the browser's history, so the back button after signing out shows none of
/// it, and kept in no cache (OWASP ASVS 14.3.2). Its props can hold a secret, such as recovery codes.
pub(crate) fn of_the_account(page: laravel::inertia::Page) -> laravel::inertia::Page {
    page.encrypt_history(true).with_header("cache-control", "no-store")
}

/// Where the package's pages lead, for its handlers that know no user type: `#[laravel::auth::page(..)]` marks only
/// handlers without generic parameters. The provider registers it for the application's users.
#[derive(Debug, Clone, Copy)]
pub struct Links {
    login: Link,
    forgot_password: Link,
    reset_password: Link,
    register: Link,
    register_social: Link,
    confirm_registration: Link,
    challenge: Link,
    magic_link: Link,
    redeem_magic_link: Link,
    magic_code: Link,
    #[cfg(feature = "passkeys")]
    login_passkey: Passkey,
    #[cfg(feature = "passkeys")]
    challenge_passkey: Passkey,
}

type Link = fn() -> laravel::Result<String>;

#[cfg(feature = "passkeys")]
type Passkey = fn() -> laravel::Result<PasskeyLinks>;

impl Links {
    pub(crate) fn of<U: AuthenticationUser>() -> Self {
        Self {
            login: || laravel::url::route(sessions::store::<U>, ()),
            forgot_password: || laravel::url::route(passwords::store::<U>, ()),
            reset_password: || laravel::url::route(passwords::update::<U>, ()),
            register: || laravel::url::route(registration::store::<U>, ()),
            register_social: || laravel::url::route(social::sign_up::store::<U>, ()),
            confirm_registration: || laravel::url::route(registration::update::<U>, ()),
            challenge: || laravel::url::route(two_factor::challenge::store::<U>, ()),
            magic_link: || laravel::url::route(magic_link::store::<U>, ()),
            redeem_magic_link: || laravel::url::route(magic_link::update::<U>, ()),
            magic_code: || laravel::url::route(magic_link::code::update::<U>, ()),
            #[cfg(feature = "passkeys")]
            login_passkey: || {
                Ok(PasskeyLinks::new(
                    laravel::url::route(passkeys::sign_in::create, ())?,
                    laravel::url::route(passkeys::sign_in::store::<U>, ())?,
                ))
            },
            #[cfg(feature = "passkeys")]
            challenge_passkey: || {
                Ok(PasskeyLinks::new(
                    laravel::url::route(passkeys::sign_in::challenge_options::<U>, ())?,
                    laravel::url::route(passkeys::sign_in::challenge::<U>, ())?,
                ))
            },
        }
    }

    pub(crate) fn login(&self) -> laravel::Result<String> {
        (self.login)()
    }

    pub(crate) fn forgot_password(&self) -> laravel::Result<String> {
        (self.forgot_password)()
    }

    pub(crate) fn reset_password(&self) -> laravel::Result<String> {
        (self.reset_password)()
    }

    pub(crate) fn register(&self) -> laravel::Result<String> {
        (self.register)()
    }

    pub(crate) fn register_social(&self) -> laravel::Result<String> {
        (self.register_social)()
    }

    pub(crate) fn confirm_registration(&self) -> laravel::Result<String> {
        (self.confirm_registration)()
    }

    pub(crate) fn challenge(&self) -> laravel::Result<String> {
        (self.challenge)()
    }

    pub(crate) fn magic_link(&self) -> laravel::Result<String> {
        (self.magic_link)()
    }

    pub(crate) fn redeem_magic_link(&self) -> laravel::Result<String> {
        (self.redeem_magic_link)()
    }

    pub(crate) fn magic_code(&self) -> laravel::Result<String> {
        (self.magic_code)()
    }

    #[cfg(feature = "passkeys")]
    pub(crate) fn login_passkey(&self) -> laravel::Result<PasskeyLinks> {
        (self.login_passkey)()
    }

    #[cfg(feature = "passkeys")]
    pub(crate) fn challenge_passkey(&self) -> laravel::Result<PasskeyLinks> {
        (self.challenge_passkey)()
    }
}

/// Every file the package writes, by its path under `resources/js`, the same in this repository and in the
/// application. A test checks the list against the folders.
const PAGES: Pages = laravel_rust_support::pages![
    "pages/vendor/authentication/ConfirmRegistration.tsx",
    "pages/vendor/authentication/ForgotPassword.tsx",
    "pages/vendor/authentication/Login.tsx",
    "pages/vendor/authentication/MagicLink.tsx",
    "pages/vendor/authentication/NewRecoveryCode.tsx",
    "pages/vendor/authentication/Register.tsx",
    "pages/vendor/authentication/RegisterSocial.tsx",
    "pages/vendor/authentication/ResetPassword.tsx",
    "pages/vendor/authentication/Security.tsx",
    "pages/vendor/authentication/SecurityLog.tsx",
    "pages/vendor/authentication/TwoFactorChallenge.tsx",
    "pages/vendor/authentication/admin/SecurityLog.tsx",
    "pages/vendor/authentication/admin/Settings.tsx",
    "vendor/authentication/components/ConfirmAccess.tsx",
    "vendor/authentication/components/Devices.tsx",
    "vendor/authentication/components/DigitCode.tsx",
    "vendor/authentication/components/EventTable.tsx",
    "vendor/authentication/components/Identities.tsx",
    "vendor/authentication/components/Passkeys.tsx",
    "vendor/authentication/components/ProviderButtons.tsx",
    "vendor/authentication/components/RecoveryCodes.tsx",
    "vendor/authentication/components/TwoFactor.tsx",
    "vendor/authentication/fragment.ts",
    "vendor/authentication/frame.tsx",
    "vendor/authentication/i18n.ts",
    "vendor/authentication/passkey.ts",
    "vendor/authentication/removal.ts",
    "vendor/authentication/settings.ts",
    "vendor/authentication/toasts.ts",
    "vendor/authentication/ui.tsx",
];

/// Write the package's pages into `resources/js`, replacing what an earlier version wrote there.
///
/// Writes nothing while a shadcn/ui component the pages use is missing, or while a file of the application's own or
/// a symbolic link is where a page goes, and says what to do in the installation's language.
#[command("authentication:ui")]
pub async fn write(app: Section<App>, console: &mut Console) -> laravel::Result<u8> {
    match PAGES.write(&app.resource_path("js")) {
        Ok(written) => {
            let [pages, shared] = PAGES.folders();
            console.success(said(
                format!(
                    "Die Seiten von laravel-rust-authentication {} liegen in resources/js/{pages} und \
                     resources/js/{shared}.",
                    PAGES.version(),
                ),
                written.to_string(),
            ));
            Ok(0)
        }
        Err(refusal) => {
            console.error(refused(&refusal));
            Ok(1)
        }
    }
}

/// What `refusal` says, in the installation's language.
fn refused(refusal: &Refusal) -> String {
    let command = PAGES.command();
    let german = match refusal {
        Refusal::MissingComponents { components, .. } => format!(
            "Die Seiten von laravel-rust-authentication brauchen diese shadcn/ui-Komponenten in \
             resources/js/components/ui: {}. Füge sie mit `npx shadcn@latest add {}` hinzu und führe `{command}` \
             dann noch einmal aus.",
            components.join(", "),
            components.join(" "),
        ),
        Refusal::InTheWay { paths, .. } => {
            let paths: Vec<String> = paths
                .iter()
                .map(|(path, obstacle)| format!("{} ({})", path.display(), in_german(*obstacle)))
                .collect();
            format!(
                "laravel-rust-authentication ersetzt nichts, was nicht von ihm stammt: {}. Verschiebe oder lösche es \
                 und führe `{command}` dann noch einmal aus.",
                paths.join(", "),
            )
        }
        Refusal::Io {
            action, path, source, ..
        } => {
            format!("{} lässt sich nicht {}: {source}", path.display(), verb(*action))
        }
        _ => refusal.to_string(),
    };

    said(german, refusal.to_string())
}

/// Why a path is in the way, in German.
fn in_german(obstacle: Obstacle) -> String {
    match obstacle {
        Obstacle::SymbolicLink => "ein symbolischer Link, durch den der Befehl nicht schreibt".to_owned(),
        Obstacle::FolderWhereAFileGoes => "ein Ordner, wo der Befehl eine Datei schreibt".to_owned(),
        Obstacle::NotWrittenByTheCommand => {
            "beginnt nicht mit der Zeile, die sagt, dass der Befehl sie geschrieben hat".to_owned()
        }
        Obstacle::FileWhereAFolderGoes => "eine Datei, wo der Befehl einen Ordner braucht".to_owned(),
        Obstacle::TemporaryFile => {
            "wo der Befehl beim Schreiben eine Datei ablegt: von einem abgebrochenen Lauf übrig, oder deine".to_owned()
        }
        _ => obstacle.to_string(),
    }
}

/// What failed on disk, as a German verb.
fn verb(action: Action) -> String {
    match action {
        Action::Read => "lesen".to_owned(),
        Action::Write => "schreiben".to_owned(),
        Action::Remove => "löschen".to_owned(),
        Action::Tidy => "aufräumen".to_owned(),
        _ => action.to_string(),
    }
}

/// Fails the test when the application's copy of the pages, in `resources_js`, isn't the one of this version.
///
/// Call it in a test of the application, so `cargo update` turns the suite red until `laravel authentication:ui` ran.
///
/// ```no_run
/// # fn main() {}
/// #[test]
/// fn the_pages_of_the_packages_are_current() {
///     laravel_rust_authentication::assert_ui_current("resources/js");
/// }
/// ```
///
/// # Panics
///
/// When a file is missing, differs, or doesn't belong to the package.
pub fn assert_ui_current(resources_js: impl AsRef<Path>) {
    PAGES.assert_current(resources_js.as_ref());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_names_every_file_of_the_package_folders() -> std::io::Result<()> {
        let unlisted = PAGES.unlisted(&Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/js"))?;

        assert!(unlisted.is_empty(), "not in PAGES: {unlisted:?}");
        Ok(())
    }

    #[test]
    fn the_pages_need_the_shadcn_components_they_import() {
        assert_eq!(
            PAGES.shadcn_components().into_iter().collect::<Vec<_>>(),
            [
                "alert",
                "badge",
                "button",
                "checkbox",
                "field",
                "input",
                "input-otp",
                "label",
                "radio-group",
                "switch"
            ]
        );
    }
}
