//! Sign-in for Laravel for Rust applications, as Laravel Fortify brings it to Laravel: login, registration, password
//! reset, email verification and two-factor authentication, and signing in with a link by mail besides.
//!
//! This is a community package. It is not made, maintained or endorsed by Laravel.
//!
//! Early and moving with Laravel for Rust (0.x). A minor version can break your code; every break is listed in the
//! [CHANGELOG] with the steps to upgrade. Security fixes go to the latest minor version: report a vulnerability
//! privately as described in [SECURITY.md].
//!
//! [CHANGELOG]: https://github.com/bastianhenneberg/laravel-rust-authentication/blob/main/CHANGELOG.md
//! [SECURITY.md]: https://github.com/bastianhenneberg/laravel-rust-authentication/blob/main/SECURITY.md
//!
//! The package signs users in only after every factor their account has: its types leave no way into a session
//! that skips one. What signs someone in around it, such as `Auth::login` in application code, ends at the next
//! request. Which methods an installation offers, its super admin switches in [`Methods`].
//!
//! The sections below set the package up step by step and then say what it does, in detail.
//!
#![doc = include_str!("../docs/guide.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(
    missing_docs,
    missing_debug_implementations,
    clippy::clone_on_ref_ptr,
    clippy::missing_errors_doc,
    clippy::must_use_candidate
)]

mod account;
pub mod account_lock;
mod assurance;
mod breaches;
mod commands;
mod cookies;
mod device;
pub mod devices;
mod email;
pub mod events;
mod first_password;
mod full_page;
mod guards;
#[cfg(test)]
mod hidden_in_debug;
mod known_password;
mod lockout;
pub mod login;
pub mod magic_link;
mod mail;
mod manage;
mod methods;
mod once;
#[cfg(any(feature = "passkeys", feature = "ui"))]
mod passkey_entry;
#[cfg(feature = "passkeys")]
pub mod passkeys;
pub mod password_rules;
pub mod passwords;
pub mod registration;
mod remember;
mod revoke;
#[cfg(feature = "ui")]
pub mod security;
pub mod security_log;
pub mod sessions;
pub mod settings;
mod startup;
pub mod sudo;
mod switch;
#[cfg(feature = "testing")]
pub mod testing;
mod throttle;
mod toast;
pub mod two_factor;
#[cfg(feature = "ui")]
mod ui;

use std::marker::PhantomData;
use std::sync::Arc;

use laravel::auth::Authenticate;
use laravel::container::{Container, Registrar};
use laravel::feature::RequireFeature;
use laravel::foundation::ServiceProvider;
use laravel::prelude::*;
use laravel::time::Span;

pub use account::{AuthenticationUser, Locale, SignUp};
use breaches::BreachCheck;
pub use email::{EmailAddress, InvalidEmail};
pub use mail::{
    AlreadyRegistered, CodesFromMailStopped, ConfirmSignUp, ForgottenDevice, KnownPasswordLink, MagicLinkMail,
    NewDeviceSignIn, NewDevicesLockedOut, PasswordChangedNotice, ResetPasswordLink, SecurityContact,
    StolenRememberCookie, TwoFactorNews, TwoFactorNotice,
};
pub use manage::ManageProof;
pub use methods::{
    LOOSENING_NEEDS_SUDO, LinkLifetime, Loosening, MagicLink, Methods, OFF_WHILE_MANAGERS_NEED_IT,
    PASSKEYS_UNAVAILABLE, TwoFactor,
};
pub use revoke::revoke_everything;
pub use sudo::Sudo;
pub use switch::pages;
#[cfg(feature = "ui")]
pub use ui::assert_ui_current;

laravel::db::migrations!(fn migrations = "database/migrations");

/// The messages of the package's own errors, each with a name to translate it under, such as
/// `validation.authentication_wrong_code`.
///
/// Translate them by these names, not by their English text, which may change in a patch release; a message added
/// later joins the list.
pub const MESSAGES: &[(&str, &str)] = &[
    ("authentication_failed", sessions::FAILED),
    ("authentication_throttled", sessions::THROTTLED),
    ("authentication_throttled_one_second", sessions::THROTTLED_ONE_SECOND),
    (
        "authentication_confirmations_throttled",
        sessions::CONFIRMATIONS_THROTTLED,
    ),
    (
        "authentication_confirmations_throttled_one_second",
        sessions::CONFIRMATIONS_THROTTLED_ONE_SECOND,
    ),
    ("authentication_requests_throttled", sessions::REQUESTS_THROTTLED),
    (
        "authentication_requests_throttled_one_second",
        sessions::REQUESTS_THROTTLED_ONE_SECOND,
    ),
    ("authentication_invalid_link", passwords::INVALID_LINK),
    (
        "authentication_invalid_first_password_link",
        passwords::INVALID_FIRST_PASSWORD_LINK,
    ),
    ("authentication_invalid_magic_link", magic_link::INVALID_LINK),
    ("authentication_magic_link_other_browser", magic_link::OTHER_BROWSER),
    ("authentication_invalid_magic_code", magic_link::code::INVALID_CODE),
    (
        "authentication_magic_code_other_browser",
        magic_link::code::OTHER_BROWSER,
    ),
    ("authentication_wrong_password", sudo::WRONG_PASSWORD),
    ("authentication_confirm_first", sudo::REQUIRED),
    ("authentication_not_confirmed", registration::NOT_CONFIRMED),
    (
        "authentication_invisible_characters",
        registration::INVISIBLE_CHARACTERS,
    ),
    ("authentication_password_too_long", password_rules::TOO_LONG),
    ("authentication_common_password", password_rules::COMMON),
    ("authentication_context_password", password_rules::CONTEXT),
    ("authentication_breached_password", password_rules::BREACHED),
    ("authentication_unchecked_password", password_rules::UNCHECKED),
    ("authentication_account_busy", account_lock::BUSY),
    ("authentication_wrong_code", two_factor::WRONG_CODE),
    ("authentication_code_required", two_factor::CODE_REQUIRED),
    ("authentication_two_factor_on", two_factor::ALREADY_ON),
    ("authentication_two_factor_not_pending", two_factor::NOT_PENDING),
    ("authentication_two_factor_off", two_factor::NOT_ON),
    ("authentication_two_factor_required", two_factor::REQUIRED_HERE),
    ("authentication_sign_in_again", two_factor::challenge::EXPIRED),
    ("authentication_set_up_two_factor", two_factor::SET_UP_FIRST),
    ("authentication_this_device", devices::THIS_DEVICE),
    ("authentication_loosening_needs_sudo", methods::LOOSENING_NEEDS_SUDO),
    (
        "authentication_off_while_managers_need_it",
        methods::OFF_WHILE_MANAGERS_NEED_IT,
    ),
    #[cfg(feature = "passkeys")]
    ("authentication_passkey_failed", passkeys::FAILED),
    #[cfg(feature = "passkeys")]
    ("authentication_passkey_expired", passkeys::EXPIRED),
    #[cfg(feature = "passkeys")]
    ("authentication_too_many_passkeys", passkeys::TOO_MANY),
    #[cfg(feature = "passkeys")]
    ("authentication_invalid_passkey_name", passkeys::INVALID_NAME),
    #[cfg(feature = "passkeys")]
    ("authentication_last_passkey", passkeys::LAST_ONE),
    ("authentication_passkeys_unavailable", PASSKEYS_UNAVAILABLE),
    #[cfg(feature = "passkeys")]
    (
        "authentication_passkeys_need_server_sessions",
        passkeys::NEED_SERVER_SESSIONS,
    ),
];

/// `english`, one of the [`MESSAGES`] named `name`, in the request's language: the application's translation under
/// `validation.{name}`, as for invalid input, or `english` where it has none.
pub(crate) fn translated(name: &str, english: &str) -> String {
    let key = format!("validation.{name}");
    let text = laravel_rust_localization::trans(&key);
    if text == key { english.to_owned() } else { text }
}

/// [`translated`] in the language of `user`'s mails: for an answer of the package's middleware, which may run before
/// the application's own sets the request to the account's language.
pub(crate) async fn translated_for<U: AuthenticationUser>(user: &U, name: &str, english: &str) -> String {
    laravel_rust_localization::in_locale_of(&user.mail_locale(), async { translated(name, english) }).await
}

/// Where a browser goes after signing in, when it wasn't sent to the login from a page of the application.
#[derive(Clone)]
pub struct Home(Option<Arc<dyn Fn() -> laravel::Result<String> + Send + Sync>>);

impl Home {
    /// The page's URL; `/` unless the application named one.
    ///
    /// # Errors
    ///
    /// Fails when the page named has no route.
    pub fn url(&self) -> laravel::Result<String> {
        self.0.as_ref().map_or_else(|| Ok(laravel::url::to("/")), |page| page())
    }
}

/// How the package learns whether mail goes out now: the check the application named, if any.
#[derive(Clone, Default)]
pub(crate) struct MailWorks(Option<Arc<MailCheck>>);

type MailCheck = dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = laravel::Result<bool>> + Send>> + Send + Sync;

impl MailWorks {
    /// Whether mail goes out now; yes unless the application's check says no.
    pub(crate) async fn now() -> laravel::Result<bool> {
        match &laravel::resolve::<Self>().await?.0 {
            Some(check) => check().await,
            None => Ok(true),
        }
    }
}

/// Where a browser goes while its account has to set up a second factor: the page the application named, if any.
#[derive(Clone)]
pub struct TwoFactorSetup(Option<Arc<dyn Fn() -> laravel::Result<String> + Send + Sync>>);

impl TwoFactorSetup {
    /// The page's URL, if the application named one.
    ///
    /// # Errors
    ///
    /// Fails when the page named has no route.
    pub fn url(&self) -> laravel::Result<Option<String>> {
        self.0.as_ref().map(|page| page()).transpose()
    }
}

impl std::fmt::Debug for TwoFactorSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "TwoFactorSetup(page)"
        } else {
            "TwoFactorSetup(403)"
        })
    }
}

impl std::fmt::Debug for Home {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Home(page)" } else { "Home(/)" })
    }
}

/// Registers the package for users of type `U`; add it in the app's `with_providers`, and mount [`routes`].
///
/// It adds the check that ends sessions the package didn't sign in to the `web` group, after the session starts. Keep
/// it there: an application that removes it lets `Auth::login` in its own code sign users in without their second
/// factor.
pub struct AuthenticationServiceProvider<U: AuthenticationUser> {
    home: Home,
    two_factor_setup: TwoFactorSetup,
    longest_session: Span,
    contact: SecurityContact,
    breach_check: BreachCheck,
    mail_works: MailWorks,
    prune_at: String,
    #[cfg(feature = "testing")]
    breach_fake: Option<std::sync::OnceLock<laravel::http::client::HttpFake>>,
    user: PhantomData<fn() -> U>,
}

impl<U: AuthenticationUser> AuthenticationServiceProvider<U> {
    /// The provider for an application whose users are of type `U`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            home: Home(None),
            two_factor_setup: TwoFactorSetup(None),
            longest_session: 12.hours(),
            contact: SecurityContact::default(),
            breach_check: BreachCheck {
                asks: true,
                refuses_unchecked: false,
            },
            mail_works: MailWorks::default(),
            prune_at: "03:05".to_owned(),
            #[cfg(feature = "testing")]
            breach_fake: None,
            user: PhantomData,
        }
    }

    /// Sends a browser to `page` after signing in, instead of `/`.
    #[must_use]
    pub fn home<H, T>(mut self, page: H) -> Self
    where
        H: laravel::routing::RouteHandler<T> + Copy + Send + Sync + 'static,
    {
        self.home = Home(Some(Arc::new(move || laravel::url::route(page, ()))));
        self
    }

    /// Sends a browser to `page` while its account has to set up a second factor and has none, instead of answering
    /// `403`: the application's page that sets one up with the package's `/two-factor` routes.
    #[must_use]
    pub fn two_factor_setup<H, T>(mut self, page: H) -> Self
    where
        H: laravel::routing::RouteHandler<T> + Copy + Send + Sync + 'static,
    {
        self.two_factor_setup = TwoFactorSetup(Some(Arc::new(move || laravel::url::route(page, ()))));
        self
    }

    /// Prune every day at `time`, `HH:MM` in UTC; 03:05 unless set. The package schedules `authentication:prune`
    /// itself, on one runner: the security log's old entries, sign-ups nobody confirmed, and spent links. An invalid
    /// time keeps the application from starting.
    #[must_use]
    pub fn prune_daily_at(mut self, time: impl Into<String>) -> Self {
        self.prune_at = time.into();
        self
    }

    /// Names whom an account's owner reaches when a security mail tells of something they didn't do, such as
    /// `it@example.com` or a phone number; without it, the mails say to ask whoever looks after the application.
    #[must_use]
    pub fn security_contact(mut self, contact: impl Into<String>) -> Self {
        self.contact = SecurityContact(Some(contact.into()));
        self
    }

    /// Doesn't check new passwords against data breaches, for an application without internet access. Unless it is
    /// called, Have I Been Pwned is asked, and only the first five hex characters of the password's SHA-1 leave the
    /// server; the local list of common passwords applies either way.
    #[must_use]
    pub const fn without_breached_password_check(mut self) -> Self {
        self.breach_check.asks = false;
        self
    }

    /// Refuses a new password while Have I Been Pwned doesn't answer, with a message to try again in a moment, for an
    /// installation that would rather stop password changes for a while than take one unchecked. Unless it is called,
    /// an outage lets the password through and the security log says so. Signing in never waits for the service, and
    /// nothing is asked [`without_breached_password_check`](Self::without_breached_password_check).
    #[must_use]
    pub const fn refuse_unchecked_passwords(mut self) -> Self {
        self.breach_check.refuses_unchecked = true;
        self
    }

    /// For the application's tests: Have I Been Pwned answers from a fake that knows no password, for as long as the
    /// application lives, so no test asks it over the network and every sign-in still takes the way through it. A test
    /// that needs a hit or an outage puts its own `client::fake()` on top, with [`testing::breached`] or
    /// `client::failed_connection()`.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn fake_breach_service(mut self) -> Self {
        self.breach_fake = Some(std::sync::OnceLock::new());
        self
    }

    /// Asks `check` whether mail goes out now, such as whether a test mail went through. While it says no, resetting a
    /// password and registering are off whatever the [settings](Methods) say, as their links would never arrive; the
    /// settings page says why. Without it, mail counts as working.
    #[must_use]
    pub fn mail_works<F, Fut>(mut self, check: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<bool>> + Send + 'static,
    {
        self.mail_works = MailWorks(Some(Arc::new(move || Box::pin(check()))));
        self
    }

    /// Ends every session after `span` since it signed in, however busy it was: 12 hours unless chosen otherwise
    /// (OWASP ASVS 7.3.2, NIST SP 800-63B-4 §2.2.3). A session idle for longer than `SESSION_LIFETIME` ends before.
    #[must_use]
    pub fn sessions_last(mut self, span: Span) -> Self {
        self.longest_session = span;
        self
    }
}

impl<U: AuthenticationUser> Default for AuthenticationServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: AuthenticationUser> std::fmt::Debug for AuthenticationServiceProvider<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticationServiceProvider")
            .field("home", &self.home)
            .field("longest_session", &self.longest_session)
            .field("contact", &self.contact)
            .field("prune_at", &self.prune_at)
            .finish_non_exhaustive()
    }
}

impl<U: AuthenticationUser> ServiceProvider for AuthenticationServiceProvider<U> {
    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.discover(env!("CARGO_CRATE_NAME"));
        commands::register::<U>(app);
        app.instance(self.home.clone());
        app.instance(self.two_factor_setup.clone());
        app.instance(self.contact.clone());
        app.instance(self.breach_check);
        app.instance(self.mail_works.clone());
        app.schedule()
            .command("authentication:prune")
            .daily_at(&self.prune_at)
            .on_one_runner();
        #[cfg(feature = "ui")]
        app.instance(ui::Links::of::<U>());
        let longest = self.longest_session;
        app.middleware().web(move |web| {
            web.append(assurance::RequireAssurance::<U>::new(longest));
            web.append(two_factor::RequireSecondFactor::<U>::new());
        });
    }

    fn boot(&self, app: &Container) -> impl Future<Output = laravel::Result<()>> + Send {
        #[cfg(feature = "testing")]
        if let Some(held) = &self.breach_fake {
            held.get_or_init(testing::no_breaches);
        }
        let checked = match startup::problem(app.config()) {
            Some(problem) => Err(laravel::Error::msg(problem)),
            None => Ok(()),
        };

        std::future::ready(checked)
    }
}

/// The account's own routes: sudo, its password, its security log, its devices, its second factor and its passkeys.
///
/// They are `POST /confirm-password` (sudo for 15 minutes, also with a passkey at `/confirm-password/passkey`),
/// `PUT /password` (a new password, after sudo), `GET /security-log` (its entries in the security log), its devices,
/// its second factor and its passkeys (`GET` and `POST /passkeys`, `PATCH` and `DELETE /passkeys/{passkey}`); with the
/// `ui` feature also `GET /security`, the page with all of them.
///
/// They bring the framework's `Authenticate` with them, so a guest is sent to the login page and comes back. Mount them
/// among the application's web routes, under the prefix of its account pages.
///
/// ```no_run
/// # fn mount<User: laravel_rust_authentication::AuthenticationUser>() {
/// # laravel::Application::configure().with_routing(|routing, _| {
/// routing.web(|route| {
///     route.prefix("/profile").group(laravel_rust_authentication::account_routes::<User>);
/// });
/// # });
/// # }
/// ```
pub fn account_routes<U: AuthenticationUser>(route: &mut Router) {
    route.middleware(Authenticate).group(account_routes_of::<U>);
}

fn account_routes_of<U: AuthenticationUser>(route: &mut Router) {
    route.post("/confirm-password", sudo::store::<U>);
    route.put("/password", passwords::change::<U>);
    route.get("/security-log", security_log::mine::<U>);
    route.get("/devices", devices::index::<U>);
    route.delete("/devices", devices::destroy_others::<U>);
    route.delete("/devices/{key}", devices::destroy::<U>);
    route.delete("/remembered-devices/{id}", devices::forget::<U>);
    route.get("/two-factor", two_factor::show::<U>);
    route.post("/two-factor", two_factor::store::<U>);
    route.put("/two-factor", two_factor::update::<U>);
    route.delete("/two-factor", two_factor::destroy::<U>);
    route.post("/two-factor/recovery-codes", two_factor::regenerate::<U>);
    #[cfg(feature = "passkeys")]
    passkeys::account_routes::<U>(route);
    #[cfg(feature = "ui")]
    route.get("/security", security::show::<U>);
}

/// The administration's routes: `GET /security-log`, everyone's entries in the security log, and
/// `DELETE /users/{user}/two-factor`, which switches off another account's second factor.
///
/// Only an account whose [`manages_accounts`](AuthenticationUser::manages_accounts) says so finds them: they bring
/// the framework's `Authenticate` and that check with them, and answer `404` to any other account. Mount them among
/// the application's web routes, under the prefix of its administration.
///
/// ```no_run
/// # fn mount<User: laravel_rust_authentication::AuthenticationUser>() {
/// # laravel::Application::configure().with_routing(|routing, _| {
/// routing.web(|route| {
///     route.prefix("/administration").group(laravel_rust_authentication::admin_routes::<User>);
/// });
/// # });
/// # }
/// ```
pub fn admin_routes<U: AuthenticationUser>(route: &mut Router) {
    route
        .middleware(Authenticate)
        .middleware(guards::ManagesAccounts::<U>::new())
        .group(|route| {
            route.get("/security-log", security_log::index::<U>);
            route.delete("/users/{user}/two-factor", two_factor::reset::destroy::<U>);
        });
}

/// The installation's sign-in settings: `GET /authentication` and `PUT /authentication`, the [`Methods`] as JSON or,
/// with the `ui` feature, a page.
///
/// Only an account whose [`may_change_sign_in_settings`](AuthenticationUser::may_change_sign_in_settings) says so
/// finds them: they bring the framework's `Authenticate` and that check with them, and answer `404` to any other
/// account. Opening something asks for sudo either way.
///
/// ```no_run
/// # fn mount<User: laravel_rust_authentication::AuthenticationUser>() {
/// # laravel::Application::configure().with_routing(|routing, _| {
/// routing.web(|route| {
///     route.prefix("/super-admin").group(laravel_rust_authentication::settings_routes::<User>);
/// });
/// # });
/// # }
/// ```
pub fn settings_routes<U: AuthenticationUser>(route: &mut Router) {
    route
        .middleware(Authenticate)
        .middleware(guards::ChangesSignInSettings::<U>::new())
        .group(|route| {
            route.get("/authentication", settings::edit::<U>);
            route.put("/authentication", settings::update::<U>);
        });
}

/// The routes for signing in and out and for a forgotten password, for users of type `U`.
///
/// They are `POST /login`, `POST` and `DELETE /two-factor-challenge`, `POST /logout`, `POST /forgot-password`,
/// `PUT /reset-password`, `POST /register`, `PUT /register/confirmation`, `POST /magic-link`,
/// `POST /magic-link/redeem`, `POST /magic-link/code`, and for passkeys `POST /login/passkey` and
/// `POST /two-factor-challenge/passkey`, each with its `/options`. Mount them among the application's web routes;
/// with the [switch](pages) off, all but `POST /logout` answer `404`. After the right password of an account with a
/// second factor, a browser goes to `GET /two-factor-challenge`: the application's page that asks for the code.
///
/// With the `ui` feature each of them gets its page: `GET /login`, `/two-factor-challenge`, `/forgot-password`,
/// `/reset-password`, `/register`, `/register/confirmation` and `/magic-link`, and `GET /new-recovery-code`, which
/// shows the code that replaced a recovery code used to sign in.
///
/// They are open on purpose, as they are for whoever isn't signed in yet: each checks what it takes itself, a password,
/// a code or a link, and the attempts are throttled.
///
/// ```no_run
/// # fn mount<User: laravel_rust_authentication::AuthenticationUser>() {
/// # laravel::Application::configure().with_routing(|routing, _| {
/// routing.web(|route| laravel_rust_authentication::routes::<User>(route));
/// # });
/// # }
/// ```
pub fn routes<U: AuthenticationUser>(route: &mut Router) {
    route
        .middleware(RequireFeature::new(pages).otherwise(async || StatusCode::NOT_FOUND))
        .group(|route| {
            route.post("/login", sessions::store::<U>);
            route.post("/forgot-password", passwords::store::<U>);
            route.put("/reset-password", passwords::update::<U>);
            route.post("/register", registration::store::<U>);
            route.put("/register/confirmation", registration::update::<U>);
            route.post("/two-factor-challenge", two_factor::challenge::store::<U>);
            route.delete("/two-factor-challenge", two_factor::challenge::destroy::<U>);
            route.post("/magic-link", magic_link::store::<U>);
            route.post("/magic-link/redeem", magic_link::update::<U>);
            route.post("/magic-link/code", magic_link::code::update::<U>);
            #[cfg(feature = "passkeys")]
            passkeys::sign_in::routes::<U>(route);
            #[cfg(feature = "ui")]
            {
                route.get("/login", sessions::create);
                route.get("/forgot-password", passwords::create);
                route.get("/reset-password", passwords::edit);
                route.get("/register", registration::create);
                route.get("/register/confirmation", registration::edit);
                route.get("/two-factor-challenge", two_factor::challenge::create);
                route.get("/new-recovery-code", two_factor::challenge::new_code);
                route.get("/magic-link", magic_link::show);
            }
        });
    route.post("/logout", sessions::destroy::<U>);
}

// The README's examples need an application, so they compile without running, and with the pages' types.
#[doc = include_str!("../docs/readme-examples.md")]
#[cfg(all(doctest, feature = "ui"))]
struct ReadmeExamples;
