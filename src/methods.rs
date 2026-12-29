use std::collections::BTreeMap;

use laravel::config::features::Store as StoreKind;
use laravel::config::social::Social;
use laravel::db::{self, col};
use laravel::feature::{self, Global, flag};
use laravel::lang;
use laravel::prelude::*;
use laravel::validation::invalid;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::events::{SettingLoosened, SettingsChanged};
use crate::security_log::{self, Kind, Origin};
use crate::social::{Obstacle, SocialProviders};
use crate::{AuthenticationUser, Sudo};

/// Whether accounts use a second factor: an authenticator app's codes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "AuthenticationTwoFactor"))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TwoFactor {
    /// Nobody can set one up. Factors set up before keep being asked for: switching this off never removes one.
    Off,
    /// Everyone may set one up.
    #[default]
    Optional,
    /// Everyone must set one up before doing anything else.
    Required,
}

/// Who may sign in with a link sent by mail instead of their password.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "AuthenticationMagicLink"))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MagicLink {
    /// Nobody.
    #[default]
    Off,
    /// Accounts with a second factor, which is still asked for after the link: the link only takes the password's
    /// place.
    WithSecondFactor,
    /// Every account. For an account without a second factor the mailbox alone then signs in, which NIST SP 800-63B-4
    /// §3.1.3.1 and OWASP ASVS don't count as authentication; it is as strong as resetting the password by mail.
    Everyone,
}

/// How people sign in with a provider such as Google, once they linked their account there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "AuthenticationSocialLogin"))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SocialLogin {
    /// Nobody does. Accounts linked before stay linked: switching this off never removes a link.
    #[default]
    Off,
    /// An account with a second factor is still asked for it: the provider only takes the password's place. OWASP ASVS
    /// 6.8.4 counts a provider that doesn't say how it signed someone in as a single factor.
    WithSecondFactor,
    /// The provider is trusted to have asked for a second factor itself, such as a company's own tenant that requires
    /// one: the account's own isn't asked for, unless the provider says that it asked for none. An account that has to
    /// have a second factor still sets one up.
    Trusted,
}

/// How long a magic link works: between 5 and 15 minutes, 10 unless chosen otherwise.
///
/// OWASP ASVS 6.5.5 allows 10 minutes for a code sent out of band; more is a choice the settings record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct LinkLifetime(u8);

impl LinkLifetime {
    /// The shortest lifetime, in minutes.
    pub const MIN: u8 = 5;
    /// The longest lifetime, in minutes.
    pub const MAX: u8 = 15;
    /// The lifetime OWASP ASVS allows, and the default.
    pub const RECOMMENDED: Self = Self(10);

    /// `minutes` as a lifetime, or `None` outside [`MIN`](Self::MIN)..=[`MAX`](Self::MAX).
    #[must_use]
    pub const fn minutes(minutes: u8) -> Option<Self> {
        if minutes >= Self::MIN && minutes <= Self::MAX {
            Some(Self(minutes))
        } else {
            None
        }
    }

    /// The lifetime in minutes.
    #[must_use]
    pub const fn as_minutes(self) -> u8 {
        self.0
    }
}

impl Default for LinkLifetime {
    fn default() -> Self {
        Self::RECOMMENDED
    }
}

impl TryFrom<u8> for LinkLifetime {
    type Error = String;

    fn try_from(minutes: u8) -> Result<Self, Self::Error> {
        Self::minutes(minutes).ok_or_else(|| {
            format!(
                "a magic link works between {} and {} minutes, not {minutes}",
                Self::MIN,
                Self::MAX
            )
        })
    }
}

impl From<LinkLifetime> for u8 {
    fn from(lifetime: LinkLifetime) -> Self {
        lifetime.0
    }
}

/// How people sign in to this installation, as its super admin chose; stored application-wide under
/// `authentication_methods`.
///
/// Read it with [`Methods::current`]. A setting that can't be read is taken in its safe direction, never in the one
/// that opens something: see [`current`](Self::current). The `with_` functions give changed settings and keep
/// registration and email verification together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "AuthenticationMethods"))]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a setting of its own, switched on its own page, not states of one thing"
)]
pub struct Methods {
    /// Whether anyone may create an account. Only together with `email_verification`.
    registration: bool,
    /// Whether a new account confirms its address before it signs in.
    email_verification: bool,
    /// Whether a forgotten password can be reset by mail.
    password_reset: bool,
    /// Whether accounts use a second factor.
    two_factor: TwoFactor,
    /// Whether the accounts that manage others need a second factor, even while it is optional for everyone else.
    /// Which accounts those are, the application tells.
    managers_need_second_factor: bool,
    /// Who may sign in with a link sent by mail.
    magic_link: MagicLink,
    /// How long such a link works, in minutes.
    #[cfg_attr(feature = "typescript", ts(as = "u8"))]
    magic_link_minutes: LinkLifetime,
    /// Whether an account's owner gets a mail when it signs in on a device it wasn't signed in on before.
    new_device_mail: bool,
    /// Whether people may add passkeys and sign in with them without a password. A build without the `passkeys`
    /// feature reads it as off and leaves it out, so no client shows a switch for something it can't have.
    #[cfg_attr(not(feature = "passkeys"), serde(skip_serializing))]
    #[cfg_attr(feature = "typescript", ts(as = "Option<bool>", optional))]
    passkeys: bool,
    /// How people sign in with each provider, by its name, such as `google`; one that isn't here is off.
    social: BTreeMap<String, SocialLogin>,
}

/// A change to the [`Methods`] that opens something; [`Methods::loosens`] names them. Each one needs the person who
/// saves it to confirm who they are, and goes into the security log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Loosening {
    /// A second factor is no longer required of everyone.
    SecondFactorNoLongerRequired,
    /// Nobody can set up a second factor any more.
    SecondFactorOff,
    /// The accounts that manage others no longer need a second factor.
    ManagersNoLongerNeedSecondFactor,
    /// Anyone may now create an account.
    RegistrationOpened,
    /// A forgotten password can be reset by mail again: the mailbox alone then opens an account without a second
    /// factor.
    PasswordResetOn,
    /// The owner no longer gets a mail when their account signs in on a new device, the warning before an attack.
    NewDeviceMailOff,
    /// Magic links now sign in accounts without a second factor, too.
    MagicLinkForEveryone,
    /// Magic links now work longer than the recommended 10 minutes.
    MagicLinkLongerThanRecommended,
    /// People may now sign in with a provider they couldn't sign in with before.
    SocialLoginOn,
    /// A provider is now trusted: the account's own second factor isn't asked for after it.
    SocialLoginTrusted,
}

impl Default for Methods {
    fn default() -> Self {
        Self {
            registration: false,
            email_verification: true,
            password_reset: true,
            two_factor: TwoFactor::Optional,
            managers_need_second_factor: true,
            magic_link: MagicLink::Off,
            magic_link_minutes: LinkLifetime::RECOMMENDED,
            new_device_mail: true,
            passkeys: false,
            social: BTreeMap::new(),
        }
    }
}

/// The message for a change that opens something, saved without sudo, such as with an API token.
pub const LOOSENING_NEEDS_SUDO: &str = "Opening a sign-in setting needs the password confirmed in the browser.";

/// The message for switching the second factor off while those who manage others need one: none of them could set
/// one up, and each would be held back from everything.
pub const OFF_WHILE_MANAGERS_NEED_IT: &str =
    "Two-factor sign-in can't be off while those who manage accounts need it. Switch that off first.";

/// The message for switching passkeys on where they can't work: the package was built without its `passkeys` feature,
/// or `APP_URL` can't have any.
pub const PASSKEYS_UNAVAILABLE: &str =
    "Passkeys need the passkeys feature, and APP_URL on HTTPS with a domain name or on localhost while developing.";

/// The message for switching a provider on whose client ID and secret the installation doesn't have.
pub const SOCIAL_NOT_CONFIGURED: &str =
    "Signing in with :provider needs its client ID and secret: set :prefix_CLIENT_ID and :prefix_CLIENT_SECRET.";

/// The message for switching a provider on while the session's cookie doesn't come along on the way back from it.
pub const SOCIAL_NEEDS_LAX_COOKIES: &str =
    "Signing in with :provider needs SESSION_SAME_SITE=lax: a strict cookie doesn't come back from it.";

/// The message for a provider the application doesn't have.
pub const SOCIAL_UNKNOWN: &str = "This application has no provider called :provider.";

/// Whether passkeys can work here: the package was built with them, and `APP_URL` is an address they work at.
#[cfg(feature = "passkeys")]
pub(crate) fn passkeys_available() -> bool {
    crate::passkeys::party().is_some()
}

/// Whether passkeys can work here: never, as the package was built without them.
#[cfg(not(feature = "passkeys"))]
pub(crate) const fn passkeys_available() -> bool {
    false
}

impl Methods {
    /// The settings as stored; read from the store once per request however often asked.
    ///
    /// Never stored, they are the [defaults](Default): registration, magic links and passkeys off, a second factor
    /// optional for everyone and required of those who manage others, a new device mailed about. A setting a later
    /// version added and this installation never stored is its default, too.
    ///
    /// A setting that is stored but can't be read, such as one written by hand or by a newer version, is taken in its
    /// safe direction, with a warning in the log: registration, magic links and passkeys off, a second factor required
    /// of everyone and of those who manage others, a magic link 10 minutes, verification and the new-device mail on.
    /// Settings that can't be read at all, or that were stored once and are gone, are all taken that way. Registration
    /// without email verification is taken as registration off. Nothing is written back until the settings are saved.
    ///
    /// # Errors
    ///
    /// When the feature store can't be read.
    pub async fn current() -> laravel::Result<Self> {
        let stored = feature::value(methods).await?;
        if !feature::active(methods_stored).await? {
            // Noted only once the settings are stored, by this or an earlier read: a request reading them for the first
            // time at the same moment would otherwise take the note for settings that are gone.
            feature::activate(methods_stored).await?;
        }

        Ok(Self::read(stored))
    }

    /// The settings as they act now: as [`current`](Self::current), with resetting a password, registering and links to
    /// sign in off while the application says mail doesn't go out
    /// ([`mail_works`](crate::AuthenticationServiceProvider::mail_works)), and a provider off that can't work here, such
    /// as one without its client ID and secret.
    ///
    /// # Errors
    ///
    /// When the feature store can't be read, or the application's check fails.
    pub async fn in_effect() -> laravel::Result<Self> {
        let stored = Self::current().await?.with_working_providers().await?;
        if crate::MailWorks::now().await? {
            return Ok(stored);
        }

        Ok(Self {
            registration: false,
            password_reset: false,
            magic_link: MagicLink::Off,
            ..stored
        })
    }

    /// These settings with every provider off that can't work here.
    pub(crate) async fn with_working_providers(mut self) -> laravel::Result<Self> {
        if !self.social.is_empty() {
            let providers = laravel::resolve::<SocialProviders>().await?;
            self.social.retain(|name, _| providers.obstacle(name).is_none());
        }

        Ok(self)
    }

    /// Whether anyone may create an account; only ever together with [`email_verification`](Self::email_verification).
    #[must_use]
    pub const fn registration(&self) -> bool {
        self.registration
    }

    /// Whether a new account confirms its address before it signs in.
    #[must_use]
    pub const fn email_verification(&self) -> bool {
        self.email_verification
    }

    /// Whether a forgotten password can be reset by mail.
    #[must_use]
    pub const fn password_reset(&self) -> bool {
        self.password_reset
    }

    /// Whether accounts use a second factor.
    #[must_use]
    pub const fn two_factor(&self) -> TwoFactor {
        self.two_factor
    }

    /// Whether the accounts that manage others need a second factor, even while it is optional for everyone else.
    #[must_use]
    pub const fn managers_need_second_factor(&self) -> bool {
        self.managers_need_second_factor
    }

    /// Who may sign in with a link sent by mail.
    #[must_use]
    pub const fn magic_link(&self) -> MagicLink {
        self.magic_link
    }

    /// How long such a link works.
    #[must_use]
    pub const fn magic_link_minutes(&self) -> LinkLifetime {
        self.magic_link_minutes
    }

    /// Whether an account's owner gets a mail when it signs in on a device it wasn't signed in on before.
    #[must_use]
    pub const fn new_device_mail(&self) -> bool {
        self.new_device_mail
    }

    /// These settings with registration open or closed; opening it switches email verification on.
    #[must_use]
    pub fn with_registration(self, open: bool) -> Self {
        Self {
            registration: open,
            email_verification: self.email_verification || open,
            ..self
        }
    }

    /// These settings with email verification on or off; switching it off closes registration.
    #[must_use]
    pub fn with_email_verification(self, on: bool) -> Self {
        Self {
            email_verification: on,
            registration: self.registration && on,
            ..self
        }
    }

    /// Whether people may add passkeys and sign in with them without a password. Passkeys added before keep working
    /// as a second factor and for confirming who one is while this is off: switching it off never removes a factor.
    #[must_use]
    pub const fn passkeys(&self) -> bool {
        self.passkeys
    }

    /// These settings with passkeys on or off.
    #[must_use]
    pub fn with_passkeys(self, on: bool) -> Self {
        Self { passkeys: on, ..self }
    }

    /// How people sign in with `provider`, such as `google`.
    #[must_use]
    pub fn social_login(&self, provider: &str) -> SocialLogin {
        self.social.get(provider).copied().unwrap_or_default()
    }

    /// The providers people may sign in with, by name, and how.
    pub fn social_logins(&self) -> impl Iterator<Item = (&str, SocialLogin)> {
        self.social.iter().map(|(name, login)| (name.as_str(), *login))
    }

    /// These settings with signing in with `provider`, such as `google`, as `login` says.
    #[must_use]
    pub fn with_social_login(mut self, provider: impl Into<String>, login: SocialLogin) -> Self {
        let provider = provider.into();
        if login == SocialLogin::Off {
            self.social.remove(&provider);
        } else {
            self.social.insert(provider, login);
        }

        self
    }

    /// These settings with resetting a forgotten password by mail on or off.
    #[must_use]
    pub fn with_password_reset(self, on: bool) -> Self {
        Self {
            password_reset: on,
            ..self
        }
    }

    /// These settings with `two_factor`.
    #[must_use]
    pub fn with_two_factor(self, two_factor: TwoFactor) -> Self {
        Self { two_factor, ..self }
    }

    /// These settings with a second factor needed, or not, of the accounts that manage others.
    #[must_use]
    pub fn with_managers_need_second_factor(self, needed: bool) -> Self {
        Self {
            managers_need_second_factor: needed,
            ..self
        }
    }

    /// These settings with `magic_link`.
    #[must_use]
    pub fn with_magic_link(self, magic_link: MagicLink) -> Self {
        Self { magic_link, ..self }
    }

    /// These settings with magic links working `lifetime`.
    #[must_use]
    pub fn with_magic_link_minutes(self, lifetime: LinkLifetime) -> Self {
        Self {
            magic_link_minutes: lifetime,
            ..self
        }
    }

    /// These settings with the new-device mail on or off.
    #[must_use]
    pub fn with_new_device_mail(self, on: bool) -> Self {
        Self {
            new_device_mail: on,
            ..self
        }
    }

    /// Stores these settings, saved by the person who confirmed who they are with `sudo`, in one transaction with what
    /// it dispatches: [`SettingsChanged`] when they differ, and for each change that opens something an entry in their
    /// security log and [`SettingLoosened`]. The transaction holds their account first, as every change to it does: the
    /// entry needs its row. Then it holds the stored settings, as every save does, and compares with them as they are
    /// stored then, not as the request read them before: a save at the same moment waits, and a change that opens what
    /// the other just closed is logged as such. A feature store outside the database, such as `memory`, has nothing to
    /// hold: there two saves at the same moment aren't held apart.
    ///
    /// # Errors
    ///
    /// [`PASSKEYS_UNAVAILABLE`] on `passkeys` for switching passkeys on while `APP_URL` can't
    /// have them, and `passkeys::NEED_SERVER_SESSIONS` while sessions are kept in their cookie; when the feature store
    /// can't be read or written, or when the database can't hold the account or the settings, such as for a deadlock
    /// or a lock it waited too long for.
    pub async fn save<U: AuthenticationUser>(self, sudo: &Sudo<'_, U>, request: &Request) -> laravel::Result<()> {
        let saver = Saver::Confirmed {
            by: sudo.user().auth_id(),
            origin: Origin::of(request),
        };
        Self::save_onto(|_| Ok(self), saver).await?.or_needs_sudo()?;

        Ok(())
    }

    /// Stores these settings when nobody confirmed who they are, such as for a request with an API token: only when
    /// they open nothing (OWASP ASVS 6.1.3), compared with the settings as they are stored once held, as
    /// [`save`](Self::save) holds them. A stolen token can make sign-in stricter, never weaker, not even by saving
    /// settings it read before another saved stricter ones. When they differ, [`SettingsChanged`] is dispatched in the
    /// same transaction.
    ///
    /// # Errors
    ///
    /// `403` with [`LOOSENING_NEEDS_SUDO`] for a change that opens something, and nothing is stored;
    /// [`PASSKEYS_UNAVAILABLE`] on `passkeys` for switching passkeys on while `APP_URL` can't have
    /// them, and `passkeys::NEED_SERVER_SESSIONS` while sessions are kept in their cookie; when the feature store
    /// can't be read or written, or the database can't hold the settings.
    pub async fn save_without_sudo(self) -> laravel::Result<()> {
        Self::save_onto(|_| Ok(self), Saver::Unconfirmed)
            .await?
            .or_needs_sudo()?;

        Ok(())
    }

    /// Applies `change` to the settings as stored once they are held, and stores the result, saved by the person who
    /// confirmed who they are with `sudo`; returns what it stored. As [`save`](Self::save), with one difference:
    /// `change` sees the settings another save stored while this one waited, so that a change of one setting keeps what
    /// that save did to the others. Two saves at the same moment that change different settings both stay.
    ///
    /// `change` runs once, while the settings are held: a save isn't started over after a deadlock, it fails.
    ///
    /// # Errors
    ///
    /// As [`save`](Self::save).
    pub async fn update<U: AuthenticationUser>(
        change: impl FnOnce(Self) -> Self,
        sudo: &Sudo<'_, U>,
        request: &Request,
    ) -> laravel::Result<Self> {
        let saver = Saver::Confirmed {
            by: sudo.user().auth_id(),
            origin: Origin::of(request),
        };

        Self::save_onto(|stored| Ok(change(stored)), saver)
            .await?
            .or_needs_sudo()
    }

    /// Applies `change` to the settings as stored once they are held, and stores the result when nobody confirmed who
    /// they are, such as for a request with an API token; returns what it stored. As
    /// [`save_without_sudo`](Self::save_without_sudo), with one difference: `change` sees the settings another save
    /// stored while this one waited. Two tokens that make different settings stricter at the same moment both stay,
    /// where with `save_without_sudo` the later would put back what it read before and be refused.
    ///
    /// `change` runs once, while the settings are held: a save isn't started over after a deadlock, it fails.
    ///
    /// # Errors
    ///
    /// As [`save_without_sudo`](Self::save_without_sudo): `403` with [`LOOSENING_NEEDS_SUDO`] when what `change` makes
    /// opens something, and nothing is stored.
    pub async fn update_without_sudo(change: impl FnOnce(Self) -> Self) -> laravel::Result<Self> {
        Self::save_onto(|stored| Ok(change(stored)), Saver::Unconfirmed)
            .await?
            .or_needs_sudo()
    }

    /// Stores what `change` makes of the settings as they are stored, once held; refused when it opens something and
    /// nobody confirmed who they are, or when `change` refuses them.
    ///
    /// The settings are stored before the transaction, so that there is a row to hold: then two saves take turns, also
    /// when none was ever stored. On MySQL and MariaDB nothing is read in the transaction before the settings are
    /// held, so the read of them is its first and sees what the last save committed.
    ///
    /// Not started over after a deadlock: the request remembers the settings it wrote, and what dispatches its events
    /// can't be told apart from a second try.
    pub(crate) async fn save_onto(
        change: impl FnOnce(Self) -> laravel::Result<Self>,
        saver: Saver,
    ) -> laravel::Result<Saved> {
        Self::current().await?;
        db::transaction(async |_| {
            if let Saver::Confirmed { by, .. } = &saver {
                crate::account_lock::hold(*by).await?;
            }
            let before = Self::held().await?;
            let after = change(before.clone())?;
            let opened = after.loosens(&before);
            let (by, origin) = match &saver {
                Saver::Confirmed { by, origin } => (*by, origin),
                Saver::Unconfirmed if opened.is_empty() => {
                    after.store(&before).await?;
                    return Ok(Saved::Stored(after));
                }
                Saver::Unconfirmed => return Ok(Saved::OpensWithoutSudo),
            };
            after.store(&before).await?;

            for what in opened {
                tracing::warn!(by, ?what, "A sign-in setting was opened.");
                security_log::record(by, Kind::SettingLoosened, origin).await?;
                SettingLoosened { what, by }.dispatch().await?;
            }

            Ok(Saved::Stored(after))
        })
        .await
    }

    /// The settings as stored, held until the transaction ends, so that every save after waits for it.
    ///
    /// The `database` feature store keeps them in a row of its table, which this holds. Another store, such as the
    /// `memory` one for tests, has no row to hold: there two saves at the same moment aren't held apart, and the
    /// settings are those the request read.
    async fn held() -> laravel::Result<Self> {
        let Some(rows) = feature_rows() else {
            return Self::current().await;
        };
        let stored: Option<String> = rows
            .filter(col("name").eq(METHODS) & col("scope").eq(Global.feature_key().as_str()))
            .lock_for_update()
            .value("value")
            .await?;

        // Stored before the transaction began: gone since, they were stored once.
        Ok(Self::from_store(stored.as_deref(), true))
    }

    /// The settings as the `database` feature store has them at this moment, not as the request read them before;
    /// with another store those the request read.
    ///
    /// For a decision in a transaction that may be started over: what an attempt read through
    /// [`current`](Self::current) stays remembered after its rollback. It writes nothing, also where nothing is stored.
    ///
    /// # Errors
    ///
    /// When the feature store can't be read.
    pub(crate) async fn stored_now() -> laravel::Result<Self> {
        let Some(rows) = feature_rows() else {
            return Self::current().await;
        };
        let stored: Vec<(String, String)> = rows
            .filter(col("name").is_in([METHODS, METHODS_STORED]) & col("scope").eq(Global.feature_key().as_str()))
            .select(["name", "value"])
            .get()
            .await?;
        let value_of = |name: &str| {
            stored
                .iter()
                .find(|(stored_name, _)| stored_name == name)
                .map(|(_, value)| value.as_str())
        };

        Ok(Self::from_store(
            value_of(METHODS),
            value_of(METHODS_STORED) == Some("true"),
        ))
    }

    /// The settings from the text the feature store keeps, as [`current`](Self::current) reads them: none stored are
    /// the defaults, unless they were `stored_once`, and anything that isn't JSON closes everything.
    fn from_store(stored: Option<&str>, stored_once: bool) -> Self {
        match stored {
            Some(text) => Self::read(serde_json::from_str(text).ok()),
            None if stored_once => Self::read(Some(Value::from(UNREADABLE))),
            None => Self::read(Some(Value::Object(Map::new()))),
        }
    }

    /// Stores these settings in place of `before` and dispatches [`SettingsChanged`] if they differ; inside the
    /// caller's transaction.
    async fn store(&self, before: &Self) -> laravel::Result<()> {
        if self.holds_back_managers() {
            invalid!(two_factor => lang::get!(OFF_WHILE_MANAGERS_NEED_IT));
        }
        if self.passkeys && !before.passkeys && !passkeys_available() {
            invalid!(passkeys => lang::get!(PASSKEYS_UNAVAILABLE));
        }
        #[cfg(feature = "passkeys")]
        if self.passkeys && !before.passkeys && !crate::passkeys::sessions_hold_ceremonies() {
            invalid!(passkeys => lang::get!(crate::passkeys::NEED_SERVER_SESSIONS));
        }

        self.refuse_social_that_cannot_work(before).await?;

        feature::activate_with(methods, serde_json::to_value(self)?).await?;
        if self != before {
            SettingsChanged {
                before: before.clone(),
                after: self.clone(),
            }
            .dispatch()
            .await?;
        }

        Ok(())
    }

    /// Refuses a provider switched on since `before` that can't work here.
    async fn refuse_social_that_cannot_work(&self, before: &Self) -> laravel::Result<()> {
        let added = self.social.keys().filter(|name| !before.social.contains_key(*name));
        let providers = laravel::resolve::<SocialProviders>().await?;
        for name in added {
            let provider = providers.label(name);
            let message = match providers.obstacle(name) {
                None => continue,
                Some(Obstacle::Unknown) => lang::get!(SOCIAL_UNKNOWN, provider = name),
                Some(Obstacle::NotConfigured) => lang::get!(
                    SOCIAL_NOT_CONFIGURED,
                    provider = provider,
                    prefix = Social::env_prefix(name)
                ),
                Some(Obstacle::StrictCookies) => lang::get!(SOCIAL_NEEDS_LAX_COOKIES, provider = provider),
            };
            invalid!(social => message);
        }

        Ok(())
    }

    /// The changes from `before` to these settings that open something, in the order of [`Loosening`].
    #[must_use]
    pub fn loosens(&self, before: &Self) -> Vec<Loosening> {
        #[expect(
            clippy::unneeded_field_pattern,
            reason = "naming every setting is the point: a new one must say whether changing it opens something"
        )]
        let Self {
            registration,
            // Switching it off closes registration, the only thing it guards, so it opens nothing.
            email_verification: _,
            password_reset,
            two_factor,
            managers_need_second_factor,
            magic_link,
            magic_link_minutes,
            new_device_mail,
            // Neither way opens anything: on brings a sign-in with both factors at once, off closes one.
            passkeys: _,
            social,
        } = self;

        let mut opened = Vec::new();
        if before.two_factor == TwoFactor::Required && *two_factor != TwoFactor::Required {
            opened.push(Loosening::SecondFactorNoLongerRequired);
        }
        if before.two_factor != TwoFactor::Off && *two_factor == TwoFactor::Off {
            opened.push(Loosening::SecondFactorOff);
        }
        if before.managers_need_second_factor && !managers_need_second_factor {
            opened.push(Loosening::ManagersNoLongerNeedSecondFactor);
        }
        if before.magic_link != MagicLink::Everyone && *magic_link == MagicLink::Everyone {
            opened.push(Loosening::MagicLinkForEveryone);
        }
        if *magic_link_minutes > LinkLifetime::RECOMMENDED && *magic_link_minutes > before.magic_link_minutes {
            opened.push(Loosening::MagicLinkLongerThanRecommended);
        }
        if !before.registration && *registration {
            opened.push(Loosening::RegistrationOpened);
        }
        if !before.password_reset && *password_reset {
            opened.push(Loosening::PasswordResetOn);
        }
        if before.new_device_mail && !new_device_mail {
            opened.push(Loosening::NewDeviceMailOff);
        }

        if social.keys().any(|name| before.social_login(name) == SocialLogin::Off) {
            opened.push(Loosening::SocialLoginOn);
        }
        let trusted_anew = |(name, login): (&String, &SocialLogin)| {
            *login == SocialLogin::Trusted && before.social_login(name) != *login
        };
        if social.iter().any(trusted_anew) {
            opened.push(Loosening::SocialLoginTrusted);
        }

        opened
    }

    /// The settings in their safe direction, for settings that can't be read.
    fn closed() -> Self {
        Self {
            registration: false,
            email_verification: true,
            password_reset: true,
            two_factor: TwoFactor::Required,
            managers_need_second_factor: true,
            magic_link: MagicLink::Off,
            magic_link_minutes: LinkLifetime::RECOMMENDED,
            new_device_mail: true,
            passkeys: false,
            social: BTreeMap::new(),
        }
    }

    /// Whether these settings require a second factor of those who manage others, yet let nobody set one up.
    const fn holds_back_managers(&self) -> bool {
        self.managers_need_second_factor && matches!(self.two_factor, TwoFactor::Off)
    }

    fn read(stored: Option<Value>) -> Self {
        let Some(Value::Object(stored)) = stored else {
            if stored.as_ref().and_then(Value::as_str) == Some(UNREADABLE) {
                tracing::warn!(
                    "The sign-in settings were stored once, but can't be read now, so they are taken in their safe direction until they are saved."
                );
            } else {
                tracing::warn!(
                    ?stored,
                    "The sign-in settings can't be read, so they are taken in their safe direction until they are saved."
                );
            }
            return Self::closed();
        };

        let defaults = Self::default();
        let closed = Self::closed();
        let entries = Entries(&stored);
        let read = Self {
            registration: entries.get("registration", defaults.registration, closed.registration),
            email_verification: entries.get(
                "email_verification",
                defaults.email_verification,
                closed.email_verification,
            ),
            password_reset: entries.get("password_reset", defaults.password_reset, closed.password_reset),
            two_factor: entries.get("two_factor", defaults.two_factor, closed.two_factor),
            managers_need_second_factor: entries.get(
                "managers_need_second_factor",
                defaults.managers_need_second_factor,
                closed.managers_need_second_factor,
            ),
            magic_link: entries.get("magic_link", defaults.magic_link, closed.magic_link),
            magic_link_minutes: entries.get(
                "magic_link_minutes",
                defaults.magic_link_minutes,
                closed.magic_link_minutes,
            ),
            new_device_mail: entries.get("new_device_mail", defaults.new_device_mail, closed.new_device_mail),
            passkeys: cfg!(feature = "passkeys") && entries.get("passkeys", defaults.passkeys, closed.passkeys),
            social: entries.social(),
        };

        let read = if read.holds_back_managers() {
            tracing::warn!(
                "The second factor is stored as off while those who manage accounts need one, so it is taken as optional."
            );
            Self {
                two_factor: TwoFactor::Optional,
                ..read
            }
        } else {
            read
        };
        if read.registration && !read.email_verification {
            tracing::warn!("Registration is stored as open without email verification, so it is taken as closed.");
            return Self {
                registration: false,
                ..read
            };
        }

        read
    }
}

/// The stored settings, read one by one.
struct Entries<'a>(&'a Map<String, Value>);

impl Entries<'_> {
    /// The setting stored as `name`: `missing` when it isn't stored, `unreadable` when it can't be read.
    fn get<T: DeserializeOwned>(&self, name: &str, missing: T, unreadable: T) -> T {
        let Some(stored) = self.0.get(name) else {
            return missing;
        };

        T::deserialize(stored).unwrap_or_else(|error| {
            tracing::warn!(%name, %stored, %error, "A sign-in setting can't be read, so it is taken in its safe direction until it is saved.");
            unreadable
        })
    }

    /// How people sign in with each provider, each read on its own: one that can't be read is off, and closes no other.
    fn social(&self) -> BTreeMap<String, SocialLogin> {
        let stored: Map<String, Value> = self.get("social", Map::new(), Map::new());
        let logins = Entries(&stored);

        stored
            .keys()
            .map(|name| (name.clone(), logins.get(name, SocialLogin::Off, SocialLogin::Off)))
            .filter(|(_, login)| *login != SocialLogin::Off)
            .collect()
    }
}

/// The name the feature store keeps the settings under.
const METHODS: &str = "authentication_methods";

/// The name the feature store keeps [`methods_stored`] under.
const METHODS_STORED: &str = "authentication_methods_stored";

/// The rows of the `database` feature store, on its connection; `None` for another store.
fn feature_rows() -> Option<db::Builder> {
    let config = &laravel::config().features;

    (config.store == StoreKind::Database)
        .then(|| db::table(config.table.as_str()).when_some(config.connection.clone(), db::Builder::connection))
}

/// Who saves the settings.
pub(crate) enum Saver {
    /// The person who confirmed who they are, from where their request came.
    Confirmed { by: i64, origin: Origin },
    /// Nobody confirmed who they are, such as for a request with an API token.
    Unconfirmed,
}

/// What became of a save.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Saved {
    /// These settings are stored.
    Stored(Methods),
    /// Nothing is stored: the change opens something, and nobody confirmed who they are.
    OpensWithoutSudo,
}

impl Saved {
    /// The stored settings, or `403` with [`LOOSENING_NEEDS_SUDO`] when nothing is stored.
    fn or_needs_sudo(self) -> laravel::Result<Methods> {
        match self {
            Self::Stored(stored) => Ok(stored),
            Self::OpensWithoutSudo => Err(laravel::abort_with(403, lang::get!(LOOSENING_NEEDS_SUDO))),
        }
    }
}

/// What takes the place of settings that were stored once but can't be read now, closing them until they are saved.
const UNREADABLE: &str = "unreadable";

// Kept as plain JSON, so that any JSON reaches `Methods::read`, which reads it setting by setting. The store asks this
// for settings it doesn't have and for settings it can't read as JSON, and stores what it returns in their place: only
// where none were ever stored does it give the defaults. Otherwise it answers with a value that closes everything, so
// no reader fails, not even one that reads every feature at once.
#[flag(name = "authentication_methods")]
async fn methods() -> laravel::Result<Option<Value>> {
    if feature::active(methods_stored).await? {
        return Ok(Some(Value::from(UNREADABLE)));
    }

    Ok(Some(Value::Object(Map::new())))
}

/// Whether settings were stored once, so that settings the store can't read are told apart from none at all.
#[flag(name = "authentication_methods_stored")]
fn methods_stored() -> bool {
    false
}
