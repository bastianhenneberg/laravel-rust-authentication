//! The package's mails to an account's owner, in their language, as plain text: each says what happened, what to do
//! if it wasn't them, and whom to reach (NIST SP 800-63B-4 §4.6).

use laravel::mail::{Mailable, Message};
use laravel::time::Timestamp;

use crate::devices::AgentAccess;
use crate::magic_link::code::MailCode;
use crate::security_log::Origin;
use crate::{LinkLifetime, Locale};

/// Whom an account's owner reaches when a mail tells of something they didn't do, if the application named someone.
#[derive(Debug, Clone, Default)]
pub struct SecurityContact(pub(crate) Option<String>);

impl SecurityContact {
    fn line(&self, locale: Locale) -> String {
        match (&self.0, locale) {
            (Some(contact), Locale::German) => format!("Bei Fragen erreichst du {contact}."),
            (Some(contact), Locale::English) => format!("If you have questions, reach {contact}."),
            (None, Locale::German) => "Bei Fragen wende dich an die Verwaltung dieser Anwendung.".to_owned(),
            (None, Locale::English) => "If you have questions, ask whoever looks after this application.".to_owned(),
        }
    }
}

/// When, in which browser and from which IP address something happened to the account.
#[derive(Debug)]
struct Seen {
    at: Timestamp,
    browser: String,
    ip: String,
}

impl Seen {
    fn now(origin: &Origin) -> Self {
        Self {
            at: laravel::now().into(),
            browser: describe(origin.user_agent()),
            ip: origin.ip().unwrap_or("?").to_owned(),
        }
    }

    /// The lines that tell it in a mail in `locale`.
    fn lines(&self, locale: Locale) -> String {
        let at = self.at.strftime("%Y-%m-%d %H:%M UTC");
        match locale {
            Locale::German => format!("Wann: {at}\nGerät: {}\nIP-Adresse: {}", self.browser, self.ip),
            Locale::English => format!("When: {at}\nDevice: {}\nIP address: {}", self.browser, self.ip),
        }
    }
}

/// Someone signed in to the account from a browser it never signed in from before.
#[derive(Debug)]
pub struct NewDeviceSignIn {
    locale: Locale,
    seen: Seen,
    contact: SecurityContact,
}

impl NewDeviceSignIn {
    pub(crate) fn new(locale: Locale, origin: &Origin, contact: SecurityContact) -> Self {
        Self {
            locale,
            seen: Seen::now(origin),
            contact,
        }
    }
}

impl Mailable for NewDeviceSignIn {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Anmeldung von einem neuen Gerät",
                format!(
                    "Jemand hat sich gerade von einem Gerät bei deinem Konto angemeldet, das es noch nicht kannte.\n\n\
                     {}\n\n\
                     Warst du das, ist nichts zu tun.\n\n\
                     Warst du es nicht, ändere sofort dein Passwort: Das meldet jedes andere Gerät ab.\n\n{}",
                    self.seen.lines(self.locale),
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "Sign-in from a new device",
                format!(
                    "Someone just signed in to your account from a device it didn't know yet.\n\n\
                     {}\n\n\
                     If it was you, there is nothing to do.\n\n\
                     If it wasn't you, change your password now: that signs out every other device.\n\n{}",
                    self.seen.lines(self.locale),
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// A browser the account signed in from typed a wrong password ten times in a row, and counts as new now.
#[derive(Debug)]
pub struct ForgottenDevice {
    locale: Locale,
    seen: Seen,
    contact: SecurityContact,
}

impl ForgottenDevice {
    pub(crate) fn new(locale: Locale, origin: &Origin, contact: SecurityContact) -> Self {
        Self {
            locale,
            seen: Seen::now(origin),
            contact,
        }
    }
}

impl Mailable for ForgottenDevice {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Ein bekanntes Gerät hat zehnmal falsch getippt",
                format!(
                    "Ein Gerät, das bei deinem Konto schon angemeldet war, hat zehnmal hintereinander ein falsches \
                     Passwort eingegeben. Es gilt jetzt als neues Gerät.\n\n\
                     {}\n\n\
                     Warst du das, melde dich einfach mit dem richtigen Passwort an.\n\n\
                     Warst du es nicht, hat jemand dieses Gerät oder sein Cookie: Wähle ein neues Passwort.\n\n{}",
                    self.seen.lines(self.locale),
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "A known device typed ten wrong passwords",
                format!(
                    "A device that signed in to your account before typed a wrong password ten times in a row. It \
                     counts as a new device now.\n\n\
                     {}\n\n\
                     If it was you, just sign in with the right password.\n\n\
                     If it wasn't you, someone has this device or its cookie: choose a new password.\n\n{}",
                    self.seen.lines(self.locale),
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// New devices are locked out of the account after 100 wrong passwords in a row.
#[derive(Debug)]
pub struct NewDevicesLockedOut {
    locale: Locale,
    contact: SecurityContact,
}

impl NewDevicesLockedOut {
    pub(crate) fn new(locale: Locale, contact: SecurityContact) -> Self {
        Self { locale, contact }
    }
}

impl Mailable for NewDevicesLockedOut {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Anmeldung von neuen Geräten gesperrt",
                format!(
                    "Bei deinem Konto wurde 100 Mal hintereinander ein falsches Passwort eingegeben, von Geräten, mit \
                     denen du dich noch nie angemeldet hast. Darum meldet dein Passwort auf neuen Geräten jetzt \
                     niemanden mehr an.\n\n\
                     Auf Geräten, mit denen du dich schon angemeldet hast, geht es weiter wie bisher.\n\n\
                     Setze ein neues Passwort über „Passwort vergessen“, dann geht es auch auf neuen Geräten wieder. \
                     Wer dein Passwort erraten wollte, kennt es danach sicher nicht.\n\n{}",
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "Sign-in from new devices locked",
                format!(
                    "A wrong password was entered 100 times in a row for your account, from devices you never signed \
                     in with. So your password no longer signs anyone in on a new device.\n\n\
                     On devices you signed in with before, everything works as it did.\n\n\
                     Set a new password with \"Forgot password\" to sign in on new devices again. Whoever tried to \
                     guess your password then surely doesn't know it.\n\n{}",
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// The codes from sign-in mails no longer sign in to the account, after 100 wrong ones in a row.
#[derive(Debug)]
pub struct CodesFromMailStopped {
    locale: Locale,
    contact: SecurityContact,
}

impl CodesFromMailStopped {
    pub(crate) fn new(locale: Locale, contact: SecurityContact) -> Self {
        Self { locale, contact }
    }
}

impl Mailable for CodesFromMailStopped {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Codes aus der Mail gesperrt",
                format!(
                    "Bei deinem Konto wurde 100 Mal hintereinander ein falscher Code aus einer Anmelde-Mail \
                     eingegeben. Darum melden Codes aus solchen Mails jetzt niemanden mehr an, bis du dich wieder \
                     anmeldest, egal wie, etwa mit dem Link aus einer solchen Mail oder mit deinem Passwort.\n\n\
                     Hast du diese Mails nicht angefordert, kennt jemand deine Adresse und versucht, sich als du \
                     anzumelden. Einen Code hat dabei niemand erraten, und sonst ist an deinem Konto nichts geändert.\n\n{}",
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "Codes from the mail stopped",
                format!(
                    "A wrong code from a sign-in mail was typed 100 times in a row for your account. So codes from \
                     such mails no longer sign anyone in, until you sign in again in any way, such as with the link \
                     from such a mail or with your password.\n\n\
                     If you didn't ask for those mails, someone knows your address and is trying to sign in as you. \
                     Nobody guessed a code, and nothing else about your account changed.\n\n{}",
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// A link to choose a new password, for 60 minutes.
pub struct ResetPasswordLink {
    locale: Locale,
    url: String,
    contact: SecurityContact,
}

/// Without the link, which sets the account's password.
impl std::fmt::Debug for ResetPasswordLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetPasswordLink")
            .field("locale", &self.locale)
            .field("contact", &self.contact)
            .finish_non_exhaustive()
    }
}

impl ResetPasswordLink {
    pub(crate) fn new(locale: Locale, url: String, contact: SecurityContact) -> Self {
        Self { locale, url, contact }
    }
}

impl Mailable for ResetPasswordLink {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Neues Passwort wählen",
                format!(
                    "Für dein Konto wurde ein neues Passwort angefragt. Mit diesem Link wählst du es, 60 Minuten lang \
                     und einmal:\n\n{}\n\n\
                     Hast du nichts angefragt, ist nichts zu tun: Dein Passwort bleibt, wie es ist.\n\n{}",
                    self.url,
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "Choose a new password",
                format!(
                    "A new password was asked for your account. Choose it with this link, within 60 minutes and \
                     once:\n\n{}\n\n\
                     If you didn't ask, there is nothing to do: your password stays as it is.\n\n{}",
                    self.url,
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// A link to sign in with in place of the password, and a code to type in its place, for the minutes the settings say,
/// once, in the browser that asked for it.
pub struct MagicLinkMail {
    locale: Locale,
    url: String,
    code: MailCode,
    minutes: LinkLifetime,
    contact: SecurityContact,
}

/// Without the link and its code, which sign the account in.
impl std::fmt::Debug for MagicLinkMail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MagicLinkMail")
            .field("locale", &self.locale)
            .field("minutes", &self.minutes)
            .field("contact", &self.contact)
            .finish_non_exhaustive()
    }
}

impl MagicLinkMail {
    pub(crate) fn new(
        locale: Locale,
        url: String,
        code: MailCode,
        minutes: LinkLifetime,
        contact: SecurityContact,
    ) -> Self {
        Self {
            locale,
            url,
            code,
            minutes,
            contact,
        }
    }
}

impl Mailable for MagicLinkMail {
    fn build(&self) -> laravel::Result<Message> {
        let minutes = u8::from(self.minutes);
        let (subject, text) = match self.locale {
            Locale::German => (
                "Dein Link zum Anmelden",
                format!(
                    "Mit diesem Link meldest du dich an, {minutes} Minuten lang, einmal und nur in dem Browser, in dem \
                     du ihn angefordert hast:\n\n{}\n\n\
                     Liest du diese Mail nicht auf dem Gerät, mit dem du dich anmeldest, gib dort stattdessen diesen \
                     Code ein:\n\n{}\n\n\
                     Gib den Code nur auf {} ein, in dem Browser, in dem du gerade angefragt hast. Gib ihn nie an \
                     jemanden weiter, wir fragen nie danach: Wer dich darum bittet, will sich als du anmelden.\n\n\
                     Hast du zwei Faktoren eingerichtet, fragt die Seite danach noch nach deinem zweiten Faktor.\n\n\
                     Hast du keinen Link angefordert, hat jemand anderes deine Adresse eingegeben. Gib den Code \
                     niemandem, auch nicht, wenn jemand darum bittet; Link und Code verfallen von selbst.\n\n{}",
                    self.url,
                    self.code.as_str(),
                    host_of(&self.url),
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "Your link to sign in",
                format!(
                    "This link signs you in, within {minutes} minutes, once, and only in the browser you asked for it \
                     in:\n\n{}\n\n\
                     If you read this mail on another device than the one you sign in on, type this code there \
                     instead:\n\n{}\n\n\
                     Type the code only on {}, in the browser you just asked in. Never give it to anyone, we never \
                     ask for it: whoever asks you for it wants to sign in as you.\n\n\
                     If you set up a second factor, the page asks for it after this.\n\n\
                     If you didn't ask for a link, someone else typed your address. Give the code to no one, also \
                     not when asked for it; the link and the code run out by themselves.\n\n{}",
                    self.url,
                    self.code.as_str(),
                    host_of(&self.url),
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// The host of `url`, where a code from the mail is to be typed.
fn host_of(url: &str) -> &str {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    after_scheme.split(['/', '?', '#']).next().unwrap_or(after_scheme)
}

/// The account's password signed in, but attackers know it: it is among the most common ones or appeared in a data
/// breach. A link to choose a new one, as [`ResetPasswordLink`] has it.
pub struct KnownPasswordLink {
    locale: Locale,
    url: String,
    contact: SecurityContact,
}

/// Without the link, which sets the account's password.
impl std::fmt::Debug for KnownPasswordLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnownPasswordLink")
            .field("locale", &self.locale)
            .field("contact", &self.contact)
            .finish_non_exhaustive()
    }
}

impl KnownPasswordLink {
    pub(crate) fn new(locale: Locale, url: String, contact: SecurityContact) -> Self {
        Self { locale, url, contact }
    }
}

impl Mailable for KnownPasswordLink {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Dein Passwort ist bekannt geworden",
                format!(
                    "Gerade hat jemand dein richtiges Passwort eingegeben. Es gehört zu den häufigsten oder kam in \
                     einem Datenleck vor, darum probieren Angreifer es zuerst. Wir haben die Anmeldung angehalten; die \
                     Seite sagt dazu nur, die Angaben stimmten nicht, damit ein Fremder nichts erfährt. Es meldet dich \
                     erst wieder an, wenn du mit diesem Link ein neues gewählt hast, 60 Minuten lang und einmal:\n\n{}\n\n\
                     Hast du mehrere solcher Mails, nimm den Link aus der neuesten.\n\n\
                     Warst du es nicht, wähle trotzdem ein neues: Dann kennt jemand anderes dein Passwort.\n\n{}",
                    self.url,
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "Your password became known",
                format!(
                    "Someone just typed your right password. It is among the most common ones or appeared in a data \
                     breach, so attackers try it first. We stopped the sign-in; the page only said the details didn't \
                     match, so a stranger learns nothing. It signs you in again only once you chose a new one with \
                     this link, within 60 minutes and once:\n\n{}\n\n\
                     If you have several of these mails, use the link from the newest.\n\n\
                     If it wasn't you, choose a new one all the same: then someone else knows your password.\n\n{}",
                    self.url,
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// The account's password was changed: by its owner, or by whoever had its mail.
#[derive(Debug)]
pub struct PasswordChangedNotice {
    locale: Locale,
    seen: Seen,
    contact: SecurityContact,
    linked: Vec<String>,
    agents: AgentAccess,
}

impl PasswordChangedNotice {
    /// `linked` names the providers of the account's linked accounts, which sign in without the new password.
    pub(crate) fn new(
        locale: Locale,
        origin: &Origin,
        contact: SecurityContact,
        linked: Vec<String>,
        agents: AgentAccess,
    ) -> Self {
        Self {
            locale,
            seen: Seen::now(origin),
            contact,
            linked,
            agents,
        }
    }

    /// That the linked accounts go on signing in, for an owner who doesn't know them: whoever had the address before
    /// may have linked one.
    fn linked_accounts(&self) -> String {
        if self.linked.is_empty() {
            return String::new();
        }
        let providers = self.linked.join(", ");
        match self.locale {
            Locale::German => format!(
                "\n\nWeiterhin verknüpft: {providers}. Damit meldet man sich auch ohne dieses Passwort an. Kennst du \
                 ein verknüpftes Konto nicht, trenne es unter Sicherheit in deinem Profil."
            ),
            Locale::English => format!(
                "\n\nStill linked: {providers}. That signs in without this password, too. If you don't know a linked \
                 account, unlink it under Security in your profile."
            ),
        }
    }
}

impl Mailable for PasswordChangedNotice {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Dein Passwort wurde geändert",
                format!(
                    "Das Passwort deines Kontos wurde gerade geändert. Jedes andere Gerät ist damit abgemeldet.{}\n\n\
                     {}\n\n\
                     Warst du das, ist nichts zu tun.\n\n\
                     Warst du es nicht, wähle sofort über „Passwort vergessen“ ein neues: Dann ist auch dieses Gerät \
                     abgemeldet. Melde dich außerdem:\n\n{}",
                    agents_ended(self.locale, self.agents),
                    self.seen.lines(self.locale),
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "Your password was changed",
                format!(
                    "The password of your account was just changed. That signed out every other device.{}\n\n\
                     {}\n\n\
                     If it was you, there is nothing to do.\n\n\
                     If it wasn't you, choose a new one with \"Forgot password\" now: that signs out this device, \
                     too. And let someone know:\n\n{}",
                    agents_ended(self.locale, self.agents),
                    self.seen.lines(self.locale),
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new()
            .subject(subject)
            .text(format!("{text}{}", self.linked_accounts())))
    }
}

/// That the change ended the access of the account's agents, too, where the application says that it does; nothing
/// elsewhere.
const fn agents_ended(locale: Locale, agents: AgentAccess) -> &'static str {
    match locale {
        _ if !agents.ends_with_changes => "",
        Locale::German => " Hattest du Tokens oder verbundene Agenten, sind auch sie beendet.",
        Locale::English => " Any tokens and connected agents you had ended, too.",
    }
}

/// A link to confirm a sign-up, for 60 minutes, together with the password chosen for it.
pub struct ConfirmSignUp {
    locale: Locale,
    url: String,
    contact: SecurityContact,
}

impl std::fmt::Debug for ConfirmSignUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmSignUp")
            .field("locale", &self.locale)
            .field("contact", &self.contact)
            .finish_non_exhaustive()
    }
}

impl ConfirmSignUp {
    pub(crate) fn new(locale: Locale, url: String, contact: SecurityContact) -> Self {
        Self { locale, url, contact }
    }
}

impl Mailable for ConfirmSignUp {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Anmeldung bestätigen",
                format!(
                    "Mit dieser Adresse hat sich jemand angemeldet. Warst du das, bestätige es innerhalb von 60 Minuten \
                     mit diesem Link und dem Passwort, das du gewählt hast:\n\n{}\n\n\
                     Warst du es nicht, ist nichts zu tun: Ohne Bestätigung entsteht kein Konto.\n\n{}",
                    self.url,
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "Confirm your sign-up",
                format!(
                    "Someone signed up with this address. If it was you, confirm it within 60 minutes with this link \
                     and the password you chose:\n\n{}\n\n\
                     If it wasn't you, there is nothing to do: without a confirmation, no account comes about.\n\n{}",
                    self.url,
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// A code that confirms the address of someone who signs up with a provider that checked it, but doesn't host it.
pub struct SocialSignUpCode {
    locale: Locale,
    provider: String,
    code: MailCode,
    contact: SecurityContact,
}

/// Without the code, which confirms the address.
impl std::fmt::Debug for SocialSignUpCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocialSignUpCode")
            .field("locale", &self.locale)
            .field("provider", &self.provider)
            .field("contact", &self.contact)
            .finish_non_exhaustive()
    }
}

impl SocialSignUpCode {
    pub(crate) fn new(locale: Locale, provider: String, code: MailCode, contact: SecurityContact) -> Self {
        Self {
            locale,
            provider,
            code,
            contact,
        }
    }
}

impl Mailable for SocialSignUpCode {
    fn build(&self) -> laravel::Result<Message> {
        let (provider, code) = (&self.provider, self.code.as_str());
        let url = laravel::url::to("/");
        let site = host_of(&url);
        let (subject, text) = match self.locale {
            Locale::German => (
                "Dein Code zum Registrieren",
                format!(
                    "Jemand legt gerade auf {site} mit einem {provider}-Konto ein Konto mit dieser Adresse an. Warst \
                     du das, gib dort innerhalb von 10 Minuten diesen Code ein:\n\n{code}\n\n\
                     Gib ihn nie an jemanden weiter, wir fragen nie danach.\n\n\
                     Warst du es nicht, ist nichts zu tun: Ohne den Code entsteht kein Konto."
                ),
            ),
            Locale::English => (
                "Your code to sign up",
                format!(
                    "Someone is creating an account with this address on {site}, with a {provider} account. If it was \
                     you, type this code there within 10 minutes:\n\n{code}\n\n\
                     Never give it to anyone, we never ask for it.\n\n\
                     If it wasn't you, there is nothing to do: without the code, no account comes about."
                ),
            ),
        };

        Ok(Message::new()
            .subject(subject)
            .text(format!("{text}\n\n{}", self.contact.line(self.locale))))
    }
}

/// Someone signed up with an address that already has an account.
#[derive(Debug)]
pub struct AlreadyRegistered {
    locale: Locale,
    login: String,
    contact: SecurityContact,
}

impl AlreadyRegistered {
    pub(crate) fn new(locale: Locale, login: String, contact: SecurityContact) -> Self {
        Self { locale, login, contact }
    }
}

impl Mailable for AlreadyRegistered {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Du hast schon ein Konto",
                format!(
                    "Mit dieser Adresse hat sich gerade jemand angemeldet, aber zu ihr gibt es schon ein Konto. Melde \
                     dich einfach an; hast du das Passwort vergessen, setze dort ein neues:\n\n{}\n\n\
                     Warst du es nicht, ist nichts zu tun: An deinem Konto hat sich nichts geändert.\n\n{}",
                    self.login,
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "You already have an account",
                format!(
                    "Someone just signed up with this address, but it already has an account. Just sign in; if you \
                     forgot the password, set a new one there:\n\n{}\n\n\
                     If it wasn't you, there is nothing to do: nothing changed about your account.\n\n{}",
                    self.login,
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// The browser and system a user agent names, such as "Firefox on Linux", for a person to recognize.
pub(crate) fn describe(user_agent: Option<&str>) -> String {
    let Some(agent) = user_agent else {
        return "?".to_owned();
    };
    let browser = [
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]
    .into_iter()
    .find(|(mark, _)| agent.contains(mark))
    .map_or("?", |(_, name)| name);
    let system = [
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ]
    .into_iter()
    .find(|(mark, _)| agent.contains(mark))
    .map_or("?", |(_, name)| name);

    format!("{browser} / {system}")
}

/// What changed about an account's two-factor sign-in, for [`TwoFactorNotice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TwoFactorNews {
    /// It was switched on.
    Enabled,
    /// It was switched off.
    Disabled,
    /// Whoever looks after accounts switched it off.
    Reset,
    /// The account got new recovery codes.
    NewRecoveryCodes,
    /// A recovery code signed in; the new one in its place was shown there.
    RecoveryCodeUsed,
    /// Wrong codes were typed after the right password, five or more in a row.
    WrongCodes,
    /// 100 wrong codes in a row from new devices spent the app's secret for them.
    AppSpent,
    /// 100 wrong recovery codes in a row from new devices spent the recovery codes for them.
    RecoveryCodesSpent,
    /// A passkey was added.
    PasskeyAdded,
    /// A passkey was removed.
    PasskeyRemoved,
    /// A passkey signed with a counter lower than before: it may have been copied.
    PasskeyCloneSuspected,
}

/// Tells the owner of a change to their two-factor sign-in, and what to do if it wasn't them. Never holds a code.
#[derive(Debug)]
pub struct TwoFactorNotice {
    locale: Locale,
    news: TwoFactorNews,
    contact: SecurityContact,
}

impl TwoFactorNotice {
    pub(crate) const fn new(locale: Locale, news: TwoFactorNews, contact: SecurityContact) -> Self {
        Self { locale, news, contact }
    }

    fn german(&self) -> (&'static str, &'static str) {
        match self.news {
            TwoFactorNews::Enabled => (
                "Zwei-Faktor-Anmeldung ist an",
                "Dein Konto fragt beim Anmelden jetzt nach einem Code aus deiner Authenticator-App. Jedes andere Gerät \
                 ist abgemeldet. Bewahre die Ersatzcodes gut auf: Sie helfen, wenn das Telefon fehlt.",
            ),
            TwoFactorNews::Disabled => (
                "Zwei-Faktor-Anmeldung ist aus",
                "Dein Konto fragt beim Anmelden nicht mehr nach einem Code. Jedes andere Gerät ist abgemeldet.",
            ),
            TwoFactorNews::Reset => (
                "Zwei-Faktor-Anmeldung wurde zurückgesetzt",
                "Die Verwaltung hat die Zwei-Faktor-Anmeldung deines Kontos ausgeschaltet und seine Passkeys \
                 gelöscht, etwa weil dein Telefon fehlte. Dein Konto ist auf allen Geräten abgemeldet. Richte sie nach \
                 dem nächsten Anmelden neu ein.",
            ),
            TwoFactorNews::NewRecoveryCodes => (
                "Neue Ersatzcodes",
                "Dein Konto hat neue Ersatzcodes bekommen; die alten gelten nicht mehr.",
            ),
            TwoFactorNews::RecoveryCodeUsed => (
                "Anmeldung mit einem Ersatzcode",
                "Dein Konto wurde gerade mit einem Ersatzcode angemeldet. Er ist verbraucht, an seiner Stelle wurde \
                 beim Anmelden ein neuer gezeigt.",
            ),
            TwoFactorNews::WrongCodes => (
                "Falsche Codes für dein Konto",
                "Nach dem richtigen Passwort deines Kontos wurden mehrmals falsche Codes eingegeben. Wer das tut, \
                 kennt dein Passwort. Warst du es nicht, wähle über „Passwort vergessen“ sofort ein neues.",
            ),
            TwoFactorNews::AppSpent => (
                "Authenticator-App für neue Geräte gesperrt",
                "Nach 100 falschen Codes in Folge nimmt dein Konto auf neuen Geräten keine Codes deiner \
                 Authenticator-App mehr an. Auf Geräten, auf denen du schon angemeldet warst, geht es weiter. Richte \
                 die App dort neu ein und wähle auch ein neues Passwort: Wer die Codes geraten hat, kennt es.",
            ),
            TwoFactorNews::RecoveryCodesSpent => (
                "Ersatzcodes für neue Geräte gesperrt",
                "Nach 100 falschen Ersatzcodes in Folge nimmt dein Konto auf neuen Geräten keine Ersatzcodes mehr an. \
                 Auf Geräten, auf denen du schon angemeldet warst, gelten sie weiter. Lass dir dort neue geben und \
                 wähle auch ein neues Passwort: Wer die Codes geraten hat, kennt es.",
            ),
            TwoFactorNews::PasskeyAdded => (
                "Neuer Passkey",
                "Dein Konto hat einen neuen Passkey. Mit ihm meldet man sich ohne Passwort und ohne Code an. Du \
                 findest ihn unter Sicherheit in deinem Profil, mit dem Namen, den er bekam.",
            ),
            TwoFactorNews::PasskeyRemoved => (
                "Passkey entfernt",
                "Ein Passkey deines Kontos wurde entfernt; mit ihm meldet sich niemand mehr an. Jedes andere Gerät \
                 ist abgemeldet.",
            ),
            TwoFactorNews::PasskeyCloneSuspected => (
                "Ein Passkey wurde vielleicht kopiert",
                "Ein Passkey deines Kontos hat sich mit einem Zähler gemeldet, der nicht höher war als beim letzten \
                 Mal. Das passiert, wenn jemand ihn kopiert hat. Die Anmeldung wurde abgelehnt. Entferne den Passkey \
                 unter Sicherheit in deinem Profil und lege einen neuen an.",
            ),
        }
    }

    fn english(&self) -> (&'static str, &'static str) {
        match self.news {
            TwoFactorNews::Enabled => (
                "Two-factor sign-in is on",
                "Signing in to your account now asks for a code from your authenticator app. Every other device is \
                 signed out. Keep the recovery codes safe: they help when the phone is gone.",
            ),
            TwoFactorNews::Disabled => (
                "Two-factor sign-in is off",
                "Signing in to your account no longer asks for a code. Every other device is signed out.",
            ),
            TwoFactorNews::Reset => (
                "Two-factor sign-in was reset",
                "Whoever looks after this application switched off two-factor sign-in for your account and removed its \
                 passkeys, for example because your phone was gone. Your account is signed out on every device. Set it \
                 up again after you next sign in.",
            ),
            TwoFactorNews::NewRecoveryCodes => (
                "New recovery codes",
                "Your account got new recovery codes; the old ones no longer work.",
            ),
            TwoFactorNews::RecoveryCodeUsed => (
                "Signed in with a recovery code",
                "Your account just signed in with a recovery code. It is used up; a new one in its place was shown \
                 when signing in.",
            ),
            TwoFactorNews::WrongCodes => (
                "Wrong codes for your account",
                "Wrong codes were typed several times after the right password of your account. Whoever does that \
                 knows your password. If it wasn't you, choose a new one with \"Forgot password\" now.",
            ),
            TwoFactorNews::AppSpent => (
                "Authenticator app locked for new devices",
                "After 100 wrong codes in a row, your account takes no codes from your authenticator app on new \
                 devices any more. Devices you were signed in on before go on as they were. Set the app up again \
                 there and choose a new password, too: whoever guessed the codes knows it.",
            ),
            TwoFactorNews::RecoveryCodesSpent => (
                "Recovery codes locked for new devices",
                "After 100 wrong recovery codes in a row, your account takes no recovery codes on new devices any \
                 more. On devices you were signed in on before they still work. Get new ones there and choose a new \
                 password, too: whoever guessed the codes knows it.",
            ),
            TwoFactorNews::PasskeyAdded => (
                "New passkey",
                "Your account has a new passkey. It signs in without a password and without a code. You find it \
                 under Security in your profile, with the name it was given.",
            ),
            TwoFactorNews::PasskeyRemoved => (
                "Passkey removed",
                "A passkey of your account was removed; nobody signs in with it any more. Every other device is signed \
                 out.",
            ),
            TwoFactorNews::PasskeyCloneSuspected => (
                "A passkey may have been copied",
                "A passkey of your account signed with a counter no higher than the last time. That happens when \
                 someone copied it. The sign-in was refused. Remove the passkey under Security in your profile and add a new \
                 one.",
            ),
        }
    }
}

impl Mailable for TwoFactorNotice {
    fn build(&self) -> laravel::Result<Message> {
        let ((subject, text), unexpected) = match self.locale {
            Locale::German => (
                self.german(),
                "Warst du das nicht, wähle sofort über „Passwort vergessen“ ein neues Passwort und melde dich:",
            ),
            Locale::English => (
                self.english(),
                "If it wasn't you, choose a new password with \"Forgot password\" now and let someone know:",
            ),
        };

        Ok(Message::new()
            .subject(subject)
            .text(format!("{text}\n\n{unexpected}\n\n{}", self.contact.line(self.locale))))
    }
}

/// An old remember cookie of the account came back: someone copied it. Every browser that stayed signed in is signed
/// out.
#[derive(Debug)]
pub struct StolenRememberCookie {
    locale: Locale,
    seen: Seen,
    contact: SecurityContact,
}

impl StolenRememberCookie {
    pub(crate) fn new(locale: Locale, origin: &Origin, contact: SecurityContact) -> Self {
        Self {
            locale,
            seen: Seen::now(origin),
            contact,
        }
    }
}

impl Mailable for StolenRememberCookie {
    fn build(&self) -> laravel::Result<Message> {
        let (subject, text) = match self.locale {
            Locale::German => (
                "Ein Anmelde-Cookie deines Kontos wurde kopiert",
                format!(
                    "Ein Browser hat sich mit einem alten Cookie von „Angemeldet bleiben“ gemeldet. Das heißt: \
                     Jemand hat das Cookie eines deiner Browser kopiert. Wir haben dein Konto auf allen Geräten \
                     abgemeldet.\n\n\
                     {}\n\n\
                     Melde dich neu an und wähle über „Passwort vergessen“ ein neues Passwort. Prüfe den Browser, \
                     dem du nicht traust, und melde dich:\n\n{}",
                    self.seen.lines(self.locale),
                    self.contact.line(self.locale)
                ),
            ),
            Locale::English => (
                "A sign-in cookie of your account was copied",
                format!(
                    "A browser came with an old \"stay signed in\" cookie. That means someone copied the cookie of \
                     one of your browsers. We signed your account out on every device.\n\n\
                     {}\n\n\
                     Sign in again and choose a new password with \"Forgot password\". Check the browser you don't \
                     trust, and let someone know:\n\n{}",
                    self.seen.lines(self.locale),
                    self.contact.line(self.locale)
                ),
            ),
        };

        Ok(Message::new().subject(subject).text(text))
    }
}

/// What happened to an account linked at a provider, for [`IdentityNotice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityNews {
    /// It was linked.
    Linked,
    /// It was unlinked.
    Unlinked,
    /// The account was made with it.
    Registered,
}

/// An account at a provider such as Google was linked to the account, or unlinked: the owner hears of both (NIST
/// SP 800-63C-4 §3.8, OWASP ASVS 6.3.7).
#[derive(Debug)]
pub struct IdentityNotice {
    locale: Locale,
    news: IdentityNews,
    provider: String,
    contact: SecurityContact,
    agents: AgentAccess,
}

impl IdentityNotice {
    pub(crate) const fn new(
        locale: Locale,
        news: IdentityNews,
        provider: String,
        contact: SecurityContact,
        agents: AgentAccess,
    ) -> Self {
        Self {
            locale,
            news,
            provider,
            contact,
            agents,
        }
    }
}

impl Mailable for IdentityNotice {
    fn build(&self) -> laravel::Result<Message> {
        let provider = &self.provider;
        let (subject, text) = match (self.news, self.locale) {
            (IdentityNews::Linked, Locale::German) => (
                format!("{provider}-Konto verknüpft"),
                format!(
                    "Mit deinem Konto ist jetzt ein {provider}-Konto verknüpft. Wer sich dort anmeldet, kommt damit \
                     auch in dein Konto.\n\n\
                     Warst du das nicht, trenne es unter Sicherheit in deinem Profil, wähle ein neues Passwort und \
                     melde dich:"
                ),
            ),
            (IdentityNews::Linked, Locale::English) => (
                format!("{provider} account linked"),
                format!(
                    "A {provider} account is now linked to your account. Whoever signs in there gets into your account \
                     with it, too.\n\n\
                     If it wasn't you, unlink it under Security in your profile, choose a new password and let someone \
                     know:"
                ),
            ),
            (IdentityNews::Registered, Locale::German) => (
                format!("Konto mit {provider} angelegt"),
                format!(
                    "Mit einem {provider}-Konto wurde gerade ein Konto mit deiner Adresse angelegt. Du meldest dich \
                     mit {provider} an. Ein Passwort kannst du unter Sicherheit in deinem Profil festlegen.\n\n\
                     Warst du das nicht, wähle über „Passwort vergessen“ ein Passwort, trenne das {provider}-Konto \
                     unter Sicherheit und melde dich:"
                ),
            ),
            (IdentityNews::Registered, Locale::English) => (
                format!("Account created with {provider}"),
                format!(
                    "An account with your address was just created with a {provider} account. You sign in with \
                     {provider}. You can choose a password under Security in your profile.\n\n\
                     If it wasn't you, choose a password with \"Forgot password\", unlink the {provider} account under \
                     Security and let someone know:"
                ),
            ),
            (IdentityNews::Unlinked, Locale::German) => (
                format!("{provider}-Konto getrennt"),
                format!(
                    "Ein {provider}-Konto ist nicht mehr mit deinem Konto verknüpft; damit meldet sich niemand mehr \
                     an. Jedes andere Gerät ist abgemeldet.{}\n\n\
                     Warst du das nicht, wähle sofort über „Passwort vergessen“ ein neues Passwort und melde dich:",
                    agents_ended(self.locale, self.agents)
                ),
            ),
            (IdentityNews::Unlinked, Locale::English) => (
                format!("{provider} account unlinked"),
                format!(
                    "A {provider} account is no longer linked to your account; nobody signs in with it any more. Every \
                     other device is signed out.{}\n\n\
                     If it wasn't you, choose a new password with \"Forgot password\" now and let someone know:",
                    agents_ended(self.locale, self.agents)
                ),
            ),
        };

        Ok(Message::new()
            .subject(subject)
            .text(format!("{text}\n\n{}", self.contact.line(self.locale))))
    }
}

#[cfg(test)]
mod tests {
    use super::describe;

    #[test]
    fn a_user_agent_reads_as_browser_and_system() {
        assert_eq!(
            describe(Some(
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
            )),
            "Firefox / Linux"
        );
        assert_eq!(
            describe(Some(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 \
                 Safari/537.36 Edg/140.0.0.0"
            )),
            "Edge / Windows"
        );
        assert_eq!(
            describe(Some(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) \
                 Version/18.0 Mobile/15E148 Safari/604.1"
            )),
            "Safari / iOS"
        );
        assert_eq!(describe(Some("curl/8.0")), "? / ?");
        assert_eq!(describe(None), "?");
    }
}
