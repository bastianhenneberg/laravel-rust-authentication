//! What the package needs to know about the application's users.

use std::collections::HashMap;

use laravel::auth::Authenticatable;
use laravel::hash::PasswordHash;

use crate::EmailAddress;

/// A language the package writes its mails in. More may come, so a `match` on it needs an arm for the others.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Locale {
    /// German.
    German,
    /// English.
    #[default]
    English,
}

impl Locale {
    /// The language of `request`: the one the application's localization chose for it, such as by a language switch,
    /// or else the one its browser asks for first.
    pub(crate) fn of_request(request: &laravel::prelude::Request) -> Self {
        laravel_rust_localization::current_locale().map_or_else(
            || Self::of_browser(request.header("accept-language")),
            |locale| Self::from_code(locale.language()),
        )
    }

    /// The package's language a browser's `Accept-Language` header prefers, matched as the framework matches it (RFC
    /// 4647, by quality, cut off at a sane length); English where it prefers neither.
    fn of_browser(accept_language: Option<&str>) -> Self {
        use laravel_rust_localization::PrefersLocale as _;

        let offered: Vec<_> = [Self::German, Self::English]
            .iter()
            .filter_map(Self::preferred_locale)
            .collect();
        accept_language
            .and_then(|header| laravel_rust_localization::negotiate(header, &offered))
            .map_or(Self::English, |locale| Self::from_code(locale.language()))
    }

    /// Its language tag (BCP 47), such as `de`, for an application that stores the language of an account.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::German => "de",
            Self::English => "en",
        }
    }

    pub(crate) fn from_code(code: &str) -> Self {
        if code == "de" { Self::German } else { Self::English }
    }

    /// The installation's language (`APP_LOCALE`), for what the package says where no browser asks: at the console.
    pub(crate) fn of_installation() -> Self {
        Self::from_code(laravel_rust_localization::locale().language())
    }
}

/// The account's language, matched against the languages the application offers as `Accept-Language` is.
impl laravel_rust_localization::PrefersLocale for Locale {
    fn preferred_locale(&self) -> Option<laravel_rust_localization::Locale> {
        laravel_rust_localization::Locale::parse(self.code()).ok()
    }
}

/// The German text where the installation speaks German, the English one otherwise; for the console commands, which
/// write both side by side like the mails do.
pub(crate) fn said(german: impl Into<String>, english: impl Into<String>) -> String {
    match Locale::of_installation() {
        Locale::German => german.into(),
        Locale::English => english.into(),
    }
}

/// A confirmed sign-up, for the application to make an account of.
#[derive(Debug)]
#[non_exhaustive]
pub struct SignUp {
    /// The name the person gave.
    pub name: String,
    /// The address, which they proved to read.
    pub email: EmailAddress,
    /// The hash of the password they chose.
    pub password: PasswordHash,
    /// The language of the sign-up's request, for the account's mails.
    pub locale: Locale,
}

/// The application's user type, as the package needs it.
///
/// ```no_run
/// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/user.rs"));
/// # use std::collections::HashMap;
/// # use laravel::db::{self, col};
/// # use laravel::model::create;
/// # use laravel_rust_authentication::{AuthenticationUser, EmailAddress, Locale, SignUp};
/// # struct Permission;
/// # const MANAGE_USERS: Permission = Permission;
/// # impl User {
/// #     async fn has_permission(&self, _: &Permission) -> laravel::Result<bool> {
/// #         Ok(self.is_super_admin)
/// #     }
/// # }
/// impl AuthenticationUser for User {
///     fn email(&self) -> &str {
///         &self.email
///     }
///
///     fn name(&self) -> &str {
///         &self.name
///     }
///
///     fn may_sign_in(&self) -> bool {
///         self.is_active && !self.is_service_account
///     }
///
///     async fn manages_accounts(&self) -> laravel::Result<bool> {
///         self.has_permission(&MANAGE_USERS).await
///     }
///
///     async fn may_change_sign_in_settings(&self) -> laravel::Result<bool> {
///         Ok(self.is_super_admin)
///     }
///
///     fn mail_locale(&self) -> Locale {
///         if self.locale == "de" { Locale::German } else { Locale::English }
///     }
///
///     async fn find_by_email(email: &EmailAddress) -> laravel::Result<Option<Self>> {
///         User::query().filter(User::email.eq(email.as_str())).first().await
///     }
///
///     async fn find_by_id(id: i64) -> laravel::Result<Option<Self>> {
///         User::find(id).await
///     }
///
///     async fn emails_of(ids: &[i64]) -> laravel::Result<HashMap<i64, String>> {
///         let users = User::query().filter(User::id.is_in(ids.to_vec())).get().await?;
///
///         Ok(users.into_iter().map(|user| (user.id, user.email)).collect())
///     }
///
///     fn hidden_accounts(&self) -> Option<laravel::db::Builder> {
///         (!self.is_super_admin).then(|| db::table("users").select(["id"]).filter(col("is_super_admin").eq(true)))
///     }
///
///     async fn register(sign_up: SignUp) -> laravel::Result<Self> {
///         create!(User {
///             name: sign_up.name,
///             email: sign_up.email.as_str(),
///             password: sign_up.password,
///             is_active: true,
///         })
///         .await
///     }
/// }
/// # fn main() {}
/// ```
///
/// Who manages accounts and who changes how everyone signs in are always the application's answers: an account type
/// without [`manages_accounts`](AuthenticationUser::manages_accounts) and
/// [`may_change_sign_in_settings`](AuthenticationUser::may_change_sign_in_settings) doesn't compile.
///
/// ```
/// # use std::collections::HashMap;
/// #
/// # use laravel::auth::Authenticatable;
/// # use laravel::hash::PasswordHash;
/// # use laravel_rust_authentication::{AuthenticationUser, EmailAddress, Locale, SignUp};
/// #
/// # #[derive(Clone)]
/// # struct Robot;
/// #
/// # impl Authenticatable for Robot {
/// #     type Id = i64;
/// #
/// #     fn auth_id(&self) -> i64 {
/// #         1
/// #     }
/// #
/// #     fn auth_password(&self) -> Option<&PasswordHash> {
/// #         None
/// #     }
/// #
/// #     fn remember_token(&self) -> Option<&str> {
/// #         None
/// #     }
/// # }
/// #
/// impl AuthenticationUser for Robot {
/// #     fn email(&self) -> &str {
/// #         "robot@example.com"
/// #     }
/// #
/// #     fn name(&self) -> &str {
/// #         "Robot"
/// #     }
/// #
/// #     fn may_sign_in(&self) -> bool {
/// #         false
/// #     }
/// #
///     async fn manages_accounts(&self) -> laravel::Result<bool> {
///         Ok(false)
///     }
///
///     async fn may_change_sign_in_settings(&self) -> laravel::Result<bool> {
///         Ok(false)
///     }
/// #
/// #     fn mail_locale(&self) -> Locale {
/// #         Locale::English
/// #     }
/// #
/// #     async fn find_by_email(_email: &EmailAddress) -> laravel::Result<Option<Self>> {
/// #         Ok(None)
/// #     }
/// #
/// #     async fn find_by_id(_id: i64) -> laravel::Result<Option<Self>> {
/// #         Ok(None)
/// #     }
/// #
/// #     async fn emails_of(_ids: &[i64]) -> laravel::Result<HashMap<i64, String>> {
/// #         Ok(HashMap::new())
/// #     }
/// #
/// #     fn hidden_accounts(&self) -> Option<laravel::db::Builder> {
/// #         None
/// #     }
/// #
/// #     async fn register(_sign_up: SignUp) -> laravel::Result<Self> {
/// #         Err(laravel::abort_with(403, "Robots don't sign up."))
/// #     }
/// }
/// ```
///
/// ```compile_fail,E0046
/// # use std::collections::HashMap;
/// #
/// # use laravel::auth::Authenticatable;
/// # use laravel::hash::PasswordHash;
/// # use laravel_rust_authentication::{AuthenticationUser, EmailAddress, Locale, SignUp};
/// #
/// # #[derive(Clone)]
/// # struct Robot;
/// #
/// # impl Authenticatable for Robot {
/// #     type Id = i64;
/// #
/// #     fn auth_id(&self) -> i64 {
/// #         1
/// #     }
/// #
/// #     fn auth_password(&self) -> Option<&PasswordHash> {
/// #         None
/// #     }
/// #
/// #     fn remember_token(&self) -> Option<&str> {
/// #         None
/// #     }
/// # }
/// #
/// impl AuthenticationUser for Robot {
/// #     fn email(&self) -> &str {
/// #         "robot@example.com"
/// #     }
/// #
/// #     fn name(&self) -> &str {
/// #         "Robot"
/// #     }
/// #
/// #     fn may_sign_in(&self) -> bool {
/// #         false
/// #     }
/// #
///     async fn may_change_sign_in_settings(&self) -> laravel::Result<bool> {
///         Ok(false)
///     }
/// #
/// #     fn mail_locale(&self) -> Locale {
/// #         Locale::English
/// #     }
/// #
/// #     async fn find_by_email(_email: &EmailAddress) -> laravel::Result<Option<Self>> {
/// #         Ok(None)
/// #     }
/// #
/// #     async fn find_by_id(_id: i64) -> laravel::Result<Option<Self>> {
/// #         Ok(None)
/// #     }
/// #
/// #     async fn emails_of(_ids: &[i64]) -> laravel::Result<HashMap<i64, String>> {
/// #         Ok(HashMap::new())
/// #     }
/// #
/// #     fn hidden_accounts(&self) -> Option<laravel::db::Builder> {
/// #         None
/// #     }
/// #
/// #     async fn register(_sign_up: SignUp) -> laravel::Result<Self> {
/// #         Err(laravel::abort_with(403, "Robots don't sign up."))
/// #     }
/// }
/// ```
///
/// ```compile_fail,E0046
/// # use std::collections::HashMap;
/// #
/// # use laravel::auth::Authenticatable;
/// # use laravel::hash::PasswordHash;
/// # use laravel_rust_authentication::{AuthenticationUser, EmailAddress, Locale, SignUp};
/// #
/// # #[derive(Clone)]
/// # struct Robot;
/// #
/// # impl Authenticatable for Robot {
/// #     type Id = i64;
/// #
/// #     fn auth_id(&self) -> i64 {
/// #         1
/// #     }
/// #
/// #     fn auth_password(&self) -> Option<&PasswordHash> {
/// #         None
/// #     }
/// #
/// #     fn remember_token(&self) -> Option<&str> {
/// #         None
/// #     }
/// # }
/// #
/// impl AuthenticationUser for Robot {
/// #     fn email(&self) -> &str {
/// #         "robot@example.com"
/// #     }
/// #
/// #     fn name(&self) -> &str {
/// #         "Robot"
/// #     }
/// #
/// #     fn may_sign_in(&self) -> bool {
/// #         false
/// #     }
/// #
///     async fn manages_accounts(&self) -> laravel::Result<bool> {
///         Ok(false)
///     }
/// #
/// #     fn mail_locale(&self) -> Locale {
/// #         Locale::English
/// #     }
/// #
/// #     async fn find_by_email(_email: &EmailAddress) -> laravel::Result<Option<Self>> {
/// #         Ok(None)
/// #     }
/// #
/// #     async fn find_by_id(_id: i64) -> laravel::Result<Option<Self>> {
/// #         Ok(None)
/// #     }
/// #
/// #     async fn emails_of(_ids: &[i64]) -> laravel::Result<HashMap<i64, String>> {
/// #         Ok(HashMap::new())
/// #     }
/// #
/// #     fn hidden_accounts(&self) -> Option<laravel::db::Builder> {
/// #         None
/// #     }
/// #
/// #     async fn register(_sign_up: SignUp) -> laravel::Result<Self> {
/// #         Err(laravel::abort_with(403, "Robots don't sign up."))
/// #     }
/// }
/// ```
pub trait AuthenticationUser: Authenticatable<Id = i64> {
    /// The address the account signs in with and gets the package's mails at, in lower case.
    fn email(&self) -> &str;

    /// The account's name: its words don't count toward the length of a new password.
    fn name(&self) -> &str;

    /// More words a new password of the account may not lean on, such as its company's name; none unless given.
    fn context_words(&self) -> Vec<String> {
        Vec::new()
    }

    /// Whether the account may be signed in now: `false` for a deactivated account, or one no person signs in to.
    ///
    /// Asked on every request of a signed-in session too, so an account that may no longer sign in is signed out on
    /// its next request, on every device.
    fn may_sign_in(&self) -> bool;

    /// Whether the account looks after other accounts, and may open [`admin_routes`](crate::admin_routes): everyone's
    /// security log, and switching off another account's second factor. To any other account those routes answer
    /// `404`. The application always answers it: there is no default.
    ///
    /// # Errors
    ///
    /// Fails when the account's permissions can't be looked up.
    fn manages_accounts(&self) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// Whether the account may change how everyone signs in, on [`settings_routes`](crate::settings_routes), such as
    /// only a super admin. To any other account those routes answer `404`. The application always answers it: there
    /// is no default.
    ///
    /// # Errors
    ///
    /// Fails when the account's permissions can't be looked up.
    fn may_change_sign_in_settings(&self) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// Whether this account, which manages accounts, may weaken `other`, such as by switching off its second factor:
    /// by its permissions and by rank, so a manager of users can't reset a super admin. The package asks it only for
    /// another account than this one; no account may unless given.
    ///
    /// # Errors
    ///
    /// Fails when the permissions can't be looked up.
    fn may_manage(&self, other: &Self) -> impl Future<Output = laravel::Result<bool>> + Send {
        let _ = other;
        async { Ok(false) }
    }

    /// Whether an administrator created the account and it waits for its owner to choose the first password, through
    /// the link [`send_first_password_link`](crate::passwords::send_first_password_link) mails. Such a link works
    /// while resetting passwords is switched off; no account waits unless given.
    fn awaits_first_password(&self) -> bool {
        false
    }

    /// The language of the package's mails to this account.
    fn mail_locale(&self) -> Locale;

    /// The language the account chose for the package's mails, or `None` when it never chose one. The mail with a link
    /// to sign in then speaks the language of the request that asked for it: the link and its code work only in that
    /// browser, so the mail speaks to whoever asked. The answer to the request is the same for every address. Every
    /// other mail speaks [`mail_locale`](Self::mail_locale): a reset link works in any browser, so a stranger's request
    /// doesn't choose its language. Every account has chosen unless given.
    fn chosen_mail_locale(&self) -> Option<Locale> {
        Some(self.mail_locale())
    }

    /// The account that signs in with `email`. Store addresses in lower case, as [`EmailAddress`] gives them.
    ///
    /// # Errors
    ///
    /// Fails when the account can't be looked up.
    fn find_by_email(email: &EmailAddress) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;

    /// The account with the key `id`.
    ///
    /// # Errors
    ///
    /// Fails when the account can't be looked up.
    fn find_by_id(id: i64) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;

    /// The addresses of the accounts with the keys `ids`, all in one query, for a list that names many accounts at
    /// once, such as everyone's security log. A key without an account is left out.
    ///
    /// # Errors
    ///
    /// Fails when the accounts can't be looked up.
    fn emails_of(ids: &[i64]) -> impl Future<Output = laravel::Result<HashMap<i64, String>>> + Send;

    /// The keys of the accounts `self` may not see, as a query of one column, or `None` when `self` sees every account.
    /// Everyone's security log leaves their entries out, `?user=` doesn't find them, and an entry they caused for
    /// someone else no longer names them, in the browser as in JSON. An application whose super admins stay hidden
    /// from the administrators of its customers answers `db::table("users").select(["id"]).filter(…)` for those.
    fn hidden_accounts(&self) -> Option<laravel::db::Builder>;

    /// Makes an account of a sign-up its person confirmed: its address is proven, and it may sign in. Only called while
    /// registration is open.
    ///
    /// # Errors
    ///
    /// Fails when the account can't be stored.
    fn register(sign_up: SignUp) -> impl Future<Output = laravel::Result<Self>> + Send;
}

/// Whether `reader` may not see the account `id`, by its [`hidden_accounts`](AuthenticationUser::hidden_accounts).
pub(crate) async fn hides<U: AuthenticationUser>(reader: &U, id: i64) -> laravel::Result<bool> {
    match reader.hidden_accounts() {
        Some(hidden) => hidden.filter(laravel::db::col("id").eq(id)).exists().await,
        None => Ok(false),
    }
}
