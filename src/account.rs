//! What the package needs to know about the application's users.

use laravel::auth::Authenticatable;

use crate::EmailAddress;

/// A language the package writes its mails in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale {
    /// German.
    German,
    /// English.
    #[default]
    English,
}

/// The application's user type, as the package needs it.
///
/// ```ignore
/// impl AuthenticationUser for User {
///     fn email(&self) -> &str {
///         &self.email
///     }
///
///     fn may_sign_in(&self) -> bool {
///         self.is_active && !self.is_service_account
///     }
///
///     fn mail_locale(&self) -> Locale {
///         if self.locale == "de" { Locale::German } else { Locale::English }
///     }
///
///     async fn find_by_email(email: &EmailAddress) -> laravel::Result<Option<Self>> {
///         User::query().filter(User::email.eq(email.as_str())).first().await
///     }
/// }
/// ```
pub trait AuthenticationUser: Authenticatable<Id = i64> {
    /// The address the account signs in with and gets the package's mails at, in lower case.
    fn email(&self) -> &str;

    /// Whether the account may be signed in now: `false` for a deactivated account, or one no person signs in to.
    ///
    /// Asked on every request of a signed-in session too, so an account that may no longer sign in is signed out on
    /// its next request, on every device.
    fn may_sign_in(&self) -> bool;

    /// The language of the package's mails to this account.
    fn mail_locale(&self) -> Locale;

    /// The account that signs in with `email`. Store addresses in lower case, as [`EmailAddress`] gives them.
    ///
    /// # Errors
    ///
    /// Fails when the account can't be looked up.
    fn find_by_email(email: &EmailAddress) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;
}
