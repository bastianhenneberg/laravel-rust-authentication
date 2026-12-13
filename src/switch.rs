//! The package's one switch: whether its sign-in pages answer.

use laravel::feature::flag;

/// The switch for the package's pages in the whole installation, stored application-wide under `authentication`, on
/// unless switched off.
///
/// Off, the pages for signing in, registering and resetting a password answer `404`, for an application that signs
/// its users in some other way only. What protects a session keeps working either way: a session the package didn't
/// sign in still ends, and the [settings](crate::Methods) stay as they are.
///
/// ```no_run
/// use laravel::feature;
///
/// # async fn switch_off() -> laravel::Result<()> {
/// feature::deactivate(laravel_rust_authentication::pages).await?;
/// # Ok(())
/// # }
/// ```
#[flag(name = "authentication")]
pub fn pages() -> bool {
    true
}
