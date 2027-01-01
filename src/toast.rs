//! What a browser sees after a change: a toast on the next page, saying in the page's language what happened.

/// Puts `message`, a key of the package's wording such as `authentication.toasts.two_factor_on`, on the next page as
/// `flash.toast`.
///
/// # Errors
///
/// Fails when the toast can't be kept for the next page.
#[cfg(feature = "ui")]
pub(crate) fn success(message: &'static str) -> laravel::Result<()> {
    laravel::inertia::flash("toast", serde_json::json!({ "type": "success", "message": message }))
}

/// `page` with the toast `message`, a key of the package's wording, for a change that wasn't made.
#[cfg(feature = "ui")]
pub(crate) fn error_on(page: laravel::inertia::Page, message: &'static str) -> laravel::inertia::Page {
    page.flash("toast", serde_json::json!({ "type": "error", "message": message }))
}

/// Without the `ui` feature there are no pages to show a toast on.
#[cfg(not(feature = "ui"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as with the `ui` feature, where it can fail"
)]
pub(crate) const fn success(_message: &'static str) -> laravel::Result<()> {
    Ok(())
}
