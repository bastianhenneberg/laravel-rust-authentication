//! Leaving a page that holds a token for good. The pages a link opens send no `Referer`, and an Inertia visit would
//! keep that page's document, and with it the policy, for every page after it: `Redirect::back` would find no way
//! back. A full page load drops the document.

use laravel::http::header::{self, HeaderName};
use laravel::prelude::*;

/// Inertia's header for a page to load in full.
const INERTIA_LOCATION: HeaderName = HeaderName::from_static("x-inertia-location");

/// `response`, a redirect, as a full page load for an Inertia visit: `409` with `X-Inertia-Location`, as Inertia's
/// protocol asks. Its cookies and what it keeps for the next page stay; any other request or response stays as it is.
pub(crate) fn full_page(request: &Request, mut response: Response) -> Response {
    if request.header("x-inertia").is_none() || !response.status().is_redirection() {
        return response;
    }
    let Some(location) = response.headers_mut().remove(header::LOCATION) else {
        return response;
    };
    *response.status_mut() = StatusCode::CONFLICT;
    response.headers_mut().insert(INERTIA_LOCATION, location);

    response
}
