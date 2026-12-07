//! The answer to an Inertia visit that has to leave its page as a whole.

use laravel::testing::{TestRequest, TestResponse};

/// `request` as an Inertia visit, as a page sends its form: it can't follow a redirect into a new document by itself.
pub fn inertia_visit(request: TestRequest) -> TestRequest {
    request
        .header("accept", "text/html, application/xhtml+xml")
        .header("x-inertia", "true")
}

/// `response` loads `path` as a full page: Inertia's `409` with `X-Inertia-Location`, no redirect it would follow
/// inside the page it has.
pub fn assert_full_page(response: &TestResponse, path: &str) {
    response.assert_status(409).assert_header_missing("location");
    let location = response.header("x-inertia-location").unwrap_or_default();
    assert!(location.ends_with(path), "{location}");
}
