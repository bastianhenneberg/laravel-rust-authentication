use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;

use crate::common::PASSWORD;

/// Signs `email` in with [`PASSWORD`], on an account without a second factor; the answer, with the session's cookies.
pub async fn signed_in(app: &Application, email: &str) -> TestResponse {
    let response = app
        .post("/login")
        .json(json!({ "email": email, "password": PASSWORD }))
        .await;
    response.assert_no_content();
    response
}

/// Confirms the password in `session` for sudo; the answer, with the session's cookies.
pub async fn with_sudo(app: &Application, session: &TestResponse) -> TestResponse {
    let confirmed = app
        .post("/profile/confirm-password")
        .with_cookies_from(session)
        .json(json!({ "password": PASSWORD }))
        .await;
    confirmed.assert_no_content();
    confirmed
}
