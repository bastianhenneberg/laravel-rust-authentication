//! Without the `passkeys` feature the package has no passkeys: no routes, the settings can't switch them on, and one
//! left from a build with them counts for nothing, as none could sign in.
#![cfg(not(feature = "passkeys"))]

mod common;

use common::{PASSWORD, User};
use laravel::db::{self, values};
use laravel::testing::prelude::*;
use laravel_rust_authentication::two_factor;
use laravel_rust_authentication::{Methods, PASSKEYS_UNAVAILABLE};
use serde_json::json;

#[laravel::test(app = common::create)]
async fn without_the_feature_there_are_no_passkeys(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let session = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    session.assert_no_content();

    app.post("/login/passkey/options")
        .json(json!({}))
        .await
        .assert_not_found();
    app.get("/profile/passkeys")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_not_found();

    let switched_on = app
        .scope(async || Methods::current().await?.with_passkeys(true).save_without_sudo().await)
        .await;
    let refused = switched_on.err().map(|error| error.to_string()).unwrap_or_default();
    assert!(refused.contains(PASSKEYS_UNAVAILABLE), "{refused}");

    // One a build with them left behind...
    db::table("authentication_passkeys")
        .insert(values! {
            user_id: ada.id,
            credential_hash: "0".repeat(64),
            passkey: "{}",
            name: "MacBook",
            created_at: laravel::now(),
        })
        .await?;
    assert!(!two_factor::has_second_factor(ada.id).await?);

    Ok(())
}
