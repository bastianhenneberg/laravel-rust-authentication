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
    let refused = switched_on.err().map_or_default(|error| error.to_string());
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

#[laravel::test(app = common::create)]
async fn a_reset_takes_the_passkeys_left_behind_along(app: Application) -> laravel::Result<()> {
    let bob = User::named("Bob").await?;
    db::table("authentication_two_factor")
        .insert(values! { user_id: bob.id, secret: "secret", confirmed_at: laravel::now() })
        .await?;
    // ...so switching passkeys on again doesn't bring back the ones of the phone that was lost.
    db::table("authentication_passkeys")
        .insert(values! {
            user_id: bob.id,
            credential_hash: "0".repeat(64),
            passkey: "{}",
            name: "Lost phone",
            created_at: laravel::now(),
        })
        .await?;
    db::table("authentication_passkey_handles")
        .insert(values! { user_id: bob.id, handle: "handle" })
        .await?;

    app.command("authentication:reset-two-factor bob@example.com")
        .await
        .assert_successful();

    for table in ["authentication_passkeys", "authentication_passkey_handles"] {
        let left = db::table(table).filter(db::col("user_id").eq(bob.id)).count().await?;
        assert_eq!(left, 0, "{table}");
    }

    Ok(())
}
