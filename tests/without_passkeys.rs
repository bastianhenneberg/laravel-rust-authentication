//! Without the `passkeys` feature the package has no passkeys: no routes, the settings can't switch them on, and one
//! left from a build with them counts for nothing, as none could sign in.
#![cfg(not(feature = "passkeys"))]

mod common;

use common::{PASSWORD, User};
use laravel::db::{self, values};
use laravel::event;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel_rust_authentication::events::TwoFactorReset;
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

// Stored as a build with them may have left them, or as an application switches them on in a migration...
#[laravel::test(app = common::create)]
async fn passkeys_stored_as_on_are_off_and_unnamed(app: Application) -> laravel::Result<()> {
    app.scope(Methods::current).await?;
    db::table("features")
        .filter(db::col("name").eq("authentication_methods"))
        .update(values! { value: json!({ "passkeys": true }).to_string() })
        .await?;

    let methods = app.scope(Methods::current).await?;
    assert!(!methods.passkeys());
    // ...so the settings page, a JSON client or an MCP tool shows no switch for them.
    assert_eq!(serde_json::to_value(methods)?.get("passkeys"), None);

    let switched_on = app
        .scope(async || Methods::current().await?.with_passkeys(true).save_without_sudo().await)
        .await;
    let refused = switched_on.err().map_or_default(|error| error.to_string());
    assert!(refused.contains(PASSKEYS_UNAVAILABLE), "{refused}");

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

/// A passkey of an account that has nothing else, as a build with the feature left it.
async fn left_behind(user: &User) -> laravel::Result<()> {
    db::table("authentication_passkeys")
        .insert(values! {
            user_id: user.id,
            credential_hash: format!("{:064}", user.id),
            passkey: "{}",
            name: "Lost phone",
            created_at: laravel::now(),
        })
        .await?;

    Ok(())
}

async fn passkeys_of(user: &User) -> laravel::Result<u64> {
    db::table("authentication_passkeys")
        .filter(db::col("user_id").eq(user.id))
        .count()
        .await
}

// It counts for nothing now, but would sign in again with the feature back, so it is what a reset is for...
#[laravel::test(app = common::create)]
async fn a_reset_takes_an_account_with_only_passkeys_left_behind(app: Application) -> laravel::Result<()> {
    let bob = User::named("Bob").await?;
    let carl = User::named("Carl").await?;
    left_behind(&bob).await?;
    left_behind(&carl).await?;
    let events = event::fake();

    app.command("authentication:reset-two-factor bob@example.com")
        .await
        .assert_successful()
        .assert_error_output_contains("Switched off the second factor of bob@example.com");
    assert_eq!(passkeys_of(&bob).await?, 0);
    events.assert_dispatched_where::<TwoFactorReset>(|reset| {
        reset.user_id == bob.id && !reset.authenticator_app && reset.passkeys == ["Lost phone"]
    });

    // A manager without a second factor, as the settings allow once the rule for managers is off.
    let mut ada = User::named("Ada").await?;
    let session = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    session.assert_no_content();
    let sudo = app
        .post("/profile/confirm-password")
        .with_cookies_from(&session)
        .json(json!({ "password": PASSWORD }))
        .await;
    sudo.assert_no_content();
    app.post("/settings/managers-rule-off")
        .with_cookies_from(&sudo)
        .json(json!({}))
        .await
        .assert_no_content();
    update!(ada { is_admin: true }).await?;
    app.delete(format!("/admin/users/{}/two-factor", carl.id))
        .with_cookies_from(&sudo)
        .json(json!({}))
        .await
        .assert_no_content();
    assert_eq!(passkeys_of(&carl).await?, 0);

    Ok(())
}
