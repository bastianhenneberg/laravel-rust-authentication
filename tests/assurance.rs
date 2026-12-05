//! A session the package didn't sign in ends at its next request: the package's types keep its own sign-in from
//! skipping a factor, and this catches what signs in around it.

mod common;

use common::User;
use laravel::testing::prelude::*;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn a_session_logged_in_around_the_package_is_signed_out(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let around = app
        .post("/around")
        .json(serde_json::json!({ "name": "Ada", "remember": false }))
        .await;
    around.assert_ok().assert_authenticated();

    app.get("/home")
        .with_cookies_from(&around)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_framework_remember_cookie_signs_nobody_in(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let around = app
        .post("/around")
        .json(serde_json::json!({ "name": "Ada", "remember": true }))
        .await;
    let remembered = around
        .cookie("remember_web")
        .expect("the framework sets its remember cookie");

    // A browser that comes back later brings the remember cookie, but no session...
    let back = app.get("/home").cookie("remember_web", &remembered).await;
    back.assert_redirect_to("/login").assert_guest();
    back.assert_cookie_expired("remember_web");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_test_request_acting_as_a_user_passes(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;

    app.get("/home")
        .acting_as(&ada)
        .await
        .assert_ok()
        .assert_see("signed in as Ada");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_guest_passes(app: Application) -> laravel::Result<()> {
    #[cfg(not(feature = "ui"))]
    app.get("/login").await.assert_ok().assert_see("the login page");
    #[cfg(feature = "ui")]
    app.get("/login")
        .await
        .assert_inertia()
        .component("vendor/authentication/Login");
    app.get("/home").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_marker_for_the_user_keeps_the_session(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;

    let signed_in = app
        .post("/marked")
        .json(json!({ "name": "Ada", "marker": ada.id }))
        .await;
    signed_in.assert_ok().assert_authenticated();

    app.get("/home")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see("signed in as Ada");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_marker_for_another_user_ends_the_session(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let eve = User::named("Eve").await?;

    let signed_in = app
        .post("/marked")
        .json(json!({ "name": "Ada", "marker": eve.id }))
        .await;

    app.get("/home")
        .with_cookies_from(&signed_in)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_switch_of_account_after_the_marker_ends_the_session(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    User::named("Eve").await?;

    let signed_in = app
        .post("/marked")
        .json(json!({ "name": "Ada", "marker": ada.id }))
        .await;
    let switched = app
        .post("/around")
        .with_cookies_from(&signed_in)
        .json(json!({ "name": "Eve", "remember": false }))
        .await;
    switched.assert_ok();

    app.get("/home")
        .with_cookies_from(&switched)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_marker_of_another_shape_ends_the_session(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;

    for marker in [
        json!(ada.id.to_string()),
        json!(null),
        json!([ada.id]),
        json!({ "id": ada.id }),
    ] {
        let signed_in = app
            .post("/marked")
            .json(json!({ "name": "Ada", "marker": marker }))
            .await;
        app.get("/home")
            .with_cookies_from(&signed_in)
            .await
            .assert_redirect_to("/login")
            .assert_guest();
    }

    let signed_in = app
        .post("/marked")
        .json(json!({ "name": "Ada", "marker": ada.id }))
        .await;
    let overwritten = app.post("/overwrite").with_cookies_from(&signed_in).await;
    app.get("/home")
        .with_cookies_from(&overwritten)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_request_that_is_caught_runs_as_a_guest(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let around = app
        .post("/around")
        .json(json!({ "name": "Ada", "remember": false }))
        .await;
    let caught = app
        .get("/home")
        .with_cookies_from(&around)
        .header("accept", "application/json")
        .await;

    caught.assert_unauthorized().assert_dont_see("signed in as Ada");

    Ok(())
}
