//! A session the package didn't sign in ends at its next request: the package's types keep its own sign-in from
//! skipping a factor, and this catches what signs in around it.

mod common;

use common::User;
use laravel::testing::prelude::*;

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
    app.get("/login").await.assert_ok().assert_see("the login page");
    app.get("/home").await.assert_redirect_to("/login");

    Ok(())
}
