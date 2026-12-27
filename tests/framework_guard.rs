//! Two helpers of the framework's guard beside the package do something else than an application expects of them, as
//! the guide says.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
mod signing_in;

use common::{PASSWORD, User};
use laravel::auth::{Auth, RequirePassword};
use laravel::hash::Password;
use laravel::testing::prelude::*;
use serde_json::json;
use signing_in::{signed_in, with_sudo};

#[laravel::input]
#[validate(anyone)]
struct Confirmation {
    password: Password,
}

const REMEMBER: &str = "authentication_remember";

async fn log_out_the_others(auth: Auth<User>, form: Valid<Confirmation>) -> laravel::Result<&'static str> {
    auth.logout_other_devices(&form.password).await?;

    Ok("done")
}

fn with_the_guards_helpers() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/behind-the-password", common::home)
                    .middleware(RequirePassword::default());
                route.post("/log-out-the-others", log_out_the_others);
            });
        })
        .create()
}

#[laravel::test(app = with_the_guards_helpers)]
async fn the_packages_sudo_opens_no_route_behind_require_password(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    app.get("/behind-the-password")
        .header("accept", "application/json")
        .with_cookies_from(&session)
        .await
        .assert_status(423);

    Ok(())
}

#[laravel::test(app = with_the_guards_helpers)]
async fn after_logout_other_devices_this_browser_stays_signed_in_no_longer(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
        .await;
    session.assert_no_content();
    let remembered = session.cookie(REMEMBER).unwrap_or_default();
    let back = app.get("/home").cookie(REMEMBER, &remembered).await;
    back.assert_ok();
    let remembered = back.cookie(REMEMBER).unwrap_or_default();

    app.post("/log-out-the-others")
        .with_cookies_from(&back)
        .json(json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    app.get("/home")
        .cookie(REMEMBER, &remembered)
        .await
        .assert_redirect_to("/login");

    Ok(())
}
