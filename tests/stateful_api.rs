//! An application that lets its sessions into its `api` routes with the framework's `stateful_api`: they are checked
//! there as on its pages, and a request without a session is left alone.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
#[expect(dead_code, reason = "shared with tests that need sudo, too; this file only signs in")]
mod signing_in;

use std::sync::{Arc, Mutex};

use common::User;
use laravel::auth::{Authenticate, RequestGuard};
use laravel::db::{self, values};
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_authentication::two_factor::SET_UP_FIRST;
use serde_json::json;
use signing_in::signed_in;

/// The application's own tokens: `Bearer ada` is the account named Ada.
struct NameTokens;

impl RequestGuard for NameTokens {
    type User = User;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<User>> {
        let Some(name) = request.bearer_token() else {
            return Ok(None);
        };

        User::query()
            .filter(User::email.eq(format!("{name}@example.com")))
            .first()
            .await
    }
}

async fn status() -> &'static str {
    "up"
}

/// The test application whose sessions, of thirty minutes at most, also count on its `api` routes.
fn stateful() -> Application {
    common::application_with(common::provider().sessions_last(30.minutes()))
        .refresh_database()
        .with_envs([("FEATURE_STORE", "database")])
        .with_services(|app| {
            app.instance(NameTokens);
        })
        .with_middleware(|middleware, _| {
            middleware.stateful_api();
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/status", status);
                route.get("/me", common::home).middleware(Authenticate);
                route
                    .get("/token/me", common::home)
                    .middleware(Authenticate::via::<NameTokens>());
            });
        })
        .create()
}

async fn me(app: &Application, session: &TestResponse) -> TestResponse {
    app.get("/api/me")
        .header("accept", "application/json")
        .with_cookies_from(session)
        .await
}

async fn manager(name: &str) -> laravel::Result<User> {
    let mut user = User::named(name).await?;
    update!(user { is_admin: true }).await?;

    Ok(user)
}

/// The statements of the request `visit` sends.
async fn statements_of<F: Future<Output = ()>>(visit: impl FnOnce() -> F) -> Vec<String> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    db::listen(move |query| recorded.lock().unwrap().push(query.sql.clone()));
    visit().await;
    std::mem::take(&mut *seen.lock().unwrap())
}

#[laravel::test(app = stateful)]
async fn a_session_ends_on_an_api_route_when_it_lasted_as_long_as_it_may(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;

    app.travel(29.minutes());
    me(&app, &session).await.assert_ok().assert_see("signed in as Ada");

    app.travel(2.minutes());
    me(&app, &session).await.assert_unauthorized().assert_guest();

    Ok(())
}

#[laravel::test(app = stateful)]
async fn a_session_ends_on_an_api_route_when_its_account_may_no_longer_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;
    me(&app, &session).await.assert_ok().assert_see("signed in as Ada");

    update!(ada { is_active: false }).await?;
    me(&app, &session).await.assert_unauthorized().assert_guest();

    // The session itself has ended, not only this request.
    update!(ada { is_active: true }).await?;
    me(&app, &session).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = stateful)]
async fn a_session_logged_in_around_the_package_ends_on_an_api_route(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let around = app
        .post("/around")
        .json(json!({ "name": "Ada", "remember": false }))
        .await;
    around.assert_ok().assert_authenticated();

    me(&app, &around).await.assert_unauthorized().assert_guest();

    Ok(())
}

#[laravel::test(app = stateful)]
async fn an_api_route_waits_for_the_second_factor_an_account_has_to_have(app: Application) -> laravel::Result<()> {
    let ada = manager("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;

    // Always as JSON: a script that names no type it accepts gets no page in its place.
    let answers = [
        me(&app, &session).await,
        app.get("/api/me").with_cookies_from(&session).await,
        app.get("/api/me")
            .header("accept", "text/html")
            .with_cookies_from(&session)
            .await,
    ];
    for held_back in &answers {
        held_back.assert_forbidden();
        assert_eq!(held_back.json()["message"], SET_UP_FIRST);
        assert_eq!(held_back.json()["two_factor_setup"], true);
    }

    db::table("authentication_two_factor")
        .insert(values! { user_id: ada.id, confirmed_at: Timestamp::from(laravel::now()) })
        .await?;
    me(&app, &session).await.assert_ok().assert_see("signed in as Ada");

    Ok(())
}

/// A token says itself what it may do and for how long; the checks of a session cost it nothing.
#[laravel::test(app = stateful)]
async fn a_request_with_a_token_is_left_alone(app: Application) -> laravel::Result<()> {
    manager("Ada").await?;

    let statements = statements_of(async || {
        app.get("/api/token/me")
            .header("authorization", "Bearer ada")
            .await
            .assert_ok()
            .assert_see("signed in as Ada");
    })
    .await;

    assert_eq!(statements.len(), 1, "only the guard's own: {statements:#?}");

    Ok(())
}

#[laravel::test(app = stateful)]
async fn an_api_route_without_a_session_answers_a_guest(app: Application) -> laravel::Result<()> {
    let statements = statements_of(async || {
        app.get("/api/status").await.assert_ok().assert_see("up");
    })
    .await;

    assert_eq!(statements.len(), 0, "{statements:#?}");
    app.get("/api/me")
        .header("accept", "application/json")
        .await
        .assert_unauthorized();

    Ok(())
}
