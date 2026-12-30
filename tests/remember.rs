//! Staying signed in, per browser, and the account's list of devices.

mod common;
mod failing_log;
mod signing_in;

use common::{PASSWORD, User};
use failing_log::break_the_security_log;
use laravel::db::{self, col};
use laravel::event::Event;
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::{event, mail};
use laravel_rust_authentication::StolenRememberCookie;
use laravel_rust_authentication::devices::THIS_DEVICE;
use laravel_rust_authentication::events::{RememberedDeviceStolen, Sessions, SessionsEnded};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use serde_json::{Value, json};
use signing_in::{signed_in, with_sudo};

const REMEMBER: &str = "authentication_remember";

const REMEMBERED: &str = "authentication_remembered_devices";

fn with_database_sessions() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .create()
}

/// Signs `email` in on a browser that stays signed in; the answer, with its cookies.
async fn signed_in_to_stay(app: &Application, email: &str) -> TestResponse {
    let response = app
        .post("/login")
        .json(json!({ "email": email, "password": PASSWORD, "remember": true }))
        .await;
    response.assert_no_content();
    response
}

/// Signs `email` in on a new browser that stays signed in; the plain value of its remember cookie.
async fn remembered(app: &Application, email: &str) -> String {
    signed_in_to_stay(app, email).await.cookie(REMEMBER).unwrap_or_default()
}

/// A request of a browser that has nothing but its remember cookie, such as after the browser was closed.
async fn come_back(app: &Application, cookie: &str) -> TestResponse {
    app.get("/home").cookie(REMEMBER, cookie).await
}

async fn remembered_rows(user_id: i64) -> laravel::Result<u64> {
    db::table(REMEMBERED).filter(col("user_id").eq(user_id)).count().await
}

async fn devices(app: &Application, session: &TestResponse) -> Value {
    let response = app
        .get("/profile/devices")
        .with_cookies_from(session)
        .json(json!({}))
        .await;
    response.assert_ok();
    response.json()
}

#[laravel::test(app = common::create)]
async fn a_remembered_browser_comes_back_signed_in(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let cookie = remembered(&app, "ada@example.com").await;

    let back = come_back(&app, &cookie).await;

    back.assert_ok().assert_see("Ada");
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::Remembered))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 1);
    // From then on the session carries it, without asking the cookie again.
    app.get("/home").with_cookies_from(&back).await.assert_ok();
    assert_eq!(
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(Kind::Remembered))
            .count()
            .await?,
        1
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn staying_signed_in_never_sets_the_frameworks_remember_cookie(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let signed_in = signed_in_to_stay(&app, "ada@example.com").await;
    let back = come_back(&app, &signed_in.cookie(REMEMBER).unwrap_or_default()).await;

    signed_in
        .assert_cookie_present(REMEMBER)
        .assert_cookie_missing("remember_web");
    back.assert_ok().assert_cookie_missing("remember_web");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn without_the_box_nothing_is_remembered(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;

    let signed_in = signed_in(&app, "ada@example.com").await;

    signed_in.assert_cookie_expired(REMEMBER);
    assert_eq!(remembered_rows(ada.id).await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn remember_ends_after_30_days(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let mut cookie = remembered(&app, "ada@example.com").await;

    // Used every few days, it still ends 30 days after signing in.
    for _ in 0..5 {
        app.travel(5.days());
        let back = come_back(&app, &cookie).await;
        back.assert_ok();
        cookie = back.cookie(REMEMBER).unwrap_or_default();
    }
    app.travel(5.days());
    app.travel(1.minutes());

    come_back(&app, &cookie)
        .await
        .assert_redirect_to("/login")
        .assert_guest();
    assert_eq!(remembered_rows(ada.id).await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn remember_rotates_its_verifier(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let first = remembered(&app, "ada@example.com").await;

    let back = come_back(&app, &first).await;
    back.assert_ok();
    let second = back.cookie(REMEMBER).unwrap_or_default();

    assert_ne!(second, first);
    assert_eq!(second.split(':').next(), first.split(':').next());
    app.travel(5.minutes());
    come_back(&app, &second).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn requests_that_crossed_keep_the_browser_signed_in(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let cookie = remembered(&app, "ada@example.com").await;
    let mail = mail::fake();

    come_back(&app, &cookie).await.assert_ok();
    app.travel(30.seconds());
    let crossed = come_back(&app, &cookie).await;

    crossed.assert_ok();
    assert_eq!(crossed.cookie(REMEMBER), None);
    assert_eq!(remembered_rows(ada.id).await?, 1);
    mail.assert_not_sent::<StolenRememberCookie>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_stolen_remember_cookie_ends_every_remembered_device(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let stolen = remembered(&app, "ada@example.com").await;
    let laptop = remembered(&app, "ada@example.com").await;
    let mail = mail::fake();
    let events = event::fake();

    // The owner's browser comes back first and gets a new verifier; the thief's copy is the old one.
    come_back(&app, &stolen).await.assert_ok();
    app.travel(2.minutes());
    come_back(&app, &stolen)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    assert_eq!(remembered_rows(ada.id).await?, 0);
    come_back(&app, &laptop).await.assert_redirect_to("/login");
    mail.assert_queued_times::<StolenRememberCookie>(1);
    mail.assert_queued_where::<StolenRememberCookie>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("security@example.com"))
    });
    events.assert_dispatched_times::<RememberedDeviceStolen>(1);
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::RememberCookieStolen))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 1);

    Ok(())
}

// The package answers an attack here, and nobody tries again: the thief is out and the owner hears of it even while the
// log can't be written.
#[laravel::test(app = with_database_sessions)]
async fn a_stolen_remember_cookie_ends_everything_even_when_the_log_fails(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let stolen = remembered(&app, "ada@example.com").await;
    remembered(&app, "ada@example.com").await;
    let thief = come_back(&app, &stolen).await;
    thief.assert_ok();
    app.travel(2.minutes());
    let mail = mail::fake();
    break_the_security_log().await?;

    come_back(&app, &stolen)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    assert_eq!(remembered_rows(ada.id).await?, 0);
    let sessions = db::table("sessions").filter(col("user_id").eq(ada.id)).count().await?;
    assert_eq!(sessions, 0);
    app.get("/home")
        .with_cookies_from(&thief)
        .await
        .assert_redirect_to("/login");
    mail.assert_queued_times::<StolenRememberCookie>(1);

    Ok(())
}

/// The owner hears of a stolen cookie, and the log has it, whatever the application's listener does.
async fn a_stolen_cookie_is_logged_and_mailed(app: &Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let stolen = remembered(app, "ada@example.com").await;
    come_back(app, &stolen).await.assert_ok();
    app.travel(2.minutes());
    let mail = mail::fake();

    come_back(app, &stolen)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    assert_eq!(remembered_rows(ada.id).await?, 0);
    mail.assert_queued_times::<StolenRememberCookie>(1);
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::RememberCookieStolen))
        .count()
        .await?;
    assert_eq!(logged, 1);

    Ok(())
}

fn failing_listener() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            events.listen(async |_: Event<RememberedDeviceStolen>| -> laravel::Result<()> {
                Err(laravel::abort_with(500, "the listener refuses"))
            });
        })
        .create()
}

fn failing_listener_at_dispatch() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            events.listen_at_dispatch(async |_: Event<RememberedDeviceStolen>| -> laravel::Result<()> {
                Err(laravel::abort_with(500, "the listener refuses"))
            });
        })
        .create()
}

fn panicking_listener() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            events.listen(async |_: Event<RememberedDeviceStolen>| -> laravel::Result<()> {
                panic!("the listener panics")
            });
        })
        .create()
}

#[laravel::test(app = failing_listener)]
async fn a_stolen_cookie_is_logged_and_mailed_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    a_stolen_cookie_is_logged_and_mailed(&app).await
}

#[laravel::test(app = failing_listener_at_dispatch)]
async fn a_stolen_cookie_is_logged_and_mailed_when_a_listener_fails_at_dispatch(
    app: Application,
) -> laravel::Result<()> {
    a_stolen_cookie_is_logged_and_mailed(&app).await
}

#[laravel::test(app = panicking_listener)]
async fn a_stolen_cookie_is_logged_and_mailed_when_a_listener_panics(app: Application) -> laravel::Result<()> {
    a_stolen_cookie_is_logged_and_mailed(&app).await
}

#[laravel::test(app = common::create)]
async fn a_made_up_cookie_signs_nobody_in(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    remembered(&app, "ada@example.com").await;
    let mail = mail::fake();

    come_back(&app, "unknown:verifier").await.assert_redirect_to("/login");
    come_back(&app, "no colon").await.assert_redirect_to("/login");

    assert_eq!(remembered_rows(ada.id).await?, 1);
    mail.assert_not_sent::<StolenRememberCookie>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn remember_checks_may_sign_in_and_password(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let mut bob = User::named("Bob").await?;
    let ada_cookie = remembered(&app, "ada@example.com").await;
    let bob_cookie = remembered(&app, "bob@example.com").await;

    update!(ada { is_active: false }).await?;
    // A password set around the package, such as by an administrator, also ends what a browser remembered.
    update!(bob {
        password: "another long enough password"
    })
    .await?;

    come_back(&app, &ada_cookie)
        .await
        .assert_redirect_to("/login")
        .assert_guest();
    come_back(&app, &bob_cookie)
        .await
        .assert_redirect_to("/login")
        .assert_guest();
    assert_eq!(remembered_rows(ada.id).await?, 0);
    assert_eq!(remembered_rows(bob.id).await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_password_ends_every_remembered_browser(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let elsewhere = remembered(&app, "ada@example.com").await;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    app.put("/profile/password")
        .with_cookies_from(&session)
        .json(json!({
            "password": "a brand new long password",
            "password_confirmation": "a brand new long password",
        }))
        .await
        .assert_successful();

    assert_eq!(remembered_rows(ada.id).await?, 0);
    come_back(&app, &elsewhere).await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn logout_here_keeps_remember_elsewhere(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let here = signed_in_to_stay(&app, "ada@example.com").await;
    let here_cookie = here.cookie(REMEMBER).unwrap_or_default();
    let elsewhere = remembered(&app, "ada@example.com").await;

    let out = app.post("/logout").with_cookies_from(&here).json(json!({})).await;

    out.assert_no_content().assert_cookie_expired(REMEMBER);
    come_back(&app, &here_cookie).await.assert_redirect_to("/login");
    come_back(&app, &elsewhere).await.assert_ok();
    assert_eq!(remembered_rows(ada.id).await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn signing_in_again_drops_what_the_browser_remembered(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let ada_cookie = remembered(&app, "ada@example.com").await;

    let as_bob = app
        .post("/login")
        .cookie(REMEMBER, &ada_cookie)
        .json(json!({ "email": "bob@example.com", "password": PASSWORD }))
        .await;

    as_bob.assert_no_content().assert_cookie_expired(REMEMBER);
    assert_eq!(remembered_rows(ada.id).await?, 0);
    assert_eq!(remembered_rows(bob.id).await?, 0);
    come_back(&app, &ada_cookie).await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_remembered_session_ends_like_any_other_after_twelve_hours_and_comes_back(
    app: Application,
) -> laravel::Result<()> {
    User::named("Ada").await?;
    let signed_in = signed_in_to_stay(&app, "ada@example.com").await;

    // Busy all along: the absolute limit ends the session, the cookie, kept by the browser, starts a new one.
    let mut cookie = signed_in.cookie(REMEMBER).unwrap_or_default();
    let mut last = signed_in;
    for _ in 0..13 {
        app.travel(1.hours());
        let next = app
            .get("/home")
            .with_cookies_from(&last)
            .cookie(REMEMBER, &cookie)
            .await;
        next.assert_ok();
        cookie = next.cookie(REMEMBER).unwrap_or(cookie);
        last = next;
    }

    assert_eq!(
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(Kind::Remembered))
            .count()
            .await?,
        1
    );

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn the_device_list_shows_sessions_and_remembered_browsers(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    let here = signed_in_to_stay(&app, "ada@example.com").await;
    signed_in(&app, "ada@example.com").await;
    signed_in_to_stay(&app, "bob@example.com").await;

    let list = devices(&app, &here).await;

    let sessions = list["sessions"].as_array().cloned().unwrap_or_default();
    assert_eq!(sessions.len(), 2);
    assert_eq!(
        sessions.iter().filter(|device| device["this_browser"] == true).count(),
        1
    );
    let remembered = list["remembered"].as_array().cloned().unwrap_or_default();
    assert_eq!(remembered.len(), 1);
    assert_eq!(remembered[0]["this_browser"], true);
    assert_eq!(remembered_rows(ada.id).await?, 1);
    // A key names a session without giving its ID away.
    let session_ids: Vec<String> = db::table("sessions").select(["id"]).get().await?;
    assert!(sessions.iter().all(|device| {
        let key = device["key"].as_str().unwrap_or_default();
        key.len() == 64 && !session_ids.iter().any(|id| id == key)
    }));

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn ending_a_device_needs_sudo(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let elsewhere = signed_in(&app, "ada@example.com").await;
    let here = signed_in(&app, "ada@example.com").await;
    let key = other_key(&devices(&app, &here).await);

    app.delete(format!("/profile/devices/{key}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_status(423);
    app.delete("/profile/devices")
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_status(423);

    app.get("/home").with_cookies_from(&elsewhere).await.assert_ok();

    Ok(())
}

fn other_key(list: &Value) -> String {
    list["sessions"]
        .as_array()
        .and_then(|sessions| sessions.iter().find(|device| device["this_browser"] == false))
        .and_then(|device| device["key"].as_str())
        .unwrap_or_default()
        .to_owned()
}

#[laravel::test(app = with_database_sessions)]
async fn ending_one_device_keeps_the_others(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    let first = signed_in(&app, "ada@example.com").await;
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let list = devices(&app, &here).await;
    let key = other_key(&list);
    let third = signed_in(&app, "ada@example.com").await;
    let bob = signed_in(&app, "bob@example.com").await;

    app.delete(format!("/profile/devices/{key}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    app.get("/home")
        .with_cookies_from(&first)
        .await
        .assert_redirect_to("/login");
    app.get("/home").with_cookies_from(&third).await.assert_ok();
    app.get("/home").with_cookies_from(&here).await.assert_ok();
    app.get("/home").with_cookies_from(&bob).await.assert_ok();
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::DevicesEnded))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 1);

    Ok(())
}

// OWASP ASVS 7.5.2: ending a session in the list ends it, the browser's remember cookie doesn't sign it straight back
// in.
#[laravel::test(app = with_database_sessions)]
async fn an_ended_session_takes_its_remembered_browser_along(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let thief = signed_in_to_stay(&app, "ada@example.com").await;
    let here = signed_in_to_stay(&app, "ada@example.com").await;
    let here_cookie = here.cookie(REMEMBER).unwrap_or_default();
    let here = with_sudo(&app, &here).await;
    let key = other_key(&devices(&app, &here).await);

    app.delete(format!("/profile/devices/{key}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    app.get("/home")
        .with_cookies_from(&thief)
        .await
        .assert_redirect_to("/login");
    assert_eq!(remembered_rows(ada.id).await?, 1);
    come_back(&app, &here_cookie).await.assert_ok();

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn a_session_the_cookie_signed_in_again_ends_with_it_too(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let cookie = remembered(&app, "ada@example.com").await;
    // The browser was closed, and its session ran out: the cookie signs it in with a new one.
    db::table("sessions").delete().await?;
    let thief = come_back(&app, &cookie).await;
    thief.assert_ok();
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let key = other_key(&devices(&app, &here).await);

    app.delete(format!("/profile/devices/{key}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    app.get("/home")
        .with_cookies_from(&thief)
        .await
        .assert_redirect_to("/login");
    assert_eq!(remembered_rows(ada.id).await?, 0);

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn nobody_ends_another_accounts_session_or_their_own_here(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    User::named("Bob").await?;
    let bob = signed_in(&app, "bob@example.com").await;
    let bob_key = devices(&app, &bob).await["sessions"][0]["key"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let own_key = devices(&app, &here).await["sessions"][0]["key"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    app.delete(format!("/profile/devices/{bob_key}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_not_found();
    let own = app
        .delete(format!("/profile/devices/{own_key}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await;
    own.assert_unprocessable();
    assert_eq!(own.json()["errors"]["key"][0], THIS_DEVICE);

    app.get("/home").with_cookies_from(&bob).await.assert_ok();
    app.get("/home").with_cookies_from(&here).await.assert_ok();

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn ending_every_other_device_keeps_this_one(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let other = signed_in(&app, "ada@example.com").await;
    let other_cookie = remembered(&app, "ada@example.com").await;
    let here = signed_in_to_stay(&app, "ada@example.com").await;
    let here_cookie = here.cookie(REMEMBER).unwrap_or_default();
    let here = with_sudo(&app, &here).await;

    app.delete("/profile/devices")
        .with_cookies_from(&here)
        .cookie(REMEMBER, &here_cookie)
        .json(json!({}))
        .await
        .assert_no_content();

    app.get("/home")
        .with_cookies_from(&other)
        .await
        .assert_redirect_to("/login");
    come_back(&app, &other_cookie).await.assert_redirect_to("/login");
    app.get("/home").with_cookies_from(&here).await.assert_ok();
    come_back(&app, &here_cookie).await.assert_ok();
    assert_eq!(remembered_rows(ada.id).await?, 1);

    Ok(())
}

fn offering_to_end_agent_access() -> Application {
    common::application_with(common::provider().offer_ending_agent_access())
        .refresh_database()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .create()
}

#[laravel::test(app = offering_to_end_agent_access)]
async fn ending_every_other_device_with_agent_access_announces_the_ended_sessions(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    signed_in(&app, "ada@example.com").await;
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let events = event::fake().only::<SessionsEnded>();

    app.delete("/profile/devices?end_agent_access=1")
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    let told = events.dispatched::<SessionsEnded>();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].of, Sessions::Account(ada.id));
    assert_eq!(told[0].ended, 1);
    app.get("/home").with_cookies_from(&here).await.assert_ok();

    Ok(())
}

#[laravel::test(app = offering_to_end_agent_access)]
async fn ending_every_other_device_without_agent_access_ends_only_browsers(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let other = signed_in(&app, "ada@example.com").await;
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let events = event::fake().only::<SessionsEnded>();

    app.delete("/profile/devices")
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    events.assert_not_dispatched::<SessionsEnded>();
    app.get("/home")
        .with_cookies_from(&other)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn agent_access_ends_only_where_the_application_offers_it(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let other = signed_in(&app, "ada@example.com").await;
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let events = event::fake().only::<SessionsEnded>();

    app.delete("/profile/devices?end_agent_access=1")
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    events.assert_not_dispatched::<SessionsEnded>();
    app.get("/home")
        .with_cookies_from(&other)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = offering_to_end_agent_access)]
async fn agent_access_stays_without_the_confirmation(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let here = signed_in(&app, "ada@example.com").await;
    let events = event::fake().only::<SessionsEnded>();

    app.delete("/profile/devices?end_agent_access=1")
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_status(423);

    events.assert_not_dispatched::<SessionsEnded>();

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn forgetting_a_remembered_browser(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    let laptop = remembered(&app, "ada@example.com").await;
    signed_in_to_stay(&app, "bob@example.com").await;
    let here = signed_in(&app, "ada@example.com").await;
    let id = devices(&app, &here).await["remembered"][0]["id"]
        .as_i64()
        .unwrap_or_default();
    let bobs: i64 = db::table(REMEMBERED)
        .filter(col("user_id").ne(ada.id))
        .select(["id"])
        .first()
        .await?
        .unwrap_or_default();

    app.delete(format!("/profile/remembered-devices/{id}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_status(423);
    let here = with_sudo(&app, &here).await;
    app.delete(format!("/profile/remembered-devices/{bobs}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_not_found();
    app.delete(format!("/profile/remembered-devices/{id}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    come_back(&app, &laptop).await.assert_redirect_to("/login");
    assert_eq!(remembered_rows(ada.id).await?, 0);
    assert_eq!(db::table(REMEMBERED).count().await?, 1);

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn a_theft_ends_every_session_of_the_account_the_thiefs_too(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let copied = remembered(&app, "ada@example.com").await;
    let desk = signed_in(&app, "ada@example.com").await;

    // The thief comes first: his browser gets a session and the new verifier.
    let thief = come_back(&app, &copied).await;
    thief.assert_ok();
    app.travel(2.minutes());
    come_back(&app, &copied).await.assert_redirect_to("/login");

    app.get("/home")
        .with_cookies_from(&thief)
        .await
        .assert_redirect_to("/login");
    app.get("/home")
        .with_cookies_from(&desk)
        .await
        .assert_redirect_to("/login");
    assert_eq!(remembered_rows(ada.id).await?, 0);

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn ending_sessions_at_the_console_ends_the_browsers_that_stay_signed_in(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let adas = remembered(&app, "ada@example.com").await;
    let bobs = remembered(&app, "bob@example.com").await;

    app.command("authentication:end-sessions ada@example.com")
        .await
        .assert_successful();

    come_back(&app, &adas).await.assert_redirect_to("/login");
    assert_eq!(remembered_rows(ada.id).await?, 0);
    assert_eq!(remembered_rows(bob.id).await?, 1);

    app.command("authentication:end-sessions --all")
        .await
        .assert_successful();

    come_back(&app, &bobs).await.assert_redirect_to("/login");
    assert_eq!(remembered_rows(bob.id).await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_remembered_browser_ended_in_the_list_is_signed_out_at_once(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let laptop = come_back(&app, &remembered(&app, "ada@example.com").await).await;
    laptop.assert_ok();
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let id = devices(&app, &here).await["remembered"][0]["id"]
        .as_i64()
        .unwrap_or_default();

    app.delete(format!("/profile/remembered-devices/{id}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    app.get("/home")
        .with_cookies_from(&laptop)
        .await
        .assert_redirect_to("/login");
    app.get("/home").with_cookies_from(&here).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_old_cookie_from_elsewhere_within_the_minute_is_a_theft(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let adas = remembered(&app, "ada@example.com").await;
    let bobs = remembered(&app, "bob@example.com").await;
    let mail = mail::fake();
    come_back(&app, &adas).await.assert_ok();
    come_back(&app, &bobs).await.assert_ok();
    app.travel(30.seconds());

    app.get("/home")
        .cookie(REMEMBER, &adas)
        .with_ip([203, 0, 113, 9])
        .await
        .assert_redirect_to("/login");
    app.get("/home")
        .cookie(REMEMBER, &bobs)
        .header("user-agent", "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0")
        .await
        .assert_redirect_to("/login");

    assert_eq!(remembered_rows(ada.id).await?, 0);
    assert_eq!(remembered_rows(bob.id).await?, 0);
    mail.assert_queued_times::<StolenRememberCookie>(2);

    Ok(())
}

fn over_https() -> Application {
    common::configure()
        .with_envs([
            ("FEATURE_STORE", "database"),
            ("SESSION_SECURE_COOKIE", "true"),
            // `__Host-` asks for every path, whatever the session's.
            ("SESSION_PATH", "/app"),
        ])
        .create()
}

fn over_https_on_a_domain() -> Application {
    common::configure()
        .with_envs([
            ("FEATURE_STORE", "database"),
            ("SESSION_SECURE_COOKIE", "true"),
            ("SESSION_DOMAIN", "example.com"),
        ])
        .create()
}

/// The `Set-Cookie` header of `response` for the cookie `name`.
fn set_cookie<'a>(response: &'a TestResponse, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with(&format!("{name}=")))
}

// RFC 6265bis §4.1.3: over HTTPS a page on a sibling subdomain or plain HTTP can't plant or overwrite the cookies that
// keep a browser signed in or make it a known device.
#[laravel::test(app = over_https)]
async fn over_https_the_cookies_are_bound_to_this_host(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let signed_in = signed_in_to_stay(&app, "ada@example.com").await;

    for name in ["__Host-authentication_remember", "__Host-authentication_device"] {
        let header = set_cookie(&signed_in, name).unwrap_or_default();
        let attributes: Vec<&str> = header.split("; ").skip(1).collect();
        assert!(
            attributes.contains(&"Secure") && attributes.contains(&"Path=/"),
            "{name}: {header}"
        );
        assert!(
            !attributes.iter().any(|attribute| attribute.starts_with("Domain")),
            "{name}: {header}"
        );
    }
    assert_eq!(signed_in.cookie(REMEMBER), None);
    let remembered = signed_in.cookie("__Host-authentication_remember").unwrap_or_default();
    let back = app
        .get("/home")
        .cookie("__Host-authentication_remember", &remembered)
        .await;
    back.assert_ok();
    let signed_out = app.post("/logout").with_cookies_from(&back).json(json!({})).await;
    let removal = set_cookie(&signed_out, "__Host-authentication_remember").unwrap_or_default();
    assert!(removal.contains("Max-Age=0") && removal.contains("Secure"), "{removal}");

    Ok(())
}

// A session domain shares the cookies with its subdomains, which `__Host-` forbids; `__Secure-` still keeps them off
// plain HTTP.
#[laravel::test(app = over_https_on_a_domain)]
async fn with_a_session_domain_the_cookies_are_secure_only(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let signed_in = signed_in_to_stay(&app, "ada@example.com").await;

    assert!(signed_in.cookie("__Secure-authentication_remember").is_some());
    assert!(signed_in.cookie("__Secure-authentication_device").is_some());
    assert_eq!(signed_in.cookie("__Host-authentication_remember"), None);

    Ok(())
}

fn over_https_with_database_sessions() -> Application {
    common::configure()
        .with_envs([
            ("FEATURE_STORE", "database"),
            ("SESSION_DRIVER", "database"),
            ("APP_URL", "https://app.example"),
        ])
        .create()
}

#[laravel::test(app = over_https_with_database_sessions)]
async fn over_https_the_list_knows_this_browser_and_ending_the_others_keeps_it(
    app: Application,
) -> laravel::Result<()> {
    const PREFIXED: &str = "__Host-authentication_remember";
    let ada = User::named("Ada").await?;
    signed_in_to_stay(&app, "ada@example.com").await;
    let here = signed_in_to_stay(&app, "ada@example.com").await;
    let here_cookie = here.cookie(PREFIXED).unwrap_or_default();

    let list = app
        .get("/profile/devices")
        .with_cookies_from(&here)
        .cookie(PREFIXED, &here_cookie)
        .json(json!({}))
        .await
        .json();
    let marked = list["remembered"].as_array().map_or(0, |remembered| {
        remembered
            .iter()
            .filter(|device| device["this_browser"] == true)
            .count()
    });
    assert_eq!(marked, 1, "{list}");

    let here = with_sudo(&app, &here).await;
    app.delete("/profile/devices")
        .with_cookies_from(&here)
        .cookie(PREFIXED, &here_cookie)
        .json(json!({}))
        .await
        .assert_no_content();
    assert_eq!(remembered_rows(ada.id).await?, 1);
    app.get("/home").cookie(PREFIXED, &here_cookie).await.assert_ok();

    Ok(())
}

// Which session a remembered browser holds is noted once for each session, not on every request.
#[laravel::test(app = common::create)]
async fn a_remembered_browser_notes_its_session_only_when_it_changes(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in_to_stay(&app, "ada@example.com").await;
    let cookie = session.cookie(REMEMBER).unwrap_or_default();
    let writes = std::sync::Arc::new(std::sync::Mutex::new(0));
    let counted = std::sync::Arc::clone(&writes);
    db::listen(move |query| {
        if query.sql.to_lowercase().starts_with("update") && query.sql.contains(REMEMBERED) {
            *counted.lock().unwrap() += 1;
        }
    });
    let visit = async |session: &TestResponse| {
        app.get("/home")
            .with_cookies_from(session)
            .cookie(REMEMBER, &cookie)
            .await
            .assert_ok();
        std::mem::take(&mut *writes.lock().unwrap())
    };

    assert_eq!(
        [visit(&session).await, visit(&session).await, visit(&session).await],
        [1, 0, 0]
    );
    let confirmed = with_sudo(&app, &session).await;
    *writes.lock().unwrap() = 0;
    assert_eq!(
        [visit(&confirmed).await, visit(&confirmed).await],
        [1, 0],
        "sudo gave the session a new ID"
    );

    Ok(())
}

// A remembered browser whose session got a new ID from sudo is noted with that one: ending the session in the list
// takes its remembered browser along, the cookie doesn't sign it back in.
#[laravel::test(app = with_database_sessions)]
async fn a_session_renewed_by_sudo_still_takes_its_remembered_browser_along(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let thief = signed_in_to_stay(&app, "ada@example.com").await;
    let thief_cookie = thief.cookie(REMEMBER).unwrap_or_default();
    app.get("/home")
        .with_cookies_from(&thief)
        .cookie(REMEMBER, &thief_cookie)
        .await
        .assert_ok();
    let thief = with_sudo(&app, &thief).await;
    app.get("/home")
        .with_cookies_from(&thief)
        .cookie(REMEMBER, &thief_cookie)
        .await
        .assert_ok();
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let list = devices(&app, &here).await;
    assert_eq!(list["sessions"].as_array().map(Vec::len), Some(2), "{list}");
    let key = other_key(&list);

    app.delete(format!("/profile/devices/{key}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    assert_eq!(remembered_rows(ada.id).await?, 0);
    come_back(&app, &thief_cookie).await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn ending_a_device_ends_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let first = signed_in(&app, "ada@example.com").await;
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let key = other_key(&devices(&app, &here).await);
    break_the_security_log().await?;

    app.delete(format!("/profile/devices/{key}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_server_error();

    app.get("/home").with_cookies_from(&first).await.assert_ok();

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn forgetting_a_remembered_browser_forgets_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    remembered(&app, "ada@example.com").await;
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let id = devices(&app, &here).await["remembered"][0]["id"]
        .as_i64()
        .unwrap_or_default();
    break_the_security_log().await?;

    app.delete(format!("/profile/remembered-devices/{id}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_server_error();

    assert_eq!(remembered_rows(ada.id).await?, 1);

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn ending_every_other_device_ends_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let other = signed_in(&app, "ada@example.com").await;
    remembered(&app, "ada@example.com").await;
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    break_the_security_log().await?;

    app.delete("/profile/devices")
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_server_error();

    app.get("/home").with_cookies_from(&other).await.assert_ok();
    assert_eq!(remembered_rows(ada.id).await?, 1);

    Ok(())
}
