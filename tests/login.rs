//! Signing in with a password and out again: one answer for every failure, three budgets for guessing, and a lock on
//! new devices after 100 wrong passwords in a row.

mod common;

use common::{PASSWORD, User};
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_authentication::sessions::{FAILED, THROTTLED};
use serde_json::json;

const DEVICE: &str = "authentication_device";

/// A login from a browser at `198.51.100.<address>`.
async fn log_in(app: &Application, address: u8, email: &str, password: &str) -> TestResponse {
    app.post("/login")
        .with_ip([198, 51, 100, address])
        .json(json!({ "email": email, "password": password }))
        .await
}

/// A login from the browser that holds `device`, the plain value of its device cookie.
async fn log_in_on(app: &Application, device: &str, address: u8, password: &str) -> TestResponse {
    app.post("/login")
        .with_ip([203, 0, 113, address])
        .cookie(DEVICE, device)
        .json(json!({ "email": "ada@example.com", "password": password }))
        .await
}

/// Signs in once from a new browser, which then is a known device; the plain value of its cookie.
async fn known_device(app: &Application, email: &str) -> String {
    let response = app
        .post("/login")
        .with_ip([192, 0, 2, 1])
        .json(json!({ "email": email, "password": PASSWORD }))
        .await;
    response.assert_no_content();

    response.cookie(DEVICE).unwrap_or_default()
}

fn failed(response: &TestResponse) -> bool {
    response.status() == 422 && response.json()["errors"]["email"][0] == FAILED
}

fn held_up(response: &TestResponse) -> bool {
    response.status() == 429
}

async fn failures(user: &User) -> laravel::Result<Option<i64>> {
    laravel::db::query!("SELECT password_failures::bigint FROM authentication_accounts WHERE user_id = {user.id}")
        .scalar::<i64>()
        .await
}

#[laravel::test(app = common::create)]
async fn a_json_client_signs_in_and_out(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;

    let signed_in = log_in(&app, 1, " Ada@Example.com ", PASSWORD).await;
    signed_in.assert_no_content().assert_authenticated_as(&ada);
    assert!(signed_in.cookie(DEVICE).is_some(), "the browser became a known device");
    app.get("/home")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see("signed in as Ada");

    let signed_out = app
        .post("/logout")
        .header("accept", "application/json")
        .with_cookies_from(&signed_in)
        .await;
    signed_out.assert_no_content().assert_guest();
    app.get("/home")
        .with_cookies_from(&signed_out)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_browser_goes_home_or_back_to_the_page_it_came_from(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let form = [("email", "ada@example.com"), ("password", PASSWORD)];

    app.post("/login")
        .form(form)
        .await
        .assert_redirect_to(route!(common::home)?);

    let guest = app.get("/reports").await;
    guest.assert_redirect_to("/login");
    app.post("/login")
        .with_cookies_from(&guest)
        .form(form)
        .await
        .assert_redirect_to("http://localhost/reports");

    app.post("/logout").await.assert_redirect_to("/");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn every_failure_gets_one_answer(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let mut bob = User::named("Bob").await?;
    update!(bob { is_active: false }).await?;

    for (address, email, password) in [
        (1, "ada@example.com", "a wrong password"),
        (2, "nobody@example.com", PASSWORD),
        (3, "bob@example.com", PASSWORD),
    ] {
        let response = log_in(&app, address, email, password).await;
        assert!(failed(&response), "{email}: {}", response.text());
        response.assert_guest();
    }
    assert_eq!(failures(&ada).await?, Some(1));
    assert_eq!(failures(&bob).await?, None, "a right password is no failure");

    app.post("/login")
        .form([("email", "ada@example.com"), ("password", "a wrong password")])
        .await
        .assert_redirect()
        .assert_invalid_messages(&[("email", FAILED)]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_form_needs_an_address_and_a_password(app: Application) -> laravel::Result<()> {
    app.post("/login")
        .json(json!({}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email", "password"]);
    app.post("/login")
        .json(json!({ "email": "ada", "password": PASSWORD }))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_deactivated_account_is_signed_out_on_its_next_request(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let signed_in = log_in(&app, 1, "ada@example.com", PASSWORD).await;

    update!(ada { is_active: false }).await?;

    app.get("/home")
        .with_cookies_from(&signed_in)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn twelve_hours_end_a_session(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let signed_in = log_in(&app, 1, "ada@example.com", PASSWORD).await;

    // Busy all along, so the idle limit never strikes...
    let mut last = signed_in;
    for _ in 0..11 {
        app.travel(1.hours());
        last = app.get("/home").with_cookies_from(&last).await;
        last.assert_ok();
    }
    app.travel(61.minutes());

    app.get("/home")
        .with_cookies_from(&last)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    Ok(())
}

fn sessions_lasting_two_days() -> Application {
    common::application_with(common::provider().sessions_last(2.days()))
        .refresh_database()
        .with_envs([("FEATURE_STORE", "database")])
        .create()
}

#[laravel::test(app = sessions_lasting_two_days)]
async fn the_application_chooses_how_long_a_session_lasts(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mut last = log_in(&app, 1, "ada@example.com", PASSWORD).await;

    for _ in 0..47 {
        app.travel(1.hours());
        last = app.get("/home").with_cookies_from(&last).await;
        last.assert_ok();
    }
    app.travel(61.minutes());

    app.get("/home")
        .with_cookies_from(&last)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn five_tries_a_minute_from_one_client(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    for _ in 0..5 {
        assert!(failed(&log_in(&app, 1, "ada@example.com", "a wrong password").await));
    }

    let held = log_in(&app, 1, "ada@example.com", PASSWORD).await;
    held.assert_status(429).assert_guest();
    let seconds: u64 = held
        .header("retry-after")
        .unwrap_or_default()
        .parse()
        .unwrap_or_default();
    assert!((1..=60).contains(&seconds), "{seconds}");
    assert_eq!(
        held.json()["message"],
        THROTTLED.replace(":seconds", &seconds.to_string())
    );

    app.post("/login")
        .with_ip([198, 51, 100, 1])
        .form([("email", "ada@example.com"), ("password", PASSWORD)])
        .await
        .assert_invalid_messages(&[("email", "Too many login attempts. Please try again in ")])
        .assert_guest();
    log_in(&app, 2, "ada@example.com", PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn parallel_guesses_share_the_five_tries(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let answers = laravel::task::map(0..10, 10, async |_| {
        Ok::<_, laravel::Error>(log_in(&app, 1, "ada@example.com", "a wrong password").await.status())
    })
    .await?;

    assert_eq!(
        answers.iter().filter(|status| **status == 422).count(),
        5,
        "{answers:?}"
    );

    Ok(())
}

// OWASP ASVS 6.3.1: the limit holds per account, not per account and address, or a guesser who changes addresses
// guesses on without end.
#[laravel::test(app = common::create)]
async fn guessing_from_many_addresses_still_holds_up_the_address(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    for address in 1..=20 {
        log_in(&app, address, "ada@example.com", "a wrong password").await;
    }

    assert!(held_up(&log_in(&app, 99, "ada@example.com", PASSWORD).await));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_unknown_address_is_held_up_alike(app: Application) -> laravel::Result<()> {
    for address in 1..=20 {
        assert!(failed(
            &log_in(&app, address, "nobody@example.com", "a wrong password").await
        ));
    }

    assert!(held_up(
        &log_in(&app, 99, "nobody@example.com", "a wrong password").await
    ));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_owners_browser_signs_in_while_strangers_are_held_up(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;

    for address in 1..=20 {
        log_in(&app, address, "ada@example.com", "a wrong password").await;
    }

    assert!(held_up(&log_in(&app, 99, "ada@example.com", PASSWORD).await));
    log_in_on(&app, &device, 1, PASSWORD)
        .await
        .assert_no_content()
        .assert_authenticated_as(&ada);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_known_device_has_a_budget_of_its_own(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;

    // Five a minute, as the client's budget allows, until the device's own runs out; it fills up again over the hour,
    // a little in the minutes this takes...
    let mut tries = 0;
    while tries < 30 && !held_up(&log_in_on(&app, &device, 1, "a wrong password").await) {
        tries += 1;
        if tries % 5 == 0 {
            app.travel(1.minutes());
        }
    }
    assert!((20..=22).contains(&tries), "{tries}");

    // ...and none of it came out of the address's budget, which every other browser shares...
    log_in(&app, 1, "ada@example.com", PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_device_known_for_another_account_counts_as_new(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    User::named("Bob").await?;
    let bobs = known_device(&app, "bob@example.com").await;

    for address in 1..=20 {
        log_in(&app, address, "ada@example.com", "a wrong password").await;
    }

    assert!(held_up(&log_in_on(&app, &bobs, 1, PASSWORD).await));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_wrong_password_makes_no_device_known(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    let response = log_in(&app, 1, "ada@example.com", "a wrong password").await;

    assert!(response.cookie(DEVICE).is_none());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_password_makes_every_device_new(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    for address in 1..=20 {
        log_in(&app, address, "ada@example.com", "a wrong password").await;
    }

    update!(ada { password: PASSWORD }).await?;

    assert!(held_up(&log_in_on(&app, &device, 1, PASSWORD).await));

    Ok(())
}

// NIST SP 800-63B §3.2.2: at most 100 wrong passwords in a row for an account.
#[laravel::test(app = common::create)]
async fn a_hundred_wrong_passwords_lock_new_devices(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    log_in(&app, 1, "ada@example.com", "a wrong password").await;
    laravel::db::query!("UPDATE authentication_accounts SET password_failures = 99 WHERE user_id = {ada.id}")
        .update()
        .await?;

    assert!(failed(&log_in(&app, 2, "ada@example.com", "a wrong password").await));
    assert_eq!(failures(&ada).await?, Some(100));

    let new_device = log_in(&app, 3, "ada@example.com", PASSWORD).await;
    assert!(
        failed(&new_device),
        "the right password from a new device: {}",
        new_device.text()
    );
    new_device.assert_guest();

    log_in_on(&app, &device, 1, PASSWORD)
        .await
        .assert_no_content()
        .assert_authenticated_as(&ada);
    assert!(
        failed(&log_in(&app, 4, "ada@example.com", PASSWORD).await),
        "the known device's sign-in lifts no lock"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_right_password_starts_the_count_anew(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    log_in(&app, 1, "ada@example.com", "a wrong password").await;
    log_in(&app, 2, "ada@example.com", "a wrong password").await;
    assert_eq!(failures(&ada).await?, Some(2));

    log_in(&app, 3, "ada@example.com", PASSWORD).await.assert_no_content();

    assert_eq!(failures(&ada).await?, Some(0));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn parallel_failures_count_every_one(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;

    laravel::task::map(1..=10, 10, async |address| {
        log_in(&app, address, "ada@example.com", "a wrong password").await;
        Ok::<_, laravel::Error>(())
    })
    .await?;

    assert_eq!(failures(&ada).await?, Some(10));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn with_the_switch_off_nobody_signs_in_here(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    laravel::feature::deactivate(laravel_rust_authentication::pages).await?;

    log_in(&app, 1, "ada@example.com", PASSWORD)
        .await
        .assert_not_found()
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_planted_session_id_waits_for_nothing(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let session = laravel::config().session.cookie.clone();
    let planted = app.get("/login").await.cookie(&session).unwrap_or_default();
    assert!(!planted.is_empty(), "the login page starts a session");

    let signed_in = app
        .post("/login")
        .cookie(&session, &planted)
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    signed_in.assert_no_content().assert_authenticated_as(&ada);
    assert_ne!(signed_in.cookie(&session).as_deref(), Some(planted.as_str()));

    app.get("/home")
        .cookie(&session, &planted)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn two_idle_hours_end_a_session(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let signed_in = log_in(&app, 1, "ada@example.com", PASSWORD).await;

    app.travel(119.minutes());
    let busy = app.get("/home").with_cookies_from(&signed_in).await;
    busy.assert_ok();
    app.travel(121.minutes());

    app.get("/home")
        .with_cookies_from(&busy)
        .await
        .assert_redirect_to("/login");

    Ok(())
}
