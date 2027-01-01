//! Signing in with a password and out again: one answer for every failure, three budgets for guessing, and a lock on
//! new devices after 100 wrong passwords in a row.

mod common;
mod own_database;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{PASSWORD, User};
use laravel::db::{self, col, values};
use laravel::hash::{Password, PasswordHash};
use laravel::model::{Updated, update};
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel::{event, mail};
use laravel_rust_authentication::events::{DeviceForgotten, SignInRefused, SignedIn};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::sessions::{FAILED, MAY_NOT_SIGN_IN, THROTTLED};
use laravel_rust_authentication::{ForgottenDevice, NewDevicesLockedOut};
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
    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(user.id))
        .value::<i64>("password_failures")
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
        (3, "bob@example.com", "a wrong password"),
    ] {
        let response = log_in(&app, address, email, password).await;
        assert!(failed(&response), "{email}: {}", response.text());
        response.assert_guest();
    }
    assert_eq!(failures(&ada).await?, Some(1));
    assert_eq!(failures(&bob).await?, Some(1));

    app.post("/login")
        .form([("email", "ada@example.com"), ("password", "a wrong password")])
        .await
        .assert_redirect()
        .assert_invalid_messages(&[("email", FAILED)]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn only_the_right_password_learns_that_the_account_is_deactivated(app: Application) -> laravel::Result<()> {
    let mut bob = User::named("Bob").await?;
    update!(bob { is_active: false }).await?;

    let wrong = log_in(&app, 1, "bob@example.com", "a wrong password").await;
    assert!(failed(&wrong), "{}", wrong.text());
    let right = log_in(&app, 1, "bob@example.com", PASSWORD).await;
    right
        .assert_invalid_messages(&[("email", MAY_NOT_SIGN_IN)])
        .assert_guest();
    assert_eq!(failures(&bob).await?, Some(1), "a right password is no failure");

    // Locked for new devices, the account confirms no guess, not even to whoever guessed right.
    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(bob.id))
        .update(laravel::db::values! { password_failures: 100, password_locked_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    let locked = log_in(&app, 2, "bob@example.com", PASSWORD).await;
    assert!(failed(&locked), "{}", locked.text());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_common_password_does_not_tell_that_the_account_is_deactivated(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::make("password password").await?,
        is_active: false
    })
    .await?;

    let refused = log_in(&app, 1, "ada@example.com", "password password").await;

    assert!(failed(&refused), "{}", refused.text());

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

    // Busy all along, so the idle limit never strikes.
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
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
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
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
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
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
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
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    let events = event::fake();

    // Nine, five a minute as the client's budget allows; none of them counts toward the address or the lock.
    for tries in 1..=9 {
        log_in_on(&app, &device, 1, "a wrong password")
            .await
            .assert_unprocessable();
        if tries % 5 == 0 {
            app.travel(1.minutes());
        }
    }
    assert_eq!(failures(&ada).await?, Some(0));
    log_in(&app, 1, "ada@example.com", PASSWORD).await.assert_no_content();

    // ...and the device is still known.
    app.travel(1.minutes());
    log_in_on(&app, &device, 1, PASSWORD).await.assert_no_content();
    events.assert_dispatched_where::<SignedIn>(|event| !event.new_device);

    Ok(())
}

/// Ten wrong passwords from the browser that holds `device`, five a minute.
async fn ten_wrong_passwords_on(app: &Application, device: &str) {
    for tries in 1..=10 {
        log_in_on(app, device, 1, "a wrong password")
            .await
            .assert_unprocessable();
        if tries % 5 == 0 {
            app.travel(1.minutes());
        }
    }
}

#[laravel::test(app = common::create)]
async fn a_device_cookie_that_fails_ten_times_is_new_again(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    let mail = mail::fake();
    let events = event::fake();

    ten_wrong_passwords_on(&app, &device).await;

    mail.assert_queued_times::<ForgottenDevice>(1);
    mail.assert_queued_where::<ForgottenDevice>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("security@example.com"))
    });
    events.assert_dispatched_times::<DeviceForgotten>(1);
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::DeviceForgotten))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 1);

    log_in_on(&app, &device, 1, PASSWORD).await.assert_no_content();
    events.assert_dispatched_where::<SignedIn>(|event| event.new_device);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_stolen_device_cookie_counts_toward_the_hundred(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;

    ten_wrong_passwords_on(&app, &device).await;
    assert_eq!(failures(&ada).await?, Some(0));

    log_in_on(&app, &device, 1, "a wrong password")
        .await
        .assert_unprocessable();
    assert_eq!(failures(&ada).await?, Some(1), "a new device's guess");

    // Locked out at the hundredth, the stolen cookie with the right password gets no further than any new device.
    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(ada.id))
        .update(laravel::db::values! { password_failures: 100, password_locked_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    app.travel(1.hours());
    log_in_on(&app, &device, 2, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_right_password_starts_the_device_count_anew(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    let events = event::fake();

    for _ in 0..2 {
        for tries in 1..=9 {
            log_in_on(&app, &device, 1, "a wrong password")
                .await
                .assert_unprocessable();
            if tries % 5 == 0 {
                app.travel(1.minutes());
            }
        }
        app.travel(1.minutes());
        log_in_on(&app, &device, 1, PASSWORD).await.assert_no_content();
        app.travel(1.hours());
    }

    events.assert_not_dispatched::<DeviceForgotten>();
    events.assert_not_dispatched_where::<SignedIn>(|event| event.new_device);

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

// NIST SP 800-63B-4 §3.2.2: at most 100 wrong passwords in a row for an account.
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

/// A hash of [`PASSWORD`] with 4 rounds, as an installation stored it before hashing got stronger.
const WEAKER_HASH: &str = "$2y$04$4uDjo5U7hIFbY7OyL9jgnOdMcqzkK0wo5Ld2GPdm1b4o34l0ON5Ti";

fn stronger_hashing() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("BCRYPT_ROUNDS", "5")])
        .create()
}

/// The SHA-256 of the password hash `user` has now, as the package keeps it for a known device.
async fn password_digest(user: &User) -> laravel::Result<String> {
    let stored = laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .value::<String>("password")
        .await?;

    Ok(laravel_rust_support::sha256_hex(stored.unwrap_or_default()))
}

/// Makes the browser `device` names known for `user` with the password hash they have now, as a sign-in before did.
async fn known_since_before(user: &User, device: &str) -> laravel::Result<String> {
    let now = laravel::time::Timestamp::from(laravel::now());
    laravel::db::table("authentication_accounts")
        .insert(laravel::db::values! {
            user_id: user.id,
            device_key: "the-key",
            password_digest: password_digest(user).await?,
            created_at: now,
            updated_at: now,
        })
        .await?;

    Ok(format!("{device}:{}:the-key", user.id))
}

#[laravel::test(app = stronger_hashing)]
async fn a_stronger_hash_keeps_every_device_known(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::PasswordHash::from(WEAKER_HASH.to_owned())
    })
    .await?;
    let device = known_since_before(&ada, "browser").await?;
    let events = event::fake();

    log_in_on(&app, &device, 1, PASSWORD).await.assert_no_content();
    let rehashed = User::find(ada.id)
        .await?
        .map_or_default(|user| user.password.as_str().to_owned());
    assert!(rehashed.starts_with("$2y$05$"), "hashed anew: {rehashed}");
    log_in_on(&app, &device, 2, PASSWORD).await.assert_no_content();

    events.assert_dispatched_times::<SignedIn>(2);
    events.assert_not_dispatched_where::<SignedIn>(|event| event.new_device);

    Ok(())
}

#[laravel::test(app = stronger_hashing)]
async fn a_stronger_hash_is_stored_without_telling_of_a_changed_account(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::PasswordHash::from(WEAKER_HASH.to_owned())
    })
    .await?;
    let device = known_since_before(&ada, "browser").await?;
    let events = event::fake();

    log_in_on(&app, &device, 1, PASSWORD).await.assert_no_content();

    let rehashed = User::find(ada.id)
        .await?
        .map_or_default(|user| user.password.as_str().to_owned());
    assert!(rehashed.starts_with("$2y$05$"), "hashed anew: {rehashed}");
    events.assert_not_dispatched::<Updated<User>>();
    events.assert_dispatched_times::<SignedIn>(1);

    Ok(())
}

/// Holds the row of `user_id` until a request waits for it, then sets `password` and lets go; `request` starts once the
/// row is held, so it reads the account before the new password and writes after it.
async fn while_the_password_changes(
    app: &Application,
    user_id: i64,
    password: &PasswordHash,
    request: TestRequest,
) -> laravel::Result<TestResponse> {
    let locked = AtomicBool::new(false);
    let held = app.scope(async || {
        // SQLite holds no row but the whole database, from the start of a transaction on: there the sign-in's first
        // write waits for the change.
        db::transaction_with_attempts(3, async |_| {
            db::table("users")
                .filter(col("id").eq(user_id))
                .select(["id"])
                .lock_for_update()
                .get::<(i64,)>()
                .await?;
            locked.store(true, Ordering::SeqCst);
            own_database::wait_for_lock_waits(1).await?;
            db::table("users")
                .filter(col("id").eq(user_id))
                .update(values! { password: password.as_str() })
                .await?;
            Ok(())
        })
        .await
    });
    let once_locked = async || {
        while !locked.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        request.await
    };
    let (held, response) = laravel::task::join!(held, once_locked());
    held?;

    Ok(response)
}

/// The key the account's known devices hold, and the password digest they were last signed in with.
async fn device_key(user_id: i64) -> laravel::Result<Option<(String, String)>> {
    db::table("authentication_accounts")
        .filter(col("user_id").eq(user_id))
        .select(["device_key", "password_digest"])
        .first::<(String, String)>()
        .await
}

#[laravel::test(app = own_database::database_server)]
async fn a_password_set_while_the_old_one_signs_in_stays(_server: Application) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database("login_rehash_race", &[("BCRYPT_ROUNDS", "5")]).await?;
    let (ada, newer, device, before) = app
        .scope(async || {
            let mut ada = User::named("Ada").await?;
            update!(ada {
                password: PasswordHash::from(WEAKER_HASH.to_owned())
            })
            .await?;
            let device = known_since_before(&ada, "browser").await?;
            let before = device_key(ada.id).await?;
            let newer = laravel::hash::make(Password::from("a new password, set right now".to_owned())).await?;
            Ok::<_, laravel::Error>((ada, newer, device, before))
        })
        .await?;

    let signed_in = while_the_password_changes(
        &app,
        ada.id,
        &newer,
        app.post("/login")
            .with_ip([203, 0, 113, 1])
            .cookie(DEVICE, &device)
            .json(json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await?;

    // Where the database holds the row, the sign-in waits after checking the old password and goes through; on SQLite
    // it waits before, finds the new one and is refused.
    if db::default_connection()?.driver() == db::Driver::Sqlite {
        signed_in.assert_unprocessable();
    } else {
        signed_in.assert_no_content();
    }
    let (stored, after) = app
        .scope(async || {
            let stored = User::find(ada.id)
                .await?
                .map_or_default(|user| user.password.as_str().to_owned());
            Ok::<_, laravel::Error>((stored, device_key(ada.id).await?))
        })
        .await?;
    database.drop_now().await?;
    assert_eq!(stored, newer.as_str(), "the new password stays");
    assert!(after.is_some(), "the account still has its devices' key");
    let (key_before, _) = before.unwrap_or_default();
    let (key_after, digest_after) = after.unwrap_or_default();
    assert!(!key_before.is_empty(), "the browser was known before");
    // Either way the browser known before doesn't count with the new password: its key is new already, or it keeps
    // another password's digest, which the new password replaces with a new key at its next sign-in.
    assert!(
        key_after != key_before || digest_after != laravel_rust_support::sha256_hex(newer.as_str()),
        "the devices known before don't count with the new password"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_password_set_around_the_package_makes_devices_new_and_lifts_the_lock(
    app: Application,
) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(ada.id))
        .update(laravel::db::values! { password_failures: 100, password_locked_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    update!(ada {
        password: laravel::hash::make("a new long enough password").await?
    })
    .await?;
    let events = event::fake();

    app.post("/login")
        .with_ip([203, 0, 113, 9])
        .cookie(DEVICE, &device)
        .json(json!({ "email": "ada@example.com", "password": "a new long enough password" }))
        .await
        .assert_no_content();

    events.assert_dispatched_where::<SignedIn>(|event| event.new_device);
    assert_eq!(failures(&ada).await?, Some(0));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_made_up_device_cookie_lifts_no_lock(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let now = laravel::time::Timestamp::from(laravel::now());
    laravel::db::table("authentication_accounts")
        .insert(laravel::db::values! {
            user_id: ada.id,
            password_failures: 100,
            password_locked_at: now,
            created_at: now,
            updated_at: now,
        })
        .await?;

    let made_up = format!("browser:{}:a-guessed-key", ada.id);
    let response = log_in_on(&app, &made_up, 1, PASSWORD).await;

    assert!(failed(&response), "{}", response.text());
    response.assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_right_password_refused_is_logged(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    log_in(&app, 1, "ada@example.com", "a wrong password").await;
    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(ada.id))
        .update(laravel::db::values! { password_failures: 100, password_locked_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    let events = event::fake();

    log_in(&app, 2, "ada@example.com", PASSWORD)
        .await
        .assert_unprocessable();
    update!(ada { is_active: false }).await?;
    log_in(&app, 3, "ada@example.com", PASSWORD)
        .await
        .assert_unprocessable()
        .assert_guest();

    events.assert_dispatched_times::<SignInRefused>(2);
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::SignInRefused))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn colleagues_behind_one_address_slow_down_nobody_else(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    User::named("Eve").await?;

    for _ in 0..5 {
        log_in(&app, 1, "eve@example.com", "a wrong password").await;
    }
    assert!(held_up(&log_in(&app, 1, "eve@example.com", PASSWORD).await));

    log_in(&app, 1, "ada@example.com", PASSWORD).await.assert_no_content();

    Ok(())
}

// Credential stuffing (OWASP Authentication Cheat Sheet): a client that tries leaked pairs on account after account
// runs out after 30 a minute over every address, with one answer whether an address has an account or not.
#[laravel::test(app = common::create)]
async fn one_client_tries_thirty_addresses_a_minute_in_all(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    User::named("Ada").await?;
    for number in 0..30 {
        let email = format!("person{number}@example.com");
        assert!(failed(&log_in(&app, 1, &email, "a leaked password").await));
    }

    let unknown = log_in(&app, 1, "nobody@example.com", "a leaked password").await;
    let known = log_in(&app, 1, "ada@example.com", PASSWORD).await;
    assert!(held_up(&unknown));
    known.assert_status(429).assert_guest();
    assert_eq!(known.json(), unknown.json());
    assert_eq!(known.header("retry-after"), unknown.header("retry-after"));
    app.post("/login")
        .with_ip([198, 51, 100, 1])
        .form([("email", "ada@example.com"), ("password", PASSWORD)])
        .await
        .assert_invalid_messages(&[("email", "Too many login attempts. Please try again in ")])
        .assert_guest();

    log_in(&app, 2, "ada@example.com", PASSWORD).await.assert_no_content();

    Ok(())
}

// ...and a client that keeps to the minute's 30 runs out within the twelfth minute: the hour's 300 refill one every
// twelve seconds, so about 7,200 a day get through instead of 43,200.
#[laravel::test(app = common::create)]
async fn one_client_tries_three_hundred_addresses_an_hour_in_all(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    let mut tries = 0;
    let held_up_after = 'minutes: loop {
        // Never more than the minute allows: what holds the client up is the hour.
        for _ in 0..30 {
            tries += 1;
            let response = log_in(&app, 1, &format!("person{tries}@example.com"), "a leaked password").await;
            if held_up(&response) {
                break 'minutes tries;
            }
            assert!(failed(&response));
        }
        assert!(tries < 360, "{tries} tries in twelve minutes");
        app.travel(1.minutes());
    };

    assert!(held_up_after > 300, "held up after {held_up_after}");
    log_in(&app, 1, "ada@example.com", PASSWORD).await.assert_status(429);
    log_in(&app, 2, "ada@example.com", PASSWORD).await.assert_no_content();
    app.travel(1.hours());
    assert!(failed(
        &log_in(&app, 1, "nobody@example.com", "a leaked password").await
    ));

    Ok(())
}

// Among leaked pairs some are right: if each of them gave the client its tries back, it would never run out.
#[laravel::test(app = common::create)]
async fn a_right_password_gives_the_client_no_tries_back(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    User::named("Ada").await?;
    for number in 0..29 {
        log_in(&app, 1, &format!("person{number}@example.com"), "a leaked password").await;
    }

    log_in(&app, 1, "ada@example.com", PASSWORD).await.assert_no_content();

    assert!(held_up(
        &log_in(&app, 1, "person29@example.com", "a leaked password").await
    ));

    Ok(())
}

// A connection over IPv6 gets a whole /64 (RFC 6177): changing the rest of the address is no new client.
#[laravel::test(app = common::create)]
async fn the_addresses_of_one_ipv6_network_share_the_thirty(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let from = |network: u16, host: u16| std::net::Ipv6Addr::new(0x2001, 0xdb8, 0x1, network, 0, 0, 0, host);
    let log_in = |ip, email: String| {
        app.post("/login")
            .with_ip(ip)
            .json(json!({ "email": email, "password": "a leaked password" }))
    };
    for host in 0..30 {
        assert!(failed(
            &log_in(from(2, host), format!("person{host}@example.com")).await
        ));
    }

    assert!(held_up(&log_in(from(2, 99), "nobody@example.com".to_owned()).await));
    assert!(failed(&log_in(from(3, 1), "nobody@example.com".to_owned()).await));

    Ok(())
}

// The owner's own browser behind the same IP, an office or a shared network, is no new device: whoever spends the
// IP's budget doesn't hold it up.
#[laravel::test(app = common::create)]
async fn a_known_device_signs_in_behind_a_client_that_ran_out(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    for number in 0..30 {
        log_in(&app, 1, &format!("person{number}@example.com"), "a leaked password").await;
    }
    assert!(held_up(&log_in(&app, 1, "ada@example.com", PASSWORD).await));

    app.post("/login")
        .with_ip([198, 51, 100, 1])
        .cookie(DEVICE, &device)
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await
        .assert_no_content()
        .assert_authenticated_as(&ada);

    Ok(())
}

// A client that ran out no longer spends the budget of the addresses it goes on trying: their owners need it on a new
// device.
#[laravel::test(app = common::create)]
async fn a_client_that_ran_out_spends_no_address_budget(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let ada = User::named("Ada").await?;
    // Five clients, each past its 30, then five tries each at Ada's address: 25, more than its 20 an hour.
    for client in 1..=5 {
        for number in 0..30 {
            log_in(
                &app,
                client,
                &format!("person{client}-{number}@example.com"),
                "a leaked password",
            )
            .await;
        }
        for _ in 0..5 {
            assert!(held_up(
                &log_in(&app, client, "ada@example.com", "a leaked password").await
            ));
        }
    }

    log_in(&app, 9, "ada@example.com", PASSWORD)
        .await
        .assert_no_content()
        .assert_authenticated_as(&ada);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_login_from_a_sibling_subdomain_is_refused(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    for site in ["same-site", "none"] {
        app.post("/login")
            .header("sec-fetch-site", site)
            .form([("email", "ada@example.com"), ("password", PASSWORD)])
            .await
            .assert_status(403)
            .assert_header("x-csrf-error", "token-mismatch")
            .assert_guest();
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_unencrypted_device_cookie_from_a_database_dump_is_ignored(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    log_in(&app, 1, "ada@example.com", "a wrong password").await;
    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(ada.id))
        .update(laravel::db::values! { password_failures: 100, password_locked_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    // A dump without APP_KEY holds the hash, so its digest can be worked out.
    let digest = password_digest(&ada).await?;

    app.post("/login")
        .with_ip([198, 51, 100, 9])
        .header("cookie", format!("{DEVICE}=forged:{}:{digest}", ada.id))
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await
        .assert_unprocessable()
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn spelling_the_address_differently_buys_no_tries(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    User::named("Ada").await?;

    for spelling in [
        "ada@example.com",
        "ADA@example.com",
        "Ada@Example.COM",
        " ada@example.com",
        "ada@EXAMPLE.com",
    ] {
        log_in(&app, 1, spelling, "a wrong password").await;
    }

    log_in(&app, 1, "aDa@example.com", "a wrong password")
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn parallel_failures_at_the_edge_lock_once(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    log_in(&app, 1, "ada@example.com", "a wrong password").await;
    laravel::db::query!("UPDATE authentication_accounts SET password_failures = 95 WHERE user_id = {ada.id}")
        .update()
        .await?;
    let mail = mail::fake();

    laravel::task::map(2..=12, 11, async |address| {
        log_in(&app, address, "ada@example.com", "a wrong password").await;
        Ok::<_, laravel::Error>(())
    })
    .await?;

    mail.assert_queued_times::<NewDevicesLockedOut>(1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn remember_of_another_account_is_dropped(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let adas = known_device(&app, "ada@example.com").await;
    let remembered = app
        .post("/around")
        .json(json!({ "name": "Ada", "remember": true }))
        .await
        .cookie("remember_web")
        .unwrap_or_default();
    let events = event::fake();

    let bobs = app
        .post("/login")
        .with_ip([203, 0, 113, 1])
        .cookie(DEVICE, &adas)
        .cookie("remember_web", &remembered)
        .json(json!({ "email": "bob@example.com", "password": PASSWORD }))
        .await;

    bobs.assert_no_content().assert_authenticated_as(&bob);
    bobs.assert_cookie_expired("remember_web");
    let device = bobs.cookie(DEVICE).unwrap_or_default();
    assert!(!device.is_empty() && device != adas);
    events.assert_dispatched_where::<SignedIn>(|event| event.user_id == bob.id && event.new_device);

    Ok(())
}
