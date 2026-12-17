//! Sudo and a new password chosen by the signed-in owner.

mod common;
mod mailed;

use common::{PASSWORD, User};
use laravel::auth::events::{LoggedIn, LoggedOut};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::{event, mail};
use laravel_rust_authentication::events::{PasswordChanged, SignedIn};
use laravel_rust_authentication::passwords::INVALID_LINK;
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::sessions::{CONFIRMATIONS_THROTTLED, REQUESTS_THROTTLED};
use laravel_rust_authentication::sudo::{REQUIRED, WRONG_PASSWORD};
use laravel_rust_authentication::{PasswordChangedNotice, ResetPasswordLink};
use serde_json::json;

const NEW_PASSWORD: &str = "a new and long enough password";

async fn signed_in(app: &Application, email: &str, address: u8) -> TestResponse {
    let response = app
        .post("/login")
        .with_ip([198, 51, 100, address])
        .json(json!({ "email": email, "password": PASSWORD }))
        .await;
    response.assert_no_content();
    response
}

/// The session of `session` alone, as a thief who took it has it: without the browser's device cookie, from `address`.
async fn confirm_as_thief(app: &Application, session: &TestResponse, address: u8, password: &str) -> TestResponse {
    let cookie = laravel::config().session.cookie.clone();
    app.post("/profile/confirm-password")
        .with_ip([203, 0, 113, address])
        .cookie(&cookie, session.cookie(&cookie).unwrap_or_default())
        .json(json!({ "password": password }))
        .await
}

async fn confirm(app: &Application, session: &TestResponse, password: &str) -> TestResponse {
    app.post("/profile/confirm-password")
        .with_cookies_from(session)
        .json(json!({ "password": password }))
        .await
}

async fn change(app: &Application, session: &TestResponse, password: &str) -> TestResponse {
    app.put("/profile/password")
        .with_cookies_from(session)
        .json(json!({ "password": password, "password_confirmation": password }))
        .await
}

#[laravel::test(app = common::create)]
async fn a_new_password_needs_the_old_one_confirmed_first(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;

    let refused = change(&app, &session, NEW_PASSWORD).await;

    refused.assert_status(423);
    assert_eq!(refused.json()["message"], REQUIRED);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn sudo_window_spares_the_second_question_and_expires(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;
    let confirmed = confirm(&app, &session, PASSWORD).await;
    confirmed.assert_no_content();

    app.travel(14.minutes());
    let changed = change(&app, &confirmed, NEW_PASSWORD).await;
    changed.assert_no_content();

    app.travel(2.minutes());
    change(&app, &changed, "yet another long enough password")
        .await
        .assert_status(423);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn sudo_renews_the_session_id(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;
    let cookie = laravel::config().session.cookie.clone();
    let before = session.cookie(&cookie).unwrap_or_default();

    let confirmed = confirm(&app, &session, PASSWORD).await;

    let after = confirmed.cookie(&cookie).unwrap_or_default();
    assert!(!after.is_empty() && after != before, "a new session ID");
    app.get("/home")
        .cookie(&cookie, &before)
        .await
        .assert_redirect_to("/login");
    app.get("/home").with_cookies_from(&confirmed).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_sudo_for_one_account_works_for_no_other(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;
    let confirmed = confirm(&app, &session, PASSWORD).await;

    let switched = app
        .post("/marked")
        .with_cookies_from(&confirmed)
        .json(json!({ "name": "Bob", "marker": bob.id }))
        .await;
    switched.assert_ok();

    change(&app, &switched, NEW_PASSWORD).await.assert_status(423);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn wrong_passwords_at_sudo_count_toward_the_lock(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;

    confirm_as_thief(&app, &session, 1, "a wrong password")
        .await
        .assert_invalid_messages(&[("password", WRONG_PASSWORD)]);

    let failures = laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(ada.id))
        .value::<i64>("password_failures")
        .await?;
    assert_eq!(failures, Some(1));
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::SignInFailed))
        .count()
        .await?;
    assert_eq!(logged, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn five_confirmations_a_minute_from_one_client(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;

    for _ in 0..5 {
        confirm(&app, &session, "a wrong password").await.assert_status(422);
    }
    let held = confirm(&app, &session, PASSWORD).await;
    held.assert_status(429);
    let seconds = held.header("retry-after").unwrap_or_default();
    // The message names what was tried too often: a confirmation, not a sign-in.
    assert_eq!(
        held.json()["message"],
        CONFIRMATIONS_THROTTLED.replace(":seconds", seconds)
    );

    Ok(())
}

// NIST SP 800-63B-4 §3.2.2, OWASP ASVS 6.3.1: a thief of the session who changes addresses guesses no faster than a
// stranger at the sign-in.
#[laravel::test(app = common::create)]
async fn a_thief_of_the_session_gets_twenty_tries_an_hour_over_every_address(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;

    for address in 1..=20 {
        confirm_as_thief(&app, &session, address, "a wrong password")
            .await
            .assert_status(422);
    }
    confirm_as_thief(&app, &session, 21, PASSWORD).await.assert_status(429);
    // The owner's own browser, a known device, still confirms.
    confirm(&app, &session, PASSWORD).await.assert_no_content();

    Ok(())
}

// Thieves of many sessions behind one IP guess no faster than one stranger trying account after account at the
// sign-in: 30 a minute over every account.
#[laravel::test(app = common::create)]
async fn thieves_of_many_sessions_share_thirty_tries_a_minute_per_client(app: Application) -> laravel::Result<()> {
    let mut sessions = Vec::new();
    for number in 1..=7 {
        User::named(&format!("Person{number}")).await?;
        sessions.push(signed_in(&app, &format!("person{number}@example.com"), number).await);
    }
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();

    // Five each, as many as one account allows a client.
    for session in &sessions[..6] {
        for _ in 0..5 {
            confirm_as_thief(&app, session, 1, "a wrong password")
                .await
                .assert_status(422);
        }
    }
    let held = confirm_as_thief(&app, &sessions[6], 1, PASSWORD).await;
    held.assert_status(429);
    let seconds = held.header("retry-after").unwrap_or_default();
    assert_eq!(
        held.json()["message"],
        CONFIRMATIONS_THROTTLED.replace(":seconds", seconds)
    );
    confirm_as_thief(&app, &sessions[6], 2, PASSWORD)
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn while_new_devices_are_locked_out_sudo_takes_the_right_password_only_from_a_known_one(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;
    let now = laravel::time::Timestamp::from(laravel::now());
    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(ada.id))
        .update(laravel::db::values! { password_failures: 100, password_locked_at: now })
        .await?;

    confirm_as_thief(&app, &session, 1, PASSWORD)
        .await
        .assert_invalid_messages(&[("password", WRONG_PASSWORD)]);
    let refused = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::SignInRefused))
        .count()
        .await?;
    assert_eq!(refused, 1, "someone knows the password");
    confirm(&app, &session, PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_password_signs_out_everywhere_else_and_keeps_this_browser_known(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let elsewhere = signed_in(&app, "ada@example.com", 2).await;
    let session = signed_in(&app, "ada@example.com", 1).await;
    let confirmed = confirm(&app, &session, PASSWORD).await;
    let mail = mail::fake();
    let events = event::fake();

    let changed = change(&app, &confirmed, NEW_PASSWORD).await;

    changed.assert_no_content();
    app.get("/home").with_cookies_from(&changed).await.assert_ok();
    app.get("/home")
        .with_cookies_from(&elsewhere)
        .await
        .assert_redirect_to("/login");
    events.assert_dispatched_where::<PasswordChanged>(|event| event.user_id == ada.id && !event.by_link);
    mail.assert_queued_where::<PasswordChangedNotice>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("security@example.com"))
    });
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::PasswordChanged))
        .count()
        .await?;
    assert_eq!(logged, 1);

    let device = changed.cookie("authentication_device").unwrap_or_default();
    let old_device = elsewhere.cookie("authentication_device").unwrap_or_default();
    for (cookie, new_device) in [(device, false), (old_device, true)] {
        app.post("/login")
            .with_ip([203, 0, 113, 1])
            .cookie("authentication_device", &cookie)
            .json(json!({ "email": "ada@example.com", "password": NEW_PASSWORD }))
            .await
            .assert_no_content();
        events.assert_dispatched_where::<SignedIn>(move |event| event.new_device == new_device);
    }

    Ok(())
}

// OWASP ASVS 2.4.1: each try costs a hash, a question to the breach service and a mail.
#[laravel::test(app = common::create)]
async fn six_new_passwords_a_minute_from_one_client(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    User::named("Ada").await?;
    let mut session = confirm(&app, &signed_in(&app, "ada@example.com", 1).await, PASSWORD).await;
    for _ in 0..6 {
        // A new password renews the session, so the next request carries this answer's cookie.
        session = change(&app, &session, NEW_PASSWORD).await;
        session.assert_no_content();
    }
    let mail = mail::fake();

    let held = change(&app, &session, "yet another long enough password").await;

    held.assert_status(429);
    let seconds: u64 = held
        .header("retry-after")
        .unwrap_or_default()
        .parse()
        .unwrap_or_default();
    assert!((1..=60).contains(&seconds), "{seconds}");
    assert_eq!(
        held.json()["message"],
        REQUESTS_THROTTLED.replace(":seconds", &seconds.to_string())
    );
    mail.assert_queued_times::<PasswordChangedNotice>(0);
    app.put("/profile/password")
        .with_cookies_from(&session)
        .form([
            ("password", "yet another long enough password"),
            ("password_confirmation", "yet another long enough password"),
        ])
        .await
        .assert_invalid_messages(&[("password", "Too many requests. Please try again in ")]);
    app.post("/login")
        .with_ip([198, 51, 100, 2])
        .json(json!({ "email": "ada@example.com", "password": NEW_PASSWORD }))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_password_has_fifteen_characters_and_is_typed_twice(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;
    let confirmed = confirm(&app, &session, PASSWORD).await;

    change(&app, &confirmed, "fourteen chars")
        .await
        .assert_invalid(&["password"]);
    app.put("/profile/password")
        .with_cookies_from(&confirmed)
        .json(json!({ "password": NEW_PASSWORD, "password_confirmation": "another" }))
        .await
        .assert_invalid(&["password"]);
    confirm(&app, &confirmed, "").await.assert_invalid(&["password"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn guests_confirm_and_change_nothing(app: Application) -> laravel::Result<()> {
    app.post("/profile/confirm-password")
        .json(json!({ "password": PASSWORD }))
        .await
        .assert_unauthorized();
    app.put("/profile/password")
        .json(json!({ "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD }))
        .await
        .assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_password_ends_a_waiting_reset_link(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();
    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let token = reset_token(&mail);
    let session = signed_in(&app, "ada@example.com", 1).await;
    let confirmed = confirm(&app, &session, PASSWORD).await;

    change(&app, &confirmed, NEW_PASSWORD).await.assert_no_content();

    app.put("/reset-password")
        .json(json!({ "token": token, "email": "ada@example.com", "password": PASSWORD, "password_confirmation": PASSWORD }))
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    Ok(())
}

/// The token in the link of the last reset mail.
fn reset_token(mail: &mail::MailFake) -> String {
    let queued = mail.queued::<ResetPasswordLink>();
    let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
    let token = text.split("#token=").nth(1).unwrap_or_default();

    token.split('&').next().unwrap_or_default().to_owned()
}

async fn create_key(app: &Application, session: &TestResponse, password: &str) -> TestResponse {
    app.post("/keys")
        .with_cookies_from(session)
        .json(json!({ "password": password }))
        .await
}

#[laravel::test(app = common::create)]
async fn a_password_check_counts_toward_the_lock_and_shares_the_tries_of_sudo(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;

    create_key(&app, &session, PASSWORD)
        .await
        .assert_ok()
        .assert_see("Right");
    create_key(&app, &session, "a wrong password")
        .await
        .assert_ok()
        .assert_see("Wrong");
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(ada.id))
        .filter(SecurityEvent::kind.eq(Kind::SignInFailed))
        .count()
        .await?;
    assert_eq!(logged, 1);

    for _ in 0..4 {
        confirm(&app, &session, "a wrong password").await.assert_status(422);
    }
    create_key(&app, &session, PASSWORD).await.assert_see("Throttled");

    Ok(())
}

// An application that changes an address logs it: the address leads to the password through a reset link (OWASP
// ASVS 6.3.7). The entry names whoever moved someone else's account, and only after their sudo.
#[laravel::test(app = common::create)]
async fn a_moved_address_lands_in_the_log_and_names_who_moved_it(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;
    let moved = |session: &TestResponse, id: i64| {
        app.post(format!("/users/{id}/moved"))
            .with_cookies_from(session)
            .json(json!({}))
    };

    moved(&session, bob.id).await.assert_status(423);
    let confirmed = confirm(&app, &session, PASSWORD).await;
    moved(&confirmed, bob.id).await.assert_no_content();
    moved(&confirmed, ada.id).await.assert_no_content();

    let entries = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::AddressChanged))
        .order_by(laravel::db::col("id").asc())
        .get()
        .await?;
    let logged: Vec<_> = entries.iter().map(|entry| (entry.user_id, entry.by_user_id)).collect();
    assert_eq!(logged, [(bob.id, Some(ada.id)), (ada.id, None)]);

    Ok(())
}

// The way with a link has no sudo when the link is opened: the request for the new address asked for it, and the link
// proves the mailbox. Its change lands in the log too.
#[laravel::test(app = common::create)]
async fn an_address_confirmed_with_a_link_lands_in_the_log_without_sudo(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;

    app.post("/address-confirmed")
        .with_cookies_from(&session)
        .header("user-agent", "Firefox")
        .json(json!({}))
        .await
        .assert_no_content();

    let entries = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::AddressConfirmed))
        .get()
        .await?;
    let logged: Vec<_> = entries
        .iter()
        .map(|entry| (entry.user_id, entry.by_user_id, entry.user_agent.as_deref()))
        .collect();
    assert_eq!(logged, [(ada.id, None, Some("Firefox"))]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn confirming_the_password_is_no_new_sign_in_for_the_framework(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;
    let events = event::fake();

    confirm(&app, &session, PASSWORD).await.assert_no_content();

    events.assert_not_dispatched::<LoggedIn<User>>();
    events.assert_not_dispatched::<LoggedOut<User>>();

    Ok(())
}
