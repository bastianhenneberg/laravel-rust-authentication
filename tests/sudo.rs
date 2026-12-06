//! Sudo and a new password chosen by the signed-in owner.

mod common;
mod mailed;

use common::{PASSWORD, User};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::{event, mail};
use laravel_rust_authentication::events::{PasswordChanged, SignedIn};
use laravel_rust_authentication::passwords::INVALID_LINK;
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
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

    confirm(&app, &session, "a wrong password")
        .await
        .assert_invalid_messages(&[("password", WRONG_PASSWORD)]);

    let failures =
        laravel::db::query!("SELECT password_failures::bigint FROM authentication_accounts WHERE user_id = {ada.id}")
            .scalar::<i64>()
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
async fn six_confirmations_a_minute_from_one_client(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com", 1).await;

    for _ in 0..6 {
        confirm(&app, &session, "a wrong password").await.assert_status(422);
    }
    confirm(&app, &session, PASSWORD).await.assert_status(429);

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
    let failures =
        laravel::db::query!("SELECT password_failures::bigint FROM authentication_accounts WHERE user_id = {ada.id}")
            .scalar::<i64>()
            .await?;
    assert_eq!(failures, Some(1));

    for _ in 0..4 {
        confirm(&app, &session, "a wrong password").await.assert_status(422);
    }
    create_key(&app, &session, PASSWORD).await.assert_see("Throttled");

    Ok(())
}
