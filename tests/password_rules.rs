//! What a password has to be, on every path that sets one, and how it is compared.

mod common;

use common::{PASSWORD, User};
use laravel::mail;
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_authentication::{ConfirmSignUp, Methods, ResetPasswordLink};
use serde_json::{Value, json};

/// „Grüße aus dem Süden, Ada“ with each umlaut as one character, as most keyboards type it.
const COMPOSED: &str = "Gr\u{fc}\u{df}e aus dem S\u{fc}den, Ada";
/// The same, with each umlaut as a letter and a combining mark, as some keyboards type it.
const DECOMPOSED: &str = "Gru\u{308}\u{df}e aus dem Su\u{308}den, Ada";

async fn settings(app: &Application, value: Value) -> laravel::Result<()> {
    app.scope(Methods::current).await?;
    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .update(laravel::db::values! { value: value.to_string() })
        .await?;

    Ok(())
}

async fn log_in(app: &Application, password: &str) -> TestResponse {
    app.post("/login")
        .json(json!({ "email": "ada@example.com", "password": password }))
        .await
}

/// Resets Ada's password to `password` with the link from her mail.
async fn reset_to(app: &Application, password: &str) -> TestResponse {
    let mail = mail::fake();
    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    let queued = mail.queued::<ResetPasswordLink>();
    let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
    let token = text
        .split("#token=")
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .next()
        .unwrap_or_default();

    app.put("/reset-password")
        .json(json!({ "token": token, "email": "ada@example.com", "password": password, "password_confirmation": password }))
        .await
}

async fn change_to(app: &Application, password: &str) -> TestResponse {
    let signed_in = log_in(app, PASSWORD).await;
    let confirmed = app
        .post("/profile/confirm-password")
        .with_cookies_from(&signed_in)
        .json(json!({ "password": PASSWORD }))
        .await;

    app.put("/profile/password")
        .with_cookies_from(&confirmed)
        .json(json!({ "password": password, "password_confirmation": password }))
        .await
}

async fn register(app: &Application, password: &str) -> TestResponse {
    app.post("/register")
        .json(json!({ "name": "Grace", "email": "grace@example.com", "password": password, "password_confirmation": password }))
        .await
}

#[laravel::test(app = common::create)]
async fn an_umlaut_typed_either_way_signs_in(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    reset_to(&app, DECOMPOSED).await.assert_no_content();

    log_in(&app, COMPOSED).await.assert_no_content();
    log_in(&app, DECOMPOSED).await.assert_no_content();
    let stored = User::query()
        .first()
        .await?
        .map_or_default(|ada| ada.password.as_str().to_owned());
    assert!(laravel::hash::check(COMPOSED, &stored).await, "set in NFC");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_password_of_the_owner_is_set_in_nfc_too(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    change_to(&app, DECOMPOSED).await.assert_no_content();

    log_in(&app, COMPOSED).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_hash_set_without_normalisation_still_signs_in(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::make(DECOMPOSED).await?
    })
    .await?;

    log_in(&app, DECOMPOSED).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn sudo_and_a_new_password_compare_the_same_way(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::make(COMPOSED).await?
    })
    .await?;
    let signed_in = log_in(&app, DECOMPOSED).await;

    app.post("/profile/confirm-password")
        .with_cookies_from(&signed_in)
        .json(json!({ "password": DECOMPOSED }))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_sign_up_confirms_with_its_password_typed_either_way(app: Application) -> laravel::Result<()> {
    settings(&app, json!({ "registration": true })).await?;

    for (email, typed, confirmed) in [
        ("grace@example.com", DECOMPOSED, COMPOSED),
        ("linus@example.com", COMPOSED, DECOMPOSED),
    ] {
        let mail = mail::fake();
        app.post("/register")
            .json(json!({ "name": "Someone", "email": email, "password": typed, "password_confirmation": typed }))
            .await
            .assert_status(202);
        let queued = mail.queued::<ConfirmSignUp>();
        let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
        let token = text
            .split("#token=")
            .nth(1)
            .unwrap_or_default()
            .split_whitespace()
            .next()
            .unwrap_or_default();

        app.put("/register/confirmation")
            .json(json!({ "token": token, "password": confirmed }))
            .await
            .assert_no_content();
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn fourteen_characters_are_refused_in_every_mode(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let fourteen = "fourteen chars";

    for mode in ["off", "optional", "required"] {
        settings(&app, json!({ "registration": true, "two_factor": mode })).await?;

        register(&app, fourteen).await.assert_invalid(&["password"]);
        reset_to(&app, fourteen).await.assert_invalid(&["password"]);
        change_to(&app, fourteen).await.assert_invalid(&["password"]);
        app.travel(1.minutes());
    }
    assert_eq!(User::query().count().await?, 1);
    log_in(&app, PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn more_than_seventy_two_bytes_are_refused_with_a_message(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let long = "\u{fc}".repeat(37);

    let refused = change_to(&app, &long).await;

    refused.assert_invalid(&["password"]);
    let message = refused.json()["errors"]["password"][0]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(message.contains("72"), "{message}");

    Ok(())
}
