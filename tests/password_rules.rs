//! What a password has to be, on every path that sets one, and how it is compared.

mod common;
mod mailed;

use common::{PASSWORD, User};
use laravel::http::client;
use laravel::mail;
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_authentication::password_rules::{BREACHED, COMMON, CONTEXT, TOO_LONG, UNCHECKED};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::sessions::FAILED;
use laravel_rust_authentication::{ConfirmSignUp, KnownPasswordLink, Methods, ResetPasswordLink};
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

/// Waits for the work after the response until the log holds `times` entries of `kind`, and checks it does.
async fn logged(kind: Kind, times: u64) -> laravel::Result<()> {
    let count = async || {
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(kind))
            .count()
            .await
    };
    for _ in 0..200 {
        if count().await? >= times {
            break;
        }
        laravel::task::sleep(10.milliseconds()).await;
    }
    assert_eq!(count().await?, times, "{kind:?}");

    Ok(())
}

/// Resets Ada's password to `password` with the link from her mail.
async fn reset_to(app: &Application, password: &str) -> TestResponse {
    let mail = mail::fake();
    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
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
    assert!(laravel::hash::check(COMPOSED, &stored).await, "set in NFKC");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_password_of_the_owner_is_set_in_nfkc_too(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    change_to(&app, DECOMPOSED).await.assert_no_content();

    log_in(&app, COMPOSED).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_hash_set_without_normalization_still_signs_in(app: Application) -> laravel::Result<()> {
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
        let changed = change_to(&app, fourteen).await;
        if mode == "required" {
            // Held back until the account set up a second factor.
            changed.assert_forbidden();
        } else {
            changed.assert_invalid(&["password"]);
        }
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

#[laravel::test(app = common::create)]
async fn a_common_password_is_refused_on_every_path(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    settings(&app, json!({ "registration": true })).await?;
    let common = "1QAZ2wsx3edc4rfv";

    register(&app, common)
        .await
        .assert_invalid_messages(&[("password", COMMON)]);
    reset_to(&app, common)
        .await
        .assert_invalid_messages(&[("password", COMMON)]);
    change_to(&app, common)
        .await
        .assert_invalid_messages(&[("password", COMMON)]);
    log_in(&app, PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_password_longer_than_bcrypt_takes_is_refused_at_its_field(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    settings(&app, json!({ "registration": true })).await?;
    // 22 bytes as typed, which the form's rule lets through, but 99 once normalized: NFKC writes each of the three
    // ligatures out as 18 Arabic letters.
    let long = "\u{fdfa} \u{fdfa} \u{fdfa} by the sea";

    register(&app, long)
        .await
        .assert_invalid_messages(&[("password", TOO_LONG)]);
    reset_to(&app, long)
        .await
        .assert_invalid_messages(&[("password", TOO_LONG)]);
    change_to(&app, long)
        .await
        .assert_invalid_messages(&[("password", TOO_LONG)]);
    log_in(&app, PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_app_name_is_refused(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    settings(&app, json!({ "registration": true })).await?;
    let application = laravel::config().app.name.clone();

    register(&app, &format!("{application} {application}!"))
        .await
        .assert_invalid_messages(&[("password", CONTEXT)]);
    register(&app, "Grace grace@example.com")
        .await
        .assert_invalid_messages(&[("password", CONTEXT)]);
    reset_to(&app, "Ada ada@example.com Ada")
        .await
        .assert_invalid_messages(&[("password", CONTEXT)]);
    change_to(&app, "Lighthouse! Lighthouse!")
        .await
        .assert_invalid_messages(&[("password", CONTEXT)]);
    change_to(&app, "Ada likes a long walk by the sea")
        .await
        .assert_no_content();

    Ok(())
}

fn checking_breaches() -> Application {
    common::application_with(common::provider())
        .refresh_database()
        .with_envs([("FEATURE_STORE", "database")])
        .create()
}

fn refusing_unchecked_passwords() -> Application {
    common::application_with(common::provider().refuse_unchecked_passwords())
        .refresh_database()
        .with_envs([("FEATURE_STORE", "database")])
        .create()
}

fn not_checking_breaches() -> Application {
    common::application_with(common::provider().without_breached_password_check())
        .refresh_database()
        .create()
}

/// The SHA-1 of `password` in upper-case hex, as the breach service lists it.
fn sha1(password: &str) -> String {
    use sha1::Digest;
    use std::fmt::Write;

    sha1::Sha1::digest(password.as_bytes())
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02X}");
            hex
        })
}

/// A range answer that lists `password` as seen `count` times, among padding.
fn listing(password: &str, count: u32) -> String {
    let suffix = sha1(password)[5..].to_owned();

    format!("0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n{suffix}:{count}\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3\r\n")
}

const BREACHED_ONE: &str = "correct horse battery staple";

#[laravel::test(app = checking_breaches)]
async fn breached_password_refused(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let http = client::fake().with("api.pwnedpasswords.com/range/*", listing(BREACHED_ONE, 3_645));

    change_to(&app, BREACHED_ONE)
        .await
        .assert_invalid_messages(&[("password", BREACHED)]);
    reset_to(&app, BREACHED_ONE)
        .await
        .assert_invalid_messages(&[("password", BREACHED)]);
    // Once for each new password, and once for the sign-in before the change.
    http.assert_sent_count(3);

    Ok(())
}

#[laravel::test(app = checking_breaches)]
async fn only_five_hex_chars_leave_with_padding_and_user_agent(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let http = client::fake().with("api.pwnedpasswords.com/range/*", listing("something else", 1));
    let digest = sha1(BREACHED_ONE);

    change_to(&app, BREACHED_ONE).await.assert_no_content();

    http.assert_sent(|request| {
        request.url() == format!("https://api.pwnedpasswords.com/range/{}", &digest[..5])
            && request.body().is_empty()
            && request.has_header("add-padding", "true")
            && request
                .header("user-agent")
                .is_some_and(|agent| agent.starts_with("laravel-rust-authentication/"))
    });
    http.assert_not_sent(|request| request.url().contains(&digest[5..]));

    Ok(())
}

#[laravel::test(app = checking_breaches)]
async fn padding_counts_as_no_breach(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let _http = client::fake().with("api.pwnedpasswords.com/range/*", listing(BREACHED_ONE, 0));

    change_to(&app, BREACHED_ONE).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = checking_breaches)]
async fn hibp_down_lets_it_through_and_logs(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let _http = client::fake().with("api.pwnedpasswords.com/*", client::failed_connection());

    change_to(&app, BREACHED_ONE).await.assert_no_content();

    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::BreachCheckFailed))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 2, "at the sign-in and at the new password");

    Ok(())
}

#[laravel::test(app = refusing_unchecked_passwords)]
async fn hibp_down_refuses_a_new_password_when_asked_to(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let before = ada.password.as_str().to_owned();
    let _http = client::fake().with("api.pwnedpasswords.com/*", client::failed_connection());

    let refused = change_to(&app, "a sentence nobody has ever leaked").await;

    refused.assert_invalid(&["password"]);
    assert_eq!(refused.json()["errors"]["password"][0], UNCHECKED);
    let after = User::find(ada.id)
        .await?
        .map_or_default(|user| user.password.as_str().to_owned());
    assert_eq!(after, before, "the password stays");
    assert_eq!(
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(Kind::BreachCheckFailed))
            .count()
            .await?,
        1,
        "only the sign-in let a password through unchecked"
    );

    Ok(())
}

#[laravel::test(app = refusing_unchecked_passwords)]
async fn hibp_answering_refuses_nothing_it_doesnt_know(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let _http = client::fake().with("api.pwnedpasswords.com/range/*", listing(BREACHED_ONE, 0));

    change_to(&app, "a sentence nobody has ever leaked")
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = checking_breaches)]
async fn hibp_answering_an_error_lets_it_through(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let _http = client::fake().with("api.pwnedpasswords.com/*", 503);

    change_to(&app, BREACHED_ONE).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = not_checking_breaches)]
async fn hibp_switched_off_sends_nothing(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let http = client::fake();

    change_to(&app, BREACHED_ONE).await.assert_no_content();

    http.assert_nothing_sent();

    Ok(())
}

#[laravel::test(app = checking_breaches)]
async fn a_breached_password_signs_in_and_is_signed_out_on_the_next_request(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let _http = client::fake().with("api.pwnedpasswords.com/range/*", listing(PASSWORD, 52));
    let mail = mail::fake();

    // The answer doesn't wait for the service; the browser even asked to stay signed in.
    let signed_in = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
        .await;
    signed_in.assert_no_content();
    logged(Kind::KnownPassword, 1).await?;

    // ...and its next request ends the session, says why and mails the way back.
    let ended = app.get("/home").with_cookies_from(&signed_in).json(json!({})).await;
    ended.assert_unauthorized();
    assert_eq!(ended.session("authentication.known_password"), Some(&json!(true)));
    mailed::mailed::<KnownPasswordLink>(&mail, 1).await;
    mail.assert_queued_where::<KnownPasswordLink>(|queued| {
        queued.has_to("ada@example.com")
            && queued.text().is_some_and(|text| {
                text.contains("http://localhost/reset-password#token=") && text.contains("security@example.com")
            })
    });
    // ...where the remembered browser doesn't sign in again.
    app.get("/home")
        .with_cookies_from(&ended)
        .json(json!({}))
        .await
        .assert_unauthorized();

    let queued = mail.queued::<KnownPasswordLink>();
    let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
    let token = text
        .split("#token=")
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .next()
        .unwrap_or_default();
    let chosen = "a sentence nobody has leaked yet";
    app.put("/reset-password")
        .json(
            json!({ "token": token, "email": "ada@example.com", "password": chosen, "password_confirmation": chosen }),
        )
        .await
        .assert_no_content();

    // ...and a new password stays signed in.
    let renewed = log_in(&app, chosen).await;
    renewed.assert_no_content();
    app.get("/home").with_cookies_from(&renewed).await.assert_ok();
    logged(Kind::KnownPassword, 1).await?;

    Ok(())
}

#[laravel::test(app = checking_breaches)]
async fn a_breached_password_stays_signed_in_while_resetting_is_off(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    settings(&app, json!({ "password_reset": false })).await?;
    let _http = client::fake().with("api.pwnedpasswords.com/range/*", listing(PASSWORD, 52));
    let mail = mail::fake();

    let signed_in = log_in(&app, PASSWORD).await;
    signed_in.assert_no_content();
    logged(Kind::KnownPassword, 1).await?;

    app.get("/home").with_cookies_from(&signed_in).await.assert_ok();
    mail.assert_not_sent::<KnownPasswordLink>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_common_password_signs_nobody_in_without_the_service(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::make("1qaz2wsx3edc4rfv").await?,
        locale: "de"
    })
    .await?;
    let mail = mail::fake();

    log_in(&app, "1qaz2wsx3edc4rfv")
        .await
        .assert_invalid_messages(&[("email", FAILED)])
        .assert_guest();
    mailed::mailed::<KnownPasswordLink>(&mail, 1).await;
    mail.assert_queued_times::<KnownPasswordLink>(1);
    mail.assert_queued_where::<KnownPasswordLink>(|queued| {
        queued.subject() == "Dein Passwort ist bekannt geworden"
            && queued
                .text()
                .is_some_and(|text| text.contains("Bei Fragen erreichst du security@example.com."))
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_known_password_signs_in_while_resetting_is_off(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::make("1qaz2wsx3edc4rfv").await?
    })
    .await?;
    settings(&app, json!({ "password_reset": false })).await?;
    let mail = mail::fake();

    log_in(&app, "1qaz2wsx3edc4rfv").await.assert_no_content();

    mail.assert_not_sent::<KnownPasswordLink>();
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::KnownPassword))
        .count()
        .await?;
    assert_eq!(logged, 1);

    Ok(())
}

#[laravel::test(app = checking_breaches)]
async fn the_service_down_at_sign_in_signs_in_and_logs(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let _http = client::fake().with("api.pwnedpasswords.com/*", client::failed_connection());

    let signed_in = log_in(&app, PASSWORD).await;
    signed_in.assert_no_content();

    logged(Kind::BreachCheckFailed, 1).await?;
    assert_eq!(
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(Kind::BreachCheckFailed))
            .filter(SecurityEvent::user_id.eq(ada.id))
            .count()
            .await?,
        1
    );
    app.get("/home").with_cookies_from(&signed_in).await.assert_ok();

    Ok(())
}

const LEAKED: &str = "1qaz2wsx3edc4rfv";

async fn leaked_ada() -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::make(LEAKED).await?
    })
    .await?;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_leaked_password_gets_the_answer_of_a_wrong_one(app: Application) -> laravel::Result<()> {
    leaked_ada().await?;
    let mail = mail::fake();

    let wrong = app
        .post("/login")
        .with_ip([203, 0, 113, 1])
        .json(json!({ "email": "ada@example.com", "password": "1qaz2wsx3edc4rfX" }))
        .await;
    let right = app
        .post("/login")
        .with_ip([203, 0, 113, 2])
        .json(json!({ "email": "ada@example.com", "password": LEAKED }))
        .await;

    assert_eq!(right.status(), wrong.status());
    assert_eq!(right.text(), wrong.text());
    right.assert_guest();
    mailed::mailed::<KnownPasswordLink>(&mail, 1).await;
    mail.assert_queued_times::<KnownPasswordLink>(1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_leaked_password_costs_a_try_like_a_wrong_one(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    leaked_ada().await?;
    let _mail = mail::fake();

    for _ in 0..5 {
        log_in(&app, LEAKED).await.assert_unprocessable();
    }

    log_in(&app, LEAKED).await.assert_status(429);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_stranger_cant_spoil_the_owners_link(app: Application) -> laravel::Result<()> {
    leaked_ada().await?;
    let mail = mail::fake();
    log_in(&app, LEAKED).await;
    mailed::mailed::<KnownPasswordLink>(&mail, 1).await;
    let text = mail
        .queued::<KnownPasswordLink>()
        .last()
        .and_then(|queued| queued.text().map(str::to_owned))
        .unwrap_or_default();
    let token = text
        .split("#token=")
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .next()
        .unwrap_or_default()
        .to_owned();

    // A stranger asks for links every minute; none replaces Ada's for 15 minutes.
    for minute in 1..=14 {
        app.travel(1.minutes());
        app.post("/forgot-password")
            .with_ip([203, 0, 113, minute])
            .json(json!({ "email": "ada@example.com" }))
            .await
            .assert_status(202);
    }
    // Bob's link, asked for last, goes out: so would have one of hers.
    User::named("Bob").await?;
    app.post("/forgot-password")
        .json(json!({ "email": "bob@example.com" }))
        .await
        .assert_status(202);
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    mail.assert_queued_times::<ResetPasswordLink>(1);
    mail.assert_queued_where::<ResetPasswordLink>(|queued| queued.has_to("bob@example.com"));

    let chosen = "Ada writes a sentence of her own now";
    app.put("/reset-password")
        .json(
            json!({ "token": token, "email": "ada@example.com", "password": chosen, "password_confirmation": chosen }),
        )
        .await
        .assert_no_content();

    // ...after them, a link asked for replaces the waiting one again.
    app.travel(15.minutes());
    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    mailed::mailed::<ResetPasswordLink>(&mail, 2).await;
    mail.assert_queued_times::<ResetPasswordLink>(2);
    mail.assert_queued_where::<ResetPasswordLink>(|queued| queued.has_to("ada@example.com"));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn disguised_common_and_context_passwords_are_refused(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    for (disguised, message) in [
        (
            "\u{ff30}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}",
            COMMON,
        ),
        ("password password", COMMON),
        (
            "\u{ff41}\u{ff44}\u{ff41}\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}\u{ff48}\u{ff41}\u{ff52}\u{ff42}\u{ff4f}\u{ff52}",
            CONTEXT,
        ),
        ("l.i.g.h.t.h.o.u.s.e.1", CONTEXT),
    ] {
        change_to(&app, disguised)
            .await
            .assert_invalid_messages(&[("password", message)]);
    }

    // A sentence with spaces keeps them as characters.
    change_to(&app, "my cat is happy").await.assert_no_content();

    Ok(())
}

#[laravel::test(app = checking_breaches)]
async fn only_a_right_password_asks_the_breach_service(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let http = client::fake().with("api.pwnedpasswords.com/range/*", listing("a password nobody uses", 1));

    let mut answers = Vec::new();
    for (address, password, ip) in [
        ("ada@example.com", "a wrong but long password", 1),
        ("nobody@example.com", PASSWORD, 2),
    ] {
        let answer = app
            .post("/login")
            .with_ip([198, 51, 100, ip])
            .json(json!({ "email": address, "password": password }))
            .await;
        answers.push((answer.status(), answer.json()));
    }
    assert_eq!(
        answers[0], answers[1],
        "a wrong password and an unknown address answer alike"
    );
    http.assert_nothing_sent();

    log_in(&app, PASSWORD).await.assert_no_content();
    for _ in 0..200 {
        if http.sent().len() == 1 {
            break;
        }
        laravel::task::sleep(10.milliseconds()).await;
    }
    http.assert_sent_count(1);

    Ok(())
}
