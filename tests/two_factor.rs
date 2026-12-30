//! Two-factor sign-in: setting it up, the code after the password, recovery codes and wrong codes in a row.

mod common;
mod failing_log;
mod signing_in;

use std::sync::{Arc, Mutex};

use common::{PASSWORD, User};
use failing_log::break_the_security_log;
use laravel::auth::events::{LoggedIn, UserAuthenticated};
use laravel::db::{self, col, values};
use laravel::event::{self, Event};
use laravel::mail;
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_authentication::events::{
    RecoveryCodeUsed, RecoveryCodesRegenerated, SecondFactorFailed, SecondFactorSpent, SignedIn, TwoFactorDisabled,
    TwoFactorEnabled, TwoFactorReset,
};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::sessions::{REQUESTS_THROTTLED, REQUESTS_THROTTLED_ONE_SECOND};
use laravel_rust_authentication::two_factor::challenge::EXPIRED;
use laravel_rust_authentication::two_factor::{CODE_REQUIRED, NOT_PENDING, REQUIRED_HERE, SET_UP_FIRST, WRONG_CODE};
use laravel_rust_authentication::{ForgottenDevice, TwoFactorNotice};
use serde_json::{Value, json};
use signing_in::{signed_in, with_sudo};
use totp_rs::Totp;

const TABLE: &str = "authentication_two_factor";

/// An account with two-factor sign-in on, and what setting it up showed.
struct Enabled {
    /// The session that set it up, with sudo.
    session: TestResponse,
    otpauth_url: String,
    recovery_codes: Vec<String>,
}

async fn status(app: &Application, session: &TestResponse) -> Value {
    let response = app.get("/profile/two-factor").with_cookies_from(session).await;
    response.assert_ok();
    response.json()
}

fn code_at(otpauth_url: &str, second: i64) -> String {
    // No code for a broken link, which no right code matches.
    Totp::from_url(otpauth_url)
        .map_or_default(|totp| totp.generate(u64::try_from(second).unwrap_or_default()).to_string())
}

fn code_now(otpauth_url: &str) -> String {
    code_at(otpauth_url, laravel::now().timestamp().as_second())
}

/// Signs `email` in, sets up two-factor sign-in with a code of this moment, and moves on to the next time step, so a
/// code for signing in isn't the one already used.
async fn enabled(app: &Application, email: &str) -> laravel::Result<Enabled> {
    let session = with_sudo(app, &signed_in(app, email).await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();
    let otpauth_url = status(app, &session).await["setup"]["otpauth_url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let confirmed = app
        .put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": code_now(&otpauth_url) }))
        .await;
    confirmed.assert_ok();
    let recovery_codes = confirmed.json()["recovery_codes"].as_array().map_or_default(|codes| {
        codes
            .iter()
            .filter_map(|code| code.as_str().map(str::to_owned))
            .collect()
    });
    app.travel(30.seconds());

    Ok(Enabled {
        session: confirmed,
        otpauth_url,
        recovery_codes,
    })
}

/// The right password, for the step before the code.
async fn password_step(app: &Application, email: &str) -> TestResponse {
    let response = app
        .post("/login")
        .json(json!({ "email": email, "password": PASSWORD }))
        .await;
    response.assert_ok();
    assert_eq!(response.json(), json!({ "two_factor": true }));
    response
}

async fn challenge(app: &Application, waiting: &TestResponse, code: &str) -> TestResponse {
    app.post("/two-factor-challenge")
        .with_cookies_from(waiting)
        .json(json!({ "code": code }))
        .await
}

fn assert_refused(response: &TestResponse, message: &str) {
    response.assert_unprocessable();
    assert_eq!(response.json()["errors"]["code"][0], message);
}

async fn column(user: &User, name: &str) -> laravel::Result<Option<i64>> {
    db::table(TABLE)
        .filter(col("user_id").eq(user.id))
        .value::<i64>(name)
        .await
}

async fn logged(kind: Kind) -> laravel::Result<u64> {
    SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(kind))
        .count()
        .await
}

async fn recovery_codes_left(user: &User) -> laravel::Result<u64> {
    db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(user.id))
        .count()
        .await
}

fn is_recovery_code(code: &str) -> bool {
    let groups: Vec<&str> = code.split('-').collect();

    groups.len() == 3
        && groups.iter().all(|group| {
            group.len() == 6
                && group
                    .chars()
                    .all(|c| c.is_ascii_digit() || (c.is_ascii_uppercase() && !"ILOU".contains(c)))
        })
}

#[laravel::test(app = common::create)]
async fn guests_and_sessions_without_sudo_set_up_nothing(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    app.get("/profile/two-factor")
        .json(json!({}))
        .await
        .assert_unauthorized();
    app.post("/profile/two-factor")
        .json(json!({}))
        .await
        .assert_unauthorized();
    app.post("/two-factor-challenge")
        .json(json!({ "code": "123456" }))
        .await
        .assert_unprocessable();
    let session = signed_in(&app, "ada@example.com").await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_status(423);
    app.delete("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_status(423);
    assert_eq!(status(&app, &session).await["state"], "off");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_secret_shows_until_a_code_from_the_app_confirms_it(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app.put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": "123456" }))
        .await
        .assert_unprocessable();

    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();

    let pending = status(&app, &session).await;
    assert_eq!(pending["state"], "pending");
    let url = pending["setup"]["otpauth_url"].as_str().unwrap_or_default().to_owned();
    let secret = pending["setup"]["secret"].as_str().unwrap_or_default();
    assert!(
        url.starts_with("otpauth://totp/") && url.contains("ada%40example.com"),
        "{url}"
    );
    assert!(
        url.contains(&format!("secret={}", secret.replace(' ', ""))),
        "the link holds the secret shown"
    );
    assert!(
        secret.split(' ').all(|group| group.len() == 4) && secret.len() == 39,
        "{secret}"
    );
    assert!(pending["setup"]["svg"].as_str().unwrap_or_default().starts_with("<svg"));
    let stored = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .value::<String>("pending_secret")
        .await?
        .unwrap_or_default();
    assert!(
        !stored.contains(&secret.replace(' ', "")),
        "the secret is stored encrypted"
    );

    let wrong = app
        .put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": code_at(&url, laravel::now().timestamp().as_second() - 120) }))
        .await;
    assert_refused(&wrong, WRONG_CODE);
    assert_eq!(status(&app, &session).await["state"], "pending");

    let mail = mail::fake();
    let events = event::fake();
    let confirmed = app
        .put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": code_now(&url) }))
        .await;

    confirmed.assert_ok();
    let codes = confirmed.json()["recovery_codes"].clone();
    assert_eq!(codes.as_array().map(Vec::len), Some(8));
    assert!(
        codes
            .as_array()
            .into_iter()
            .flatten()
            .all(|code| is_recovery_code(code.as_str().unwrap_or_default()))
    );
    let on = status(&app, &confirmed).await;
    assert_eq!(on["state"], "on");
    assert_eq!(on["setup"], Value::Null, "the secret never shows again");
    assert_eq!(on["recovery_codes_left"], 8);
    let verifiers = db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(ada.id))
        .pluck::<String>("verifier")
        .await?;
    assert!(
        verifiers.iter().all(|verifier| verifier.starts_with("$2")),
        "kept as bcrypt hashes"
    );
    events.assert_dispatched_where::<TwoFactorEnabled>(|event| event.user_id == ada.id);
    mail.assert_queued_where::<TwoFactorNotice>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("security@example.com"))
    });
    assert_eq!(logged(Kind::TwoFactorEnabled).await?, 1);
    app.put("/profile/two-factor")
        .with_cookies_from(&confirmed)
        .json(json!({ "code": code_now(&url) }))
        .await
        .assert_unprocessable();
    assert_refused(
        &app.put("/profile/two-factor")
            .with_cookies_from(&confirmed)
            .json(json!({ "code": "123456" }))
            .await,
        NOT_PENDING,
    );

    Ok(())
}

fn with_database_sessions() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .create()
}

#[laravel::test(app = with_database_sessions)]
async fn switching_it_on_signs_out_every_other_session(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let elsewhere = signed_in(&app, "ada@example.com").await;

    let enabled = enabled(&app, "ada@example.com").await?;

    app.get("/home").with_cookies_from(&enabled.session).await.assert_ok();
    app.get("/home")
        .with_cookies_from(&elsewhere)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_password_alone_no_longer_signs_in(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    enabled(&app, "ada@example.com").await?;
    let events = event::fake();

    let waiting = password_step(&app, "ada@example.com").await;

    app.get("/home")
        .with_cookies_from(&waiting)
        .await
        .assert_redirect_to("/login");
    events.assert_not_dispatched::<SignedIn>();
    app.post("/login")
        .form([("email", "ada@example.com"), ("password", PASSWORD)])
        .await
        .assert_redirect_to("http://localhost/two-factor-challenge");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_framework_hears_of_a_sign_in_only_after_the_second_factor(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let events = event::fake();

    let waiting = password_step(&app, "ada@example.com").await;
    app.get("/home").with_cookies_from(&waiting).await;

    events.assert_not_dispatched::<LoggedIn<User>>();
    events.assert_not_dispatched::<UserAuthenticated<User>>();
    challenge(&app, &waiting, &code_now(&enabled.otpauth_url))
        .await
        .assert_no_content();
    events.assert_dispatched::<LoggedIn<User>>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_from_the_app_signs_in_once_per_time_step(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let events = event::fake();
    let code = code_now(&enabled.otpauth_url);

    let signed = challenge(&app, &password_step(&app, "ada@example.com").await, &code).await;

    signed.assert_no_content();
    app.get("/home").with_cookies_from(&signed).await.assert_ok();
    events.assert_dispatched_where::<SignedIn>(|event| event.user_id == ada.id);
    let replayed = challenge(&app, &password_step(&app, "ada@example.com").await, &code).await;
    assert_refused(&replayed, WRONG_CODE);

    app.travel(30.seconds());
    let waiting = password_step(&app, "ada@example.com").await;
    let spaced = code_now(&enabled.otpauth_url);
    challenge(&app, &waiting, &format!("{} {}", &spaced[..3], &spaced[3..]))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_of_the_step_before_or_after_still_works(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let now = laravel::now().timestamp().as_second();

    let late = challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        &code_at(&enabled.otpauth_url, now + 30),
    )
    .await;
    late.assert_no_content();

    app.travel(90.seconds());
    let stale = challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        &code_at(&enabled.otpauth_url, now + 90 - 60),
    )
    .await;
    assert_refused(&stale, WRONG_CODE);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_recovery_code_signs_in_once_and_a_new_one_takes_its_place(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let mail = mail::fake();
    let events = event::fake();
    let used = enabled.recovery_codes[0].clone();
    // Typed in lower case, without dashes, and with O for 0, as Crockford's alphabet reads it.
    let typed = used.replace('-', "").replace('0', "o").to_lowercase();

    let signed = challenge(&app, &password_step(&app, "ada@example.com").await, &typed).await;

    signed.assert_ok();
    let new_code = signed.json()["recovery_code"].as_str().unwrap_or_default().to_owned();
    assert!(is_recovery_code(&new_code) && new_code != used, "{new_code}");
    app.get("/home").with_cookies_from(&signed).await.assert_ok();
    assert_eq!(recovery_codes_left(&ada).await?, 8);
    events.assert_dispatched_where::<RecoveryCodeUsed>(|event| event.user_id == ada.id);
    mail.assert_queued_where::<TwoFactorNotice>(move |queued| {
        queued
            .text()
            .is_some_and(|text| text.contains("recovery code") && !text.contains(&new_code))
    });
    assert_eq!(logged(Kind::RecoveryCodeUsed).await?, 1);

    let again = challenge(&app, &password_step(&app, "ada@example.com").await, &used).await;
    assert_refused(&again, WRONG_CODE);
    let replacement = signed.json()["recovery_code"].as_str().unwrap_or_default().to_owned();
    challenge(&app, &password_step(&app, "ada@example.com").await, &replacement)
        .await
        .assert_ok();

    Ok(())
}

// A second factor that came over from before the package has its secret, but no recovery codes: the first sign-in
// with the app hands out a set, logged and mailed without them, and only that once.
#[laravel::test(app = common::create)]
async fn a_second_factor_without_recovery_codes_gets_a_set_on_its_next_sign_in(
    app: Application,
) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(ada.id))
        .delete()
        .await?;
    let mail = mail::fake();
    let events = event::fake();

    let signed = challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        &code_now(&enabled.otpauth_url),
    )
    .await;

    signed.assert_ok();
    let codes: Vec<String> = signed.json()["recovery_codes"].as_array().map_or_default(|codes| {
        codes
            .iter()
            .filter_map(|code| code.as_str().map(str::to_owned))
            .collect()
    });
    assert_eq!(codes.len(), 8, "{}", signed.text());
    assert!(
        codes
            .iter()
            .all(|code| is_recovery_code(code) && !enabled.recovery_codes.contains(code))
    );
    assert_eq!(recovery_codes_left(&ada).await?, 8);
    assert_eq!(logged(Kind::RecoveryCodesRegenerated).await?, 1);
    events.assert_dispatched_where::<RecoveryCodesRegenerated>(|event| event.user_id == ada.id);
    let first = codes[0].clone();
    mail.assert_queued_where::<TwoFactorNotice>(move |queued| queued.text().is_some_and(|text| !text.contains(&first)));

    app.travel(30.seconds());
    challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        &code_now(&enabled.otpauth_url),
    )
    .await
    .assert_no_content();
    challenge(&app, &password_step(&app, "ada@example.com").await, &codes[0])
        .await
        .assert_ok();
    assert_eq!(logged(Kind::RecoveryCodesRegenerated).await?, 1);

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn a_browser_sees_the_new_recovery_code_on_the_next_page(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let waiting = app
        .post("/login")
        .form([("email", "ada@example.com"), ("password", PASSWORD)])
        .await;

    let signed = app
        .post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .form([("code", enabled.recovery_codes[1].as_str())])
        .await;

    signed.assert_redirect();
    let payloads: Vec<String> = db::table("sessions").select(["payload"]).get().await?;
    let shown = app.get("/recovery-code").with_cookies_from(&signed).await;
    assert!(is_recovery_code(&shown.text()), "{}", shown.text());
    assert!(
        payloads.iter().all(|payload| !payload.contains(&shown.text())),
        "the session table never holds it in plain text"
    );
    let later = app.get("/recovery-code").with_cookies_from(&shown).await;
    assert_eq!(later.text(), "", "shown once");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_code_waits_five_minutes_and_only_after_the_password(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;

    let unasked = app
        .post("/two-factor-challenge")
        .json(json!({ "code": code_now(&enabled.otpauth_url) }))
        .await;
    assert_refused(&unasked, EXPIRED);

    let waiting = password_step(&app, "ada@example.com").await;
    app.travel(6.minutes());
    let late = challenge(&app, &waiting, &code_now(&enabled.otpauth_url)).await;
    assert_refused(&late, EXPIRED);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn wrong_codes_are_counted_per_account_before_they_are_checked(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;

    for _ in 0..5 {
        let waiting = password_step(&app, "ada@example.com").await;
        assert_refused(&challenge(&app, &waiting, "000000").await, WRONG_CODE);
    }
    let waiting = password_step(&app, "ada@example.com").await;
    challenge(&app, &waiting, &code_now(&enabled.otpauth_url))
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn five_wrong_codes_in_a_row_warn_the_owner_once_an_hour(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    enabled(&app, "ada@example.com").await?;
    db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .update(values! { totp_failures: 3 })
        .await?;
    let mail = mail::fake();
    let events = event::fake();

    challenge(&app, &password_step(&app, "ada@example.com").await, "000000").await;
    assert!(
        mail.queued::<TwoFactorNotice>().is_empty(),
        "four in a row are no warning yet"
    );
    for _ in 0..2 {
        challenge(&app, &password_step(&app, "ada@example.com").await, "000000").await;
    }

    assert_eq!(mail.queued::<TwoFactorNotice>().len(), 1, "one warning an hour");
    events.assert_dispatched_where::<SecondFactorFailed>(|event| event.consecutive == Some(6));
    assert_eq!(logged(Kind::SecondFactorFailed).await?, 3);
    app.travel(61.minutes());
    challenge(&app, &password_step(&app, "ada@example.com").await, "000000").await;
    assert_eq!(mail.queued::<TwoFactorNotice>().len(), 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_hundred_wrong_app_codes_spend_its_secret_for_new_devices_only(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    let enabled = enabled(&app, "ada@example.com").await?;
    db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .update(values! { totp_failures: 99 })
        .await?;
    let events = event::fake();

    challenge(&app, &password_step(&app, "ada@example.com").await, "000000").await;

    events.assert_dispatched_where::<SecondFactorSpent>(|event| event.user_id == ada.id);
    assert_eq!(logged(Kind::SecondFactorSpent).await?, 1);
    let right = sign_in_with_code(&app, None, [203, 0, 113, 1], &code_now(&enabled.otpauth_url)).await;
    assert_refused(&right, WRONG_CODE);
    app.travel(30.seconds());
    sign_in_with_code(&app, Some(&device), [192, 0, 2, 1], &code_now(&enabled.otpauth_url))
        .await
        .assert_no_content();
    assert_eq!(recovery_codes_left(&ada).await?, 8);
    sign_in_with_code(&app, None, [203, 0, 113, 2], &enabled.recovery_codes[0])
        .await
        .assert_ok();
    let spent = status(&app, &enabled.session).await;
    assert_eq!(spent["app_spent"], true);
    app.post("/profile/two-factor")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await
        .assert_created();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_hundred_wrong_recovery_codes_lock_them_for_new_devices_only(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    let enabled = enabled(&app, "ada@example.com").await?;
    db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .update(values! { recovery_failures: 99 })
        .await?;

    challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        "AAAA-AAAAAA-AAAAAAAA",
    )
    .await;

    assert_eq!(recovery_codes_left(&ada).await?, 8, "kept for the owner's devices");
    let refused = sign_in_with_code(&app, None, [203, 0, 113, 1], &enabled.recovery_codes[0]).await;
    assert_refused(&refused, WRONG_CODE);
    assert_eq!(recovery_codes_left(&ada).await?, 8, "the refused code isn't used up");
    sign_in_with_code(&app, Some(&device), [192, 0, 2, 1], &enabled.recovery_codes[0])
        .await
        .assert_ok();
    sign_in_with_code(&app, None, [203, 0, 113, 2], &code_now(&enabled.otpauth_url))
        .await
        .assert_no_content();

    // New recovery codes count anew, also on new devices.
    let fresh = app
        .post("/profile/two-factor/recovery-codes")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await;
    fresh.assert_ok();
    let code = fresh.json()["recovery_codes"][0]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    sign_in_with_code(&app, None, [203, 0, 113, 3], &code).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn only_a_code_of_the_same_kind_starts_its_count_anew(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .update(values! { totp_failures: 50, recovery_failures: 50 })
        .await?;

    challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        &code_now(&enabled.otpauth_url),
    )
    .await
    .assert_no_content();

    assert_eq!(column(&ada, "totp_failures").await?, Some(0));
    assert_eq!(column(&ada, "recovery_failures").await?, Some(50));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn switching_it_off_takes_everything_away(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let mail = mail::fake();
    let events = event::fake();

    app.delete("/profile/two-factor")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await
        .assert_no_content();

    assert_eq!(column(&ada, "id").await?, None);
    assert_eq!(recovery_codes_left(&ada).await?, 0);
    events.assert_dispatched_where::<TwoFactorDisabled>(|event| event.user_id == ada.id);
    mail.assert_queued::<TwoFactorNotice>();
    assert_eq!(logged(Kind::TwoFactorDisabled).await?, 1);
    signed_in(&app, "ada@example.com").await;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_second_factor_the_account_must_have_stays_on(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let mut ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    update!(ada { is_admin: true }).await?;

    let refused = app
        .delete("/profile/two-factor")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await;

    assert_refused(&refused, REQUIRED_HERE);
    assert!(column(&ada, "id").await?.is_some());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn new_recovery_codes_replace_the_old_ones(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let mail = mail::fake();

    let renewed = app
        .post("/profile/two-factor/recovery-codes")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await;

    renewed.assert_ok();
    assert_eq!(renewed.json()["recovery_codes"].as_array().map(Vec::len), Some(8));
    assert_eq!(recovery_codes_left(&ada).await?, 8);
    mail.assert_queued::<TwoFactorNotice>();
    let old = challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        &enabled.recovery_codes[0],
    )
    .await;
    assert_refused(&old, WRONG_CODE);
    let new = renewed.json()["recovery_codes"][0]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    challenge(&app, &password_step(&app, "ada@example.com").await, &new)
        .await
        .assert_ok();

    Ok(())
}

// OWASP ASVS 2.4.1: each set costs eight bcrypt hashes and a mail, so a signed-in session can't keep the server busy.
#[laravel::test(app = common::create)]
async fn six_new_sets_of_recovery_codes_a_minute_from_one_client(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let renew = || {
        app.post("/profile/two-factor/recovery-codes")
            .with_cookies_from(&enabled.session)
            .json(json!({}))
    };
    for _ in 0..6 {
        renew().await.assert_ok();
    }
    let selectors = || {
        db::table("authentication_recovery_codes")
            .filter(col("user_id").eq(ada.id))
            .order_by("selector")
            .pluck::<String>("selector")
    };
    let kept = selectors().await?;
    let mail = mail::fake();

    let held = renew().await;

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
    assert_eq!(selectors().await?, kept);
    mail.assert_queued_times::<TwoFactorNotice>(0);
    app.post("/profile/two-factor/recovery-codes")
        .with_cookies_from(&enabled.session)
        .form(json!({}))
        .await
        .assert_invalid_messages(&[("code", "Too many requests. Please try again in ")]);
    assert_eq!(logged(Kind::RecoveryCodesRegenerated).await?, 6);
    app.travel((i64::try_from(seconds).unwrap_or_default() - 1).seconds());
    assert_eq!(renew().await.json()["message"], REQUESTS_THROTTLED_ONE_SECOND);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_eight_recovery_codes_are_stored_in_one_statement(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let writes = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&writes);
    db::listen(move |query| {
        let sql = query.sql.to_lowercase();
        if sql.contains("authentication_recovery_codes") && !sql.starts_with("select") {
            recorded
                .lock()
                .unwrap()
                .push(sql.split(' ').next().unwrap_or_default().to_owned());
        }
    });

    let enabled = enabled(&app, "ada@example.com").await?;
    assert_eq!(enabled.recovery_codes.len(), 8);
    // The first set deletes nothing: there is nothing to delete, and a delete would lock its neighbors' gap.
    assert_eq!(std::mem::take(&mut *writes.lock().unwrap()), ["insert"]);

    app.post("/profile/two-factor/recovery-codes")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await
        .assert_ok();
    assert_eq!(std::mem::take(&mut *writes.lock().unwrap()), ["delete", "insert"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn nobody_sets_it_up_while_the_settings_offer_none(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    app.scope(laravel_rust_authentication::Methods::current).await?;
    db::table("features")
        .filter(col("name").eq("authentication_methods"))
        .update(values! { value: json!({ "two_factor": "off", "managers_need_second_factor": false }).to_string() })
        .await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn sudo_asks_an_account_with_a_second_factor_for_a_code(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let session = challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        &code_now(&enabled.otpauth_url),
    )
    .await;
    app.travel(30.seconds());
    let confirm = |session: &TestResponse, code: Option<String>| {
        app.post("/profile/confirm-password")
            .with_cookies_from(session)
            .json(json!({ "password": PASSWORD, "code": code }))
    };

    assert_refused(&confirm(&session, None).await, CODE_REQUIRED);
    assert_refused(&confirm(&session, Some("000000".to_owned())).await, WRONG_CODE);
    assert_eq!(
        column(&ada, "totp_failures").await?,
        Some(0),
        "from the known device, toward forgetting it, not toward spending the app"
    );
    let on_the_device: i64 = db::table("authentication_devices")
        .filter(col("user_id").eq(ada.id))
        .value("failures")
        .await?
        .unwrap_or_default();
    assert_eq!(on_the_device, 1);
    let confirmed = confirm(&session, Some(code_now(&enabled.otpauth_url))).await;
    confirmed.assert_no_content();
    let with_recovery_code = confirm(&confirmed, Some(enabled.recovery_codes[0].clone())).await;
    with_recovery_code.assert_ok();
    assert!(is_recovery_code(
        with_recovery_code.json()["recovery_code"].as_str().unwrap_or_default()
    ));
    assert_eq!(recovery_codes_left(&ada).await?, 8);

    Ok(())
}

// The check for a second factor a manager has to have reads the account's factors once for the request, and the page's
// confirmation shows what it read. A change in the same request is seen by every decision after it all the same.
#[laravel::test(app = common::create)]
async fn a_second_factor_taken_away_counts_in_the_same_request(app: Application) -> laravel::Result<()> {
    let ada = manager("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;
    db::table("authentication_two_factor")
        .insert(values! { user_id: ada.id, confirmed_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;

    let taken = app
        .post("/app-taken-away")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    taken.assert_ok().assert_see("false");
    assert_held_back(&app.get("/reports").with_cookies_from(&session).json(json!({})).await);

    Ok(())
}

async fn set_methods(app: &Application, methods: Value) -> laravel::Result<()> {
    app.scope(laravel_rust_authentication::Methods::current).await?;
    db::table("features")
        .filter(col("name").eq("authentication_methods"))
        .update(values! { value: methods.to_string() })
        .await?;

    Ok(())
}

async fn manager(name: &str) -> laravel::Result<User> {
    let mut user = User::named(name).await?;
    update!(user { is_admin: true }).await?;

    Ok(user)
}

fn assert_held_back(response: &TestResponse) {
    response.assert_forbidden();
    assert_eq!(response.json()["message"], SET_UP_FIRST);
    assert_eq!(response.json()["two_factor_setup"], true);
}

#[laravel::test(app = common::create)]
async fn a_manager_is_held_back_in_the_language_of_their_account(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let mut ada = manager("Ada").await?;
    update!(ada { locale: "de" }).await?;
    manager("Bob").await?;

    // The package's middleware answers before the application's own sets the request to the account's language.
    for (email, message) in [
        ("ada@example.com", "Richte zuerst die Zwei-Faktor-Anmeldung ein."),
        ("bob@example.com", SET_UP_FIRST),
    ] {
        let session = signed_in(&app, email).await;
        let response = app.get("/home").with_cookies_from(&session).json(json!({})).await;
        response.assert_forbidden();
        assert_eq!(response.json()["message"], message);
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_manager_reaches_only_the_setup_until_a_second_factor_is_on(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    manager("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;

    assert_held_back(&app.get("/home").with_cookies_from(&session).json(json!({})).await);
    app.get("/home")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to(route!(common::two_factor_setup)?);
    // ...where the redirect ends: the page itself isn't held back, or it would lead to itself forever; only to look at
    // it, though, not to send anything to its address.
    app.get(route!(common::two_factor_setup)?)
        .with_cookies_from(&session)
        .await
        .assert_ok();
    assert_held_back(
        &app.post(route!(common::two_factor_setup)?)
            .with_cookies_from(&session)
            .json(json!({}))
            .await,
    );
    app.get("/why-two-factor").with_cookies_from(&session).await.assert_ok();
    assert_eq!(status(&app, &session).await["state"], "off");
    // A browser that follows a link goes to the setup; a script or an image gets no page in its place...
    app.get("/home")
        .with_cookies_from(&session)
        .header("accept", "text/html,application/xhtml+xml,*/*;q=0.8")
        .await
        .assert_redirect_to(route!(common::two_factor_setup)?);
    for asset in ["*/*", "image/avif,image/webp,*/*;q=0.8"] {
        app.get("/home")
            .with_cookies_from(&session)
            .header("accept", asset)
            .await
            .assert_forbidden();
    }
    // ...and the developer tools, in a debug build, have a sign-in of their own.
    let devtools = app
        .get("/_devtools/launcher.js")
        .with_cookies_from(&session)
        .header("accept", "*/*")
        .await;
    if cfg!(debug_assertions) {
        devtools.assert_ok();
    } else {
        devtools.assert_forbidden();
    }

    let enabled = enabled(&app, "ada@example.com").await?;

    app.get("/home").with_cookies_from(&enabled.session).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_change_sent_before_the_setup_goes_to_the_setup_page_to_look_at(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    manager("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;
    let setup = route!(common::two_factor_setup)?;

    // Inertia's fetch follows a 302 with the method it sent, to an address that takes none of them: a change goes on
    // with 303, which it follows with a GET.
    for sent in [app.delete("/profile/devices"), app.put("/profile/password")] {
        sent.with_cookies_from(&session)
            .header("x-inertia", "true")
            .await
            .assert_status(303)
            .assert_redirect_to(&setup);
    }
    app.get("/home")
        .with_cookies_from(&session)
        .header("x-inertia", "true")
        .await
        .assert_status(302)
        .assert_redirect_to(&setup);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_account_that_becomes_a_manager_sets_up_on_its_next_request(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;
    app.get("/home").with_cookies_from(&session).await.assert_ok();

    update!(ada { is_admin: true }).await?;

    assert_held_back(&app.get("/home").with_cookies_from(&session).json(json!({})).await);
    app.post("/logout")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_managers_rule_switched_off_leaves_their_choice(app: Application) -> laravel::Result<()> {
    manager("Ada").await?;
    set_methods(&app, json!({ "managers_need_second_factor": false })).await?;

    let session = signed_in(&app, "ada@example.com").await;

    app.get("/home").with_cookies_from(&session).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn while_required_everyone_sets_one_up(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    set_methods(&app, json!({ "two_factor": "required" })).await?;

    let session = signed_in(&app, "ada@example.com").await;

    assert_held_back(&app.get("/home").with_cookies_from(&session).json(json!({})).await);
    with_sudo(&app, &session).await;

    Ok(())
}

/// A manager with a second factor, signed in and with sudo.
async fn manager_with_sudo(app: &Application, name: &str) -> laravel::Result<(User, TestResponse)> {
    let user = manager(name).await?;
    let enabled = enabled(app, &user.email).await?;
    let session = challenge(
        app,
        &password_step(app, &user.email).await,
        &code_now(&enabled.otpauth_url),
    )
    .await;
    app.travel(30.seconds());
    let confirmed = app
        .post("/profile/confirm-password")
        .with_cookies_from(&session)
        .json(json!({ "password": PASSWORD, "code": code_now(&enabled.otpauth_url) }))
        .await;
    confirmed.assert_no_content();

    Ok((user, confirmed))
}

async fn reset(app: &Application, session: &TestResponse, user: &User) -> TestResponse {
    app.delete(format!("/admin/users/{}/two-factor", user.id))
        .with_cookies_from(session)
        .json(json!({}))
        .await
}

#[laravel::test(app = common::create)]
async fn a_manager_resets_the_second_factor_of_an_account_below_it(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let bob = User::named("Bob").await?;
    enabled(&app, "bob@example.com").await?;
    let (ada, session) = manager_with_sudo(&app, "Ada").await?;
    let mail = mail::fake();
    let events = event::fake();

    reset(&app, &session, &bob).await.assert_no_content();

    assert_eq!(column(&bob, "id").await?, None);
    assert_eq!(recovery_codes_left(&bob).await?, 0);
    events.assert_dispatched_where::<TwoFactorDisabled>(|event| event.user_id == bob.id);
    mail.assert_queued_where::<TwoFactorNotice>(|queued| queued.has_to("bob@example.com"));
    let by = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::TwoFactorReset))
        .first()
        .await?
        .and_then(|entry| entry.by_user_id);
    assert_eq!(by, Some(ada.id), "the log names who did it");
    signed_in(&app, "bob@example.com").await;
    assert_refused(
        &reset(&app, &session, &bob).await,
        laravel_rust_authentication::two_factor::NOT_ON,
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_reset_needs_rank_sudo_and_another_account(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let bob = User::named("Bob").await?;
    enabled(&app, "bob@example.com").await?;
    let (ada, session) = manager_with_sudo(&app, "Ada").await?;
    let (carl, _) = manager_with_sudo(&app, "Carl").await?;

    reset(&app, &session, &carl).await.assert_forbidden();
    app.delete("/admin/users/999999/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_not_found();
    app.travel(16.minutes());
    reset(&app, &session, &bob).await.assert_status(423);
    assert!(column(&bob, "id").await?.is_some());
    assert!(column(&carl, "id").await?.is_some());
    let (root, root_session) = manager_with_sudo(&app, "Root").await?;
    reset(&app, &root_session, &root).await.assert_forbidden();
    reset(&app, &root_session, &ada).await.assert_no_content();
    assert!(column(&root, "id").await?.is_some());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_account_hidden_from_the_manager_answers_as_one_that_doesnt_exist(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let root = User::named("Root").await?;
    enabled(&app, "root@example.com").await?;
    let (_, session) = manager_with_sudo(&app, "Ada").await?;

    let hidden = reset(&app, &session, &root).await;
    let missing = app
        .delete("/admin/users/999999/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    hidden.assert_not_found();
    missing.assert_not_found();
    assert_eq!(hidden.json(), missing.json());
    assert!(column(&root, "id").await?.is_some());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_account_that_manages_nobody_resets_nothing(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let bob = User::named("Bob").await?;
    enabled(&app, "bob@example.com").await?;
    User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    reset(&app, &session, &bob).await.assert_not_found();
    app.delete(format!("/admin/users/{}/two-factor", bob.id))
        .header("accept", "application/json")
        .json(json!({}))
        .await
        .assert_unauthorized();
    assert!(column(&bob, "id").await?.is_some());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_console_resets_a_second_factor(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let bob = User::named("Bob").await?;
    enabled(&app, "bob@example.com").await?;
    let mail = mail::fake();

    app.command("authentication:reset-two-factor Bob@Example.com")
        .await
        .assert_successful()
        .assert_error_output_contains("Switched off the second factor of bob@example.com");

    assert_eq!(column(&bob, "id").await?, None);
    mail.assert_queued::<TwoFactorNotice>();
    assert_eq!(logged(Kind::TwoFactorReset).await?, 1);
    app.command("authentication:reset-two-factor bob@example.com")
        .await
        .assert_failed()
        .assert_error_output_contains("bob@example.com has no second factor.");
    app.command("authentication:reset-two-factor nobody@example.com")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("No account has the address nobody@example.com.")
        .assert_error_output_missing("panic");

    Ok(())
}

/// The test application of an installation that speaks German, whose console commands then do too.
fn in_german() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("APP_LOCALE", "de")])
        .create()
}

#[laravel::test(app = in_german)]
async fn the_console_resets_a_second_factor_in_german_where_the_installation_speaks_it(
    app: Application,
) -> laravel::Result<()> {
    User::named("Bob").await?;
    enabled(&app, "bob@example.com").await?;

    app.command("authentication:reset-two-factor bob@example.com")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Der zweite Faktor von bob@example.com ist aus; nach der Anmeldung richtet die Person ihn neu ein.",
        );
    app.command("authentication:reset-two-factor bob@example.com")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("bob@example.com hat keinen zweiten Faktor.");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn enabling_two_factor_forgets_remembered_devices(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let remembered = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
        .await
        .cookie("authentication_remember")
        .unwrap_or_default();

    enabled(&app, "ada@example.com").await?;

    app.get("/home")
        .cookie("authentication_remember", &remembered)
        .await
        .assert_redirect_to("/login");
    let left = db::table("authentication_remembered_devices")
        .filter(col("user_id").eq(ada.id))
        .count()
        .await?;
    assert_eq!(left, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn staying_signed_in_waits_for_the_code(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
        .await;
    waiting.assert_ok();
    assert_eq!(waiting.cookie("authentication_remember"), None);

    let signed_in = challenge(&app, &waiting, &code_now(&enabled.otpauth_url)).await;

    signed_in.assert_no_content();
    let remembered = signed_in.cookie("authentication_remember").unwrap_or_default();
    app.get("/home")
        .cookie("authentication_remember", &remembered)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn switching_it_off_ends_the_browsers_that_stay_signed_in_as_the_other_sessions(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
        .await;
    let elsewhere = challenge(&app, &waiting, &code_now(&enabled.otpauth_url)).await;
    elsewhere.assert_no_content();
    let remembered = elsewhere.cookie("authentication_remember").unwrap_or_default();

    app.delete("/profile/two-factor")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await
        .assert_no_content();

    app.get("/home")
        .with_cookies_from(&elsewhere)
        .cookie("authentication_remember", &remembered)
        .await
        .assert_redirect_to("/login");
    let left = db::table("authentication_remembered_devices")
        .filter(col("user_id").eq(ada.id))
        .count()
        .await?;
    assert_eq!(left, 0);
    app.get("/home").with_cookies_from(&enabled.session).await.assert_ok();

    Ok(())
}

const DEVICE: &str = "authentication_device";

/// Signs `email` in once on a browser, which then is a known device; the plain value of its device cookie.
async fn known_device(app: &Application, email: &str) -> String {
    signed_in(app, email).await.cookie(DEVICE).unwrap_or_default()
}

/// The right password and then `code`, from the browser that holds `device`, or a new one at `ip`.
async fn sign_in_with_code(app: &Application, device: Option<&str>, ip: [u8; 4], code: &str) -> TestResponse {
    let mut password = app.post("/login").with_ip(ip);
    if let Some(device) = device {
        password = password.cookie(DEVICE, device);
    }
    let waiting = password
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    waiting.assert_ok();

    let mut challenge = app
        .post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .with_ip(ip);
    if let Some(device) = device {
        challenge = challenge.cookie(DEVICE, device);
    }
    challenge.json(json!({ "code": code })).await
}

// Someone who holds the passwords of many accounts guesses their codes no faster from one IP than one at a time: 30
// a minute over every account.
#[laravel::test(app = common::create)]
async fn codes_for_many_accounts_share_thirty_tries_a_minute_per_client(app: Application) -> laravel::Result<()> {
    let mut waiting = Vec::new();
    for number in 1..=7 {
        let email = format!("person{number}@example.com");
        User::named(&format!("Person{number}")).await?;
        enabled(&app, &email).await?;
        waiting.push(password_step(&app, &email).await);
    }
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let guess = |waiting: &TestResponse, ip: [u8; 4]| {
        app.post("/two-factor-challenge")
            .with_cookies_from(waiting)
            .with_ip(ip)
            .json(json!({ "code": "000000" }))
    };

    // Five each, as many as one account allows a client.
    for account in &waiting[..6] {
        for _ in 0..5 {
            assert_refused(&guess(account, [203, 0, 113, 1]).await, WRONG_CODE);
        }
    }
    guess(&waiting[6], [203, 0, 113, 1]).await.assert_status(429);
    assert_refused(&guess(&waiting[6], [203, 0, 113, 2]).await, WRONG_CODE);

    Ok(())
}

// The password, the code and the confirmation of the password each give one client a budget of its own: a client that
// spent one can still take the other steps.
#[laravel::test(app = common::create)]
async fn each_step_of_the_sign_in_counts_a_client_on_its_own(app: Application) -> laravel::Result<()> {
    let mut waiting = Vec::new();
    for number in 1..=7 {
        let email = format!("person{number}@example.com");
        User::named(&format!("Person{number}")).await?;
        enabled(&app, &email).await?;
        waiting.push(password_step(&app, &email).await);
    }
    User::named("Ada").await?;
    let ada = signed_in(&app, "ada@example.com").await;
    let ip = [203, 0, 113, 1];
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let guess_code = |waiting: &TestResponse| {
        app.post("/two-factor-challenge")
            .with_cookies_from(waiting)
            .with_ip(ip)
            .json(json!({ "code": "000000" }))
    };
    let guess_password = |email: String| {
        app.post("/login")
            .with_ip(ip)
            .json(json!({ "email": email, "password": "a leaked password" }))
    };
    // Ada's session without her browser's device cookie, as a thief has it: a known device spends no client budget.
    let cookie = laravel::config().session.cookie.clone();
    let confirm_as_thief = || {
        app.post("/profile/confirm-password")
            .with_ip(ip)
            .cookie(&cookie, ada.cookie(&cookie).unwrap_or_default())
            .json(json!({ "password": "a wrong password" }))
    };

    for account in &waiting[..6] {
        for _ in 0..5 {
            assert_refused(&guess_code(account).await, WRONG_CODE);
        }
    }
    guess_code(&waiting[6]).await.assert_status(429);
    guess_password("stranger@example.com".to_owned())
        .await
        .assert_unprocessable();
    confirm_as_thief().await.assert_unprocessable();

    for number in 1..30 {
        guess_password(format!("stranger{number}@example.com"))
            .await
            .assert_unprocessable();
    }
    guess_password("one-more@example.com".to_owned())
        .await
        .assert_status(429);
    confirm_as_thief().await.assert_unprocessable();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_stranger_with_the_password_cant_hold_the_owner_back(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    let enabled = enabled(&app, "ada@example.com").await?;

    // One right password, then wrong codes from ever new addresses, until the budget of new devices is spent.
    let waiting = password_step(&app, "ada@example.com").await;
    let mut refused = 0;
    for stranger in 1..=30 {
        let wrong = app
            .post("/two-factor-challenge")
            .with_cookies_from(&waiting)
            .with_ip([203, 0, 113, stranger])
            .json(json!({ "code": "000000" }))
            .await;
        if wrong.status() == 429 {
            break;
        }
        assert_refused(&wrong, WRONG_CODE);
        refused += 1;
    }
    assert!(refused <= 20, "{refused} wrong codes from new devices in an hour");
    app.post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .with_ip([203, 0, 113, 99])
        .json(json!({ "code": "000000" }))
        .await
        .assert_status(429);

    sign_in_with_code(&app, Some(&device), [192, 0, 2, 1], &code_now(&enabled.otpauth_url))
        .await
        .assert_no_content();
    assert_eq!(recovery_codes_left(&ada).await?, 8);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn wrong_codes_from_a_known_device_spend_nothing(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    let enabled = enabled(&app, "ada@example.com").await?;
    db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .update(values! { totp_failures: 99, recovery_failures: 99 })
        .await?;
    let events = event::fake();

    let wrong = sign_in_with_code(&app, Some(&device), [192, 0, 2, 1], "000000").await;
    assert_refused(&wrong, WRONG_CODE);
    let wrong = sign_in_with_code(&app, Some(&device), [192, 0, 2, 1], "AAAAAA-AAAAAA-AAAAAA").await;
    assert_refused(&wrong, WRONG_CODE);

    events.assert_not_dispatched::<SecondFactorSpent>();
    events.assert_dispatched_where::<SecondFactorFailed>(|event| event.consecutive.is_none());
    assert_eq!(column(&ada, "totp_failures").await?, Some(99));
    assert_eq!(recovery_codes_left(&ada).await?, 8);
    app.travel(30.seconds());
    sign_in_with_code(&app, Some(&device), [192, 0, 2, 1], &code_now(&enabled.otpauth_url))
        .await
        .assert_no_content();

    // From a new device the hundredth spends it.
    db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .update(values! { totp_failures: 99 })
        .await?;
    sign_in_with_code(&app, None, [203, 0, 113, 1], "000000").await;
    events.assert_dispatched::<SecondFactorSpent>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn ten_wrong_codes_in_a_row_make_a_known_device_new(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let device = known_device(&app, "ada@example.com").await;
    enabled(&app, "ada@example.com").await?;
    let mail = mail::fake();

    for round in 0..10 {
        // Within the device's own budget of five a minute.
        if round == 5 {
            app.travel(1.minutes());
        }
        assert_refused(
            &sign_in_with_code(&app, Some(&device), [192, 0, 2, 1], "000000").await,
            WRONG_CODE,
        );
    }

    mail.assert_queued_times::<ForgottenDevice>(1);
    assert_eq!(logged(Kind::DeviceForgotten).await?, 1);
    assert_eq!(column(&ada, "totp_failures").await?, Some(0));
    app.travel(1.minutes());
    sign_in_with_code(&app, Some(&device), [192, 0, 2, 1], "000000").await;
    assert_eq!(
        column(&ada, "totp_failures").await?,
        Some(1),
        "a new device from now on"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn only_a_session_with_sudo_sees_the_waiting_secret(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let other = signed_in(&app, "ada@example.com").await;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();

    let seen = status(&app, &other).await;

    assert_eq!(seen["state"], "pending");
    assert_eq!(seen["setup"], Value::Null);
    assert!(status(&app, &session).await["setup"]["secret"].is_string());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_list_of_accounts_learns_who_has_a_second_factor(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let cleo = User::named("Cleo").await?;
    enabled(&app, "ada@example.com").await?;
    let bobs_session = with_sudo(&app, &signed_in(&app, "bob@example.com").await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&bobs_session)
        .json(json!({}))
        .await
        .assert_created();

    let since = laravel_rust_authentication::two_factor::enabled_since(&[ada.id, bob.id, cleo.id]).await?;

    assert_eq!(
        since.keys().copied().collect::<Vec<_>>(),
        [ada.id],
        "Bob's setup waits for its first code"
    );

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn a_tool_without_a_browser_sees_the_status_and_devices_but_no_secret(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();
    assert!(
        status(&app, &session).await["setup"].is_object(),
        "the browser with sudo sees it"
    );

    let status = serde_json::to_value(laravel_rust_authentication::two_factor::status_of(&ada).await?)?;
    let devices = serde_json::to_value(laravel_rust_authentication::devices::list(&ada).await?)?;

    assert_eq!(status["state"], "pending");
    assert!(status["setup"].is_null(), "a tool never gets the secret: {status}");
    let sessions = devices["sessions"].as_array().map_or_default(Clone::clone);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["this_browser"], false);

    Ok(())
}

async fn sessions_of(user: &User) -> laravel::Result<u64> {
    db::table("sessions").filter(col("user_id").eq(user.id)).count().await
}

#[laravel::test(app = with_database_sessions)]
async fn a_reset_is_dispatched_with_what_went(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let bob = User::named("Bob").await?;
    let bobs = enabled(&app, "bob@example.com").await?;
    let (_, session) = manager_with_sudo(&app, "Ada").await?;
    let sessions = sessions_of(&bob).await?;
    let events = event::fake();

    reset(&app, &session, &bob).await.assert_no_content();
    reset(&app, &session, &bob).await.assert_unprocessable();

    // It names what went, never the secret or a code.
    let secret = bobs
        .otpauth_url
        .split("secret=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .unwrap_or_default();
    assert!(secret.len() >= 16, "{}", bobs.otpauth_url);
    let told = format!("{:?}", events.dispatched::<TwoFactorReset>());
    assert!(!told.contains(secret), "{told}");
    assert!(
        bobs.recovery_codes.iter().all(|code| !told.contains(code.as_str())),
        "{told}"
    );

    assert_eq!(sessions, 1);
    events.assert_dispatched_times::<TwoFactorReset>(1);
    events.assert_dispatched_where::<TwoFactorReset>(|reset| {
        reset.user_id == bob.id
            && reset.authenticator_app
            && reset.passkeys.is_empty()
            && reset.sessions_ended == sessions
    });
    events.assert_dispatched_where::<TwoFactorDisabled>(|disabled| disabled.user_id == bob.id);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_reset_from_the_console_is_dispatched_and_switching_it_off_oneself_is_no_reset(
    app: Application,
) -> laravel::Result<()> {
    app.freeze_second();
    let bob = User::named("Bob").await?;
    enabled(&app, "bob@example.com").await?;
    let ada = User::named("Ada").await?;
    let own = enabled(&app, "ada@example.com").await?;
    let events = event::fake();

    app.command("authentication:reset-two-factor bob@example.com")
        .await
        .assert_successful();
    app.delete("/profile/two-factor")
        .with_cookies_from(&own.session)
        .json(json!({}))
        .await
        .assert_no_content();

    events.assert_dispatched_times::<TwoFactorReset>(1);
    events.assert_dispatched_where::<TwoFactorReset>(|reset| reset.user_id == bob.id && reset.authenticator_app);
    events.assert_dispatched_where::<TwoFactorDisabled>(|disabled| disabled.user_id == ada.id);

    Ok(())
}

/// The test application whose listener of [`TwoFactorReset`] fails.
fn refusing_resets() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .with_events(|events, _| {
            events.listen_at_dispatch(async |_: Event<TwoFactorReset>| -> laravel::Result<()> {
                Err(laravel::abort_with(500, "the listener refuses"))
            });
        })
        .create()
}

#[laravel::test(app = refusing_resets)]
async fn a_failing_listener_leaves_the_second_factor_and_the_sessions(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let bob = User::named("Bob").await?;
    let enabled = enabled(&app, "bob@example.com").await?;
    let (_, session) = manager_with_sudo(&app, "Ada").await?;
    let sessions = sessions_of(&bob).await?;
    let mail = mail::fake();

    reset(&app, &session, &bob).await.assert_server_error();
    app.command("authentication:reset-two-factor bob@example.com")
        .await
        .assert_failed();

    assert!(column(&bob, "id").await?.is_some());
    assert_eq!(recovery_codes_left(&bob).await?, 8);
    assert_eq!(sessions_of(&bob).await?, sessions);
    assert_eq!(logged(Kind::TwoFactorReset).await?, 0);
    mail.assert_queued_times::<TwoFactorNotice>(0);
    app.get("/profile/two-factor")
        .with_cookies_from(&enabled.session)
        .await
        .assert_ok();

    Ok(())
}

// OWASP ASVS 2.4.1: switching off and on again with a right code makes eight new recovery codes and mails each time,
// and a right code clears the budget of codes. Switching off, which takes the codes along, and switching on each
// spend a set of the budget, which success leaves alone: three rounds a minute.
#[laravel::test(app = common::create)]
async fn switching_off_and_on_again_runs_out_after_three_rounds_a_minute(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let session = enabled(&app, "ada@example.com").await?.session;
    // The budgets refill as time goes by: a slow run would get a set back before the last one.
    app.freeze_second();
    let switch_off = async || {
        app.delete("/profile/two-factor")
            .with_cookies_from(&session)
            .json(json!({}))
            .await
    };
    for _ in 0..3 {
        switch_off().await.assert_no_content();
        app.post("/profile/two-factor")
            .with_cookies_from(&session)
            .json(json!({}))
            .await
            .assert_created();
        let url = status(&app, &session).await["setup"]["otpauth_url"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        app.put("/profile/two-factor")
            .with_cookies_from(&session)
            .json(json!({ "code": code_now(&url) }))
            .await
            .assert_ok();
    }
    let mail = mail::fake();

    let held = switch_off().await;

    held.assert_status(429);
    let seconds = held.header("retry-after").unwrap_or_default();
    assert_eq!(held.json()["message"], REQUESTS_THROTTLED.replace(":seconds", seconds));
    assert_eq!(recovery_codes_left(&ada).await?, 8);
    let on = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .filter(col("confirmed_at").is_not_null())
        .exists()
        .await?;
    assert!(on, "still on");
    mail.assert_queued_times::<TwoFactorNotice>(0);

    Ok(())
}

// A thief of the session who changes addresses gets a client's budget from each; the account's own budget of sets
// counts them all.
#[laravel::test(app = common::create)]
async fn ten_new_sets_of_recovery_codes_an_hour_over_every_address(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    // Switching the app on was the first set.
    let session = enabled(&app, "ada@example.com").await?.session;
    let new_codes = async |address: u8| {
        app.post("/profile/two-factor/recovery-codes")
            .with_cookies_from(&session)
            .with_ip([203, 0, 113, address])
            .json(json!({}))
            .await
    };
    app.freeze_second();
    for address in 1..=9 {
        new_codes(address).await.assert_ok();
    }
    let codes = recovery_codes_left(&ada).await?;
    let mail = mail::fake();

    let held = new_codes(10).await;

    held.assert_status(429);
    let seconds: u64 = held
        .header("retry-after")
        .unwrap_or_default()
        .parse()
        .unwrap_or_default();
    assert!(seconds > 60, "waits for the hour, not the minute: {seconds}");
    assert_eq!(
        held.json()["message"],
        REQUESTS_THROTTLED.replace(":seconds", &seconds.to_string())
    );
    assert_eq!(recovery_codes_left(&ada).await?, codes);
    mail.assert_queued_times::<TwoFactorNotice>(0);

    Ok(())
}

#[laravel::test(app = in_german)]
async fn a_limit_is_explained_in_german_where_the_installation_speaks_it(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = enabled(&app, "ada@example.com").await?.session;
    app.freeze_second();
    for _ in 0..6 {
        app.post("/profile/two-factor/recovery-codes")
            .with_cookies_from(&session)
            .json(json!({}))
            .await
            .assert_ok();
    }

    let held = app
        .post("/profile/two-factor/recovery-codes")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    held.assert_status(429);
    let seconds = held.header("retry-after").unwrap_or_default();
    assert_eq!(
        held.json()["message"],
        format!("Zu viele Anfragen. Versuche es in {seconds} Sekunden noch einmal.")
    );
    app.post("/profile/two-factor/recovery-codes")
        .with_cookies_from(&session)
        .form(json!({}))
        .await
        .assert_invalid_messages(&[("code", "Zu viele Anfragen. Versuche es in ")]);

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn switching_it_on_changes_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let elsewhere = signed_in(&app, "ada@example.com").await;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();
    let url = status(&app, &session).await["setup"]["otpauth_url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let mail = mail::fake();
    break_the_security_log().await?;

    app.put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": code_now(&url) }))
        .await
        .assert_server_error();

    assert_eq!(status(&app, &session).await["state"], "pending");
    assert_eq!(recovery_codes_left(&ada).await?, 0);
    app.get("/home").with_cookies_from(&elsewhere).await.assert_ok();
    mail.assert_nothing_sent();

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn switching_it_off_changes_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let elsewhere = challenge(
        &app,
        &password_step(&app, "ada@example.com").await,
        &code_now(&enabled.otpauth_url),
    )
    .await;
    elsewhere.assert_no_content();
    let mail = mail::fake();
    break_the_security_log().await?;

    app.delete("/profile/two-factor")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await
        .assert_server_error();

    assert_eq!(status(&app, &enabled.session).await["state"], "on");
    assert_eq!(recovery_codes_left(&ada).await?, 8);
    app.get("/home").with_cookies_from(&elsewhere).await.assert_ok();
    mail.assert_nothing_sent();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn new_recovery_codes_change_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let before = verifiers(&ada).await?;
    let mail = mail::fake();
    break_the_security_log().await?;

    app.post("/profile/two-factor/recovery-codes")
        .with_cookies_from(&enabled.session)
        .json(json!({}))
        .await
        .assert_server_error();

    assert_eq!(verifiers(&ada).await?, before);
    mail.assert_nothing_sent();

    Ok(())
}

// The code is spent and its replacement stored, logged and dispatched in one transaction: when the log fails, the code
// stays, no new one takes its place, and the sign-in still waits for it.
#[laravel::test(app = common::create)]
async fn a_recovery_code_stays_unspent_when_the_log_fails(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let enabled = enabled(&app, "ada@example.com").await?;
    let before = verifiers(&ada).await?;
    let waiting = password_step(&app, "ada@example.com").await;
    let mail = mail::fake();
    let events = event::fake();
    break_the_security_log().await?;

    challenge(&app, &waiting, &enabled.recovery_codes[0])
        .await
        .assert_server_error();

    assert_eq!(verifiers(&ada).await?, before);
    events.assert_not_dispatched::<RecoveryCodeUsed>();
    mail.assert_nothing_sent();
    // Still waiting, with the code still the account's: the same try fails the same way, not as an expired sign-in.
    challenge(&app, &waiting, &enabled.recovery_codes[0])
        .await
        .assert_server_error();

    Ok(())
}

/// The stored hashes of the account's recovery codes, in a fixed order.
async fn verifiers(user: &User) -> laravel::Result<Vec<String>> {
    let mut verifiers = db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(user.id))
        .pluck::<String>("verifier")
        .await?;
    verifiers.sort();

    Ok(verifiers)
}
