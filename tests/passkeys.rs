//! Passkeys: adding, renaming and removing them, signing in with one alone or after the password, confirming with one,
//! and every way an answer must be refused: another page, another account, an old challenge, a copied key.
#![cfg(feature = "passkeys")]

mod authenticator;
mod common;
mod failing_log;
mod mailed;
mod own_database;
mod signing_in;
mod skipping;

use std::sync::atomic::{AtomicBool, Ordering};

use authenticator::Authenticator;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{APPROVES_PAYMENTS, LOOKUP_FAILS, PASSWORD, User};
use failing_log::break_the_security_log;
use laravel::auth::events::{LoggedIn, UserAuthenticated};
use laravel::db::{self, col, values};
use laravel::event::Event;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel::time::Timestamp;
use laravel::{event, mail};
use laravel_rust_authentication::PASSKEYS_UNAVAILABLE;
use laravel_rust_authentication::account_lock::BUSY;
use laravel_rust_authentication::events::{
    PasskeyAdded, PasskeyCloneSuspected, PasskeyRemoved, PasskeyRenamed, TwoFactorReset,
};
use laravel_rust_authentication::passkeys::{
    EXPIRED, FAILED, INVALID_NAME, LAST_ONE, NEED_SERVER_SESSIONS, NOT_FOR_SIGNING_IN, TOO_MANY,
};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::sessions::MAY_NOT_SIGN_IN;
use laravel_rust_authentication::two_factor::{self, CODE_REQUIRED};
use laravel_rust_authentication::{AuthenticationUser, MagicLink, MagicLinkMail, Methods, TwoFactor, TwoFactorNotice};
use laravel_rust_support::sha256_hex;
use serde_json::{Value, json};
use signing_in::{signed_in, with_sudo};
use webauthn_rs::prelude::{Url, Uuid, WebauthnBuilder};

const TABLE: &str = "authentication_passkeys";

/// The user of the documentation's examples, who answers only what every application has to.
#[expect(
    clippy::unused_async_trait_impl,
    reason = "an example an application copies, whose answers may ask its database"
)]
mod plain {
    include!("../docs/doctests/account.rs");
}

/// Switches passkeys on, as the settings page would; switching them on opens nothing, so it needs no sudo.
async fn passkeys_on(app: &Application) -> laravel::Result<()> {
    app.scope(async || Methods::current().await?.with_passkeys(true).save_without_sudo().await)
        .await
}

/// Stores `methods` as they are, past every check of the settings page.
async fn store_methods(app: &Application, methods: Methods) -> laravel::Result<()> {
    app.scope(async || {
        Methods::current().await?;
        db::table("features")
            .filter(col("name").eq("authentication_methods"))
            .update(values! { value: serde_json::to_string(&methods)? })
            .await
    })
    .await?;

    Ok(())
}

/// Asks for the options of a new passkey and answers them with `key`.
async fn add(app: &Application, session: &TestResponse, key: &mut Authenticator, name: &str) -> TestResponse {
    let options = app
        .post("/profile/passkeys/options")
        .with_cookies_from(session)
        .json(json!({}))
        .await;
    options.assert_ok();
    let credential = key.register(&options.json());

    app.post("/profile/passkeys")
        .with_cookies_from(session)
        .json(json!({ "name": name, "credential": credential }))
        .await
}

/// Signs `email` in with its password and adds `key` as its passkey; the session with sudo, and the answer.
async fn with_passkey(app: &Application, email: &str, key: &mut Authenticator) -> (TestResponse, TestResponse) {
    let session = with_sudo(app, &signed_in(app, email).await).await;
    let added = add(app, &session, key, "MacBook").await;
    added.assert_created();
    (session, added)
}

/// Asks for the options of a sign-in without an address and answers them with `key`.
async fn sign_in_with(app: &Application, key: &mut Authenticator) -> TestResponse {
    let options = app.post("/login/passkey/options").json(json!({})).await;
    options.assert_ok();
    let credential = key.sign(&options.json());

    app.post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
}

fn with_database_sessions() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .create()
}

fn assert_refused(response: &TestResponse, field: &str, message: &str) {
    response.assert_unprocessable();
    assert_eq!(response.json()["errors"][field][0], message, "{}", response.text());
}

async fn stored(user: &User) -> laravel::Result<u64> {
    db::table(TABLE).filter(col("user_id").eq(user.id)).count().await
}

async fn logged(kind: Kind) -> laravel::Result<u64> {
    SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(kind))
        .count()
        .await
}

async fn home(app: &Application, session: &TestResponse) -> TestResponse {
    app.get("/home").with_cookies_from(session).json(json!({})).await
}

#[laravel::test(app = common::create)]
async fn passkeys_are_off_until_switched_on(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    assert!(!app.scope(Methods::current).await?.passkeys());
    app.post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_not_found();
    app.post("/login/passkey/options")
        .json(json!({}))
        .await
        .assert_not_found();

    passkeys_on(&app).await?;
    app.post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_unreadable_passkeys_setting_is_off_and_an_old_form_keeps_it(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let mut ada = User::named("Ada").await?;
    update!(ada { is_admin: true }).await?;
    let session = signed_in(&app, "ada@example.com").await;
    let key = &mut Authenticator::new(1);
    let session = with_sudo(&app, &session).await;
    add(&app, &session, key, "MacBook").await.assert_created();

    // A form written for 0.3.0 sends no `passkeys`: they stay on.
    app.put("/super-admin/authentication")
        .with_cookies_from(&session)
        .json(json!({
            "registration": false,
            "email_verification": true,
            "password_reset": true,
            "two_factor": "optional",
            "managers_need_second_factor": true,
            "new_device_mail": true,
        }))
        .await
        .assert_no_content();
    assert!(app.scope(Methods::current).await?.passkeys());

    db::table("features")
        .filter(col("name").eq("authentication_methods"))
        .update(values! { value: r#"{"passkeys":"yes please"}"# })
        .await?;
    assert!(
        !app.scope(Methods::current).await?.passkeys(),
        "an unreadable one is off"
    );

    Ok(())
}

#[laravel::test(app = on_an_ip_address)]
async fn passkeys_need_an_app_url_with_a_domain(app: Application) -> laravel::Result<()> {
    store_methods(&app, Methods::default().with_managers_need_second_factor(false)).await?;
    let mut ada = User::named("Ada").await?;
    update!(ada { is_admin: true }).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    let refused = app
        .put("/super-admin/authentication")
        .with_cookies_from(&session)
        .json(json!({
            "registration": false,
            "email_verification": true,
            "password_reset": true,
            "two_factor": "optional",
            "managers_need_second_factor": false,
            "new_device_mail": true,
            "passkeys": true,
        }))
        .await;

    assert_refused(&refused, "passkeys", PASSKEYS_UNAVAILABLE);
    assert!(!app.scope(Methods::current).await?.passkeys());

    Ok(())
}

#[laravel::test(app = on_an_ip_address)]
async fn a_token_cannot_switch_passkeys_on_without_a_domain_either(app: Application) -> laravel::Result<()> {
    let refused = app
        .scope(async || Methods::current().await?.with_passkeys(true).save_without_sudo().await)
        .await;

    assert!(refused.is_err());
    assert!(!app.scope(Methods::current).await?.passkeys());

    Ok(())
}

fn on_an_ip_address() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("APP_URL", "http://127.0.0.1:8000")])
        .create()
}

#[laravel::test(app = common::create)]
async fn adding_a_passkey_needs_a_session_and_sudo(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;

    app.post("/profile/passkeys/options")
        .json(json!({}))
        .await
        .assert_unauthorized();
    app.post("/profile/passkeys")
        .json(json!({ "name": "MacBook", "credential": { "id": "made-up" } }))
        .await
        .assert_unauthorized();
    app.get("/profile/passkeys").json(json!({})).await.assert_unauthorized();

    let session = signed_in(&app, "ada@example.com").await;
    app.post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_status(423);
    app.post("/profile/passkeys")
        .with_cookies_from(&session)
        .json(json!({ "name": "MacBook", "credential": { "id": "made-up" } }))
        .await
        .assert_status(423);
    assert_eq!(stored(&ada).await?, 0);

    Ok(())
}

// Signing in without an address finds only a passkey the authenticator keeps; a security key or Windows Hello keeps
// one only when asked to.
#[laravel::test(app = common::create)]
async fn a_new_passkey_is_one_the_authenticator_keeps(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    let options = app
        .post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    let selection = &options.json()["publicKey"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], json!("required"), "{selection}");
    assert_eq!(selection["requireResidentKey"], json!(true), "{selection}");
    assert_eq!(selection["userVerification"], json!("required"), "{selection}");
    add(&app, &session, &mut Authenticator::new(1), "YubiKey")
        .await
        .assert_created();

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn a_first_passkey_is_logged_mailed_brings_recovery_codes_and_ends_other_sessions(
    app: Application,
) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let elsewhere = signed_in(&app, "ada@example.com").await;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let mail = mail::fake();
    let events = event::fake();

    let added = add(&app, &session, &mut Authenticator::synced(1), "  iPhone  ").await;

    added.assert_created();
    let codes = added.json()["recovery_codes"].clone();
    assert_eq!(codes.as_array().map(Vec::len), Some(8), "{codes}");
    let row = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .select(["name", "discoverable", "backup_eligible", "backup_state", "counter"])
        .first::<(String, Option<bool>, bool, bool, i64)>()
        .await?;
    assert_eq!(row, Some(("iPhone".to_owned(), Some(true), true, true, 0)));
    let passkey = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .value::<String>("passkey")
        .await?;
    assert!(
        passkey.is_some_and(|passkey| !passkey.contains("private")),
        "only the public key is stored"
    );
    events.assert_dispatched_where::<PasskeyAdded>(|event| event.user_id == ada.id);
    mail.assert_queued_where::<TwoFactorNotice>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("new passkey"))
    });
    assert_eq!(logged(Kind::PasskeyAdded).await?, 1);
    home(&app, &elsewhere).await.assert_unauthorized();
    home(&app, &session).await.assert_ok();

    let listed = app
        .get("/profile/passkeys")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .json();
    assert_eq!(listed[0]["name"], "iPhone");
    assert_eq!(listed[0]["synced"], true);
    assert_eq!(listed[0]["last_used_at"], Value::Null);
    assert!(listed[0].get("passkey").is_none());

    // A second one brings no new codes, and ends nothing.
    let elsewhere = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    let second = add(&app, &session, &mut Authenticator::new(2), "YubiKey").await;
    second.assert_created();
    assert_eq!(second.json().get("recovery_codes"), None);
    assert!(
        two_factor::has_second_factor(ada.id).await?,
        "a passkey is a second factor"
    );
    let with_code = app
        .post("/two-factor-challenge")
        .with_cookies_from(&elsewhere)
        .json(json!({ "code": codes[0] }))
        .await;
    with_code.assert_ok();
    home(&app, &with_code).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_name_is_required_short_and_kept_on_retry(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let key = &mut Authenticator::new(1);
    let options = app
        .post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    let credential = key.register(&options.json());

    for name in ["", "   "] {
        let refused = app
            .post("/profile/passkeys")
            .with_cookies_from(&session)
            .json(json!({ "name": name, "credential": credential }))
            .await;
        assert_refused(&refused, "name", "The name field is required.");
    }
    // A right-to-left override turns the name around, a zero width space hides in it.
    for name in [&"a".repeat(101), "line\nbreak", "\u{202E}yekssap", "pass\u{200B}key"] {
        let refused = app
            .post("/profile/passkeys")
            .with_cookies_from(&session)
            .json(json!({ "name": name, "credential": credential }))
            .await;
        assert_refused(&refused, "name", INVALID_NAME);
    }
    // A name to correct doesn't spend the request.
    app.post("/profile/passkeys")
        .with_cookies_from(&session)
        .json(json!({ "name": "a".repeat(100), "credential": credential }))
        .await
        .assert_created();
    assert_eq!(stored(&ada).await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_passkey_has_to_answer_this_request_on_this_page(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    let answered_late = &mut Authenticator::new(1);
    let options = app
        .post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    let credential = answered_late.register(&options.json());
    app.travel(6.minutes());
    let late = app
        .post("/profile/passkeys")
        .with_cookies_from(&session)
        .json(json!({ "name": "Late", "credential": credential }))
        .await;
    assert_refused(&late, "passkey", EXPIRED);

    let phished = &mut Authenticator::new(2);
    phished.origin = "https://evil.example".to_owned();
    assert_refused(&add(&app, &session, phished, "Phished").await, "passkey", FAILED);

    let unverified = &mut Authenticator::new(3);
    unverified.verified = false;
    assert_refused(&add(&app, &session, unverified, "No PIN").await, "passkey", FAILED);

    let too_long = &mut Authenticator::new(4);
    too_long.credential_id = vec![7; 1024];
    assert_refused(&add(&app, &session, too_long, "Too long").await, "passkey", FAILED);
    assert_eq!(stored(&ada).await?, 0);

    let longest = &mut Authenticator::new(5);
    longest.credential_id = vec![7; 1023];
    add(&app, &session, longest, "Longest").await.assert_created();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_passkey_goes_to_the_account_that_asked_for_it(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let grace = User::named("Grace").await?;
    let browser = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let options = app
        .post("/profile/passkeys/options")
        .with_cookies_from(&browser)
        .json(json!({}))
        .await;
    let credential = Authenticator::new(1).register(&options.json());

    // Someone else signs in on the same browser before the device answers.
    let grace_session = app
        .post("/login")
        .with_cookies_from(&options)
        .json(json!({ "email": "grace@example.com", "password": PASSWORD }))
        .await;
    grace_session.assert_no_content();
    let grace_session = with_sudo(&app, &grace_session).await;
    let refused = app
        .post("/profile/passkeys")
        .with_cookies_from(&grace_session)
        .json(json!({ "name": "Ada's", "credential": credential }))
        .await;

    assert_refused(&refused, "passkey", EXPIRED);
    assert_eq!((stored(&ada).await?, stored(&grace).await?), (0, 0));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_account_has_at_most_twenty_passkeys(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    for seed in 1..=20 {
        add(&app, &session, &mut Authenticator::new(seed), &format!("Key {seed}"))
            .await
            .assert_created();
    }

    let refused = app
        .post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    assert_refused(&refused, "name", TOO_MANY);
    assert_eq!(stored(&ada).await?, 20);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_registration_challenge_does_not_sign_in(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    let (session, _) = with_passkey(&app, "ada@example.com", key).await;
    let options = app
        .post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    // The answer to the challenge of a new passkey, sent to the sign-in in the same session.
    let refused = app
        .post("/login/passkey")
        .with_cookies_from(&session)
        .json(json!({ "credential": key.sign(&options.json()) }))
        .await;

    assert_refused(&refused, "passkey", EXPIRED);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_passkey_is_renamed_by_its_owner_only(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    let key = &mut Authenticator::new(1);
    let (_, added) = with_passkey(&app, "ada@example.com", key).await;
    let id = added.json()["id"].as_i64().unwrap_or_default();
    let bob = signed_in(&app, "bob@example.com").await;
    let events = event::fake();

    app.patch(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&bob)
        .json(json!({ "name": "Stolen" }))
        .await
        .assert_not_found();
    app.patch(format!("/profile/passkeys/{id}"))
        .json(json!({ "name": "Stolen" }))
        .await
        .assert_unauthorized();
    // Renaming changes nothing about who signs in, so it needs no sudo.
    let ada_session = sign_in_with(&app, key).await;
    let renamed = app
        .patch(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&ada_session)
        .json(json!({ "name": "Work laptop \u{1F469}\u{200D}\u{1F4BB}" }))
        .await;
    renamed.assert_no_content();
    assert_refused(
        &app.patch(format!("/profile/passkeys/{id}"))
            .with_cookies_from(&ada_session)
            .json(json!({ "name": "tab\there" }))
            .await,
        "name",
        INVALID_NAME,
    );

    let name = db::table(TABLE)
        .filter(col("id").eq(id))
        .value::<String>("name")
        .await?;
    assert_eq!(name.as_deref(), Some("Work laptop \u{1F469}\u{200D}\u{1F4BB}"));
    events.assert_dispatched_where::<PasskeyRenamed>(|event| event.user_id == ada.id && event.passkey_id == id);
    assert_eq!(logged(Kind::PasskeyRenamed).await?, 1);

    Ok(())
}

/// Signs in with the password and then the test passkey of seed 1, as the second step.
async fn password_then_passkey(app: &Application, email: &str) -> TestResponse {
    let waiting = app
        .post("/login")
        .json(json!({ "email": email, "password": PASSWORD }))
        .await;
    assert_eq!(waiting.json(), json!({ "two_factor": true }));
    let options = app
        .post("/two-factor-challenge/passkey/options")
        .with_cookies_from(&waiting)
        .json(json!({}))
        .await;
    options.assert_ok();
    let signed = app
        .post("/two-factor-challenge/passkey")
        .with_cookies_from(&waiting)
        .json(json!({ "credential": Authenticator::new(1).sign(&options.json()) }))
        .await;
    signed.assert_ok();
    signed
}

#[laravel::test(app = common::create)]
async fn the_framework_hears_of_a_sign_in_only_after_the_passkey(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;
    let events = event::fake();

    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    let options = app
        .post("/two-factor-challenge/passkey/options")
        .with_cookies_from(&waiting)
        .json(json!({}))
        .await;
    home(&app, &waiting).await;

    assert_eq!(waiting.json(), json!({ "two_factor": true }));
    events.assert_not_dispatched::<LoggedIn<User>>();
    events.assert_not_dispatched::<UserAuthenticated<User>>();
    app.post("/two-factor-challenge/passkey")
        .with_cookies_from(&waiting)
        .json(json!({ "credential": key.sign(&options.json()) }))
        .await
        .assert_ok();
    events.assert_dispatched::<LoggedIn<User>>();

    Ok(())
}

/// Sessions kept in their cookie, as the framework keeps them unless told otherwise.
fn with_cookie_sessions() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "cookie")])
        .create()
}

/// Passkeys switched on past the settings' checks, as before sessions moved into their cookie.
async fn passkeys_stored_on(app: &Application) -> laravel::Result<()> {
    store_methods(app, app.scope(Methods::current).await?.with_passkeys(true)).await
}

/// Stores `key` as a passkey of `user` as adding one does, without a ceremony in the session.
async fn stored_passkey(user: &User, key: &mut Authenticator) -> laravel::Result<i64> {
    let webauthn = WebauthnBuilder::new("localhost", &Url::parse("http://localhost")?)?.build()?;
    let handle = Uuid::new_v4();
    let (options, state) = webauthn.start_passkey_registration(handle, &user.email, &user.name, None)?;
    let credential = serde_json::from_value(key.register(&serde_json::to_value(options)?))?;
    let passkey = webauthn.finish_passkey_registration(&credential, &state)?;
    db::table("authentication_passkey_handles")
        .insert(values! { user_id: user.id, handle: handle.to_string() })
        .await?;

    db::table(TABLE)
        .insert_get_id(
            values! {
                user_id: user.id,
                credential_hash: sha256_hex(passkey.cred_id()),
                passkey: serde_json::to_string(&passkey)?,
                counter: 0_i64,
                name: "MacBook",
                discoverable: Some(true),
                backup_eligible: false,
                backup_state: false,
                created_at: Timestamp::from(laravel::now()),
            },
            "id",
        )
        .await
}

fn assert_needs_server_sessions(response: &TestResponse) {
    response.assert_status(409);
    assert_eq!(response.json()["message"], NEED_SERVER_SESSIONS, "{}", response.text());
}

#[laravel::test(app = with_cookie_sessions)]
async fn passkeys_switch_on_only_with_sessions_kept_on_the_server(app: Application) -> laravel::Result<()> {
    store_methods(&app, Methods::default().with_managers_need_second_factor(false)).await?;
    let mut ada = User::named("Ada").await?;
    update!(ada { is_admin: true }).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    let refused = app
        .put("/super-admin/authentication")
        .with_cookies_from(&session)
        .json(json!({
            "registration": false,
            "email_verification": true,
            "password_reset": true,
            "two_factor": "optional",
            "managers_need_second_factor": false,
            "new_device_mail": true,
            "passkeys": true,
        }))
        .await;

    assert_refused(&refused, "passkeys", NEED_SERVER_SESSIONS);
    assert!(!app.scope(Methods::current).await?.passkeys());

    Ok(())
}

#[laravel::test(app = with_cookie_sessions)]
async fn with_sessions_in_their_cookie_no_passkey_signs_in(app: Application) -> laravel::Result<()> {
    passkeys_stored_on(&app).await?;
    let ada = User::named("Ada").await?;
    stored_passkey(&ada, &mut Authenticator::new(1)).await?;

    let without_address = app.post("/login/passkey/options").json(json!({})).await;
    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    let second_step = app
        .post("/two-factor-challenge/passkey/options")
        .with_cookies_from(&waiting)
        .json(json!({}))
        .await;

    assert_needs_server_sessions(&without_address);
    assert_eq!(waiting.json(), json!({ "two_factor": true }));
    assert_needs_server_sessions(&second_step);

    Ok(())
}

#[laravel::test(app = with_cookie_sessions)]
async fn with_sessions_in_their_cookie_no_passkey_confirms_and_nobody_learns_whose_there_are(
    app: Application,
) -> laravel::Result<()> {
    passkeys_stored_on(&app).await?;
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    let adas = signed_in(&app, "ada@example.com").await;
    let bobs = signed_in(&app, "bob@example.com").await;
    stored_passkey(&ada, &mut Authenticator::new(1)).await?;

    for session in [&adas, &bobs] {
        let options = app
            .post("/profile/confirm-password/passkey/options")
            .with_cookies_from(session)
            .json(json!({}))
            .await;
        assert_needs_server_sessions(&options);
    }

    Ok(())
}

#[laravel::test(app = with_cookie_sessions)]
async fn with_sessions_in_their_cookie_no_passkey_is_added_and_the_list_and_removing_still_work(
    app: Application,
) -> laravel::Result<()> {
    passkeys_stored_on(&app).await?;
    let ada = User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let id = stored_passkey(&ada, &mut Authenticator::new(1)).await?;

    let options = app
        .post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    let list = app
        .get("/profile/passkeys")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    let removed = app
        .delete(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    assert_needs_server_sessions(&options);
    list.assert_ok().assert_json_count(1);
    removed.assert_no_content();
    assert_eq!(stored(&ada).await?, 0);

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn removing_a_passkey_needs_sudo_mails_and_ends_other_sessions(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::counting(1);
    let (session, added) = with_passkey(&app, "ada@example.com", key).await;
    add(&app, &session, &mut Authenticator::new(2), "Spare")
        .await
        .assert_created();
    let id = added.json()["id"].as_i64().unwrap_or_default();
    let bob = User::named("Bob").await?;
    let bob_session = with_sudo(&app, &signed_in(&app, "bob@example.com").await).await;
    let elsewhere = password_then_passkey(&app, "ada@example.com").await;
    // A browser that stays signed in, as one with a copied passkey would.
    let options = app.post("/login/passkey/options").json(json!({})).await;
    app.post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": key.sign(&options.json()), "remember": true }))
        .await
        .assert_ok();
    let remembered = || {
        db::table("authentication_remembered_devices")
            .filter(col("user_id").eq(ada.id))
            .count()
    };
    assert_eq!(remembered().await?, 1);

    app.delete(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&bob_session)
        .json(json!({}))
        .await
        .assert_not_found();
    app.delete(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&elsewhere)
        .json(json!({}))
        .await
        .assert_status(423);

    let mail = mail::fake();
    let events = event::fake();
    app.delete(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_no_content();

    assert_eq!(stored(&ada).await?, 1);
    assert_eq!(stored(&bob).await?, 0);
    events.assert_dispatched_where::<PasskeyRemoved>(|event| event.passkey_id == id && event.by.is_none());
    mail.assert_queued_where::<TwoFactorNotice>(|queued| {
        queued
            .text()
            .is_some_and(|text| text.contains("passkey of your account was removed"))
    });
    assert_eq!(logged(Kind::PasskeyRemoved).await?, 1);
    home(&app, &elsewhere).await.assert_unauthorized();
    assert_eq!(remembered().await?, 0, "no browser stays signed in with it");
    home(&app, &session).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_last_factor_cannot_go_while_required_and_takes_the_codes_otherwise(
    app: Application,
) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let mut ada = User::named("Ada").await?;
    let (session, added) = with_passkey(&app, "ada@example.com", &mut Authenticator::new(1)).await;
    let id = added.json()["id"].as_i64().unwrap_or_default();
    update!(ada { is_admin: true }).await?;

    let refused = app
        .delete(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    assert_refused(&refused, "passkey", LAST_ONE);
    assert_eq!(stored(&ada).await?, 1);

    update!(ada { is_admin: false }).await?;
    app.delete(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_no_content();
    assert!(!two_factor::has_second_factor(ada.id).await?);
    let codes = db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(ada.id))
        .count()
        .await?;
    assert_eq!(codes, 0, "recovery codes without a second factor stand for nothing");
    signed_in(&app, "ada@example.com").await;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn signs_in_with_a_passkey_alone(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::counting(1);
    with_passkey(&app, "ada@example.com", key).await;
    let events = event::fake();

    let options = app.post("/login/passkey/options").json(json!({})).await;
    options.assert_ok();
    let public_key = &options.json()["publicKey"];
    assert_eq!(public_key["rpId"], "localhost");
    assert_eq!(public_key["userVerification"], "required");
    assert!(
        public_key
            .get("allowCredentials")
            .is_none_or(|allowed| allowed.as_array().is_some_and(Vec::is_empty)),
        "any passkey of the application: the passkey names the account"
    );
    let signed = app
        .post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": key.sign(&options.json()), "remember": true }))
        .await;

    signed.assert_ok();
    assert_eq!(signed.json()["redirect"], "http://localhost/home");
    home(&app, &signed).await.assert_ok().assert_see("signed in as Ada");
    events.assert_dispatched_where::<laravel_rust_authentication::events::SignedIn>(|event| event.user_id == ada.id);
    let last_used = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .select(["counter", "last_used_at"])
        .first::<(i64, Option<laravel::time::Timestamp>)>()
        .await?;
    assert!(last_used.is_some_and(|(counter, used)| counter == 1 && used.is_some()));
    let remembered = db::table("authentication_remembered_devices")
        .filter(col("user_id").eq(ada.id))
        .count()
        .await?;
    assert_eq!(remembered, 1, "the box \"Stay signed in\" is kept");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_page_that_imitates_the_application_gets_nothing(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;

    let mut phished = key.clone();
    phished.origin = "https://localhost.evil.example".to_owned();
    let refused = sign_in_with(&app, &mut phished).await;
    assert_refused(&refused, "passkey", FAILED);
    home(&app, &refused).await.assert_unauthorized();

    let mut other_rp = key.clone();
    other_rp.rp_id = "evil.example".to_owned();
    assert_refused(&sign_in_with(&app, &mut other_rp).await, "passkey", FAILED);

    let mut unverified = key.clone();
    unverified.verified = false;
    assert_refused(&sign_in_with(&app, &mut unverified).await, "passkey", FAILED);

    // The application's own page, in a frame of another site.
    let mut framed = key.clone();
    framed.top_origin = Some("https://evil.example".to_owned());
    assert_refused(&sign_in_with(&app, &mut framed).await, "passkey", FAILED);

    sign_in_with(&app, key).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_challenge_works_once_and_for_five_minutes(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;

    let options = app.post("/login/passkey/options").json(json!({})).await;
    let answer = key.sign(&options.json());
    app.post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": answer }))
        .await
        .assert_ok();
    let replayed = app
        .post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": answer }))
        .await;
    assert_refused(&replayed, "passkey", EXPIRED);

    // A refused answer spends the challenge too, so a second try needs new options.
    let options = app.post("/login/passkey/options").json(json!({})).await;
    let mut phished = key.clone();
    phished.origin = "https://evil.example".to_owned();
    let refused = app
        .post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": phished.sign(&options.json()) }))
        .await;
    assert_refused(&refused, "passkey", FAILED);
    let second_try = app
        .post("/login/passkey")
        .with_cookies_from(&refused)
        .json(json!({ "credential": key.sign(&options.json()) }))
        .await;
    assert_refused(&second_try, "passkey", EXPIRED);

    let options = app.post("/login/passkey/options").json(json!({})).await;
    let answer = key.sign(&options.json());
    app.travel(6.minutes());
    let late = app
        .post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": answer }))
        .await;
    assert_refused(&late, "passkey", EXPIRED);
    home(&app, &late).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_counter_going_back_is_refused_and_mailed(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::counting(1);
    with_passkey(&app, "ada@example.com", key).await;
    sign_in_with(&app, key).await.assert_ok();
    sign_in_with(&app, key).await.assert_ok();
    let mail = mail::fake();
    let events = event::fake();

    // A copy made before the last sign-in counts from where the original was then.
    let mut copy = key.clone();
    copy.counter = 1;
    let refused = sign_in_with(&app, &mut copy).await;

    assert_refused(&refused, "passkey", FAILED);
    home(&app, &refused).await.assert_unauthorized();
    events.assert_dispatched_where::<PasskeyCloneSuspected>(|event| event.user_id == ada.id);
    mail.assert_queued_where::<TwoFactorNotice>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("copied"))
    });
    assert_eq!(logged(Kind::PasskeyCloneSuspected).await?, 1);
    assert_eq!(stored(&ada).await?, 1, "the owner decides what becomes of it");
    sign_in_with(&app, key).await.assert_ok();

    Ok(())
}

/// A passkey signs with a counter that went back, as a copy of it does; the owner is mailed whatever fails beside it.
async fn a_copy_is_refused_and_mailed(
    app: &Application,
    before: impl AsyncFnOnce() -> laravel::Result<()>,
) -> laravel::Result<()> {
    passkeys_on(app).await?;
    User::named("Ada").await?;
    let key = &mut Authenticator::counting(1);
    with_passkey(app, "ada@example.com", key).await;
    sign_in_with(app, key).await.assert_ok();
    sign_in_with(app, key).await.assert_ok();
    let mail = mail::fake();
    before().await?;

    let mut copy = key.clone();
    copy.counter = 1;
    let refused = sign_in_with(app, &mut copy).await;

    assert_refused(&refused, "passkey", FAILED);
    home(app, &refused).await.assert_unauthorized();
    mail.assert_queued_where::<TwoFactorNotice>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("copied"))
    });

    Ok(())
}

fn failing_at_a_copy() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            events.listen(async |_: Event<PasskeyCloneSuspected>| -> laravel::Result<()> {
                Err(laravel::abort_with(500, "the listener refuses"))
            });
        })
        .create()
}

#[laravel::test(app = failing_at_a_copy)]
async fn a_copy_is_mailed_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    a_copy_is_refused_and_mailed(&app, async || Ok(())).await?;
    assert_eq!(logged(Kind::PasskeyCloneSuspected).await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_copy_is_mailed_when_the_log_fails(app: Application) -> laravel::Result<()> {
    a_copy_is_refused_and_mailed(&app, break_the_security_log).await
}

#[laravel::test(app = common::create)]
async fn a_counter_another_request_passed_meanwhile_is_refused(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::counting(1);
    with_passkey(&app, "ada@example.com", key).await;
    sign_in_with(&app, key).await.assert_ok();

    // A sign-in with a copy at 5 lands while this one, read at 1, is checked: the stored counter is past it now.
    db::query!("UPDATE authentication_passkeys SET counter = 5 WHERE user_id = {ada.id}")
        .update()
        .await?;
    let refused = sign_in_with(&app, key).await;

    assert_refused(&refused, "passkey", FAILED);
    home(&app, &refused).await.assert_unauthorized();
    assert_eq!(logged(Kind::PasskeyCloneSuspected).await?, 1);
    let counter = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .value::<i64>("counter")
        .await?;
    assert_eq!(counter, Some(5), "the higher counter stays");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_passkey_starts_at_its_own_counter(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::counting(1);
    key.counter = 7;

    with_passkey(&app, "ada@example.com", key).await;

    let counter = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .value::<i64>("counter")
        .await?;
    assert_eq!(counter, Some(7));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_answer_without_a_counter_never_takes_a_counter_back(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;

    // A sign-in with a copy that counts lands while this one, read at 0, is checked.
    db::query!("UPDATE authentication_passkeys SET counter = 5 WHERE user_id = {ada.id}")
        .update()
        .await?;
    let refused = sign_in_with(&app, key).await;

    assert_refused(&refused, "passkey", FAILED);
    assert_eq!(logged(Kind::PasskeyCloneSuspected).await?, 1);
    let counter = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .value::<i64>("counter")
        .await?;
    assert_eq!(counter, Some(5), "the counter stays");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_passkey_that_counts_nothing_is_fine(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let key = &mut Authenticator::synced(1);
    with_passkey(&app, "ada@example.com", key).await;

    for _ in 0..3 {
        sign_in_with(&app, key).await.assert_ok();
    }
    assert_eq!(logged(Kind::PasskeyCloneSuspected).await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_passkey_of_another_account_does_not_sign_in(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    User::named("Bob").await?;
    let ada_key = &mut Authenticator::new(1);
    let bob_key = &mut Authenticator::new(2);
    with_passkey(&app, "ada@example.com", ada_key).await;
    with_passkey(&app, "bob@example.com", bob_key).await;

    // Ada's passkey, answering with Bob's user handle.
    ada_key.claim_handle(bob_key.user_handle().unwrap_or_default());
    let refused = sign_in_with(&app, ada_key).await;

    assert_refused(&refused, "passkey", FAILED);
    home(&app, &refused).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_passkey_the_application_does_not_know_is_named_for_the_password_manager(
    app: Application,
) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;
    let mut forgotten = Authenticator::new(9);
    forgotten.claim_handle(key.user_handle().unwrap_or_default());

    let refused = sign_in_with(&app, &mut forgotten).await;

    assert_refused(&refused, "passkey", FAILED);
    assert_eq!(
        refused.text(),
        format!(r#"{{"message":"{FAILED}","errors":{{"passkey":["{FAILED}"]}},"unknown_credential":true}}"#),
        "the whole answer, so it tells nothing more about the credential ID"
    );

    Ok(())
}

/// Every passkey of the same RP ID is offered on the sign-in page, also one the application made for something else,
/// with a user handle of its own.
#[laravel::test(app = common::create)]
async fn a_passkey_the_application_uses_elsewhere_is_never_reported_as_unknown(
    app: Application,
) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let own_handle = URL_SAFE_NO_PAD.encode("payments:7");
    let like_the_package = URL_SAFE_NO_PAD.encode(Uuid::from_u128(7).as_bytes());
    let german = "Dieser Passkey ist nicht zum Anmelden. Wähl einen anderen oder melde dich anders an.";

    for handle in [own_handle, like_the_package] {
        for (language, message) in [("en", NOT_FOR_SIGNING_IN), ("de", german)] {
            let mut payments = Authenticator::new(9);
            payments.credential_id = APPROVES_PAYMENTS.to_vec();
            payments.claim_handle(&handle);
            let options = app.post("/login/passkey/options").json(json!({})).await;

            let refused = app
                .post("/login/passkey")
                .with_cookies_from(&options)
                .header("accept-language", language)
                .json(json!({ "credential": payments.sign(&options.json()) }))
                .await;

            assert_refused(&refused, "passkey", message);
            assert!(refused.json().get("unknown_credential").is_none(), "{}", refused.text());
            home(&app, &refused).await.assert_unauthorized();
        }
    }

    Ok(())
}

/// The application's own passkeys are spoken of only to a browser that waits for the answer, and only so often.
#[laravel::test(app = common::create)]
async fn a_passkey_used_elsewhere_is_named_only_after_the_challenge_and_the_limit(
    app: Application,
) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let mut payments = Authenticator::new(9);
    payments.credential_id = APPROVES_PAYMENTS.to_vec();
    payments.claim_handle(&URL_SAFE_NO_PAD.encode("payments:7"));
    let options = app.post("/login/passkey/options").json(json!({})).await;
    let answer = json!({ "credential": payments.sign(&options.json()) });

    let without_challenge = app.post("/login/passkey").json(&answer).await;
    assert_refused(&without_challenge, "passkey", EXPIRED);

    for message in [NOT_FOR_SIGNING_IN, EXPIRED, EXPIRED, EXPIRED, EXPIRED] {
        let refused = app
            .post("/login/passkey")
            .with_cookies_from(&options)
            .json(&answer)
            .await;
        assert_refused(&refused, "passkey", message);
    }

    let options = app.post("/login/passkey/options").json(json!({})).await;
    let too_many = app
        .post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": payments.sign(&options.json()) }))
        .await;
    too_many.assert_status(429);
    assert!(!too_many.text().contains(NOT_FOR_SIGNING_IN), "{}", too_many.text());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_application_that_says_nothing_uses_no_passkey_elsewhere(_app: Application) -> laravel::Result<()> {
    assert!(!plain::User::uses_passkey_elsewhere(APPROVES_PAYMENTS).await?);

    Ok(())
}

/// The application is asked only about passkeys the package doesn't know, so a wrong yes locks nobody out.
#[laravel::test(app = common::create)]
async fn a_passkey_of_an_account_signs_in_whatever_the_application_says_of_it(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let mut key = Authenticator::new(1);
    key.credential_id = APPROVES_PAYMENTS.to_vec();
    with_passkey(&app, "ada@example.com", &mut key).await;

    let signed = sign_in_with(&app, &mut key).await;

    signed.assert_ok();
    home(&app, &signed).await.assert_ok().assert_see("signed in as Ada");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_passkey_the_application_cannot_look_up_is_not_reported_as_unknown(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let mut unclear = Authenticator::new(9);
    unclear.credential_id = LOOKUP_FAILS.to_vec();
    unclear.claim_handle(&URL_SAFE_NO_PAD.encode(Uuid::from_u128(7).as_bytes()));

    let failed = sign_in_with(&app, &mut unclear).await;

    failed.assert_server_error();
    assert!(!failed.text().contains("unknown_credential"), "{}", failed.text());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_deactivated_account_cannot_use_its_passkey(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let mut ada = User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;
    update!(ada { is_active: false }).await?;
    // An answer the passkey didn't sign, as one from a phishing page, is refused before the account is looked at.
    let forged = &mut key.clone();
    forged.origin = "https://phishing.example".to_owned();
    assert_refused(&sign_in_with(&app, forged).await, "passkey", FAILED);
    assert_eq!(
        logged(Kind::SignInRefused).await?,
        0,
        "only a passkey that signed is noted"
    );

    let refused = sign_in_with(&app, key).await;

    assert_refused(&refused, "passkey", MAY_NOT_SIGN_IN);
    assert_eq!(logged(Kind::SignInRefused).await?, 1);
    update!(ada { is_active: true }).await?;
    sign_in_with(&app, key).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn signing_in_with_a_passkey_is_throttled(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();

    let answer = json!({ "credential": { "id": "made-up" } });
    for _ in 0..6 {
        assert_refused(&app.post("/login/passkey").json(&answer).await, "passkey", EXPIRED);
    }
    app.post("/login/passkey").json(&answer).await.assert_status(429);

    // Another passkey from the same place, as a colleague's in the same office, still gets its turn.
    for colleague in 0..24 {
        let other = json!({ "credential": { "id": format!("colleague-{colleague}") } });
        assert_refused(&app.post("/login/passkey").json(&other).await, "passkey", EXPIRED);
    }
    // ...until the place has asked 30 times in the minute.
    let last = json!({ "credential": { "id": "one-more" } });
    app.post("/login/passkey").json(&last).await.assert_status(429);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_passkey_passes_the_lock_on_new_devices(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;
    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(ada.id))
        .update(laravel::db::values! { password_failures: 100, password_locked_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;

    // The lock holds off guessing the password; a passkey can't be guessed, so it still signs in.
    sign_in_with(&app, key).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_password_alone_never_signs_in_an_account_with_a_passkey(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;

    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    assert_eq!(waiting.json(), json!({ "two_factor": true }));
    home(&app, &waiting).await.assert_unauthorized();

    let options = app
        .post("/two-factor-challenge/passkey/options")
        .with_cookies_from(&waiting)
        .json(json!({}))
        .await;
    options.assert_ok();
    let allowed = options.json()["publicKey"]["allowCredentials"].clone();
    assert_eq!(
        allowed.as_array().map(Vec::len),
        Some(1),
        "only the account's own: {allowed}"
    );
    assert_eq!(allowed[0]["id"], key.credential_id());

    // Another account's passkey doesn't take the code's place.
    User::named("Bob").await?;
    let bob_key = &mut Authenticator::new(2);
    with_passkey(&app, "bob@example.com", bob_key).await;
    let refused = app
        .post("/two-factor-challenge/passkey")
        .with_cookies_from(&waiting)
        .json(json!({ "credential": bob_key.sign(&options.json()) }))
        .await;
    assert_refused(&refused, "passkey", FAILED);

    let options = app
        .post("/two-factor-challenge/passkey/options")
        .with_cookies_from(&waiting)
        .json(json!({}))
        .await;
    let signed = app
        .post("/two-factor-challenge/passkey")
        .with_cookies_from(&waiting)
        .json(json!({ "credential": key.sign(&options.json()) }))
        .await;
    signed.assert_ok();
    assert_eq!(signed.json()["redirect"], "http://localhost/home");
    home(&app, &signed).await.assert_ok();
    let events = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(ada.id))
        .filter(SecurityEvent::kind.eq(Kind::SignedIn))
        .count()
        .await?;
    assert_eq!(events, 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn confirming_with_a_passkey_gives_sudo(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    User::named("Bob").await?;
    let key = &mut Authenticator::new(1);
    let bob_key = &mut Authenticator::new(2);
    with_passkey(&app, "ada@example.com", key).await;
    with_passkey(&app, "bob@example.com", bob_key).await;
    let session = sign_in_with(&app, key).await;
    app.post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_status(423);

    // The password alone confirms nothing for an account with a second factor.
    let password_only = app
        .post("/profile/confirm-password")
        .with_cookies_from(&session)
        .json(json!({ "password": PASSWORD }))
        .await;
    assert_refused(&password_only, "code", CODE_REQUIRED);

    let options = app
        .post("/profile/confirm-password/passkey/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    options.assert_ok();
    let refused = app
        .post("/profile/confirm-password/passkey")
        .with_cookies_from(&session)
        .json(json!({ "credential": bob_key.sign(&options.json()) }))
        .await;
    assert_refused(&refused, "passkey", FAILED);

    let options = app
        .post("/profile/confirm-password/passkey/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    let confirmed = app
        .post("/profile/confirm-password/passkey")
        .with_cookies_from(&session)
        .json(json!({ "credential": key.sign(&options.json()) }))
        .await;
    confirmed.assert_no_content();
    app.post("/profile/passkeys/options")
        .with_cookies_from(&confirmed)
        .json(json!({}))
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn switching_passkeys_off_keeps_those_added_as_a_factor(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    let (session, _) = with_passkey(&app, "ada@example.com", key).await;
    store_methods(&app, Methods::default()).await?;

    app.post("/login/passkey/options")
        .json(json!({}))
        .await
        .assert_not_found();
    app.post("/profile/passkeys/options")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_not_found();
    // ...but the password still needs the passkey after it, and sudo still takes it.
    let signed = password_then_passkey(&app, "ada@example.com").await;
    let options = app
        .post("/profile/confirm-password/passkey/options")
        .with_cookies_from(&signed)
        .json(json!({}))
        .await;
    app.post("/profile/confirm-password/passkey")
        .with_cookies_from(&signed)
        .json(json!({ "credential": key.sign(&options.json()) }))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_passkey_fulfils_the_rule_for_managers(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let mut ada = User::named("Ada").await?;
    update!(ada { is_admin: true }).await?;

    // Held back until it has a second factor, a manager still reaches the way to add a passkey.
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    home(&app, &session).await.assert_forbidden();
    let key = &mut Authenticator::new(1);
    add(&app, &session, key, "MacBook").await.assert_created();

    home(&app, &session).await.assert_ok();
    let signed = sign_in_with(&app, key).await;
    home(&app, &signed).await.assert_ok();

    Ok(())
}

// Once the passkey is the second factor, the security page lets the app go; the passkey, the last one, stays.
#[cfg(feature = "ui")]
#[laravel::test(app = common::create)]
async fn the_security_page_lets_the_app_go_once_a_passkey_is_the_second_factor(
    app: Application,
) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let mut ada = User::named("Ada").await?;
    update!(ada { is_admin: true }).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let security = async || app.get("/profile/security").with_cookies_from(&session).await;

    security()
        .await
        .assert_inertia()
        .equals("two_factor.required", true)
        .equals("passkeys.required", true)
        .equals("confirmation.needs_code", false);
    add(&app, &session, &mut Authenticator::new(1), "MacBook")
        .await
        .assert_created();

    security()
        .await
        .assert_inertia()
        .equals("two_factor.required", false)
        .equals("passkeys.required", true)
        .equals("passkeys.app", false)
        .equals("confirmation.needs_code", true)
        .equals("passkeys.recovery_codes_left", 8);

    // The codes belong to the passkeys now, not to the app that is off.
    let renewed = app
        .post("/profile/two-factor/recovery-codes")
        .with_cookies_from(&session)
        .await;
    app.get("/profile/security")
        .with_cookies_from(&renewed)
        .await
        .assert_inertia()
        .has_count("passkeys.new_recovery_codes", 8)
        .equals("two_factor.new_recovery_codes", serde_json::Value::Null);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_magic_link_for_accounts_with_a_second_factor_counts_passkeys(app: Application) -> laravel::Result<()> {
    store_methods(
        &app,
        Methods::default()
            .with_passkeys(true)
            .with_magic_link(MagicLink::WithSecondFactor),
    )
    .await?;
    User::named("Ada").await?;
    User::named("Bob").await?;
    with_passkey(&app, "ada@example.com", &mut Authenticator::new(1)).await;
    let mail = mail::fake();

    app.post("/magic-link")
        .json(json!({ "email": "bob@example.com" }))
        .await;
    app.post("/magic-link")
        .json(json!({ "email": "ada@example.com" }))
        .await;

    // The mail goes out after the answer, and none for Bob, who has no second factor.
    mailed::mailed::<MagicLinkMail>(&mail, 1).await;
    laravel::task::sleep(200.milliseconds()).await;
    let queued = mail.queued::<MagicLinkMail>();
    assert_eq!(queued.len(), 1);
    assert!(queued[0].has_to("ada@example.com"));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn resetting_the_second_factor_removes_every_passkey(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let mut root = User::named("Root").await?;
    let ada = User::named("Ada").await?;
    update!(root { is_admin: true }).await?;
    let (root_session, _) = with_passkey(&app, "root@example.com", &mut Authenticator::new(1)).await;
    let (ada_session, _) = with_passkey(&app, "ada@example.com", &mut Authenticator::new(2)).await;
    add(&app, &ada_session, &mut Authenticator::new(3), "Spare")
        .await
        .assert_created();
    let events = event::fake();
    let mail = mail::fake();

    app.delete(format!("/admin/users/{}/two-factor", ada.id))
        .with_cookies_from(&root_session)
        .json(json!({}))
        .await
        .assert_no_content();

    assert_eq!(stored(&ada).await?, 0);
    assert!(!two_factor::has_second_factor(ada.id).await?);
    let removed = events.dispatched::<PasskeyRemoved>();
    assert_eq!(removed.len(), 2);
    assert!(
        removed
            .iter()
            .all(|event| event.user_id == ada.id && event.by == Some(root.id))
    );
    events.assert_dispatched_where::<TwoFactorReset>(|reset| {
        reset.user_id == ada.id && !reset.authenticator_app && reset.passkeys == ["MacBook", "Spare"]
    });
    mail.assert_queued_where::<TwoFactorNotice>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("removed its passkeys"))
    });
    sign_in_with(&app, &mut Authenticator::new(2))
        .await
        .assert_unprocessable();

    Ok(())
}

async fn confirm_with_passkey(app: &Application, session: &TestResponse, seed: u8) -> TestResponse {
    let options = app
        .post("/profile/confirm-password/passkey/options")
        .with_cookies_from(session)
        .json(json!({}))
        .await;
    let confirmed = app
        .post("/profile/confirm-password/passkey")
        .with_cookies_from(session)
        .json(json!({ "credential": Authenticator::new(seed).sign(&options.json()) }))
        .await;
    confirmed.assert_no_content();
    confirmed
}

/// Sets the authenticator app up for the session's account, which has sudo.
async fn app_on(app: &Application, session: &TestResponse) {
    let code = app_set_up(app, session).await;
    app.put("/profile/two-factor")
        .with_cookies_from(session)
        .json(json!({ "code": code }))
        .await
        .assert_ok();
}

/// Starts setting up the authenticator app in `session`; the code that confirms it now.
async fn app_set_up(app: &Application, session: &TestResponse) -> String {
    app.post("/profile/two-factor")
        .with_cookies_from(session)
        .json(json!({}))
        .await
        .assert_created();
    let url = app.get("/profile/two-factor").with_cookies_from(session).await.json()["setup"]["otpauth_url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    totp_rs::Totp::from_url(&url).map_or_default(|totp| {
        totp.generate(u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default())
            .to_string()
    })
}

/// Runs `first` and `second` at once, while the test holds the rows of `user`'s account, passkeys, handle and app:
/// whatever each reads before it waits, it reads before the other has written, as a new passkey waits for its account.
/// The rows go once both wait, or after two seconds, when one didn't need to. The two start once the rows are held: a
/// request that took a row first would wait for the test while the test waits for it.
async fn at_once(
    app: &Application,
    user_id: i64,
    first: TestRequest,
    second: TestRequest,
) -> laravel::Result<(TestResponse, TestResponse)> {
    let locked = AtomicBool::new(false);
    let held = app.scope(async || {
        db::transaction(async |_| {
            for (table, key) in [
                ("users", "id"),
                ("authentication_passkey_handles", "user_id"),
                (TABLE, "user_id"),
                ("authentication_two_factor", "user_id"),
            ] {
                db::table(table)
                    .filter(col(key).eq(user_id))
                    .select([key])
                    .lock_for_update()
                    .get::<(i64,)>()
                    .await?;
            }
            locked.store(true, Ordering::SeqCst);
            own_database::wait_for_lock_waits(2).await?;
            Ok(())
        })
        .await
    });
    let once_locked = async |request: TestRequest| {
        while !locked.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        request.await
    };
    let (held, first, second) = laravel::task::join!(held, once_locked(first), once_locked(second));
    held?;

    Ok((first, second))
}

fn statuses(first: &TestResponse, second: &TestResponse) -> [u16; 2] {
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort_unstable();
    statuses
}

/// An account that has to have a second factor, with the authenticator app and `passkeys`, signed in with sudo.
async fn required_with_passkeys(
    app: &Application,
    passkeys: u8,
) -> laravel::Result<(User, TestResponse, Vec<(i64, Authenticator)>)> {
    store_methods(
        app,
        Methods::default()
            .with_passkeys(true)
            .with_two_factor(TwoFactor::Required),
    )
    .await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(app, &signed_in(app, "ada@example.com").await).await;
    let mut added = Vec::new();
    for seed in 1..=passkeys {
        let mut key = Authenticator::new(seed);
        let response = add(app, &session, &mut key, &format!("Key {seed}")).await;
        added.push((response.json()["id"].as_i64().unwrap_or_default(), key));
    }

    Ok((ada, session, added))
}

#[laravel::test(app = own_database::database_server)]
async fn the_app_and_the_last_passkey_never_both_go_at_once(_server: Application) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database("passkey_race_app_off", &[]).await?;
    let (ada, session, added) = required_with_passkeys(&app, 1).await?;
    let session = confirm_with_passkey(&app, &session, 1).await;
    app_on(&app, &session).await;

    let (app_off, passkey_off) = at_once(
        &app,
        ada.id,
        app.delete("/profile/two-factor")
            .with_cookies_from(&session)
            .json(json!({})),
        app.delete(format!("/profile/passkeys/{}", added[0].0))
            .with_cookies_from(&session)
            .json(json!({})),
    )
    .await?;

    assert_eq!(statuses(&app_off, &passkey_off), [204, 422]);
    assert!(
        app.scope(async || two_factor::has_second_factor(ada.id).await).await?,
        "one of the two stays"
    );

    database.drop_now().await
}

#[laravel::test(app = own_database::database_server)]
async fn the_last_two_passkeys_never_both_go_at_once(_server: Application) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database("passkey_race_last_two", &[]).await?;
    let (ada, session, added) = required_with_passkeys(&app, 2).await?;

    let (first, second) = at_once(
        &app,
        ada.id,
        app.delete(format!("/profile/passkeys/{}", added[0].0))
            .with_cookies_from(&session)
            .json(json!({})),
        app.delete(format!("/profile/passkeys/{}", added[1].0))
            .with_cookies_from(&session)
            .json(json!({})),
    )
    .await?;

    assert_eq!(statuses(&first, &second), [204, 422]);
    assert_eq!(app.scope(async || stored(&ada).await).await?, 1);

    database.drop_now().await
}

// Postgres and MySQL make the later of two changes wait for the account; SQLite cancels it, and the package starts it
// over. Held for longer than three tries take, the change answers that the account is busy, and changes nothing.
#[laravel::test(app = own_database::database_server)]
async fn a_change_that_keeps_meeting_another_answers_that_the_account_is_busy(
    _server: Application,
) -> laravel::Result<()> {
    if !on_sqlite()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("passkey_busy", &[]).await?;
    let (ada, session, added) = required_with_passkeys(&app, 2).await?;
    let (holding, answered) = (AtomicBool::new(false), AtomicBool::new(false));

    let held = app.scope(async || {
        let mut other = db::begin().await?;
        other
            .query("UPDATE authentication_passkey_handles SET user_id = user_id WHERE user_id = ?")
            .bind(ada.id)
            .statement()
            .await?;
        holding.store(true, Ordering::SeqCst);
        while !answered.load(Ordering::SeqCst) {
            laravel::task::sleep(20.milliseconds()).await;
        }
        other.rollback().await
    });
    let removed = async {
        while !holding.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        let response = app
            .delete(format!("/profile/passkeys/{}", added[0].0))
            .with_cookies_from(&session)
            .json(json!({}))
            .await;
        answered.store(true, Ordering::SeqCst);
        response
    };
    let (held, removed) = laravel::task::join!(held, removed);
    held?;

    removed.assert_status(409);
    assert_eq!(removed.json()["message"], BUSY, "{}", removed.text());
    assert_eq!(app.scope(async || stored(&ada).await).await?, 2);

    database.drop_now().await
}

#[laravel::test(app = own_database::database_server)]
async fn two_passkeys_added_at_once_never_make_twenty_one(_server: Application) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database("passkey_race_twenty", &[]).await?;
    let (ada, session, mut added) = required_with_passkeys(&app, 19).await?;
    let other = sign_in_with(&app, &mut added[0].1).await;
    let other = confirm_with_passkey(&app, &other, 1).await;
    let mut answers = Vec::new();
    for (browser, seed) in [(&session, 20), (&other, 21)] {
        let options = app
            .post("/profile/passkeys/options")
            .with_cookies_from(browser)
            .json(json!({}))
            .await;
        options.assert_ok();
        answers.push(Authenticator::new(seed).register(&options.json()));
    }

    let (first, second) = at_once(
        &app,
        ada.id,
        app.post("/profile/passkeys")
            .with_cookies_from(&session)
            .json(json!({ "name": "Key 20", "credential": answers[0] })),
        app.post("/profile/passkeys")
            .with_cookies_from(&other)
            .json(json!({ "name": "Key 21", "credential": answers[1] })),
    )
    .await?;

    assert_eq!(statuses(&first, &second), [201, 422]);
    assert_eq!(app.scope(async || stored(&ada).await).await?, 20);

    database.drop_now().await
}

/// Root, a manager signed in with a passkey, on an application that offers passkeys.
async fn signed_in_manager(app: &Application) -> laravel::Result<TestResponse> {
    store_methods(app, Methods::default().with_passkeys(true)).await?;
    let mut root = app.scope(async || User::named("Root").await).await?;
    app.scope(async || {
        update!(root { is_admin: true }).await?;
        Ok::<(), laravel::Error>(())
    })
    .await?;

    Ok(with_passkey(app, "root@example.com", &mut Authenticator::new(1))
        .await
        .0)
}

fn reset_by(app: &Application, manager: &TestResponse, user: &User) -> TestRequest {
    app.delete(format!("/admin/users/{}/two-factor", user.id))
        .with_cookies_from(manager)
        .json(json!({}))
}

/// Whether anything of a second factor is left: an app, passkeys, their handle or recovery codes.
async fn anything_left(user: &User) -> laravel::Result<bool> {
    for table in [
        "authentication_two_factor",
        TABLE,
        "authentication_passkey_handles",
        "authentication_recovery_codes",
    ] {
        if db::table(table).filter(col("user_id").eq(user.id)).exists().await? {
            return Ok(true);
        }
    }

    Ok(false)
}

// A manager resets the second factor while its owner removes the last passkey: the two hold the account's rows in the
// same order, so one waits for the other instead of each for the other, and Postgres has no deadlock to end with a 500.
#[laravel::test(app = own_database::database_server)]
async fn a_reset_and_removing_the_last_passkey_at_once_never_deadlock(_server: Application) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database("passkey_race_reset", &[]).await?;
    let root_session = signed_in_manager(&app).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    for seed in 2..6 {
        let added = add(&app, &session, &mut Authenticator::new(seed), "Only").await;
        added.assert_created();
        let only = added.json()["id"].as_i64().unwrap_or_default();

        let (reset, removed) = at_once(
            &app,
            ada.id,
            reset_by(&app, &root_session, &ada),
            app.delete(format!("/profile/passkeys/{only}"))
                .with_cookies_from(&session)
                .json(json!({})),
        )
        .await?;

        reset.assert_no_content();
        assert!(
            matches!(removed.status().as_u16(), 204 | 404),
            "round {seed}: {}",
            removed.status()
        );
        assert_eq!(app.scope(async || stored(&ada).await).await?, 0, "round {seed}");
        assert!(
            !app.scope(async || two_factor::has_second_factor(ada.id).await).await?,
            "round {seed}"
        );
    }

    database.drop_now().await
}

// As with removing the last passkey, switching the app off holds the account's passkeys first, as the reset does.
#[laravel::test(app = own_database::database_server)]
async fn a_reset_and_switching_the_app_off_at_once_never_deadlock(_server: Application) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database("passkey_race_reset_app", &[]).await?;
    let root_session = signed_in_manager(&app).await?;

    // An account each round, as each sets the app up anew, and the hour's budget for new codes is the account's.
    for round in 2..6 {
        let ada = app.scope(async || User::named(&format!("Ada{round}")).await).await?;
        let session = with_sudo(&app, &signed_in(&app, &format!("ada{round}@example.com")).await).await;
        add(&app, &session, &mut Authenticator::new(round), "Only")
            .await
            .assert_created();
        app_on(&app, &session).await;

        let (reset, app_off) = at_once(
            &app,
            ada.id,
            reset_by(&app, &root_session, &ada),
            app.delete("/profile/two-factor")
                .with_cookies_from(&session)
                .json(json!({})),
        )
        .await?;

        reset.assert_no_content();
        if app_off.status() != 204 {
            assert_refused(&app_off, "code", two_factor::NOT_ON);
        }
        assert!(!app.scope(async || anything_left(&ada).await).await?, "round {round}");
    }

    database.drop_now().await
}

// A passkey whose owner finishes adding it while a manager resets the account either comes first, and goes with the
// reset, or comes after it, and is refused: never one left behind as a second factor without its handle, or recovery
// codes without a factor.
#[laravel::test(app = own_database::database_server)]
async fn a_passkey_added_during_a_reset_never_outlives_it(_server: Application) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database("passkey_race_reset_add", &[]).await?;
    let root_session = signed_in_manager(&app).await?;

    for round in 2..26 {
        let ada = app.scope(async || User::named(&format!("Ada{round}")).await).await?;
        let session = with_sudo(&app, &signed_in(&app, &format!("ada{round}@example.com")).await).await;
        add(&app, &session, &mut Authenticator::new(round), "First")
            .await
            .assert_created();
        let options = app
            .post("/profile/passkeys/options")
            .with_cookies_from(&session)
            .json(json!({}))
            .await;
        let credential = Authenticator::new(round + 100).register(&options.json());

        let (reset, added) = at_once(
            &app,
            ada.id,
            reset_by(&app, &root_session, &ada),
            app.post("/profile/passkeys")
                .with_cookies_from(&session)
                .json(json!({ "name": "Second", "credential": credential })),
        )
        .await?;

        reset.assert_no_content();
        if added.status() != 201 {
            assert_refused(&added, "passkey", EXPIRED);
        }
        assert!(!app.scope(async || anything_left(&ada).await).await?, "round {round}");
    }

    database.drop_now().await
}

#[laravel::test(app = common::create)]
async fn switching_the_app_off_keeps_passkeys_and_recovery_codes(app: Application) -> laravel::Result<()> {
    store_methods(
        &app,
        Methods::default()
            .with_passkeys(true)
            .with_two_factor(TwoFactor::Required),
    )
    .await?;
    let ada = User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    add(&app, &session, &mut Authenticator::new(1), "MacBook")
        .await
        .assert_created();
    let session = confirm_with_passkey(&app, &session, 1).await;
    app_on(&app, &session).await;
    let codes_before = db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(ada.id))
        .count()
        .await?;

    // Required of everyone, the app may go while a passkey stays.
    app.delete("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_no_content();

    assert_eq!(stored(&ada).await?, 1);
    assert!(two_factor::has_second_factor(ada.id).await?);
    let codes_after = db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(ada.id))
        .count()
        .await?;
    assert_eq!((codes_before, codes_after), (8, 8));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_user_handle_is_random_and_since_counts_passkeys(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let key = &mut Authenticator::new(1);
    with_passkey(&app, "ada@example.com", key).await;

    let handle = key.user_handle().unwrap_or_default().to_owned();
    let stored_handle = db::table("authentication_passkey_handles")
        .filter(col("user_id").eq(ada.id))
        .value::<String>("handle")
        .await?
        .unwrap_or_default();
    assert_eq!(stored_handle.len(), 36, "a UUID");
    assert_eq!(stored_handle.as_bytes()[14], b'4', "version 4, random");
    // ...and it is what the browser keeps, rather than the account's id or address.
    let uuid = stored_handle.replace('-', "");
    let bytes: Vec<u8> = (0..uuid.len())
        .step_by(2)
        .filter_map(|at| u8::from_str_radix(&uuid[at..at + 2], 16).ok())
        .collect();
    assert_eq!(URL_SAFE_NO_PAD.decode(&handle).ok(), Some(bytes));

    let since = two_factor::second_factor_since(&[ada.id]).await?;
    assert!(since.contains_key(&ada.id));
    assert!(
        two_factor::enabled_since(&[ada.id]).await?.is_empty(),
        "the app's stays as it was"
    );

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn a_reset_signs_out_whoever_signed_in_with_the_lost_passkey(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let mut root = User::named("Root").await?;
    let ada = User::named("Ada").await?;
    update!(root { is_admin: true }).await?;
    let (root_session, _) = with_passkey(&app, "root@example.com", &mut Authenticator::new(1)).await;
    let lost = &mut Authenticator::new(2);
    with_passkey(&app, "ada@example.com", lost).await;
    let options = app.post("/login/passkey/options").json(json!({})).await;
    let stranger = app
        .post("/login/passkey")
        .with_cookies_from(&options)
        .json(json!({ "credential": lost.sign(&options.json()), "remember": true }))
        .await;
    stranger.assert_ok();

    app.delete(format!("/admin/users/{}/two-factor", ada.id))
        .with_cookies_from(&root_session)
        .json(json!({}))
        .await
        .assert_no_content();

    home(&app, &stranger).await.assert_unauthorized();
    let remembered = db::table("authentication_remembered_devices")
        .filter(col("user_id").eq(ada.id))
        .count()
        .await?;
    assert_eq!(remembered, 0);
    home(&app, &root_session).await.assert_ok();

    Ok(())
}

// OWASP ASVS 2.4.1: removing the only passkey takes the recovery codes along, and the next passkey brings a new set
// of eight and a mail; removing it spends a set of the budget, which success leaves alone.
#[laravel::test(app = common::create)]
async fn removing_the_only_passkey_again_and_again_runs_out_after_six_a_minute(
    app: Application,
) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a round back before the last one.
    app.freeze_second();
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let remove = async |id: &Value| {
        app.delete(format!("/profile/passkeys/{id}"))
            .with_cookies_from(&session)
            .json(json!({}))
            .await
    };
    for round in 1..=6 {
        let added = add(&app, &session, &mut Authenticator::new(round), "Key").await;
        assert!(added.json()["recovery_codes"].is_array(), "round {round}");
        remove(&added.json()["id"]).await.assert_no_content();
    }
    let last = add(&app, &session, &mut Authenticator::new(7), "Key").await;
    assert!(last.json()["recovery_codes"].is_array());
    let codes = selectors(ada.id).await?;
    let mail = mail::fake();

    let held = remove(&last.json()["id"]).await;

    held.assert_status(429);
    assert!(held.header("retry-after").is_some());
    assert!(
        held.json()["message"]
            .as_str()
            .is_some_and(|message| message.starts_with("Too many requests. Please try again in ")),
        "{}",
        held.text()
    );
    assert_eq!(stored(&ada).await?, 1);
    assert_eq!(selectors(ada.id).await?, codes);
    mail.assert_queued_times::<TwoFactorNotice>(0);
    let next = add(&app, &session, &mut Authenticator::new(8), "Key").await;
    next.assert_created();
    assert!(next.json().get("recovery_codes").is_none());
    assert_eq!(selectors(ada.id).await?, codes);

    Ok(())
}

/// The selectors of the recovery codes of the account `user_id`, in order: which set it holds.
async fn selectors(user_id: i64) -> laravel::Result<Vec<String>> {
    Ok(db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(user_id))
        .order_by("selector")
        .select(["selector"])
        .get::<(String,)>()
        .await?
        .into_iter()
        .map(|(selector,)| selector)
        .collect())
}

// Whether a passkey brings codes is decided after the ceremony, by the codes left then; removing the only other
// passkey at the same time took them away uncounted. Removing the last factor spends the budget where the codes go,
// so no order of the two brings a set once it is spent.
#[laravel::test(app = own_database::database_server)]
async fn removing_the_only_passkey_while_adding_one_brings_no_set_once_the_budget_is_spent(
    _server: Application,
) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database("passkey_race_new_set", &[]).await?;
    app.freeze_second();
    store_methods(&app, Methods::default().with_passkeys(true)).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    add(&app, &session, &mut Authenticator::new(1), "Key 1")
        .await
        .assert_created();
    let spent = async || {
        app.post("/profile/two-factor/recovery-codes")
            .with_cookies_from(&session)
            .json(json!({}))
            .await
            .status()
            == 429
    };
    for _ in 0..6 {
        if spent().await {
            break;
        }
    }
    assert!(spent().await, "the budget is spent");
    let codes = app.scope(async || selectors(ada.id).await).await?;

    for seed in 2..8 {
        let only = app.scope(async || passkey_ids(ada.id).await).await?[0];
        let options = app
            .post("/profile/passkeys/options")
            .with_cookies_from(&session)
            .json(json!({}))
            .await;
        options.assert_ok();
        let credential = Authenticator::new(seed).register(&options.json());

        let (added, removed) = at_once(
            &app,
            ada.id,
            app.post("/profile/passkeys")
                .with_cookies_from(&session)
                .json(json!({ "name": format!("Key {seed}"), "credential": credential })),
            app.delete(format!("/profile/passkeys/{only}"))
                .with_cookies_from(&session)
                .json(json!({})),
        )
        .await?;

        added.assert_created();
        assert!(added.json().get("recovery_codes").is_none(), "round {seed}");
        assert!(
            matches!(removed.status().as_u16(), 204 | 429),
            "round {seed}: {}",
            removed.status()
        );
        assert_eq!(
            app.scope(async || selectors(ada.id).await).await?,
            codes,
            "round {seed}"
        );
        // Back to one passkey, the start of the next round: not the last factor, so it spends nothing.
        let ids = app.scope(async || passkey_ids(ada.id).await).await?;
        if let [first, _] = ids[..] {
            app.delete(format!("/profile/passkeys/{first}"))
                .with_cookies_from(&session)
                .json(json!({}))
                .await
                .assert_no_content();
        }
    }

    database.drop_now().await
}

/// The ids of the passkeys of the account `user_id`, oldest first.
async fn passkey_ids(user_id: i64) -> laravel::Result<Vec<i64>> {
    Ok(db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .order_by("id")
        .select(["id"])
        .get::<(i64,)>()
        .await?
        .into_iter()
        .map(|(id,)| id)
        .collect())
}

// A change that meets another in a deadlock is started over, on Postgres, by the one the database cancels. Switching
// off the last second factor takes the recovery codes along and costs the account a set of its budget once, however
// often its transaction starts: with the count in the database, which the canceled transaction would take back, and
// in a cache of its own, which would count every try.
#[laravel::test(app = own_database::database_server)]
async fn switching_off_again_after_a_deadlock_spends_one_set(_server: Application) -> laravel::Result<()> {
    switching_off_after_a_deadlock("passkey_deadlock_budget", "database").await
}

#[laravel::test(app = own_database::database_server)]
async fn switching_off_again_after_a_deadlock_spends_one_set_of_a_memory_cache(
    _server: Application,
) -> laravel::Result<()> {
    switching_off_after_a_deadlock("passkey_deadlock_budget_memory", "memory").await
}

/// Whether the tests run on SQLite, the one database that cancels the later of two writers at once, which a test of
/// a busy account needs. Elsewhere it says so on stderr.
fn on_sqlite() -> laravel::Result<bool> {
    skipping::skipped_unless(db::default_connection()?.driver() == db::Driver::Sqlite, "SQLite")
}

/// Whether the tests run on Postgres, the one database that cancels the transaction that waited first, which a test of
/// a deadlock needs to know. Elsewhere it says so on stderr, past the test harness's capture, so a run there doesn't
/// pass the test without anyone seeing that it checked nothing.
fn on_postgres() -> laravel::Result<bool> {
    skipping::skipped_unless(db::default_connection()?.driver() == db::Driver::Postgres, "Postgres")
}

async fn switching_off_after_a_deadlock(database: &str, cache: &str) -> laravel::Result<()> {
    if !on_postgres()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database(database, &[("CACHE_STORE", cache)]).await?;
    store_methods(&app, Methods::default().with_passkeys(true)).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app_on(&app, &session).await;
    app.scope(async || {
        db::table("authentication_passkey_handles")
            .insert(values! { user_id: ada.id, handle: "00000000-0000-4000-8000-000000000000" })
            .await
    })
    .await?;

    // The test holds the app's row; the request holds the handle and waits for that row; the test then waits for the
    // handle. Postgres cancels the request, which waited first.
    let holding = AtomicBool::new(false);
    let crossed = app.scope(async || {
        db::transaction(async |_| {
            db::table("authentication_two_factor")
                .filter(col("user_id").eq(ada.id))
                .select(["user_id"])
                .lock_for_update()
                .get::<(i64,)>()
                .await?;
            holding.store(true, Ordering::SeqCst);
            own_database::wait_for_lock_waits(1).await?;
            db::table("authentication_passkey_handles")
                .filter(col("user_id").eq(ada.id))
                .select(["user_id"])
                .lock_for_update()
                .get::<(i64,)>()
                .await?;
            Ok(())
        })
        .await
    });
    let switched_off = async {
        while !holding.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        app.delete("/profile/two-factor")
            .with_cookies_from(&session)
            .json(json!({}))
            .await
    };
    let (crossed, switched_off) = laravel::task::join!(crossed, switched_off);
    crossed?;

    switched_off.assert_no_content();
    let left = app
        .scope(async || {
            laravel::rate_limit::attempt(
                &format!("authentication:recovery-codes-account:{}", ada.id),
                laravel::rate_limit::Limit::per_hour(10),
            )
            .await
        })
        .await?
        .map(|quota| quota.remaining());
    assert_eq!(
        left.ok(),
        Some(7),
        "setting the app up took one set, switching it off one, and this attempt one"
    );

    database.drop_now().await
}

// The database cancels the log entry of a first passkey once, as it would for another request at the same moment, after
// the passkey and its recovery codes are written: the second try adds them once, and the owner gets one mail.
#[laravel::test(app = own_database::database_server)]
async fn adding_the_first_passkey_again_after_a_deadlock_adds_it_once(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let driver = db::default_connection()?.driver();
    let (app, database) = own_database::on_own_database("passkey_add_deadlock", &[]).await?;
    store_methods(&app, Methods::default().with_passkeys(true)).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let mail = app.scope(async || mail::fake()).await;
    app.scope(async || cancel_the_log_once(driver).await).await?;

    let added = add(&app, &session, &mut Authenticator::new(1), "Key").await;

    added.assert_created();
    assert_eq!(added.json()["recovery_codes"].as_array().map(Vec::len), Some(8));
    assert!(
        app.scope(async || entries_tried(driver).await).await? > Some(1),
        "the database never canceled the entry"
    );
    app.scope(async || {
        assert_eq!(stored(&ada).await?, 1);
        let codes = db::table("authentication_recovery_codes").filter(col("user_id").eq(ada.id));
        assert_eq!(codes.count().await?, 8);
        assert_eq!(logged(Kind::PasskeyAdded).await?, 1);
        Ok::<_, laravel::Error>(())
    })
    .await?;
    mail.assert_queued_times::<TwoFactorNotice>(1);

    database.drop_now().await
}

// The same for removing the last passkey: its recovery codes go with it, which costs the account a set of its budget
// once, however often the transaction starts.
#[laravel::test(app = own_database::database_server)]
async fn removing_the_last_passkey_again_after_a_deadlock_spends_one_set(_server: Application) -> laravel::Result<()> {
    removing_the_last_passkey_after_a_deadlock("passkey_remove_deadlock_budget", "database").await
}

#[laravel::test(app = own_database::database_server)]
async fn removing_the_last_passkey_again_after_a_deadlock_spends_one_set_of_a_memory_cache(
    _server: Application,
) -> laravel::Result<()> {
    removing_the_last_passkey_after_a_deadlock("passkey_remove_deadlock_budget_memory", "memory").await
}

async fn removing_the_last_passkey_after_a_deadlock(database: &str, cache: &str) -> laravel::Result<()> {
    if !on_postgres()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database(database, &[("CACHE_STORE", cache)]).await?;
    store_methods(&app, Methods::default().with_passkeys(true)).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let added = add(&app, &session, &mut Authenticator::new(1), "Key").await;
    added.assert_created();

    // The test holds the recovery codes; the request holds the handle and waits for the codes; the test then waits for
    // the handle. Postgres cancels the request, which waited first.
    let holding = AtomicBool::new(false);
    let crossed = app.scope(async || {
        db::transaction(async |_| {
            db::table("authentication_recovery_codes")
                .filter(col("user_id").eq(ada.id))
                .select(["user_id"])
                .lock_for_update()
                .get::<(i64,)>()
                .await?;
            holding.store(true, Ordering::SeqCst);
            own_database::wait_for_lock_waits(1).await?;
            db::table("authentication_passkey_handles")
                .filter(col("user_id").eq(ada.id))
                .select(["user_id"])
                .lock_for_update()
                .get::<(i64,)>()
                .await?;
            Ok(())
        })
        .await
    });
    let removed = async {
        while !holding.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        app.delete(format!("/profile/passkeys/{}", added.json()["id"]))
            .with_cookies_from(&session)
            .json(json!({}))
            .await
    };
    let (crossed, removed) = laravel::task::join!(crossed, removed);
    crossed?;

    removed.assert_no_content();
    let left = app
        .scope(async || {
            laravel::rate_limit::attempt(
                &format!("authentication:recovery-codes-account:{}", ada.id),
                laravel::rate_limit::Limit::per_hour(10),
            )
            .await
        })
        .await?
        .map(|quota| quota.remaining());
    assert_eq!(
        left.ok(),
        Some(8),
        "removing took one set, and the first passkey's left nine"
    );

    database.drop_now().await
}

#[laravel::test(app = with_database_sessions)]
async fn a_first_passkey_changes_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let elsewhere = signed_in(&app, "ada@example.com").await;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let mail = mail::fake();
    break_the_security_log().await?;

    add(&app, &session, &mut Authenticator::new(1), "iPhone")
        .await
        .assert_server_error();

    assert_eq!(stored(&ada).await?, 0);
    assert!(!two_factor::has_second_factor(ada.id).await?);
    home(&app, &elsewhere).await.assert_ok();
    mail.assert_nothing_sent();

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn removing_a_passkey_changes_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    let ada = User::named("Ada").await?;
    let (session, added) = with_passkey(&app, "ada@example.com", &mut Authenticator::new(1)).await;
    add(&app, &session, &mut Authenticator::new(2), "Spare")
        .await
        .assert_created();
    let id = added.json()["id"].as_i64().unwrap_or_default();
    let elsewhere = password_then_passkey(&app, "ada@example.com").await;
    let mail = mail::fake();
    break_the_security_log().await?;

    app.delete(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_server_error();

    assert_eq!(stored(&ada).await?, 2);
    home(&app, &elsewhere).await.assert_ok();
    mail.assert_nothing_sent();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn renaming_a_passkey_changes_nothing_when_the_log_fails(app: Application) -> laravel::Result<()> {
    passkeys_on(&app).await?;
    User::named("Ada").await?;
    let (session, added) = with_passkey(&app, "ada@example.com", &mut Authenticator::new(1)).await;
    let id = added.json()["id"].as_i64().unwrap_or_default();
    break_the_security_log().await?;

    app.patch(format!("/profile/passkeys/{id}"))
        .with_cookies_from(&session)
        .json(json!({ "name": "Work laptop" }))
        .await
        .assert_server_error();

    let name = db::table(TABLE)
        .filter(col("id").eq(id))
        .value::<String>("name")
        .await?;
    assert_eq!(name.as_deref(), Some("MacBook"));

    Ok(())
}

/// Ten accounts switch the app on, get new recovery codes and switch it off, each at the same moment as the others. On
/// MySQL and MariaDB a delete of an account's codes by the account locks the gap in the index where they would be, and
/// accounts without codes share it: two of them storing their first codes waited for each other's gap, and one of them
/// failed.
#[laravel::test(app = own_database::database_server)]
async fn accounts_change_their_second_factor_at_the_same_moment(_server: Application) -> laravel::Result<()> {
    const ACCOUNTS: usize = 10;
    let (app, database) = own_database::on_own_database(
        "many_accounts",
        &[("DB_MAX_CONNECTIONS", "40"), ("SESSION_DRIVER", "database")],
    )
    .await?;
    let app = &app;
    let mut sessions = Vec::new();
    for n in 0..ACCOUNTS {
        let name = format!("Account{n}");
        app.scope(async || User::named(&name).await).await?;
        sessions.push(with_sudo(app, &signed_in(app, &format!("account{n}@example.com")).await).await);
    }
    let sessions = &sessions;
    let all: Vec<usize> = (0..ACCOUNTS).collect();
    let mut refused = Vec::new();

    for round in 0..3 {
        let mut codes = Vec::new();
        for session in sessions {
            codes.push(app_set_up(app, session).await);
        }
        let codes = &codes;
        // Only what the accounts do at once is measured here, not how many tries one client gets.
        app.scope(async || laravel::cache::flush().await).await?;
        let on = laravel::task::map(all.clone(), ACCOUNTS, async |n: usize| {
            Ok::<_, laravel::Error>(
                app.put("/profile/two-factor")
                    .with_cookies_from(&sessions[n])
                    .json(json!({ "code": codes[n] }))
                    .await,
            )
        })
        .await?;
        let new_codes = laravel::task::map(all.clone(), ACCOUNTS, async |n: usize| {
            Ok::<_, laravel::Error>(
                app.post("/profile/two-factor/recovery-codes")
                    .with_cookies_from(&sessions[n])
                    .json(json!({}))
                    .await,
            )
        })
        .await?;
        let off = laravel::task::map(all.clone(), ACCOUNTS, async |n: usize| {
            Ok::<_, laravel::Error>(
                app.delete("/profile/two-factor")
                    .with_cookies_from(&sessions[n])
                    .json(json!({}))
                    .await,
            )
        })
        .await?;
        for (step, answers) in [("on", on), ("new codes", new_codes), ("off", off)] {
            for answer in answers.iter().filter(|answer| !answer.status().is_success()) {
                refused.push(format!("round {round}, {step}: {} {}", answer.status(), answer.text()));
            }
        }
    }
    database.drop_now().await?;

    assert!(refused.is_empty(), "{refused:#?}");

    Ok(())
}

// The console ends an account's sessions, or every account's in every other round, while an old remember cookie of it
// comes back, which ends them too. Before, the cookie ended the remembered browsers first and the console the sessions
// first: each waited for the other on every database, and the console stopped with the sessions left. Both hold the
// account first now and take turns; ending every account's holds none, and deletes sessions before remembered
// browsers, as the cookie does.
#[laravel::test(app = own_database::database_server)]
async fn the_console_and_a_stolen_cookie_end_the_sessions_in_turn(_server: Application) -> laravel::Result<()> {
    let (app, database) = own_database::on_own_database(
        "console_stolen",
        &[("DB_MAX_CONNECTIONS", "10"), ("SESSION_DRIVER", "database")],
    )
    .await?;
    let app = &app;
    let mut failed = Vec::new();

    for round in 0..30 {
        let name = format!("Account{round}");
        let email = format!("account{round}@example.com");
        app.scope(async || User::named(&name).await).await?;
        app.scope(async || laravel::cache::flush().await).await?;
        let cookie = app
            .post("/login")
            .json(json!({ "email": email, "password": PASSWORD, "remember": true }))
            .await
            .cookie("authentication_remember")
            .unwrap_or_default();
        with_sudo(app, &signed_in(app, &email).await).await;
        let selector = cookie.split(':').next().unwrap_or_default();
        let old = format!("{selector}:{}", "x".repeat(64));

        let whom = if round % 2 == 0 { email.as_str() } else { "--all" };
        let (ended, came_back) = laravel::task::join!(
            app.command(&format!("authentication:end-sessions {whom}")),
            app.get("/home").cookie("authentication_remember", &old),
        );
        if !ended.error_output().contains("ended: ") {
            failed.push(format!("round {round}, console {whom}: {}", ended.error_output()));
        }
        if came_back.status().is_server_error() || came_back.status() == 409 {
            failed.push(format!(
                "round {round}, cookie: {} {}",
                came_back.status(),
                came_back.text()
            ));
        }
    }
    database.drop_now().await?;

    assert!(failed.is_empty(), "{failed:#?}");

    Ok(())
}

// SQLite cancels the later of two writers; held for longer than three tries take, the console says that the account
// stayed busy and that nothing was done, in its own words.
#[laravel::test(app = own_database::database_server)]
async fn the_console_says_so_when_the_account_stays_busy(_server: Application) -> laravel::Result<()> {
    if !on_sqlite()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("console_busy", &[("SESSION_DRIVER", "database")]).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app_on(&app, &session).await;
    let (holding, answered) = (AtomicBool::new(false), AtomicBool::new(false));
    let sessions = async || db::table("sessions").filter(col("user_id").eq(ada.id)).count().await;
    let before = app.scope(sessions).await?;

    let held = app.scope(async || {
        let mut other = db::begin().await?;
        other
            .query("UPDATE users SET id = id WHERE id = ?")
            .bind(ada.id)
            .statement()
            .await?;
        holding.store(true, Ordering::SeqCst);
        while !answered.load(Ordering::SeqCst) {
            laravel::task::sleep(20.milliseconds()).await;
        }
        other.rollback().await
    });
    let commands = async {
        while !holding.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        let ended = app.command("authentication:end-sessions ada@example.com").await;
        let reset = app.command("authentication:reset-two-factor ada@example.com").await;
        answered.store(true, Ordering::SeqCst);
        (ended, reset)
    };
    let (held, (ended, reset)) = laravel::task::join!(held, commands);
    held?;

    for answer in [ended, reset] {
        answer
            .assert_exit_code(1)
            .assert_error_output_contains(
                "ada@example.com was changed otherwise at the same moment three times running; nothing was done.",
            )
            .assert_error_output_missing("409");
    }
    assert_eq!(app.scope(sessions).await?, before);
    let app_on_still = app.scope(async || {
        db::table("authentication_two_factor")
            .filter(col("user_id").eq(ada.id))
            .filter(col("confirmed_at").is_not_null())
            .count()
            .await
    });
    assert_eq!(app_on_still.await?, 1);

    database.drop_now().await
}

// The owner switches two-factor sign-in off while the console ends the account's sessions. The change holds the
// account, and the test keeps it at its next row, the app's, until the console has started too. Before, the console
// deleted the sessions without the account and wanted it only for its log entry, while the change, holding the
// account, went on to the sessions: each waited for the other, and the database canceled the console. Now the console
// holds the account first as well, and waits its turn.
#[laravel::test(app = own_database::database_server)]
async fn the_console_waits_its_turn_behind_a_change_of_the_owner(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database(
        "console_turns",
        &[("DB_MAX_CONNECTIONS", "10"), ("SESSION_DRIVER", "database")],
    )
    .await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    for _ in 0..2 {
        app.post("/login")
            .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
            .await
            .assert_no_content();
    }
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app_on(&app, &session).await;
    let (holding, change_waits) = (AtomicBool::new(false), AtomicBool::new(false));

    let held = async {
        let held = app.scope(async || {
            db::transaction(async |_| {
                db::table("authentication_two_factor")
                    .filter(col("user_id").eq(ada.id))
                    .select(["user_id"])
                    .lock_for_update()
                    .get::<(i64,)>()
                    .await?;
                holding.store(true, Ordering::SeqCst);
                own_database::wait_for_lock_waits(1).await?;
                change_waits.store(true, Ordering::SeqCst);
                own_database::wait_for_lock_waits(2).await
            })
            .await
        });
        let held = held.await;
        // Also when the change never waited, so the command runs and the test ends with the holder's failure.
        change_waits.store(true, Ordering::SeqCst);
        held
    };
    let off = async {
        while !holding.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        app.delete("/profile/two-factor")
            .with_cookies_from(&session)
            .json(json!({}))
            .await
    };
    let ended = async {
        while !change_waits.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        app.command("authentication:end-sessions ada@example.com").await
    };
    let (held, off, ended) = laravel::task::join!(held, off, ended);
    held?;

    off.assert_no_content();
    ended
        .assert_exit_code(0)
        .assert_error_output_contains("Sessions of ada@example.com ended: ");
    let remembered = app.scope(async || {
        db::table("authentication_remembered_devices")
            .filter(col("user_id").eq(ada.id))
            .count()
            .await
    });
    assert_eq!(remembered.await?, 0);

    database.drop_now().await
}

// The database cancels the log entry of a loosened setting once, as it would for another request at the same moment,
// after the setting is written. The request remembers what it read and wrote of the settings, so a second try would
// find the setting stored and save it without the entry; the settings are saved once, and either everything stands,
// the setting with its entry, or nothing.
#[laravel::test(app = own_database::database_server)]
async fn a_loosened_setting_stands_with_its_log_entry_or_not_at_all(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let driver = db::default_connection()?.driver();
    let (app, database) = own_database::on_own_database("settings_canceled_once", &[]).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app.scope(async || cancel_the_log_once(driver).await).await?;

    let saved = app
        .post("/settings/managers-rule-off")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    let stored = app.scope(async || Methods::current().await).await?;
    let logged = app.scope(async || {
        db::table("authentication_events")
            .filter(col("user_id").eq(ada.id))
            .filter(col("kind").eq("setting_loosened"))
            .count()
            .await
    });
    let logged = logged.await?;
    let tried = app.scope(async || entries_tried(driver).await).await?;
    assert!(tried >= Some(1), "the database never canceled the entry");
    if saved.status().is_success() {
        assert!(!stored.managers_need_second_factor());
        assert_eq!(logged, 1, "the rule is off without its log entry");
    } else {
        saved.assert_server_error();
        assert!(stored.managers_need_second_factor());
        assert_eq!(logged, 0);
    }

    database.drop_now().await
}

/// How many entries of the security log were tried since [`cancel_the_log_once`].
async fn entries_tried(driver: db::Driver) -> laravel::Result<Option<i64>> {
    let tried = if driver == db::Driver::Postgres {
        "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM cancel_once"
    } else {
        "SELECT n FROM cancel_once"
    };

    db::default_connection()?.query(tried).scalar::<i64>().await
}

/// Makes the database cancel the next entry of the security log as a deadlock would, once; the counter is one a
/// rollback doesn't take back.
async fn cancel_the_log_once(driver: db::Driver) -> laravel::Result<()> {
    let connection = db::default_connection()?;
    let statements: &[&str] = if driver == db::Driver::Postgres {
        &[
            "CREATE SEQUENCE cancel_once",
            "CREATE FUNCTION cancel_once() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             IF nextval('cancel_once') = 1 THEN RAISE EXCEPTION 'canceled' USING ERRCODE = 'serialization_failure'; \
             END IF; RETURN NEW; END $$",
            "CREATE TRIGGER cancel_once BEFORE INSERT ON authentication_events FOR EACH ROW EXECUTE FUNCTION \
             cancel_once()",
        ]
    } else {
        &[
            "CREATE TABLE cancel_once (n INT NOT NULL) ENGINE = MyISAM",
            "INSERT INTO cancel_once VALUES (0)",
            "CREATE TRIGGER cancel_once BEFORE INSERT ON authentication_events FOR EACH ROW BEGIN \
             UPDATE cancel_once SET n = n + 1; IF (SELECT n FROM cancel_once) = 1 THEN \
             SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213, MESSAGE_TEXT = 'canceled'; END IF; END",
        ]
    };
    for statement in statements {
        connection.query(*statement).unprepared().await?;
    }

    Ok(())
}
