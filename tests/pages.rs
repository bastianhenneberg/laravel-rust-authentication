//! The pages of the `ui` feature and `laravel authentication:ui`, which writes them into the application.
#![cfg(feature = "ui")]

mod common;
mod full_page;
mod mailed;
mod signing_in;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{PASSWORD, User};
use laravel::db::{self, col, values};
use laravel::mail;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::{Methods, NewDeviceSignIn, assert_ui_current};
use serde_json::{Value, json};
use signing_in::{signed_in, with_sudo};
use totp_rs::Totp;

/// The test application where the pages are, so the types are generated for them.
#[cfg(feature = "passkeys")]
fn in_the_crates_directory() -> Application {
    common::configure()
        .with_env("APP_BASE_PATH", env!("CARGO_MANIFEST_DIR"))
        .create()
}

/// The TypeScript the pages read their props from, as `wayfinder:generate` writes it into an application: checked in
/// at `resources/js/wayfinder`, so the pages are type-checked here. `AUTHENTICATION_BLESS=1` writes it anew.
///
/// It is the default build's, with passkeys: without them the page props are the same, and only the route actions of
/// signing in with a passkey, which no page imports, are missing.
#[cfg(feature = "passkeys")]
#[laravel::test(app = in_the_crates_directory)]
async fn the_types_of_the_pages_are_current(app: Application) -> laravel::Result<()> {
    let command = if std::env::var_os("AUTHENTICATION_BLESS").is_some() {
        "wayfinder:generate"
    } else {
        "wayfinder:generate --check"
    };

    app.command(command).await.assert_successful();

    Ok(())
}

const BROWSER: &str = "text/html, application/xhtml+xml";

/// The application with its feature flags in the database, so a test can change the settings.
fn stored() -> Application {
    common::configure().with_envs([("FEATURE_STORE", "database")]).create()
}

/// Stores `methods` as the installation's settings, the rest as they are by default.
async fn set_methods(app: &Application, methods: Value) -> laravel::Result<()> {
    app.scope(Methods::current).await?;
    db::table("features")
        .filter(col("name").eq("authentication_methods"))
        .update(values! { value: methods.to_string() })
        .await?;

    Ok(())
}

fn code_now(otpauth_url: &str) -> String {
    Totp::from_url(otpauth_url).map_or_default(|totp| {
        totp.generate(u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default())
            .to_string()
    })
}

#[laravel::test(app = stored)]
async fn the_pages_for_guests_show_what_the_settings_offer(app: Application) -> laravel::Result<()> {
    app.get("/login")
        .await
        .assert_inertia()
        .component("vendor/authentication/Login")
        .equals("action", "http://localhost/login")
        .equals("forgot_password", "http://localhost/forgot-password")
        .equals("register", Value::Null)
        .equals("magic_link", Value::Null);
    app.get("/magic-link").await.assert_not_found();
    app.get("/forgot-password")
        .await
        .assert_inertia()
        .component("vendor/authentication/ForgotPassword")
        .equals("action", "http://localhost/forgot-password")
        .equals("login", "http://localhost/login");
    app.get("/register").await.assert_not_found();
    app.get("/register/confirmation").await.assert_not_found();

    set_methods(&app, json!({ "registration": true, "password_reset": false })).await?;
    app.get("/login")
        .await
        .assert_inertia()
        .equals("forgot_password", Value::Null)
        .equals("register", "http://localhost/register");
    app.get("/forgot-password").await.assert_not_found();
    // There for the link to a first password, without a way to ask for a new one.
    app.get("/reset-password")
        .await
        .assert_inertia()
        .component("vendor/authentication/ResetPassword")
        .equals("forgot_password", Value::Null);
    app.get("/register")
        .await
        .assert_inertia()
        .component("vendor/authentication/Register")
        .equals("action", "http://localhost/register");

    set_methods(&app, json!({ "magic_link": "with_second_factor" })).await?;
    app.get("/login")
        .await
        .assert_inertia()
        .equals("magic_link", "http://localhost/magic-link");
    let page = app.get("/magic-link").await;
    page.assert_header("referrer-policy", "no-referrer");
    page.assert_inertia()
        .component("vendor/authentication/MagicLink")
        .equals("action", "http://localhost/magic-link")
        .equals("redeem", "http://localhost/magic-link/redeem")
        .equals("code", Value::Null)
        .equals("login", "http://localhost/login");
    // The browser that asked for a link may type the mail's code.
    let asked = app
        .post("/magic-link")
        .json(json!({ "email": "nobody@example.com" }))
        .await;
    app.get("/magic-link")
        .with_cookies_from(&asked)
        .await
        .assert_inertia()
        .equals("code", "http://localhost/magic-link/code");
    // While mail doesn't go out, no link would arrive, so the login offers none.
    laravel::cache::put(common::MAIL_BROKEN, true, 1.hours()).await?;
    app.get("/login")
        .await
        .assert_inertia()
        .equals("magic_link", Value::Null);
    app.get("/magic-link").await.assert_not_found();
    laravel::cache::forget(common::MAIL_BROKEN).await?;

    laravel::feature::deactivate(laravel_rust_authentication::pages).await?;
    app.get("/login").await.assert_not_found();
    app.get("/magic-link").await.assert_not_found();

    Ok(())
}

#[laravel::test(app = stored)]
async fn a_link_by_mail_and_the_code_after_it_sign_in_with_both_factors(app: Application) -> laravel::Result<()> {
    set_methods(&app, json!({ "magic_link": "with_second_factor" })).await?;
    User::named("Ada").await?;
    let two_factor = with_two_factor(&app, "ada@example.com").await?;
    let mail = laravel::mail::fake();

    let asked = app
        .post("/magic-link")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    for _ in 0..500 {
        if !mail.queued::<laravel_rust_authentication::MagicLinkMail>().is_empty() {
            break;
        }
        laravel::task::sleep(10.milliseconds()).await;
    }
    let queued = mail.queued::<laravel_rust_authentication::MagicLinkMail>();
    let text = queued.first().and_then(|queued| queued.text()).unwrap_or_default();
    let token = text
        .split_once("#token=")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or_default()
        .to_owned();
    let waiting = app
        .post("/magic-link/redeem")
        .with_cookies_from(&asked)
        .form([("token", token.as_str())])
        .await;
    waiting.assert_redirect_to("http://localhost/two-factor-challenge");

    let signed_in = app
        .post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .json(json!({ "code": code_now(&two_factor.otpauth_url) }))
        .await;
    signed_in.assert_no_content();
    assert!(
        signed_in
            .cookie("authentication_magic_link")
            .is_none_or(|value| value.is_empty()),
        "the redeem took the link's cookie off the browser before"
    );
    assert_eq!(
        app.get("/home").with_cookies_from(&signed_in).await.text(),
        "signed in as Ada"
    );

    Ok(())
}

#[laravel::test(app = stored)]
async fn the_pages_of_links_from_a_mail_send_no_referer(app: Application) -> laravel::Result<()> {
    set_methods(&app, json!({ "registration": true })).await?;

    let reset = app.get("/reset-password").await;
    reset.assert_header("referrer-policy", "no-referrer");
    reset
        .assert_inertia()
        .component("vendor/authentication/ResetPassword")
        .equals("action", "http://localhost/reset-password")
        .equals("forgot_password", "http://localhost/forgot-password");
    let confirmation = app.get("/register/confirmation").await;
    confirmation.assert_header("referrer-policy", "no-referrer");
    confirmation
        .assert_inertia()
        .component("vendor/authentication/ConfirmRegistration")
        .equals("action", "http://localhost/register/confirmation");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_guest_is_sent_to_the_login_page_of_the_package(app: Application) -> laravel::Result<()> {
    app.get("/home").await.assert_redirect_to("/login");
    app.get("/profile/security").await.assert_redirect_to("/login");

    Ok(())
}

/// An account with two-factor sign-in on, and its recovery codes.
/// What setting up the second factor gave: the recovery codes and the secret for the app.
struct TwoFactorOn {
    codes: Vec<String>,
    otpauth_url: String,
}

async fn with_two_factor(app: &Application, email: &str) -> laravel::Result<TwoFactorOn> {
    let session = with_sudo(app, &signed_in(app, email).await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();
    let status = app
        .get("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    let otpauth_url = status.json()["setup"]["otpauth_url"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let confirmed = app
        .put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": code_now(&otpauth_url) }))
        .await;
    confirmed.assert_ok();
    app.travel(30.seconds());

    let codes = confirmed.json()["recovery_codes"].as_array().map_or_default(|codes| {
        codes
            .iter()
            .filter_map(|code| code.as_str().map(str::to_owned))
            .collect()
    });

    Ok(TwoFactorOn { codes, otpauth_url })
}

#[laravel::test(app = common::create)]
async fn the_code_page_shows_only_while_a_sign_in_waits_and_gives_up_on_request(
    app: Application,
) -> laravel::Result<()> {
    User::named("Ada").await?;
    with_two_factor(&app, "ada@example.com").await?;

    app.get("/two-factor-challenge").await.assert_redirect_to("/login");
    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .header("accept", BROWSER)
        .await;
    waiting.assert_redirect_to("/two-factor-challenge");
    app.get("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .await
        .assert_inertia()
        .component("vendor/authentication/TwoFactorChallenge")
        .equals("action", "http://localhost/two-factor-challenge");

    let given_up = app
        .delete("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .header("accept", BROWSER)
        .await;
    given_up.assert_redirect_to("/login");
    app.get("/two-factor-challenge")
        .with_cookies_from(&given_up)
        .await
        .assert_redirect_to("/login");
    app.post("/two-factor-challenge")
        .with_cookies_from(&given_up)
        .json(json!({ "code": "123456" }))
        .await
        .assert_unprocessable();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_recovery_code_leads_to_its_replacement_before_anything_else(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let codes = with_two_factor(&app, "ada@example.com").await?.codes;
    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .header("accept", BROWSER)
        .await;

    let signed = app
        .post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .json(json!({ "code": codes[0] }))
        .header("accept", BROWSER)
        .await;
    signed.assert_redirect_to("/new-recovery-code");
    let shown = app.get("/new-recovery-code").with_cookies_from(&signed).await;
    shown.assert_header("cache-control", "no-store");
    assert!(shown.assert_inertia().page().encrypt_history);
    shown
        .assert_inertia()
        .component("vendor/authentication/NewRecoveryCode")
        .satisfies("codes", |shown: Vec<String>| {
            shown.len() == 1 && shown[0].len() == 20 && !codes.contains(&shown[0])
        })
        .equals("first_set", false)
        .equals("next", "http://localhost/home");

    app.get("/new-recovery-code")
        .with_cookies_from(&shown)
        .await
        .assert_redirect_to("/home");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_login_says_once_why_a_deactivated_account_was_signed_out(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let adas = signed_in(&app, "ada@example.com").await;
    User::named("Bob").await?;
    let bobs = signed_in(&app, "bob@example.com").await;

    update!(ada { is_active: false }).await?;
    let signed_out = app.get("/home").with_cookies_from(&adas).await;
    signed_out.assert_redirect_to("/login");
    let told = app.get("/login").with_cookies_from(&signed_out).await;
    told.assert_inertia().equals("deactivated", true);
    app.get("/login")
        .with_cookies_from(&told)
        .await
        .assert_inertia()
        .equals("deactivated", false);

    // A session that ends for another reason, such as its twelve hours, or signing out leave nothing to explain.
    let mut busy = bobs;
    for _ in 0..11 {
        app.travel(1.hours());
        busy = app.get("/home").with_cookies_from(&busy).await;
        busy.assert_ok();
    }
    app.travel(61.minutes());
    let expired = app.get("/home").with_cookies_from(&busy).await;
    expired.assert_redirect_to("/login");
    app.get("/login")
        .with_cookies_from(&expired)
        .await
        .assert_inertia()
        .equals("deactivated", false);
    let bobs = signed_in(&app, "bob@example.com").await;
    let left = app.post("/logout").with_cookies_from(&bobs).await;
    app.get("/login")
        .with_cookies_from(&left)
        .await
        .assert_inertia()
        .equals("deactivated", false);

    Ok(())
}

// An account whose second factor came over from before the package, with its secret but without its recovery codes.
#[laravel::test(app = common::create)]
async fn a_second_factor_without_recovery_codes_shows_its_first_set_before_anything_else(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let on = with_two_factor(&app, "ada@example.com").await?;
    db::table("authentication_recovery_codes")
        .filter(col("user_id").eq(ada.id))
        .delete()
        .await?;
    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .header("accept", BROWSER)
        .await;

    let signed = app
        .post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .json(json!({ "code": code_now(&on.otpauth_url) }))
        .header("accept", BROWSER)
        .await;

    signed.assert_redirect_to("/new-recovery-code");
    let shown = app.get("/new-recovery-code").with_cookies_from(&signed).await;
    shown.assert_header("cache-control", "no-store");
    shown
        .assert_inertia()
        .component("vendor/authentication/NewRecoveryCode")
        .satisfies("codes", |shown: Vec<String>| {
            shown.len() == 8 && shown.iter().all(|code| !on.codes.contains(code))
        })
        .equals("first_set", true)
        .equals("next", "http://localhost/home");
    // ...once: the way on leads home.
    app.get("/new-recovery-code")
        .with_cookies_from(&shown)
        .await
        .assert_redirect_to("/home");

    Ok(())
}

#[laravel::test(app = stored)]
async fn the_security_page_shows_the_setup_only_after_sudo_and_new_codes_once(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;

    app.get("/profile/security")
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .component("vendor/authentication/Security")
        .equals("password", "http://localhost/profile/password")
        .equals("confirmation.confirmed", false)
        .equals("confirmation.needs_code", false)
        .equals("two_factor.status.state", "off")
        .equals("two_factor.status.setup", Value::Null)
        .equals("two_factor.required", false)
        .equals("end_other_devices", "http://localhost/profile/devices")
        .equals("offers_ending_agent_access", false)
        .equals("ends_agent_access", false)
        .equals("security_log", "http://localhost/profile/security-log");

    let sudo = with_sudo(&app, &session).await;
    let started = app
        .post("/profile/two-factor")
        .with_cookies_from(&sudo)
        .header("referer", "http://localhost/profile/security")
        .json(json!({}))
        .header("accept", BROWSER)
        .follow_redirects()
        .await;
    let page = started.assert_inertia();
    page.component("vendor/authentication/Security")
        .equals("confirmation.confirmed", true)
        .equals("two_factor.status.state", "pending")
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.two_factor_pending" }),
        );
    let otpauth_url = page
        .prop("two_factor.status.setup.otpauth_url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let on = app
        .put("/profile/two-factor")
        .with_cookies_from(&sudo)
        .header("referer", "http://localhost/profile/security")
        .json(json!({ "code": code_now(&otpauth_url) }))
        .header("accept", BROWSER)
        .follow_redirects()
        .await;
    on.assert_inertia()
        .equals("two_factor.status.state", "on")
        .equals("confirmation.needs_code", true)
        .has_count("two_factor.new_recovery_codes", 8)
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.two_factor_on" }),
        );
    app.get("/profile/security")
        .with_cookies_from(&on)
        .await
        .assert_inertia()
        .equals("two_factor.new_recovery_codes", Value::Null);

    Ok(())
}

#[laravel::test(app = stored)]
async fn a_manager_without_a_second_factor_still_reaches_the_security_page(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada { is_admin: true }).await?;
    let session = signed_in(&app, "ada@example.com").await;

    app.get("/home").with_cookies_from(&session).await.assert_redirect();
    app.get("/profile/security")
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .component("vendor/authentication/Security");

    Ok(())
}

#[laravel::test(app = stored)]
async fn the_security_page_leaves_out_a_second_factor_nobody_can_set_up(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    set_methods(
        &app,
        json!({ "two_factor": "off", "managers_need_second_factor": false }),
    )
    .await?;
    let session = signed_in(&app, "ada@example.com").await;

    app.get("/profile/security")
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .equals("two_factor", Value::Null);

    Ok(())
}

fn offering_to_end_agent_access() -> Application {
    common::application_with(common::provider().offer_ending_agent_access())
        .refresh_database()
        .with_envs([("FEATURE_STORE", "database")])
        .create()
}

#[laravel::test(app = offering_to_end_agent_access)]
async fn signing_out_everywhere_else_with_agent_access_says_so(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let sudo = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app.get("/profile/security")
        .with_cookies_from(&sudo)
        .await
        .assert_inertia()
        .equals("offers_ending_agent_access", true);

    app.delete("/profile/devices?end_agent_access=1")
        .with_cookies_from(&sudo)
        .header("referer", "http://localhost/profile/security")
        .header("accept", BROWSER)
        .follow_redirects()
        .await
        .assert_inertia()
        .component("vendor/authentication/Security")
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.other_devices_and_agents_ended" }),
        );

    Ok(())
}

/// The test application whose listeners end the agents' access, as it says.
fn ending_agent_access() -> Application {
    common::application_with(common::provider().ends_agent_access())
        .refresh_database()
        .with_envs([("FEATURE_STORE", "database")])
        .create()
}

#[laravel::test(app = ending_agent_access)]
async fn a_new_password_names_the_agents_where_their_access_ends(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let sudo = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app.get("/profile/security")
        .with_cookies_from(&sudo)
        .await
        .assert_inertia()
        .equals("ends_agent_access", true)
        .equals("offers_ending_agent_access", false);
    let chosen = "another long enough password";

    app.put("/profile/password")
        .with_cookies_from(&sudo)
        .header("referer", "http://localhost/profile/security")
        .json(json!({ "password": chosen, "password_confirmation": chosen }))
        .header("accept", BROWSER)
        .follow_redirects()
        .await
        .assert_inertia()
        .component("vendor/authentication/Security")
        .equals("ends_agent_access", true)
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.password_changed_and_agents_ended" }),
        );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_change_before_the_setup_says_why_it_was_not_made(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada { is_admin: true }).await?;
    let session = signed_in(&app, "ada@example.com").await;
    let held_back = app
        .delete("/profile/devices")
        .with_cookies_from(&session)
        .header("accept", BROWSER)
        .await;
    held_back.assert_status(303);
    app.get("/profile/security")
        .with_cookies_from(&held_back)
        .await
        .assert_inertia()
        .flash(
            "toast",
            json!({ "type": "error", "message": "authentication.toasts.set_up_first" }),
        );
    app.get("/profile/security")
        .with_cookies_from(&held_back)
        .await
        .assert_inertia()
        .missing_flash("toast");

    // Whoever only looked around lost nothing.
    let looked = app
        .get("/home")
        .with_cookies_from(&session)
        .header("accept", BROWSER)
        .await;
    looked.assert_status(302);
    app.get("/profile/security")
        .with_cookies_from(&looked)
        .await
        .assert_inertia()
        .missing_flash("toast");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn changes_in_the_browser_go_back_with_a_toast(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let sudo = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    app.delete("/profile/devices")
        .with_cookies_from(&sudo)
        .header("referer", "http://localhost/profile/security")
        .header("accept", BROWSER)
        .follow_redirects()
        .await
        .assert_inertia()
        .component("vendor/authentication/Security")
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.other_devices_ended" }),
        );
    app.post("/forgot-password")
        .header("referer", "http://localhost/forgot-password")
        .json(json!({ "email": "nobody@example.com" }))
        .header("accept", BROWSER)
        .follow_redirects()
        .await
        .assert_inertia()
        .component("vendor/authentication/ForgotPassword")
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.reset_link_sent" }),
        );

    Ok(())
}

#[laravel::test(app = stored)]
async fn opening_a_setting_on_the_page_asks_for_sudo_first(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;
    let opened = json!({
        "registration": false,
        "email_verification": true,
        "password_reset": true,
        "two_factor": "optional",
        "managers_need_second_factor": false,
        "magic_link": "off",
        "magic_link_minutes": 10,
        "new_device_mail": true,
    });

    app.get("/super-admin/authentication")
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .component("vendor/authentication/admin/Settings")
        .equals("methods.managers_need_second_factor", true)
        .equals("action", "http://localhost/super-admin/authentication")
        .equals("confirmation.confirmed", false)
        .equals("passkeys_built", cfg!(feature = "passkeys"));
    app.get("/super-admin/authentication")
        .with_cookies_from(&session)
        .header("accept", "application/json")
        .await
        .assert_ok()
        .assert_json_path("two_factor", "optional");

    app.put("/super-admin/authentication")
        .with_cookies_from(&session)
        .json(opened.clone())
        .await
        .assert_status(423);
    let refused = app
        .put("/super-admin/authentication")
        .with_cookies_from(&session)
        .header("referer", "http://localhost/super-admin/authentication")
        .json(opened.clone())
        .header("accept", BROWSER)
        .follow_redirects()
        .await;
    refused
        .assert_inertia()
        .satisfies("errors.password", |message: String| !message.is_empty());
    assert!(app.scope(Methods::current).await?.managers_need_second_factor());

    let mut stricter = opened.clone();
    stricter["managers_need_second_factor"] = json!(true);
    stricter["magic_link_minutes"] = json!(5);
    app.put("/super-admin/authentication")
        .with_cookies_from(&session)
        .json(stricter)
        .await
        .assert_no_content();
    app.get("/super-admin/authentication")
        .with_cookies_from(&session)
        .header("accept", "application/json")
        .await
        .assert_json_path("magic_link_minutes", 5);

    let sudo = with_sudo(&app, &session).await;
    app.put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .header("referer", "http://localhost/super-admin/authentication")
        .json(opened)
        .header("accept", BROWSER)
        .follow_redirects()
        .await
        .assert_inertia()
        .equals("methods.managers_need_second_factor", false)
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.settings_saved" }),
        );
    let loosened = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(ada.id))
        .filter(SecurityEvent::kind.eq(Kind::SettingLoosened))
        .count()
        .await?;
    assert_eq!(loosened, 1, "the managers no longer need a second factor");

    app.put("/super-admin/authentication")
        .json(json!({}))
        .await
        .assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_logs_are_pages_in_the_browser(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    app.post("/login")
        .header(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        )
        .json(json!({ "email": "bob@example.com", "password": "a wrong password" }))
        .await;
    let session = signed_in(&app, "ada@example.com").await;

    app.get("/profile/security-log")
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .component("vendor/authentication/SecurityLog")
        .has_count("entries", 1)
        .equals("entries.0.kind", "signed_in")
        .equals("entries.0.by_someone_else", false)
        .equals("entries.0.browser", Value::Null)
        .equals("pages.total", 1);

    update!(ada { is_admin: true }).await?;
    db::table("authentication_two_factor")
        .insert(values! { user_id: ada.id, confirmed_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    app.get(format!("/admin/security-log?user={}", bob.id))
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .component("vendor/authentication/admin/SecurityLog")
        .equals("account", "bob@example.com")
        .has_count("entries", 1)
        .equals("entries.0.kind", "sign_in_failed")
        .equals("entries.0.browser", "Firefox / Linux");

    Ok(())
}

#[laravel::test(app = stored)]
async fn everyones_log_names_each_account_by_its_address_in_one_query(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let mail = mail::fake();
    let session = signed_in(&app, "ada@example.com").await;
    mailed::mailed::<NewDeviceSignIn>(&mail, 1).await;
    update!(ada { is_admin: true }).await?;
    db::table("authentication_two_factor")
        .insert(values! { user_id: ada.id, confirmed_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    let queries = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&queries);
    // The cache sweeps expired entries now and then, by lottery: that is no query of the page.
    db::listen(move |query| {
        let swept = query.sql.contains("cache_locks") || query.sql.contains("\"expiration\" <=");
        if !swept {
            recorded.lock().unwrap().push(query.sql.clone());
        }
    });
    let visit = async || {
        queries.lock().unwrap().clear();
        let page = app.get("/admin/security-log").with_cookies_from(&session).await;
        (page, std::mem::take(&mut *queries.lock().unwrap()))
    };

    let (_, alone) = visit().await;
    // Written straight to the log, so no work after a sign-in runs while the page is counted.
    for name in ["Bob", "Cleo", "Dan"] {
        let user = User::named(name).await?;
        db::table("authentication_events")
            .insert(values! {
                user_id: user.id,
                kind: "sign_in_failed",
                created_at: laravel::time::Timestamp::from(laravel::now()),
            })
            .await?;
    }
    let (page, with_three_more) = visit().await;

    page.assert_inertia()
        .has_count("entries", 4)
        .equals("entries.0.email", "dan@example.com")
        .equals("entries.1.email", "cleo@example.com")
        .equals("entries.2.email", "bob@example.com")
        .equals("entries.3.email", "ada@example.com");
    assert_eq!(
        with_three_more.len(),
        alone.len(),
        "three more accounts cost no query more: {with_three_more:#?} against {alone:#?}"
    );

    Ok(())
}

/// The shadcn/ui components the pages use, as an application that has them keeps them.
const SHADCN: [&str; 10] = [
    "alert",
    "badge",
    "button",
    "checkbox",
    "field",
    "input",
    "input-otp",
    "label",
    "radio-group",
    "switch",
];

/// The folder `name` of this run, so that two runs at the same moment don't empty each other's.
fn base_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()))
}

/// An application in a folder of its own.
fn in_folder(name: &str) -> Application {
    let _ = fs::remove_dir_all(base_path(name));
    common::configure()
        .with_envs([("APP_BASE_PATH", base_path(name).to_string_lossy().into_owned())])
        .create()
}

fn shadcn_components(js: &Path, names: &[&str]) -> std::io::Result<()> {
    fs::create_dir_all(js.join("components/ui"))?;
    for name in names {
        fs::write(js.join(format!("components/ui/{name}.tsx")), "export {};")?;
    }

    Ok(())
}

fn with_shadcn() -> Application {
    in_folder("authentication-ui")
}

#[laravel::test(app = with_shadcn)]
async fn the_command_writes_the_pages_and_replaces_an_older_copy(app: Application) -> laravel::Result<()> {
    let js = base_path("authentication-ui").join("resources/js");
    shadcn_components(&js, &SHADCN)?;
    let left_over = js.join("vendor/authentication/old/Removed.tsx");
    fs::create_dir_all(left_over.parent().expect("a folder"))?;
    fs::write(
        &left_over,
        "// Generated by laravel-rust-authentication 0.0.1. Don't edit this file.\n",
    )?;
    fs::write(js.join("app.tsx"), "// the application's own")?;

    app.command("authentication:ui").await.assert_successful();

    assert!(!left_over.exists());
    assert!(!js.join("vendor/authentication/old").exists());
    assert_eq!(fs::read_to_string(js.join("app.tsx"))?, "// the application's own");
    let login = fs::read_to_string(js.join("pages/vendor/authentication/Login.tsx"))?;
    assert!(
        login.starts_with("// Generated by laravel-rust-authentication "),
        "{login}"
    );
    assert_ui_current(&js);

    fs::write(js.join("vendor/authentication/i18n.ts"), "// changed by hand")?;
    let outdated = std::panic::catch_unwind(|| assert_ui_current(&js)).expect_err("a changed file");
    let message = outdated.downcast_ref::<String>().expect("a message");
    assert!(message.contains("vendor/authentication/i18n.ts"), "{message}");
    assert!(message.ends_with("Run `laravel authentication:ui`."), "{message}");

    Ok(())
}

fn without_input_otp() -> Application {
    in_folder("authentication-ui-without-input-otp")
}

#[laravel::test(app = without_input_otp)]
async fn the_command_names_the_missing_shadcn_components_and_writes_nothing(app: Application) -> laravel::Result<()> {
    let js = base_path("authentication-ui-without-input-otp").join("resources/js");
    shadcn_components(
        &js,
        &["alert", "badge", "button", "checkbox", "field", "input", "label"],
    )?;

    app.command("authentication:ui")
        .await
        .assert_failed()
        .assert_error_output_contains("input-otp, radio-group, switch")
        .assert_error_output_contains("`npx shadcn@latest add input-otp radio-group switch`");

    assert!(!js.join("pages/vendor/authentication").exists());

    Ok(())
}

fn in_german_folder() -> Application {
    let name = "authentication-ui-german";
    let _ = fs::remove_dir_all(base_path(name));
    common::configure()
        .with_envs([
            ("APP_BASE_PATH", base_path(name).to_string_lossy().into_owned()),
            ("APP_LOCALE", "de".to_owned()),
        ])
        .create()
}

#[laravel::test(app = in_german_folder)]
async fn the_command_speaks_german_where_the_installation_does(app: Application) -> laravel::Result<()> {
    let js = base_path("authentication-ui-german").join("resources/js");

    app.command("authentication:ui")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains(
            "Die Seiten von laravel-rust-authentication brauchen diese shadcn/ui-Komponenten",
        );

    shadcn_components(&js, &SHADCN)?;
    let own_page = js.join("pages/vendor/authentication/Login.tsx");
    fs::create_dir_all(own_page.parent().expect("a folder"))?;
    fs::write(&own_page, "// my own login page")?;
    app.command("authentication:ui")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains(
            "Login.tsx (beginnt nicht mit der Zeile, die sagt, dass der Befehl sie geschrieben hat)",
        )
        .assert_error_output_contains(
            "Verschiebe oder lösche es und führe `laravel authentication:ui` dann noch einmal aus.",
        );

    fs::remove_file(&own_page)?;
    app.command("authentication:ui")
        .await
        .assert_successful()
        .assert_error_output_contains("Die Seiten von laravel-rust-authentication ")
        .assert_error_output_contains(" liegen in resources/js/");

    Ok(())
}

fn with_own_files() -> Application {
    in_folder("authentication-ui-own-files")
}

#[laravel::test(app = with_own_files)]
async fn the_command_replaces_no_file_of_the_applications_own(app: Application) -> laravel::Result<()> {
    let js = base_path("authentication-ui-own-files").join("resources/js");
    shadcn_components(&js, &SHADCN)?;
    let own_page = js.join("pages/vendor/authentication/Login.tsx");
    fs::create_dir_all(own_page.parent().expect("a folder"))?;
    fs::write(&own_page, "// my own login page")?;
    let own_note = js.join("vendor/authentication/notes.md");
    fs::create_dir_all(own_note.parent().expect("a folder"))?;
    fs::write(&own_note, "mine")?;

    app.command("authentication:ui")
        .await
        .assert_failed()
        .assert_error_output_contains("pages/vendor/authentication/Login.tsx")
        .assert_error_output_contains("doesn't start with the line that says the command wrote it")
        .assert_error_output_contains("Move or delete it, then run `laravel authentication:ui` again.");

    assert_eq!(fs::read_to_string(&own_page)?, "// my own login page");
    assert!(!js.join("vendor/authentication/i18n.ts").exists());

    fs::remove_file(&own_page)?;
    app.command("authentication:ui").await.assert_successful();
    assert_eq!(fs::read_to_string(&own_note)?, "mine");

    Ok(())
}

fn with_links() -> Application {
    in_folder("authentication-ui-links")
}

#[cfg(unix)]
#[laravel::test(app = with_links)]
async fn the_command_writes_through_no_symbolic_link(app: Application) -> laravel::Result<()> {
    use std::os::unix::fs::symlink;

    let base = base_path("authentication-ui-links");
    let js = base.join("resources/js");
    shadcn_components(&js, &SHADCN)?;
    let elsewhere = base.join("elsewhere");
    fs::create_dir_all(&elsewhere)?;
    fs::create_dir_all(js.join("vendor"))?;
    symlink(&elsewhere, js.join("vendor/authentication"))?;

    app.command("authentication:ui")
        .await
        .assert_failed()
        .assert_error_output_contains("vendor/authentication (a symbolic link");

    assert_eq!(fs::read_dir(&elsewhere)?.count(), 0);
    assert!(!js.join("pages/vendor/authentication").exists());

    fs::remove_file(js.join("vendor/authentication"))?;
    let login = js.join("pages/vendor/authentication/Login.tsx");
    fs::create_dir_all(login.parent().expect("a folder"))?;
    let target = elsewhere.join("target.tsx");
    fs::write(&target, "// elsewhere")?;
    symlink(
        &target,
        js.join("pages/vendor/authentication/Login.tsx.authentication-tmp"),
    )?;

    app.command("authentication:ui")
        .await
        .assert_failed()
        .assert_error_output_contains("Login.tsx.authentication-tmp (a symbolic link");

    assert_eq!(fs::read_to_string(&target)?, "// elsewhere");
    assert!(!login.exists());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_pages_of_the_account_stay_out_of_caches_and_the_plain_history(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;

    for page in [
        "/profile/security",
        "/profile/security-log",
        "/super-admin/authentication",
    ] {
        let response = app.get(page).with_cookies_from(&session).await;
        response.assert_header("cache-control", "no-store");
        assert!(response.assert_inertia().page().encrypt_history, "{page}");
    }
    let login = app.get("/login").await;
    assert!(!login.assert_inertia().page().encrypt_history);
    assert!(
        login.assert_inertia().page().clear_history,
        "a session ended elsewhere leaves no key behind"
    );

    let signed_out = app
        .post("/logout")
        .with_cookies_from(&session)
        .header("accept", BROWSER)
        .await;
    signed_out.assert_redirect_to("/");
    let next = app.get("/login").with_cookies_from(&signed_out).await;
    assert!(
        next.assert_inertia().page().clear_history,
        "the next page drops the history's key"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn while_mail_doesnt_go_out_the_pages_offer_no_link_and_the_settings_say_why(
    app: Application,
) -> laravel::Result<()> {
    User::named("Ada").await?;
    set_methods(&app, json!({ "registration": true, "email_verification": true })).await?;
    let session = signed_in(&app, "ada@example.com").await;
    laravel::cache::put(common::MAIL_BROKEN, true, 1.hours()).await?;

    app.get("/login")
        .await
        .assert_inertia()
        .equals("forgot_password", Value::Null)
        .equals("register", Value::Null);
    app.get("/super-admin/authentication")
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .equals("mail_works", false)
        .equals("methods.registration", true);

    laravel::cache::forget(common::MAIL_BROKEN).await?;
    app.get("/super-admin/authentication")
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .equals("mail_works", true);

    Ok(())
}

#[laravel::test(app = stored)]
async fn everyones_log_page_leaves_out_an_account_hidden_from_its_reader(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let root = User::named("Root").await?;
    let bob = User::named("Bob").await?;
    let session = signed_in(&app, "ada@example.com").await;
    update!(ada { is_admin: true }).await?;
    let now = laravel::time::Timestamp::from(laravel::now());
    db::table("authentication_two_factor")
        .insert(values! { user_id: ada.id, confirmed_at: now })
        .await?;
    db::table("authentication_events")
        .insert(values! { user_id: root.id, kind: "signed_in", created_at: now })
        .await?;
    db::table("authentication_events")
        .insert(values! { user_id: bob.id, by_user_id: root.id, kind: "first_password_link_sent", created_at: now })
        .await?;

    let page = app.get("/admin/security-log").with_cookies_from(&session).await;
    page.assert_inertia()
        .has_count("entries", 2)
        .equals("entries.0.email", "bob@example.com")
        .equals("entries.0.by_someone_else", true)
        .equals("entries.1.email", "ada@example.com")
        .equals("pages.total", 2);
    page.assert_dont_see("root@example.com");
    app.get(format!("/admin/security-log?user={}", root.id))
        .with_cookies_from(&session)
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_login_after_a_reset_from_the_page_says_it_worked(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();
    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    mailed::mailed::<laravel_rust_authentication::ResetPasswordLink>(&mail, 1).await;
    let queued = mail.queued::<laravel_rust_authentication::ResetPasswordLink>();
    let text = queued.first().and_then(|queued| queued.text()).unwrap_or_default();
    let token = text
        .split_once("#token=")
        .and_then(|(_, rest)| rest.split('&').next())
        .unwrap_or_default()
        .to_owned();
    let chosen = "a new and long enough password";

    let reset = full_page::inertia_visit(app.put("/reset-password").json(json!({
        "token": token,
        "email": "ada@example.com",
        "password": chosen,
        "password_confirmation": chosen,
    })))
    .await;

    full_page::assert_full_page(&reset, "/login");
    app.get("/login")
        .with_cookies_from(&reset)
        .header("accept", BROWSER)
        .await
        .assert_inertia()
        .component("vendor/authentication/Login")
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.password_reset" }),
        );

    Ok(())
}

#[laravel::test(app = stored)]
async fn the_login_after_a_confirmed_sign_up_says_it_worked(app: Application) -> laravel::Result<()> {
    set_methods(&app, json!({ "registration": true })).await?;
    let mail = mail::fake();
    let chosen = "the password Grace chose";
    app.post("/register")
        .json(json!({ "name": "Grace", "email": "grace@example.com", "password": chosen, "password_confirmation": chosen }))
        .await
        .assert_status(202);
    let queued = mail.queued::<laravel_rust_authentication::ConfirmSignUp>();
    let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
    let token = text
        .split_once("#token=")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or_default()
        .to_owned();

    let confirmed = full_page::inertia_visit(
        app.put("/register/confirmation")
            .json(json!({ "token": token, "password": chosen })),
    )
    .await;

    full_page::assert_full_page(&confirmed, "/login");
    app.get("/login")
        .with_cookies_from(&confirmed)
        .header("accept", BROWSER)
        .await
        .assert_inertia()
        .component("vendor/authentication/Login")
        .flash(
            "toast",
            json!({ "type": "success", "message": "authentication.toasts.registered" }),
        );

    Ok(())
}

// The check for a second factor a manager has to have and the confirmation on the page read the account's second
// factors in one query between them. Without passkeys that query is the authenticator app's record, which the
// security page reads for itself as well, so only the query of both tables can be counted.
#[cfg(feature = "passkeys")]
#[laravel::test(app = stored)]
async fn a_page_reads_the_second_factors_once_for_a_request(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;
    update!(ada { is_admin: true }).await?;
    db::table("authentication_two_factor")
        .insert(values! { user_id: ada.id, confirmed_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    let reads = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&reads);
    db::listen(move |query| {
        if query.sql.contains("authentication_two_factor") && query.sql.contains("authentication_passkeys") {
            *counted.lock().unwrap() += 1;
        }
    });

    for page in ["/super-admin/authentication", "/profile/security", "/home"] {
        let response = app.get(page).with_cookies_from(&session).await;

        response.assert_ok();
        assert_eq!(std::mem::take(&mut *reads.lock().unwrap()), 1, "{page}");
    }
    app.get("/super-admin/authentication")
        .with_cookies_from(&session)
        .await
        .assert_inertia()
        .equals("confirmation.needs_code", true);

    Ok(())
}
