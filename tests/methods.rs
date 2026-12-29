//! The sign-in settings: their defaults, a setting nobody can read taken in its safe direction, and which changes open
//! something.

mod common;

use laravel::db::{self, values};
use laravel::event::{self, Event};
use laravel::testing::prelude::*;
use laravel_rust_authentication::events::{SettingLoosened, SettingsChanged};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::settings::CHANGED_MEANWHILE;
use laravel_rust_authentication::{
    LOOSENING_NEEDS_SUDO, LinkLifetime, Loosening, MagicLink, Methods, OFF_WHILE_MANAGERS_NEED_IT, TwoFactor,
};
use serde_json::{Value, json};

/// The settings as a request reads them: each request reads the store anew.
async fn read(app: &Application) -> laravel::Result<Methods> {
    app.scope(Methods::current).await
}

/// Writes the settings as a hand or another version of the package might have.
async fn store(app: &Application, value: &Value) -> laravel::Result<()> {
    read(app).await?;
    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .update(laravel::db::values! { value: value.to_string() })
        .await?;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn never_stored_they_are_the_defaults(app: Application) -> laravel::Result<()> {
    let methods = read(&app).await?;

    assert_eq!(methods, Methods::default());
    assert!(!methods.registration());
    assert_eq!(methods.two_factor(), TwoFactor::Optional);
    assert!(methods.managers_need_second_factor());
    assert_eq!(methods.magic_link(), MagicLink::Off);
    assert_eq!(methods.magic_link_minutes().as_minutes(), 10);
    assert!(methods.new_device_mail());
    assert!(!methods.passkeys());

    Ok(())
}

// Each setting is one the package acts on: a switch without a function behind it would let a super admin open
// something that isn't there, with sudo, a log entry and a mail for nothing.
#[test]
fn every_setting_is_one_the_package_acts_on() {
    let settings = serde_json::to_value(Methods::default()).unwrap_or_default();
    let mut names: Vec<&str> = settings
        .as_object()
        .into_iter()
        .flat_map(|settings| settings.keys().map(String::as_str))
        .collect();
    names.sort_unstable();

    // A build without passkeys has no switch for them.
    let expected: Vec<&str> = [
        "email_verification",
        "magic_link",
        "magic_link_minutes",
        "managers_need_second_factor",
        "new_device_mail",
        "passkeys",
        "password_reset",
        "registration",
        "social",
        "two_factor",
    ]
    .into_iter()
    .filter(|name| *name != "passkeys" || cfg!(feature = "passkeys"))
    .collect();
    assert_eq!(names, expected);
}

#[laravel::test(app = common::create)]
async fn an_unreadable_setting_keeps_the_manager_rule_on(app: Application) -> laravel::Result<()> {
    store(
        &app,
        &json!({ "managers_need_second_factor": "maybe", "registration": true, "email_verification": true }),
    )
    .await?;

    let methods = read(&app).await?;
    assert!(methods.managers_need_second_factor());
    assert!(methods.registration(), "a setting that reads stays as stored");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn each_unreadable_setting_is_taken_in_its_safe_direction(app: Application) -> laravel::Result<()> {
    store(
        &app,
        &json!({
            "registration": "yes",
            "two_factor": "sometimes",
            "magic_link": "all",
            "new_device_mail": null,
            "email_verification": "no",
        }),
    )
    .await?;

    let methods = read(&app).await?;
    assert!(!methods.registration());
    assert_eq!(methods.two_factor(), TwoFactor::Required);
    assert_eq!(methods.magic_link(), MagicLink::Off);
    assert!(methods.new_device_mail());
    assert!(methods.email_verification());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn minutes_outside_five_to_fifteen_fall_back_to_ten(app: Application) -> laravel::Result<()> {
    for (stored, minutes) in [
        (json!(30), 10),
        (json!(4), 10),
        (json!(-1), 10),
        (json!("12"), 10),
        (json!(12), 12),
        (json!(5), 5),
        (json!(15), 15),
    ] {
        store(&app, &json!({ "magic_link_minutes": stored })).await?;
        assert_eq!(read(&app).await?.magic_link_minutes().as_minutes(), minutes, "{stored}");
    }

    assert_eq!(LinkLifetime::minutes(4), None);
    assert_eq!(LinkLifetime::minutes(16), None);
    assert_eq!(LinkLifetime::minutes(15).map(LinkLifetime::as_minutes), Some(15));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn registration_without_email_verification_is_closed(app: Application) -> laravel::Result<()> {
    store(&app, &json!({ "registration": true, "email_verification": false })).await?;

    let methods = read(&app).await?;
    assert!(!methods.registration());
    assert!(!methods.email_verification());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn settings_of_the_wrong_shape_close_everything(app: Application) -> laravel::Result<()> {
    store(&app, &json!([{ "magic_link": "everyone" }])).await?;

    let methods = read(&app).await?;
    assert_eq!(methods.two_factor(), TwoFactor::Required);
    assert_eq!(methods.magic_link(), MagicLink::Off);
    assert!(methods.managers_need_second_factor());
    assert!(!methods.registration());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn settings_stored_once_and_gone_close_everything(app: Application) -> laravel::Result<()> {
    store(&app, &json!({ "two_factor": "optional", "magic_link": "everyone" })).await?;
    assert_eq!(read(&app).await?.magic_link(), MagicLink::Everyone);

    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .delete()
        .await?;

    let methods = read(&app).await?;
    assert_eq!(methods.two_factor(), TwoFactor::Required);
    assert_eq!(methods.magic_link(), MagicLink::Off);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_second_factor_stored_as_off_while_managers_need_one_is_taken_as_optional(
    app: Application,
) -> laravel::Result<()> {
    store(
        &app,
        &json!({ "two_factor": "off", "managers_need_second_factor": true }),
    )
    .await?;

    let methods = read(&app).await?;
    assert_eq!(methods.two_factor(), TwoFactor::Optional);
    assert!(methods.managers_need_second_factor());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_setting_a_later_version_added_is_its_default(app: Application) -> laravel::Result<()> {
    store(&app, &json!({ "two_factor": "optional" })).await?;

    let methods = read(&app).await?;
    assert!(methods.managers_need_second_factor());
    assert!(methods.new_device_mail());
    assert_eq!(methods.magic_link_minutes(), LinkLifetime::RECOMMENDED);

    Ok(())
}

#[test]
fn loosens_names_every_loosening() {
    let before = Methods::default();
    let after = before
        .clone()
        .with_two_factor(TwoFactor::Optional)
        .with_managers_need_second_factor(false)
        .with_magic_link(MagicLink::Everyone)
        .with_magic_link_minutes(LinkLifetime::minutes(15).expect("15 minutes"))
        .with_registration(true)
        .with_new_device_mail(false);
    let required = before.clone().with_two_factor(TwoFactor::Required);

    assert_eq!(
        after.loosens(&required),
        [
            Loosening::SecondFactorNoLongerRequired,
            Loosening::ManagersNoLongerNeedSecondFactor,
            Loosening::MagicLinkForEveryone,
            Loosening::MagicLinkLongerThanRecommended,
            Loosening::RegistrationOpened,
            Loosening::NewDeviceMailOff,
        ]
    );
    let off = before.clone().with_two_factor(TwoFactor::Off);
    assert_eq!(
        off.loosens(&required),
        [Loosening::SecondFactorNoLongerRequired, Loosening::SecondFactorOff]
    );
    assert_eq!(off.loosens(&before), [Loosening::SecondFactorOff]);
    assert_eq!(before.loosens(&off), [], "switching it back on opens nothing");
}

#[test]
fn tightening_is_no_loosening() {
    let open = Methods::default()
        .with_managers_need_second_factor(false)
        .with_magic_link(MagicLink::Everyone)
        .with_magic_link_minutes(LinkLifetime::minutes(15).expect("15 minutes"));

    let tight = open
        .clone()
        .with_two_factor(TwoFactor::Required)
        .with_managers_need_second_factor(true)
        .with_magic_link(MagicLink::WithSecondFactor)
        .with_magic_link_minutes(LinkLifetime::minutes(12).expect("12 minutes"));

    assert_eq!(tight.loosens(&open), []);
    assert_eq!(open.loosens(&open), []);

    let shorter_but_long = open
        .clone()
        .with_magic_link_minutes(LinkLifetime::minutes(13).expect("13 minutes"));
    assert_eq!(
        shorter_but_long.loosens(&open),
        [],
        "shortening a long lifetime opens nothing new"
    );
}

#[laravel::test(app = common::create)]
async fn a_stored_value_that_is_no_json_closes_everything(app: Application) -> laravel::Result<()> {
    for raw in ["{not json", "", "\"{\\\"magic_link\\\":\\\"everyone\\\"}\""] {
        read(&app).await?;
        laravel::db::table("features")
            .filter(laravel::db::col("name").eq("authentication_methods"))
            .update(laravel::db::values! { value: raw })
            .await?;

        let methods = read(&app).await?;
        assert_eq!(methods.two_factor(), TwoFactor::Required, "{raw:?}");
        assert_eq!(methods.magic_link(), MagicLink::Off, "{raw:?}");
        assert!(!methods.registration(), "{raw:?}");
    }

    Ok(())
}

#[test]
fn registration_and_email_verification_change_together() {
    let open = Methods::default()
        .with_email_verification(false)
        .with_registration(true);
    assert!(open.registration() && open.email_verification());

    let unverified = open.clone().with_email_verification(false);
    assert!(!unverified.registration() && !unverified.email_verification());
}

async fn signed_in_with_sudo(app: &Application) -> laravel::testing::TestResponse {
    let signed_in = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": common::PASSWORD }))
        .await;
    let confirmed = app
        .post("/profile/confirm-password")
        .with_cookies_from(&signed_in)
        .json(json!({ "password": common::PASSWORD }))
        .await;
    confirmed.assert_no_content();
    confirmed
}

#[laravel::test(app = common::create)]
async fn whom_the_application_lets_not_change_them_finds_no_settings(app: Application) -> laravel::Result<()> {
    let eve = common::User::named("Eve").await?;
    let before = read(&app).await?.registration();

    app.get("/super-admin/authentication")
        .header("accept", "application/json")
        .await
        .assert_unauthorized();
    app.get("/super-admin/authentication")
        .header("accept", "application/json")
        .acting_as(&eve)
        .await
        .assert_not_found();
    app.put("/super-admin/authentication")
        .header("accept", "application/json")
        .acting_as(&eve)
        .json(json!({ "registration": !before }))
        .await
        .assert_not_found();
    assert_eq!(read(&app).await?.registration(), before);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn turning_the_manager_rule_off_needs_sudo_and_is_logged(app: Application) -> laravel::Result<()> {
    let ada = common::User::named("Ada").await?;
    let signed_in = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": common::PASSWORD }))
        .await;
    app.post("/settings/managers-rule-off")
        .with_cookies_from(&signed_in)
        .json(json!({}))
        .await
        .assert_status(423);
    assert!(read(&app).await?.managers_need_second_factor());
    let events = event::fake();

    let saved = app
        .post("/settings/managers-rule-off")
        .with_cookies_from(&signed_in_with_sudo(&app).await)
        .json(json!({}))
        .await;

    saved.assert_no_content();
    assert!(!read(&app).await?.managers_need_second_factor());
    events.assert_dispatched_where::<SettingLoosened>(|event| {
        event.what == Loosening::ManagersNoLongerNeedSecondFactor && event.by == ada.id
    });
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::SettingLoosened))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 1);

    Ok(())
}

/// `Methods::update` after sudo logs and tells what opens, as `save` does, and nothing for what it closes.
#[laravel::test(app = common::create)]
async fn a_change_onto_the_held_settings_after_sudo_logs_what_it_opens(app: Application) -> laravel::Result<()> {
    let ada = common::User::named("Ada").await?;
    let sudo = signed_in_with_sudo(&app).await;
    let events = event::fake();
    let loosened = async || {
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(Kind::SettingLoosened))
            .filter(SecurityEvent::user_id.eq(ada.id))
            .count()
            .await
    };

    app.post("/settings/held/password-reset-off")
        .with_cookies_from(&sudo)
        .json(json!({}))
        .await
        .assert_no_content();
    assert!(!read(&app).await?.password_reset());
    events.assert_not_dispatched::<SettingLoosened>();
    assert_eq!(loosened().await?, 0, "closing logs nothing");

    app.post("/settings/held/password-reset-on")
        .with_cookies_from(&sudo)
        .json(json!({}))
        .await
        .assert_no_content();
    assert!(read(&app).await?.password_reset());
    events.assert_dispatched_times::<SettingLoosened>(1);
    events.assert_dispatched_where::<SettingLoosened>(|event| {
        event.what == Loosening::PasswordResetOn && event.by == ada.id
    });
    assert_eq!(loosened().await?, 1);

    Ok(())
}

// A client written for 0.1.0 doesn't know the settings of the sign-in links: what it saves leaves them as they are.
#[laravel::test(app = common::create)]
async fn saving_without_the_sign_in_link_settings_keeps_them(app: Application) -> laravel::Result<()> {
    common::User::named("Ada").await?;
    let sudo = signed_in_with_sudo(&app).await;
    let mut settings = json!({
        "registration": false,
        "email_verification": true,
        "password_reset": true,
        "two_factor": "optional",
        "managers_need_second_factor": true,
        "magic_link": "everyone",
        "magic_link_minutes": 12,
        "new_device_mail": true,
    });
    app.put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .json(settings.clone())
        .await
        .assert_no_content();

    if let Some(settings) = settings.as_object_mut() {
        settings.remove("magic_link");
        settings.remove("magic_link_minutes");
        settings.insert("password_reset".to_owned(), json!(false));
    }
    app.put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .json(settings)
        .await
        .assert_no_content();

    let methods = read(&app).await?;
    assert!(!methods.password_reset());
    assert_eq!(methods.magic_link(), MagicLink::Everyone);
    assert_eq!(
        methods.magic_link_minutes(),
        LinkLifetime::minutes(12).expect("12 minutes")
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn mcp_cannot_turn_the_manager_rule_off(app: Application) -> laravel::Result<()> {
    common::User::named("Ada").await?;
    let session = signed_in_with_sudo(&app).await;

    let refused = app
        .post("/api-tool/settings/managers-rule-off")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;

    refused.assert_forbidden().assert_see(LOOSENING_NEEDS_SUDO);
    assert!(read(&app).await?.managers_need_second_factor());
    assert_eq!(
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(Kind::SettingLoosened))
            .count()
            .await?,
        0
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_token_may_make_sign_in_stricter(app: Application) -> laravel::Result<()> {
    common::User::named("Ada").await?;
    let session = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": common::PASSWORD }))
        .await;

    app.post("/api-tool/settings/two-factor-required")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_no_content();

    assert_eq!(read(&app).await?.two_factor(), TwoFactor::Required);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_token_can_neither_open_registration_nor_switch_the_new_device_mail_off(
    app: Application,
) -> laravel::Result<()> {
    let opened = Methods::default().with_registration(true);
    let quiet = Methods::default().with_new_device_mail(false);

    let registration = app.scope(async move || opened.save_without_sudo().await).await;
    let mail = app.scope(async move || quiet.save_without_sudo().await).await;

    assert!(registration.is_err());
    assert!(mail.is_err());
    let methods = read(&app).await?;
    assert!(!methods.registration());
    assert!(methods.new_device_mail());

    Ok(())
}

// The mailbox alone then opens an account without a second factor, so only a person who confirmed who they are
// switches resetting back on.
#[laravel::test(app = common::create)]
async fn a_token_can_switch_resetting_off_but_not_back_on(app: Application) -> laravel::Result<()> {
    let off = Methods::default().with_password_reset(false);
    let on = Methods::default();

    app.scope(async || off.clone().save_without_sudo().await).await?;
    let refused = app.scope(async || on.clone().save_without_sudo().await).await;

    assert!(refused.is_err());
    assert!(!read(&app).await?.password_reset());
    assert_eq!(off.loosens(&on), []);
    assert_eq!(on.loosens(&off), [Loosening::PasswordResetOn]);

    Ok(())
}

// Email verification guards registration only, and switching it off closes registration: nothing opens, so a token
// may do it. The sign-up itself answers as while registration is closed.
#[laravel::test(app = common::create)]
async fn switching_email_verification_off_closes_registration_and_opens_nothing(
    app: Application,
) -> laravel::Result<()> {
    let sign_up = json!({
        "name": "Grace", "email": "grace@example.com",
        "password": "a long enough password", "password_confirmation": "a long enough password",
    });
    app.scope(Methods::current).await?;
    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .update(laravel::db::values! { value: json!({ "registration": true, "email_verification": true }).to_string() })
        .await?;
    app.post("/register").json(sign_up.clone()).await.assert_status(202);
    let open = read(&app).await?;
    let unverified = open.clone().with_email_verification(false);
    assert!(!unverified.registration(), "switching it off closes registration");

    app.scope(async || unverified.clone().save_without_sudo().await).await?;

    let methods = read(&app).await?;
    assert!(!methods.email_verification());
    assert!(!methods.registration());
    assert_eq!(unverified.loosens(&open), []);
    app.post("/register").json(sign_up).await.assert_not_found();
    let reopened = methods.clone().with_registration(true);
    assert!(
        reopened.email_verification(),
        "opening registration switches it back on"
    );
    assert_eq!(reopened.loosens(&methods), [Loosening::RegistrationOpened]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn while_mail_doesnt_go_out_resetting_and_registering_are_off(app: Application) -> laravel::Result<()> {
    common::User::named("Ada").await?;
    app.scope(Methods::current).await?;
    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .update(laravel::db::values! { value: json!({ "registration": true, "email_verification": true }).to_string() })
        .await?;
    laravel::cache::put(common::MAIL_BROKEN, true, 1.hours()).await?;

    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_not_found();
    app.post("/register")
        .json(json!({
            "name": "Bob",
            "email": "bob@example.com",
            "password": "a long enough sentence of words",
            "password_confirmation": "a long enough sentence of words",
        }))
        .await
        .assert_not_found();
    let stored = read(&app).await?;
    assert!(
        stored.registration() && stored.password_reset(),
        "the settings stay as they were"
    );

    laravel::cache::forget(common::MAIL_BROKEN).await?;
    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);

    Ok(())
}

/// Every setting as the form sends them, with the second factor and the rule for managers as given.
fn form(two_factor: &str, managers: bool) -> Value {
    json!({
        "registration": false,
        "email_verification": true,
        "password_reset": true,
        "two_factor": two_factor,
        "managers_need_second_factor": managers,
        "magic_link": "off",
        "magic_link_minutes": 10,
        "new_device_mail": true,
    })
}

async fn loosened(by: i64) -> laravel::Result<u64> {
    SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::SettingLoosened))
        .filter(SecurityEvent::user_id.eq(by))
        .count()
        .await
}

#[laravel::test(app = common::create)]
async fn switching_the_second_factor_off_needs_sudo_and_never_strands_the_managers(
    app: Application,
) -> laravel::Result<()> {
    let ada = common::User::named("Ada").await?;
    let signed_in = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": common::PASSWORD }))
        .await;

    // Off is an opening: without sudo it waits for the password.
    app.put("/super-admin/authentication")
        .with_cookies_from(&signed_in)
        .json(form("off", false))
        .await
        .assert_status(423);
    assert_eq!(read(&app).await?.two_factor(), TwoFactor::Optional);

    // ...with sudo, off is refused while managers need a second factor, since none of them could set one up.
    let sudo = signed_in_with_sudo(&app).await;
    let events = event::fake();
    let stranding = app
        .put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .json(form("off", true))
        .await;
    stranding.assert_unprocessable();
    assert_eq!(stranding.json()["errors"]["two_factor"][0], OFF_WHILE_MANAGERS_NEED_IT);
    assert_eq!(read(&app).await?.two_factor(), TwoFactor::Optional);
    assert_eq!(loosened(ada.id).await?, 0);
    events.assert_not_dispatched::<SettingLoosened>();

    // ...and goes through once the rule is off too, both openings logged and announced.
    app.put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .json(form("off", false))
        .await
        .assert_no_content();
    let methods = read(&app).await?;
    assert_eq!(methods.two_factor(), TwoFactor::Off);
    assert!(!methods.managers_need_second_factor());
    assert_eq!(loosened(ada.id).await?, 2);
    events.assert_dispatched_where::<SettingLoosened>(|event| {
        event.what == Loosening::SecondFactorOff && event.by == ada.id
    });
    events.assert_dispatched_where::<SettingLoosened>(|event| {
        event.what == Loosening::ManagersNoLongerNeedSecondFactor && event.by == ada.id
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_token_cannot_switch_the_second_factor_off(app: Application) -> laravel::Result<()> {
    // The rule for managers already off, so that switching the second factor off is the only opening.
    store(
        &app,
        &json!({ "two_factor": "optional", "managers_need_second_factor": false }),
    )
    .await?;
    let off = Methods::default()
        .with_managers_need_second_factor(false)
        .with_two_factor(TwoFactor::Off);

    let refused = app.scope(async move || off.save_without_sudo().await).await;

    assert!(refused.is_err());
    assert_eq!(read(&app).await?.two_factor(), TwoFactor::Optional);

    Ok(())
}

/// The settings as the page sends them, with registration and the magic links as given.
fn page_settings(registration: bool, magic_link: &str) -> Value {
    json!({
        "registration": registration,
        "email_verification": true,
        "password_reset": true,
        "two_factor": "optional",
        "managers_need_second_factor": true,
        "magic_link": magic_link,
        "magic_link_minutes": 10,
        "new_device_mail": true,
        "passkeys": false,
    })
}

#[laravel::test(app = common::create)]
async fn the_page_saves_who_signs_in_with_a_link_and_opening_it_needs_sudo(app: Application) -> laravel::Result<()> {
    let ada = common::User::named("Ada").await?;
    let eve = common::User::named("Eve").await?;
    let with_minutes = |magic_link: &str, minutes: u8| {
        let mut settings = page_settings(false, magic_link);
        settings["magic_link_minutes"] = json!(minutes);
        settings
    };
    let put = |settings: Value| {
        app.put("/super-admin/authentication")
            .header("accept", "application/json")
            .json(settings)
    };

    put(with_minutes("everyone", 15)).await.assert_unauthorized();
    put(with_minutes("everyone", 15))
        .acting_as(&eve)
        .await
        .assert_not_found();
    put(with_minutes("everyone", 16))
        .acting_as(&ada)
        .await
        .assert_unprocessable()
        .assert_invalid(&["magic_link_minutes"]);
    put(with_minutes("all", 10))
        .acting_as(&ada)
        .await
        .assert_unprocessable()
        .assert_invalid(&["magic_link"]);
    put(with_minutes("everyone", 10))
        .acting_as(&ada)
        .await
        .assert_status(423);
    put(with_minutes("with_second_factor", 15))
        .acting_as(&ada)
        .await
        .assert_status(423);
    assert_eq!(read(&app).await?.magic_link(), MagicLink::Off);

    put(with_minutes("with_second_factor", 5))
        .acting_as(&ada)
        .await
        .assert_no_content();
    let methods = read(&app).await?;
    assert_eq!(methods.magic_link(), MagicLink::WithSecondFactor);
    assert_eq!(methods.magic_link_minutes().as_minutes(), 5);

    put(with_minutes("everyone", 15))
        .with_cookies_from(&signed_in_with_sudo(&app).await)
        .await
        .assert_no_content();
    let methods = read(&app).await?;
    assert_eq!(methods.magic_link(), MagicLink::Everyone);
    assert_eq!(methods.magic_link_minutes().as_minutes(), 15);
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::SettingLoosened))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_saved_change_is_dispatched_with_the_settings_before_and_after(app: Application) -> laravel::Result<()> {
    common::User::named("Ada").await?;
    let sudo = signed_in_with_sudo(&app).await;
    let events = event::fake();

    app.put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .json(page_settings(true, "with_second_factor"))
        .await
        .assert_no_content();
    app.put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .json(page_settings(true, "with_second_factor"))
        .await
        .assert_no_content();

    events.assert_dispatched_times::<SettingsChanged>(1);
    events.assert_dispatched_where::<SettingsChanged>(|changed| {
        changed.before == Methods::default()
            && changed.after
                == Methods::default()
                    .with_registration(true)
                    .with_magic_link(MagicLink::WithSecondFactor)
    });
    // The settings an audit log writes down are switches and choices only, never a secret.
    for changed in events.dispatched::<SettingsChanged>() {
        for settings in [&changed.before, &changed.after] {
            let serde_json::Value::Object(fields) = serde_json::to_value(settings)? else {
                panic!("the settings are an object");
            };
            for (field, value) in fields {
                assert!(
                    value.is_boolean()
                        || value.is_u64()
                        || (field == "social" && value.is_object())
                        || ["off", "optional", "required", "with_second_factor", "everyone"]
                            .contains(&value.as_str().unwrap_or_default()),
                    "{field}: {value}"
                );
            }
        }
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_change_saved_without_sudo_is_dispatched_and_a_refused_one_is_not(app: Application) -> laravel::Result<()> {
    let events = event::fake();
    let stricter = Methods::default().with_two_factor(TwoFactor::Required);
    let opening = Methods::default().with_registration(true);

    app.scope(async move || stricter.save_without_sudo().await).await?;
    let refused = app.scope(async move || opening.save_without_sudo().await).await;

    assert!(refused.is_err());
    events.assert_dispatched_times::<SettingsChanged>(1);
    events.assert_dispatched_where::<SettingsChanged>(|changed| {
        changed.before.two_factor() == TwoFactor::Optional && changed.after.two_factor() == TwoFactor::Required
    });

    Ok(())
}

/// An installation whose listener of [`SettingsChanged`] fails, with its settings in the database, which a transaction
/// rolls back.
fn refusing_settings() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            events.listen_at_dispatch(async |_: Event<SettingsChanged>| -> laravel::Result<()> {
                Err(laravel::abort_with(500, "the listener refuses"))
            });
        })
        .create()
}

#[laravel::test(app = refusing_settings)]
async fn a_failing_listener_leaves_the_settings_as_they_were(app: Application) -> laravel::Result<()> {
    common::User::named("Ada").await?;
    let sudo = signed_in_with_sudo(&app).await;
    let stricter = Methods::default().with_two_factor(TwoFactor::Required);

    let by_token = app.scope(async move || stricter.save_without_sudo().await).await;
    let by_page = app
        .put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .json(json!({
            "registration": true,
            "email_verification": true,
            "password_reset": true,
            "two_factor": "off",
            "managers_need_second_factor": false,
            "new_device_mail": true,
        }))
        .await;

    assert!(by_token.is_err_and(|error| error.to_string().contains("the listener refuses")));
    by_page.assert_server_error();
    assert_eq!(read(&app).await?, Methods::default());
    assert_eq!(
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(Kind::SettingLoosened))
            .count()
            .await?,
        0
    );

    Ok(())
}

/// Ada's session with sudo, on settings another super admin saved after her page showed them.
async fn on_a_page_from_before(app: &Application, now: Methods) -> laravel::Result<laravel::testing::TestResponse> {
    let sudo = signed_in_with_sudo(app).await;
    store(app, &serde_json::to_value(now)?).await?;

    Ok(sudo)
}

// Bob closes registration while Ada has the page open. She changes only how long a link works, and has sudo, so nothing
// would stop her save from opening it again.
#[laravel::test(app = common::create)]
async fn a_change_of_one_setting_leaves_what_another_closed_meanwhile(app: Application) -> laravel::Result<()> {
    let ada = common::User::named("Ada").await?;
    store(&app, &serde_json::to_value(Methods::default().with_registration(true))?).await?;
    let sudo = on_a_page_from_before(&app, Methods::default().with_registration(false)).await?;

    app.put("/super-admin/authentication")
        .with_cookies_from(&sudo)
        .json(json!({ "magic_link_minutes": 5, "magic_link_minutes_seen": 10 }))
        .await
        .assert_no_content();

    let methods = read(&app).await?;
    assert!(!methods.registration(), "it stays closed");
    assert_eq!(methods.magic_link_minutes().as_minutes(), 5);
    assert_eq!(loosened(ada.id).await?, 0);

    Ok(())
}

// Ada makes a setting stricter than her page shows it, which Bob made stricter still: her choice would open it again.
#[laravel::test(app = common::create)]
async fn a_choice_made_on_an_older_state_is_refused(app: Application) -> laravel::Result<()> {
    let ada = common::User::named("Ada").await?;
    let bobs = Methods::default()
        .with_two_factor(TwoFactor::Required)
        .with_magic_link(MagicLink::Off)
        .with_magic_link_minutes(LinkLifetime::minutes(5).expect("5 minutes"));
    let sudo = on_a_page_from_before(&app, bobs.clone()).await?;
    // Bob requires a second factor of everyone.
    db::table("authentication_two_factor")
        .insert(values! { user_id: ada.id, confirmed_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    let put = |settings: Value| {
        app.put("/super-admin/authentication")
            .with_cookies_from(&sudo)
            .json(settings)
    };

    for (setting, seen, chosen) in [
        ("two_factor", json!("off"), json!("optional")),
        ("magic_link", json!("everyone"), json!("with_second_factor")),
        ("magic_link_minutes", json!(15), json!(12)),
    ] {
        let choice = |seen: &Value| json!({ setting: chosen.clone(), format!("{setting}_seen"): seen });
        put(choice(&seen))
            .await
            .assert_invalid_messages(&[(setting, CHANGED_MEANWHILE)]);
        assert_eq!(read(&app).await?, bobs, "{setting}");
        let stored = serde_json::to_value(&bobs)?;
        put(choice(&stored[setting])).await.assert_no_content();
        store(&app, &stored).await?;
    }

    // Both chose the same: nothing is left to ask.
    put(json!({ "two_factor": "required", "two_factor_seen": "off" }))
        .await
        .assert_no_content();

    Ok(())
}
