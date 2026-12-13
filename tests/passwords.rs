//! A forgotten password: the link in the mail, choosing the new password with it, and what that ends.

mod common;
mod full_page;
mod mailed;

use common::{PASSWORD, User};
use laravel::event::{self, Event};
use laravel::mail;
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_authentication::events::{FirstPasswordLinkSent, FirstPasswordLinkShown, PasswordChanged};
use laravel_rust_authentication::passwords::{INVALID_FIRST_PASSWORD_LINK, INVALID_LINK};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::{PasswordChangedNotice, ResetPasswordLink};
use laravel_rust_localization::LocalizationExt;
use serde_json::json;

const NEW_PASSWORD: &str = "a new and long enough password";

async fn forgot(app: &Application, email: &str) -> TestResponse {
    app.post("/forgot-password").json(json!({ "email": email })).await
}

/// The token and the address in the fragment of the link the last mail holds.
fn fragment(mail: &mail::MailFake) -> (String, String) {
    let queued = mail.queued::<ResetPasswordLink>();
    let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
    let link = text
        .split_whitespace()
        .find(|word| word.starts_with("http"))
        .unwrap_or_default();
    let (_, fragment) = link.split_once('#').unwrap_or_default();
    let pairs: Vec<(String, String)> = form_urlencoded::parse(fragment.as_bytes()).into_owned().collect();
    let value = |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .map_or_default(|(_, value)| value.clone())
    };

    (value("token"), value("email"))
}

async fn reset(app: &Application, token: &str, email: &str, password: &str) -> TestResponse {
    app.put("/reset-password")
        .json(json!({ "token": token, "email": email, "password": password, "password_confirmation": password }))
        .await
}

#[laravel::test(app = common::create)]
async fn reset_link_carries_token_and_email_only_in_the_fragment(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();

    forgot(&app, "ada@example.com").await.assert_status(202);
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;

    mail.assert_queued_where::<ResetPasswordLink>(|queued| {
        queued.has_to("ada@example.com")
            && queued.text().is_some_and(|text| {
                text.contains("http://localhost/reset-password#token=")
                    && text.contains("&email=ada%40example.com")
                    && !text.contains("first=")
                    && !text.contains('?')
                    && text.contains("security@example.com")
            })
    });
    let (token, email) = fragment(&mail);
    assert_eq!(token.len(), 43, "256 bits as URL-safe Base64");
    assert_eq!(email, "ada@example.com");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn reset_link_ignores_the_host_header(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();

    app.post("/forgot-password")
        .header("host", "evil.example")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;

    mail.assert_queued_where::<ResetPasswordLink>(|queued| {
        queued
            .text()
            .is_some_and(|text| text.contains("http://localhost/reset-password#") && !text.contains("evil"))
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn every_address_gets_the_same_answer(app: Application) -> laravel::Result<()> {
    let mut eve = User::named("Eve").await?;
    update!(eve { is_active: false }).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    forgot(&app, "nobody@example.com").await.assert_status(202);
    forgot(&app, "eve@example.com").await.assert_status(202);
    // Ada's link goes out after theirs were dealt with.
    forgot(&app, "ada@example.com").await.assert_status(202);
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    laravel::task::sleep(50.milliseconds()).await;

    mail.assert_queued_times::<ResetPasswordLink>(1);
    mail.assert_queued_where::<ResetPasswordLink>(|queued| queued.has_to("ada@example.com"));

    Ok(())
}

// A reset link works in any browser, so whoever asks for one doesn't choose its language, unlike a link to sign in.
#[laravel::test(app = common::create)]
async fn a_reset_link_speaks_the_accounts_language_whatever_the_request_asks_for(
    app: Application,
) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada { locale: "" }).await?;
    let mail = mail::fake();

    app.post("/forgot-password")
        .header("accept-language", "de")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;

    mail.assert_queued_where::<ResetPasswordLink>(|queued| queued.subject() == "Choose a new password");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn reset_with_other_letter_case(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let mail = mail::fake();

    forgot(&app, " ADA@Example.com ").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, _) = fragment(&mail);

    reset(&app, &token, "Ada@EXAMPLE.com", NEW_PASSWORD)
        .await
        .assert_no_content();
    let stored = User::find(ada.id).await?.map(|user| user.password);
    assert!(laravel::hash::check(NEW_PASSWORD, stored.as_ref().map_or("", |hash| hash.as_str())).await);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_reset_ends_every_session_signs_nobody_in_and_tells_the_owner(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let elsewhere = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    let mail = mail::fake();
    let events = event::fake();
    forgot(&app, "ada@example.com").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, email) = fragment(&mail);

    let done = reset(&app, &token, &email, NEW_PASSWORD).await;

    done.assert_no_content().assert_guest();
    assert!(
        done.cookie("authentication_device").is_some(),
        "this browser is a known device"
    );
    app.get("/home")
        .with_cookies_from(&elsewhere)
        .await
        .assert_redirect_to("/login");
    events.assert_dispatched_where::<PasswordChanged>(|event| event.user_id == ada.id && event.by_link);
    mail.assert_queued_where::<PasswordChangedNotice>(|queued| {
        queued.has_to("ada@example.com") && queued.text().is_some_and(|text| text.contains("security@example.com"))
    });
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::PasswordReset))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_link_works_once_and_only_for_its_address(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    User::named("Bob").await?;
    let mail = mail::fake();
    forgot(&app, "ada@example.com").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, email) = fragment(&mail);

    reset(&app, &token, "bob@example.com", NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);
    reset(&app, "a-guessed-token", &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);
    reset(&app, &token, &email, NEW_PASSWORD).await.assert_no_content();
    reset(&app, &token, &email, "yet another long enough password")
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_link_expires_after_an_hour(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();
    forgot(&app, "ada@example.com").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, email) = fragment(&mail);

    app.travel(61.minutes());

    reset(&app, &token, &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_deactivated_account_gets_no_new_password(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let mail = mail::fake();
    forgot(&app, "ada@example.com").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, email) = fragment(&mail);
    update!(ada { is_active: false }).await?;

    reset(&app, &token, &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_reset_lifts_the_password_lock(app: Application) -> laravel::Result<()> {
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
    let mail = mail::fake();
    forgot(&app, "ada@example.com").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, email) = fragment(&mail);

    reset(&app, &token, &email, NEW_PASSWORD).await.assert_no_content();

    app.post("/login")
        .with_ip([203, 0, 113, 50])
        .json(json!({ "email": "ada@example.com", "password": NEW_PASSWORD }))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_new_password_has_fifteen_characters_and_is_typed_twice(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();
    forgot(&app, "ada@example.com").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, email) = fragment(&mail);

    reset(&app, &token, &email, "fourteen chars")
        .await
        .assert_invalid(&["password"]);
    app.put("/reset-password")
        .json(json!({ "token": token, "email": email, "password": NEW_PASSWORD, "password_confirmation": "another" }))
        .await
        .assert_invalid(&["password"]);
    app.put("/reset-password")
        .json(json!({}))
        .await
        .assert_invalid(&["token", "email", "password"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn six_requests_a_minute_from_one_client(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    for _ in 0..6 {
        forgot(&app, "nobody@example.com").await.assert_status(202);
    }
    forgot(&app, "nobody@example.com").await.assert_status(429);

    for _ in 0..6 {
        reset(&app, "a-guessed-token", "nobody@example.com", NEW_PASSWORD)
            .await
            .assert_status(422);
    }
    reset(&app, "a-guessed-token", "nobody@example.com", NEW_PASSWORD)
        .await
        .assert_status(429);

    Ok(())
}

// One person's typing errors or a guesser behind the same IP, an office or a shared network, hold up nobody else: the
// budget of six is per address and client, the one of the client alone is 30.
#[laravel::test(app = common::create)]
async fn a_client_runs_out_per_address_before_it_runs_out_for_everyone(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    for _ in 0..6 {
        forgot(&app, "nobody@example.com").await;
    }
    forgot(&app, "nobody@example.com").await.assert_status(429);
    for number in 0..24 {
        forgot(&app, &format!("person{number}@example.com"))
            .await
            .assert_status(202);
    }
    forgot(&app, "person24@example.com").await.assert_status(429);

    Ok(())
}

// A connection over IPv6 gets a whole /64: changing the rest of the address is no new client.
#[laravel::test(app = common::create)]
async fn the_addresses_of_one_ipv6_network_are_one_client(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    let from = |host: u16| std::net::Ipv6Addr::new(0x2001, 0xdb8, 0x1, 0x2, 0, 0, 0, host);
    for host in 1..=6 {
        app.post("/forgot-password")
            .with_ip(from(host))
            .json(json!({ "email": "nobody@example.com" }))
            .await
            .assert_status(202);
    }
    app.post("/forgot-password")
        .with_ip(from(7))
        .json(json!({ "email": "nobody@example.com" }))
        .await
        .assert_status(429);
    app.post("/forgot-password")
        .with_ip(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0x1, 0x3, 0, 0, 0, 1))
        .json(json!({ "email": "nobody@example.com" }))
        .await
        .assert_status(202);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn switched_off_resets_are_not_there(app: Application) -> laravel::Result<()> {
    app.scope(laravel_rust_authentication::Methods::current).await?;
    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .update(laravel::db::values! { value: json!({ "password_reset": false }).to_string() })
        .await?;

    forgot(&app, "ada@example.com").await.assert_not_found();
    reset(&app, "token", "ada@example.com", NEW_PASSWORD)
        .await
        .assert_not_found();

    Ok(())
}

#[test]
fn no_route_takes_a_token_in_its_path() {
    let app = common::application().create();

    for route in app.routes().iter() {
        assert!(!route.uri.contains("token"), "{} takes a token in its path", route.uri);
    }
}

const WEAKER_HASH: &str = "$2y$04$4uDjo5U7hIFbY7OyL9jgnOdMcqzkK0wo5Ld2GPdm1b4o34l0ON5Ti";

fn stronger_hashing() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("BCRYPT_ROUNDS", "5")])
        .create()
}

#[laravel::test(app = stronger_hashing)]
async fn rehash_keeps_tokens(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        password: laravel::hash::PasswordHash::from(WEAKER_HASH.to_owned())
    })
    .await?;
    let mail = mail::fake();
    forgot(&app, "ada@example.com").await.assert_status(202);
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, email) = fragment(&mail);
    let events = event::fake();

    app.post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await
        .assert_no_content();
    let rehashed = User::find(ada.id)
        .await?
        .map_or_default(|user| user.password.as_str().to_owned());
    assert!(rehashed.starts_with("$2y$05$"), "hashed anew: {rehashed}");
    events.assert_not_dispatched::<PasswordChanged>();

    reset(&app, &token, &email, NEW_PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_mailbox_gets_at_most_four_reset_links_an_hour(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();

    for minute in 0..60u8 {
        app.post("/forgot-password")
            .with_ip([203, 0, 113, minute])
            .json(json!({ "email": "ada@example.com" }))
            .await
            .assert_status(202);
        app.travel(1.minutes());
    }
    mailed::mailed::<ResetPasswordLink>(&mail, 4).await;
    laravel::task::sleep(200.milliseconds()).await;

    mail.assert_queued_times::<ResetPasswordLink>(4);

    Ok(())
}

/// The token and the address in the fragment of the link in the last welcome mail.
fn welcome_fragment(mail: &mail::MailFake) -> (String, String) {
    let queued = mail.queued::<common::Welcome>();
    let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
    let (_, fragment) = text.split_once('#').unwrap_or_default();
    let pairs: Vec<(String, String)> = form_urlencoded::parse(fragment.trim().as_bytes())
        .into_owned()
        .collect();
    let value = |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .map_or_default(|(_, value)| value.clone())
    };

    (value("token"), value("email"))
}

async fn switch_resetting_off(app: &Application) -> laravel::Result<()> {
    switch(app, "password_reset", false).await
}

/// Sets one of the sign-in switches, the others as they are.
async fn switch(app: &Application, name: &str, on: bool) -> laravel::Result<()> {
    app.scope(laravel_rust_authentication::Methods::current).await?;
    let stored: Option<String> = laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .value("value")
        .await?;
    let mut methods: serde_json::Value = serde_json::from_str(&stored.unwrap_or_default())?;
    methods[name] = json!(on);
    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .update(laravel::db::values! { value: methods.to_string() })
        .await?;

    Ok(())
}

/// `name`, an administrator who signs in without a second factor.
async fn administrator(app: &Application, name: &str) -> laravel::Result<User> {
    let mut user = User::named(name).await?;
    update!(user { is_admin: true }).await?;
    switch(app, "managers_need_second_factor", false).await?;

    Ok(user)
}

/// Root, an administrator, signed in, who confirmed who they are and mails `user` the link to its first password.
async fn first_password_link(app: &Application, user: &User) -> TestResponse {
    first_password_link_by(app, "root@example.com", user).await
}

/// `email` signed in, who confirmed who they are and mails `user` the link to its first password.
async fn first_password_link_by(app: &Application, email: &str, user: &User) -> TestResponse {
    let admin = app
        .post("/login")
        .json(json!({ "email": email, "password": PASSWORD }))
        .await;
    admin.assert_no_content();
    let confirmed = app
        .post("/profile/confirm-password")
        .with_cookies_from(&admin)
        .json(json!({ "password": PASSWORD }))
        .await;
    confirmed.assert_no_content();

    app.post(format!("/users/{}/first-password-link", user.id))
        .with_cookies_from(&confirmed)
        .json(json!({}))
        .await
}

#[laravel::test(app = common::create)]
async fn a_first_password_link_works_while_resetting_is_switched_off(app: Application) -> laravel::Result<()> {
    let root = administrator(&app, "Root").await?;
    let newcomer = User::named("Newcomer").await?;
    switch_resetting_off(&app).await?;
    let mail = mail::fake();
    let events = event::fake();

    first_password_link(&app, &newcomer)
        .await
        .assert_ok()
        .assert_see("Sent");
    mail.assert_queued_where::<common::Welcome>(|queued| {
        queued.has_to("newcomer@example.com")
            && queued.text().is_some_and(|text| {
                text.contains("http://localhost/reset-password#token=")
                    && text.contains("&email=newcomer%40example.com&first=1")
            })
    });
    let (token, email) = welcome_fragment(&mail);
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(newcomer.id))
        .filter(SecurityEvent::kind.eq(Kind::FirstPasswordLinkSent))
        .first()
        .await?;
    assert_eq!(logged.and_then(|entry| entry.by_user_id), Some(root.id));
    events.assert_dispatched_where::<FirstPasswordLinkSent>(|sent| sent.user_id == newcomer.id);

    reset(&app, &token, &email, NEW_PASSWORD).await.assert_no_content();
    events.assert_dispatched_where::<PasswordChanged>(|event| event.user_id == newcomer.id && event.by_link);
    forgot(&app, "newcomer@example.com").await.assert_not_found();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_reset_link_of_an_account_that_awaits_nothing_stops_when_resetting_is_switched_off(
    app: Application,
) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();
    forgot(&app, "ada@example.com").await.assert_status(202);
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (token, email) = fragment(&mail);

    switch_resetting_off(&app).await?;

    reset(&app, &token, &email, NEW_PASSWORD).await.assert_not_found();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_account_gets_one_first_password_link_in_fifteen_minutes(app: Application) -> laravel::Result<()> {
    administrator(&app, "Root").await?;
    let newcomer = User::named("Newcomer").await?;
    let mail = mail::fake();

    first_password_link(&app, &newcomer).await.assert_see("Sent");
    first_password_link(&app, &newcomer).await.assert_see("Wait");
    app.travel(15.minutes());
    first_password_link(&app, &newcomer).await.assert_see("Sent");

    mail.assert_queued_times::<common::Welcome>(2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn only_a_manager_who_may_look_after_the_account_sends_its_first_password_link(
    app: Application,
) -> laravel::Result<()> {
    let newcomer = User::named("Newcomer").await?;
    User::named("Ada").await?;
    let bob = administrator(&app, "Bob").await?;
    let other_manager = administrator(&app, "Cleo").await?;
    let mail = mail::fake();

    // Confirmed who she is, but manages no accounts.
    first_password_link_by(&app, "ada@example.com", &newcomer)
        .await
        .assert_forbidden();
    // A manager, but not of another manager.
    first_password_link_by(&app, "bob@example.com", &other_manager)
        .await
        .assert_forbidden();

    mail.assert_queued_times::<common::Welcome>(0);
    first_password_link_by(&app, "bob@example.com", &newcomer)
        .await
        .assert_see("Sent");
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(newcomer.id))
        .first()
        .await?;
    assert_eq!(
        logged.map(|entry| (entry.by_user_id, entry.by_token_id)),
        Some((Some(bob.id), None))
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn no_first_password_link_for_an_account_that_awaits_none(app: Application) -> laravel::Result<()> {
    administrator(&app, "Root").await?;
    let ada = User::named("Ada").await?;
    let mail = mail::fake();

    first_password_link(&app, &ada).await.assert_see("NotAwaited");

    mail.assert_queued_times::<common::Welcome>(0);

    Ok(())
}

/// The token and the address in the fragment of the link a console command printed.
fn printed_fragment(output: &str) -> (String, String) {
    let link = output
        .split_whitespace()
        .find(|word| word.starts_with("http"))
        .unwrap_or_default();
    let (_, fragment) = link.split_once('#').unwrap_or_default();
    let pairs: Vec<(String, String)> = form_urlencoded::parse(fragment.as_bytes()).into_owned().collect();
    let value = |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .map_or_default(|(_, value)| value.clone())
    };

    (value("token"), value("email"))
}

/// The link to the first password of `email` that `authentication:first-password-link` prints.
async fn console_link(app: &Application, email: &str) -> (String, String) {
    let ran = app
        .command(&format!("authentication:first-password-link {email}"))
        .await;
    ran.assert_successful();

    printed_fragment(ran.output())
}

#[laravel::test(app = common::create)]
async fn a_first_password_link_from_the_console_works_once_while_resetting_is_switched_off(
    app: Application,
) -> laravel::Result<()> {
    let newcomer = User::named("Newcomer").await?;
    switch_resetting_off(&app).await?;
    let events = event::fake();

    let ran = app
        .command("authentication:first-password-link Newcomer@Example.com")
        .await;
    ran.assert_successful()
        .assert_output_contains("http://localhost/reset-password#token=")
        .assert_output_contains("&email=newcomer%40example.com&first=1")
        .assert_error_output_contains("once, for 60 minutes");
    let (token, email) = printed_fragment(ran.output());
    assert_eq!(email, "newcomer@example.com");
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(newcomer.id))
        .filter(SecurityEvent::kind.eq(Kind::FirstPasswordLinkMade))
        .first()
        .await?;
    assert_eq!(logged.map(|entry| entry.by_user_id), Some(None));
    events.assert_dispatched_where::<FirstPasswordLinkShown>(|shown| shown.user_id == newcomer.id);
    let stored: Vec<String> = laravel::db::table("authentication_first_password_links")
        .pluck("token_hash")
        .await?;
    assert!(
        stored.len() == 1 && !stored.contains(&token),
        "only a hash of the token is stored"
    );

    reset(&app, &token, &email, NEW_PASSWORD).await.assert_no_content();
    events.assert_dispatched_where::<PasswordChanged>(|event| event.user_id == newcomer.id && event.by_link);
    app.post("/login")
        .json(json!({ "email": "newcomer@example.com", "password": NEW_PASSWORD }))
        .await
        .assert_no_content();
    // Spent, and its account chose its password: no second use, with resetting switched off or on.
    reset(&app, &token, &email, "yet another long enough password")
        .await
        .assert_not_found();
    switch(&app, "password_reset", true).await?;
    reset(&app, &token, &email, "yet another long enough password")
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_application_makes_a_first_password_link_in_its_own_console_command(
    app: Application,
) -> laravel::Result<()> {
    User::named("Newcomer").await?;
    User::named("Ada").await?;

    let ran = app.command("app:first-password-link newcomer@example.com").await;
    ran.assert_successful();
    let (token, email) = printed_fragment(ran.output());
    app.command("app:first-password-link ada@example.com")
        .await
        .assert_exit_code(2);

    reset(&app, &token, &email, NEW_PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_console_makes_no_first_password_link_for_an_account_that_awaits_none(
    app: Application,
) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mut newcomer = User::named("Newcomer").await?;
    update!(newcomer { is_active: false }).await?;

    app.command("authentication:first-password-link ada@example.com")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("ada@example.com awaits no first password, or may not sign in.")
        .assert_error_output_missing("panic");
    app.command("authentication:first-password-link newcomer@example.com")
        .await
        .assert_failed();
    app.command("authentication:first-password-link nobody@example.com")
        .await
        .assert_failed()
        .assert_error_output_contains("No account has the address nobody@example.com.");
    app.command("authentication:first-password-link not-an-address")
        .await
        .assert_failed()
        .assert_error_output_contains("That is no email address.");
    let made = laravel::db::table("authentication_first_password_links")
        .count()
        .await?;
    assert_eq!(made, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_first_password_link_from_the_console_replaces_the_last(app: Application) -> laravel::Result<()> {
    User::named("Newcomer").await?;
    let (first, email) = console_link(&app, "newcomer@example.com").await;
    let (second, _) = console_link(&app, "newcomer@example.com").await;

    reset(&app, &first, &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);
    reset(&app, &second, &email, NEW_PASSWORD).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_first_password_link_from_the_console_expires_after_an_hour(app: Application) -> laravel::Result<()> {
    User::named("Newcomer").await?;
    let (token, email) = console_link(&app, "newcomer@example.com").await;

    app.travel(61.minutes());

    reset(&app, &token, &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);
    app.command("authentication:prune").await.assert_successful();
    let left = laravel::db::table("authentication_first_password_links")
        .count()
        .await?;
    assert_eq!(left, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_first_password_link_from_the_console_holds_only_for_its_address_and_an_open_account(
    app: Application,
) -> laravel::Result<()> {
    let mut newcomer = User::named("Newcomer").await?;
    let (token, email) = console_link(&app, "newcomer@example.com").await;

    reset(&app, &token, "ada@example.com", NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);
    update!(newcomer {
        email: "moved@example.com"
    })
    .await?;
    reset(&app, &token, &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);
    reset(&app, &token, "moved@example.com", NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    let (token, email) = console_link(&app, "moved@example.com").await;
    let shut = newcomer.clone();
    app.scope(async || laravel_rust_authentication::revoke_everything(&shut).await)
        .await?;
    reset(&app, &token, &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_first_password_link_from_the_console_holds_no_longer_once_the_account_chose_its_password_elsewhere(
    app: Application,
) -> laravel::Result<()> {
    let mut newcomer = User::named("Newcomer").await?;
    let (token, email) = console_link(&app, "newcomer@example.com").await;

    update!(newcomer { name: "Settled" }).await?;

    reset(&app, &token, &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_first_password_link_from_the_console_also_works_just_after_a_mailed_one(
    app: Application,
) -> laravel::Result<()> {
    administrator(&app, "Root").await?;
    let newcomer = User::named("Newcomer").await?;
    let mail = mail::fake();
    first_password_link(&app, &newcomer).await.assert_see("Sent");
    let (mailed, _) = welcome_fragment(&mail);

    let (token, email) = console_link(&app, "newcomer@example.com").await;
    reset(&app, &token, &email, NEW_PASSWORD).await.assert_no_content();

    // The password is chosen: the mailed link opens nothing any more.
    reset(&app, &mailed, &email, "yet another long enough password")
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    Ok(())
}

/// The test application of an installation that speaks German, whose console commands then do too.
fn in_german() -> Application {
    common::configure()
        .with_localization()
        .with_envs([("FEATURE_STORE", "database"), ("APP_LOCALE", "de")])
        .create()
}

#[laravel::test(app = in_german)]
async fn the_first_password_link_command_speaks_german_where_the_installation_does(
    app: Application,
) -> laravel::Result<()> {
    User::named("Newcomer").await?;
    User::named("Ada").await?;

    app.command("authentication:first-password-link newcomer@example.com")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Mit dem Link oben wird das erste Passwort von newcomer@example.com gewählt, einmal, innerhalb von 60 Minuten.",
        );
    app.command("authentication:first-password-link ada@example.com")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("ada@example.com wartet auf kein erstes Passwort oder darf sich nicht anmelden.");
    app.command("authentication:first-password-link nobody@example.com")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Kein Konto hat die Adresse nobody@example.com.");
    app.command("authentication:first-password-link not-an-address")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Das ist keine E-Mail-Adresse.");

    Ok(())
}

async fn reset_first(app: &Application, token: &str, email: &str) -> TestResponse {
    app.put("/reset-password")
        .json(json!({
            "token": token, "email": email, "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD, "first": true,
        }))
        .await
}

#[laravel::test(app = common::create)]
async fn a_spent_first_password_link_asks_for_a_new_link_also_while_resetting_is_switched_off(
    app: Application,
) -> laravel::Result<()> {
    User::named("Newcomer").await?;
    let (token, email) = console_link(&app, "newcomer@example.com").await;
    reset_first(&app, &token, &email).await.assert_no_content();

    reset_first(&app, &token, &email)
        .await
        .assert_invalid_messages(&[("email", INVALID_FIRST_PASSWORD_LINK)]);
    reset(&app, &token, &email, NEW_PASSWORD)
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);

    switch_resetting_off(&app).await?;
    reset_first(&app, &token, &email)
        .await
        .assert_invalid_messages(&[("email", INVALID_FIRST_PASSWORD_LINK)]);
    reset(&app, &token, &email, NEW_PASSWORD).await.assert_not_found();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn only_a_link_that_goes_out_is_dispatched(app: Application) -> laravel::Result<()> {
    administrator(&app, "Root").await?;
    let newcomer = User::named("Newcomer").await?;
    let ada = User::named("Ada").await?;
    let events = event::fake();

    first_password_link(&app, &newcomer).await.assert_see("Sent");
    first_password_link(&app, &newcomer).await.assert_see("Wait");
    first_password_link(&app, &ada).await.assert_see("NotAwaited");
    app.command("app:first-password-link newcomer@example.com")
        .await
        .assert_successful();
    app.command("authentication:first-password-link ada@example.com")
        .await
        .assert_failed();

    events.assert_dispatched_times::<FirstPasswordLinkSent>(1);
    events.assert_dispatched_times::<FirstPasswordLinkShown>(1);
    events.assert_dispatched_where::<FirstPasswordLinkShown>(|shown| shown.user_id == newcomer.id);

    Ok(())
}

/// The test application whose listeners of the links to a first password fail.
fn refusing_links() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            events.listen_at_dispatch(async |_: Event<FirstPasswordLinkSent>| -> laravel::Result<()> {
                Err(laravel::abort_with(500, "the listener refuses"))
            });
            events.listen_at_dispatch(async |_: Event<FirstPasswordLinkShown>| -> laravel::Result<()> {
                Err(laravel::abort_with(500, "the listener refuses"))
            });
        })
        .create()
}

#[laravel::test(app = refusing_links)]
async fn a_failing_listener_leaves_no_trace_of_the_link(app: Application) -> laravel::Result<()> {
    administrator(&app, "Root").await?;
    let newcomer = User::named("Newcomer").await?;

    first_password_link(&app, &newcomer).await.assert_server_error();
    app.command("authentication:first-password-link newcomer@example.com")
        .await
        .assert_failed();

    let logged = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(newcomer.id))
        .count()
        .await?;
    assert_eq!(logged, 0);
    let made = laravel::db::table("authentication_first_password_links")
        .count()
        .await?;
    assert_eq!(made, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn after_a_reset_the_page_with_the_link_is_left_for_good(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    User::named("Bob").await?;
    let mail = mail::fake();
    forgot(&app, "ada@example.com").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let (ada_token, ada_email) = fragment(&mail);
    forgot(&app, "bob@example.com").await;
    mailed::mailed::<ResetPasswordLink>(&mail, 2).await;
    let (bob_token, bob_email) = fragment(&mail);
    let chosen = |token: &str, email: &str| json!({ "token": token, "email": email, "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD });

    // The page's own visit loads the login as a new document, which keeps neither its policy nor the token.
    let from_the_page = full_page::inertia_visit(app.put("/reset-password").json(chosen(&ada_token, &ada_email))).await;
    full_page::assert_full_page(&from_the_page, "/login");
    assert!(
        from_the_page.cookie("authentication_device").is_some(),
        "this browser is a known device"
    );
    // ...and a plain form still goes there with a redirect.
    app.put("/reset-password")
        .form([
            ("token", bob_token.as_str()),
            ("email", bob_email.as_str()),
            ("password", NEW_PASSWORD),
            ("password_confirmation", NEW_PASSWORD),
        ])
        .await
        .assert_redirect_to("/login");

    Ok(())
}
