//! Signing up: a sign-up becomes an account only with its confirmation, and answers the same for every address.

mod common;
mod full_page;
mod mailed;

use common::{PASSWORD, User};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::{event, mail};
use laravel_rust_authentication::events::Registered;
use laravel_rust_authentication::registration::NOT_CONFIRMED;
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::{
    AlreadyRegistered, ConfirmSignUp, Methods, PasswordChangedNotice, ResetPasswordLink,
};
use serde_json::json;

const CHOSEN: &str = "the password Grace chose";

fn open_registration() -> Application {
    common::configure().with_envs([("FEATURE_STORE", "database")]).create()
}

async fn open(app: &Application) -> laravel::Result<()> {
    app.scope(Methods::current).await?;
    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .update(laravel::db::values! { value: json!({ "registration": true }).to_string() })
        .await?;
    Ok(())
}

async fn register(app: &Application, email: &str, password: &str) -> TestResponse {
    app.post("/register")
        .json(json!({ "name": "Grace", "email": email, "password": password, "password_confirmation": password }))
        .await
}

/// The token in the fragment of the link in the last confirmation mail.
fn link(mail: &mail::MailFake) -> String {
    let queued = mail.queued::<ConfirmSignUp>();
    let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
    let url = text
        .split_whitespace()
        .find(|word| word.starts_with("http://localhost/register/confirmation#token="))
        .unwrap_or_default();

    url.rsplit_once("#token=").map_or_default(|(_, token)| token.to_owned())
}

async fn confirm(app: &Application, token: &str, password: &str) -> TestResponse {
    app.put("/register/confirmation")
        .json(json!({ "token": token, "password": password }))
        .await
}

async fn users() -> laravel::Result<u64> {
    User::query().count().await
}

#[laravel::test(app = open_registration)]
async fn a_sign_up_becomes_an_account_only_with_its_confirmation(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();
    let events = event::fake();

    register(&app, "Grace@Example.com", CHOSEN).await.assert_status(202);
    assert_eq!(users().await?, 0, "no account before the confirmation");
    let link = link(&mail);
    assert_eq!(link.len(), 40, "the token from the link's fragment");

    confirm(&app, &link, CHOSEN).await.assert_no_content().assert_guest();

    let grace = User::query()
        .filter(User::email.eq("grace@example.com"))
        .first()
        .await?;
    let grace = grace.ok_or_else(|| laravel::abort(500))?;
    assert!(grace.is_active);
    assert_eq!(grace.locale, "en");
    events.assert_dispatched_where::<Registered>(|event| event.user_id == grace.id);
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::Registered))
        .filter(SecurityEvent::user_id.eq(grace.id))
        .count()
        .await?;
    assert_eq!(logged, 1);
    app.post("/login")
        .json(json!({ "email": "grace@example.com", "password": CHOSEN }))
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn an_address_with_an_account_gets_the_same_answer_and_a_reminder(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    register(&app, "ada@example.com", CHOSEN).await.assert_status(202);

    mail.assert_not_sent::<ConfirmSignUp>();
    mail.assert_queued_where::<AlreadyRegistered>(|queued| {
        queued.has_to("ada@example.com")
            && queued
                .text()
                .is_some_and(|text| text.contains("http://localhost/login") && text.contains("security@example.com"))
    });
    assert_eq!(users().await?, 1);
    let ada = User::query().filter(User::email.eq("ada@example.com")).first().await?;
    let stored = ada.map_or_default(|ada| ada.password.as_str().to_owned());
    assert!(laravel::hash::check(PASSWORD, &stored).await, "the password stays");

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn the_confirmation_needs_the_chosen_password_and_works_once(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();
    register(&app, "grace@example.com", CHOSEN).await;
    let link = link(&mail);

    confirm(&app, &link, PASSWORD)
        .await
        .assert_invalid_messages(&[("password", NOT_CONFIRMED)]);
    assert_eq!(users().await?, 0);
    confirm(&app, &link, CHOSEN).await.assert_no_content();
    let waiting = laravel::db::table("authentication_sign_ups").count().await?;
    assert_eq!(waiting, 0, "the confirmed sign-up is gone");
    confirm(&app, &link, CHOSEN)
        .await
        .assert_invalid_messages(&[("password", NOT_CONFIRMED)]);
    assert_eq!(users().await?, 1);

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn a_second_sign_up_within_the_minute_spoils_nothing(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();
    register(&app, "grace@example.com", CHOSEN).await.assert_status(202);
    let link = link(&mail);

    register(&app, "grace@example.com", "a password only Eve knows")
        .await
        .assert_status(202);
    mail.assert_queued_times::<ConfirmSignUp>(1);

    confirm(&app, &link, "a password only Eve knows")
        .await
        .assert_invalid_messages(&[("password", NOT_CONFIRMED)]);
    confirm(&app, &link, CHOSEN).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn each_sign_up_keeps_its_own_link_until_one_is_confirmed(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();
    register(&app, "grace@example.com", "a password only Eve knows").await;
    let eves = link(&mail);
    app.travel(1.minutes());
    register(&app, "grace@example.com", CHOSEN).await;
    let graces = link(&mail);
    assert_ne!(eves, graces);

    confirm(&app, &eves, CHOSEN)
        .await
        .assert_invalid_messages(&[("password", NOT_CONFIRMED)]);
    confirm(&app, &graces, CHOSEN).await.assert_no_content();
    assert_eq!(laravel::db::table("authentication_sign_ups").count().await?, 0);
    confirm(&app, &eves, "a password only Eve knows")
        .await
        .assert_invalid_messages(&[("password", NOT_CONFIRMED)]);
    assert_eq!(users().await?, 1);

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn three_sign_ups_wait_for_an_address_and_five_mails_an_hour(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();
    let mut links = Vec::new();
    for _ in 0..6 {
        register(&app, "grace@example.com", CHOSEN).await.assert_status(202);
        links.push(link(&mail));
        app.travel(1.minutes());
    }

    mail.assert_queued_times::<ConfirmSignUp>(5);
    assert_eq!(laravel::db::table("authentication_sign_ups").count().await?, 3);
    confirm(&app, &links[1], CHOSEN)
        .await
        .assert_invalid_messages(&[("password", NOT_CONFIRMED)]);
    confirm(&app, &links[2], CHOSEN).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn a_guessed_or_expired_link_confirms_nothing(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();
    register(&app, "grace@example.com", CHOSEN).await;
    let link = link(&mail);

    confirm(&app, "a-guessed-token", CHOSEN)
        .await
        .assert_invalid_messages(&[("password", NOT_CONFIRMED)]);
    app.travel(61.minutes());
    confirm(&app, &link, CHOSEN)
        .await
        .assert_invalid_messages(&[("password", NOT_CONFIRMED)]);
    assert_eq!(users().await?, 0);

    Ok(())
}

// A NUL in the name reached the database, which refuses it, and a guest's sign-up ended in an internal error; a bell or
// a right-to-left override was kept in the name of the account. The joiners that emoji and some scripts need stay.
#[laravel::test(app = open_registration)]
async fn a_name_with_control_or_invisible_characters_is_refused(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let _mail = mail::fake();

    for name in ["Gr\0ace", "Gr\u{7}ace", "Gr\u{202E}ace", "Gr\u{200B}ace"] {
        register_named(&app, name)
            .await
            .assert_invalid_messages(&[("name", "The name field can't contain control or invisible characters.")]);
    }
    assert_eq!(laravel::db::table("authentication_sign_ups").count().await?, 0);

    register_named(&app, "Grace \u{1F469}\u{200D}\u{1F4BB}")
        .await
        .assert_status(202);
    let kept = laravel::db::table("authentication_sign_ups")
        .select(["name"])
        .first::<(String,)>()
        .await?;
    assert_eq!(
        kept.map(|(name,)| name).as_deref(),
        Some("Grace \u{1F469}\u{200D}\u{1F4BB}")
    );

    Ok(())
}

async fn register_named(app: &Application, name: &str) -> TestResponse {
    app.post("/register")
        .json(
            json!({ "name": name, "email": "grace@example.com", "password": CHOSEN, "password_confirmation": CHOSEN }),
        )
        .await
}

#[laravel::test(app = open_registration)]
async fn a_german_browser_signs_up_in_german(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();

    app.post("/register")
        .header("accept-language", "de-DE,de;q=0.9,en;q=0.8")
        .json(json!({ "name": "Grace", "email": "grace@example.com", "password": CHOSEN, "password_confirmation": CHOSEN }))
        .await;
    mail.assert_queued_where::<ConfirmSignUp>(|queued| queued.subject() == "Anmeldung bestätigen");
    confirm(&app, &link(&mail), CHOSEN).await.assert_no_content();

    let grace = User::query()
        .filter(User::email.eq("grace@example.com"))
        .first()
        .await?;
    assert_eq!(grace.map(|grace| grace.locale).as_deref(), Some("de"));

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn sign_ups_nobody_confirmed_go_after_seven_days(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    register(&app, "grace@example.com", CHOSEN).await;
    app.travel(6.days());
    register(&app, "linus@example.com", CHOSEN).await;
    app.travel(2.days());

    app.command("authentication:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("unconfirmed sign-ups: 1,");

    let left = laravel::db::table("authentication_sign_ups").count().await?;
    assert_eq!(left, 1);

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn a_sign_up_needs_a_name_an_address_and_fifteen_characters(app: Application) -> laravel::Result<()> {
    open(&app).await?;

    app.post("/register")
        .json(json!({}))
        .await
        .assert_invalid(&["name", "email", "password"]);
    register(&app, "not an address", CHOSEN)
        .await
        .assert_invalid(&["email"]);
    register(&app, "grace@example.com", "fourteen chars")
        .await
        .assert_invalid(&["password"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn closed_registration_is_not_there(app: Application) -> laravel::Result<()> {
    register(&app, "grace@example.com", CHOSEN).await.assert_not_found();
    confirm(&app, "/register/1/confirmation", CHOSEN)
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn one_client_signs_up_six_times_a_minute_per_address_and_thirty_in_all(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    open(&app).await?;

    for _ in 0..6 {
        register(&app, "grace@example.com", CHOSEN).await.assert_status(202);
    }
    register(&app, "grace@example.com", CHOSEN).await.assert_status(429);
    for number in 0..24 {
        register(&app, &format!("person{number}@example.com"), CHOSEN)
            .await
            .assert_status(202);
    }
    register(&app, "person24@example.com", CHOSEN).await.assert_status(429);

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn the_confirmation_link_ignores_the_host_header(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();

    app.post("/register")
        .header("host", "evil.example")
        .json(json!({ "name": "Grace", "email": "grace@example.com", "password": CHOSEN, "password_confirmation": CHOSEN }))
        .await;

    mail.assert_queued_where::<ConfirmSignUp>(|queued| {
        queued
            .text()
            .is_some_and(|text| text.contains("http://localhost/register/") && !text.contains("evil"))
    });
    confirm(&app, &link(&mail), CHOSEN).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn six_confirmations_a_minute_of_one_link(app: Application) -> laravel::Result<()> {
    // The budgets refill as time goes by: a slow run would get a try back before the last one.
    app.freeze_second();
    open(&app).await?;
    let mail = mail::fake();
    register(&app, "grace@example.com", CHOSEN).await;
    let link = link(&mail);

    for _ in 0..6 {
        confirm(&app, &link, "a guessed password").await.assert_status(422);
    }
    confirm(&app, &link, CHOSEN).await.assert_status(429);
    assert_eq!(users().await?, 0);

    Ok(())
}

// An office, where many people confirm their sign-up from one address.
#[laravel::test(app = open_registration)]
async fn thirty_people_of_one_network_confirm_in_a_minute(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    open(&app).await?;
    let mail = mail::fake();
    register(&app, "grace@example.com", CHOSEN).await;
    let link = link(&mail);

    for number in 0..29 {
        confirm(&app, &format!("the link of person {number}"), CHOSEN)
            .await
            .assert_status(422);
    }
    confirm(&app, &link, CHOSEN).await.assert_no_content();
    confirm(&app, "one more link", CHOSEN).await.assert_status(429);

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn security_mails_name_the_contact(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mut ada = User::named("Ada").await?;
    laravel::model::update!(ada { locale: "de" }).await?;
    let contact = "Bei Fragen erreichst du security@example.com.";
    let mail = mail::fake();

    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let reset = mail.queued::<ResetPasswordLink>();
    let text = reset.last().and_then(|queued| queued.text()).unwrap_or_default();
    let token = text
        .split("#token=")
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .next()
        .unwrap_or_default();
    app.put("/reset-password")
        .json(
            json!({ "token": token, "email": "ada@example.com", "password": CHOSEN, "password_confirmation": CHOSEN }),
        )
        .await
        .assert_no_content();
    register(&app, "ada@example.com", CHOSEN).await;
    app.post("/register")
        .header("accept-language", "de")
        .json(json!({ "name": "Grace", "email": "grace@example.com", "password": CHOSEN, "password_confirmation": CHOSEN }))
        .await;

    let names_it = |text: Option<&str>| text.is_some_and(|text| text.contains(contact));
    mail.assert_queued_where::<ResetPasswordLink>(|queued| names_it(queued.text()));
    mail.assert_queued_where::<PasswordChangedNotice>(|queued| names_it(queued.text()));
    mail.assert_queued_where::<AlreadyRegistered>(|queued| names_it(queued.text()));
    mail.assert_queued_where::<ConfirmSignUp>(|queued| names_it(queued.text()));

    Ok(())
}

#[laravel::test(app = open_registration)]
async fn a_confirmation_leaves_the_page_with_the_link_for_good(app: Application) -> laravel::Result<()> {
    open(&app).await?;
    let mail = mail::fake();
    register(&app, "grace@example.com", CHOSEN).await;
    let grace = link(&mail);
    register(&app, "alan@example.com", CHOSEN).await;
    let alan = link(&mail);

    // The page's own visit loads the login as a new document, which keeps neither its policy nor the token.
    let from_the_page = full_page::inertia_visit(
        app.put("/register/confirmation")
            .json(json!({ "token": grace, "password": CHOSEN })),
    )
    .await;
    full_page::assert_full_page(&from_the_page, "/login");
    // ...and a plain form still goes there with a redirect.
    app.put("/register/confirmation")
        .form([("token", alan.as_str()), ("password", CHOSEN)])
        .await
        .assert_redirect_to("/login");
    assert_eq!(users().await?, 2);

    Ok(())
}
