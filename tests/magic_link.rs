//! Signing in with a link by mail, or with the code it carries: who gets one, that it works once, in time and only in
//! the browser that asked, that opening it spends nothing, that a code can't be guessed, and that the second factor
//! still follows.

mod common;
mod full_page;
mod mailed;

use common::{PASSWORD, User};
use laravel::auth::events::{LoggedIn, UserAuthenticated};
use laravel::db::{self, AssertSqlSafe, col, values};
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::{event, mail};
use laravel_rust_authentication::magic_link::code::{INVALID_CODE, OTHER_BROWSER as CODE_IN_OTHER_BROWSER};
use laravel_rust_authentication::magic_link::{INVALID_LINK, OTHER_BROWSER};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::{CodesFromMailStopped, LinkLifetime, MagicLink, MagicLinkMail, Methods};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const TABLE: &str = "authentication_magic_links";

/// Stores the settings for links as the settings page would, past its sudo.
async fn allow(app: &Application, who: MagicLink, minutes: u8) -> laravel::Result<()> {
    app.scope(Methods::current).await?;
    let lifetime = LinkLifetime::minutes(minutes).ok_or_else(|| laravel::abort(500))?;
    let methods = Methods::default()
        .with_magic_link(who)
        .with_magic_link_minutes(lifetime);
    db::table("features")
        .filter(col("name").eq("authentication_methods"))
        .update(values! { value: serde_json::to_string(&methods)? })
        .await?;

    Ok(())
}

/// Asks for a link for `email` from a browser of its own, or from the one `browser` answered.
async fn ask(app: &Application, email: &str, browser: Option<&TestResponse>) -> TestResponse {
    let request = app.post("/magic-link").json(json!({ "email": email }));
    match browser {
        Some(browser) => request.with_cookies_from(browser).await,
        None => request.await,
    }
}

async fn redeem(app: &Application, browser: Option<&TestResponse>, token: &str) -> TestResponse {
    let request = app.post("/magic-link/redeem").json(json!({ "token": token }));
    match browser {
        Some(browser) => request.with_cookies_from(browser).await,
        None => request.await,
    }
}

/// The link of the `nth` mail with a link, counted from 1.
fn link(mail: &mail::MailFake, nth: usize) -> String {
    let queued = mail.queued::<MagicLinkMail>();
    let text = queued.get(nth - 1).and_then(|queued| queued.text()).unwrap_or_default();

    text.split_whitespace()
        .find(|word| word.starts_with("http"))
        .unwrap_or_default()
        .to_owned()
}

/// The link of the mail to `email`.
fn link_to(mail: &mail::MailFake, email: &str) -> String {
    let queued = mail.queued::<MagicLinkMail>();
    let text = queued
        .iter()
        .find(|queued| queued.has_to(email))
        .and_then(|queued| queued.text())
        .unwrap_or_default();

    text.split_whitespace()
        .find(|word| word.starts_with("http"))
        .unwrap_or_default()
        .to_owned()
}

fn token_of(link: &str) -> String {
    link.split_once("#token=").map_or_default(|(_, token)| token.to_owned())
}

/// Waits for the `nth` mail with a link and gives its token.
async fn mailed_token(mail: &mail::MailFake, nth: usize) -> String {
    mailed::mailed::<MagicLinkMail>(mail, nth).await;
    token_of(&link(mail, nth))
}

/// The code of the `nth` mail with a link, counted from 1.
async fn mailed_code(mail: &mail::MailFake, nth: usize) -> String {
    mailed::mailed::<MagicLinkMail>(mail, nth).await;
    let queued = mail.queued::<MagicLinkMail>();
    let text = queued.get(nth - 1).and_then(|queued| queued.text()).unwrap_or_default();

    text.split_whitespace()
        .find(|word| word.len() == 8 && word.bytes().all(|byte| byte.is_ascii_digit()))
        .unwrap_or_default()
        .to_owned()
}

/// The code of the mail to `email`, once `mails` mails with a link went out.
async fn code_mailed_to(mail: &mail::MailFake, mails: usize, email: &str) -> String {
    mailed::mailed::<MagicLinkMail>(mail, mails).await;
    let queued = mail.queued::<MagicLinkMail>();
    let text = queued
        .iter()
        .find(|queued| queued.has_to(email))
        .and_then(|queued| queued.text())
        .unwrap_or_default();

    text.split_whitespace()
        .find(|word| word.len() == 8 && word.bytes().all(|byte| byte.is_ascii_digit()))
        .unwrap_or_default()
        .to_owned()
}

/// A code that isn't `code`.
fn other_than(code: &str) -> String {
    if code == "00000000" { "00000001" } else { "00000000" }.to_owned()
}

async fn type_code(app: &Application, browser: Option<&TestResponse>, code: &str) -> TestResponse {
    let request = app.post("/magic-link/code").json(json!({ "code": code }));
    match browser {
        Some(browser) => request.with_cookies_from(browser).await,
        None => request.await,
    }
}

fn assert_code_refused(response: &TestResponse, message: &str) {
    response.assert_unprocessable();
    assert_eq!(response.json()["errors"]["code"][0], message);
}

async fn kinds_of(user: &User) -> laravel::Result<Vec<Kind>> {
    Ok(SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(user.id))
        .order_by(SecurityEvent::id.asc())
        .get()
        .await?
        .into_iter()
        .map(|event| event.kind)
        .collect())
}

async fn code_failures(user: &User) -> laravel::Result<(i64, bool)> {
    let row = db::table("authentication_accounts")
        .filter(col("user_id").eq(user.id))
        .select(["code_failures", "codes_stopped_at"])
        .first::<(i64, Option<laravel::time::Timestamp>)>()
        .await?;

    Ok(row.map_or((0, false), |(failures, stopped)| (failures, stopped.is_some())))
}

/// The log of `user` once it has `entries` entries, five seconds at most: a wrong code is logged after the answer.
async fn logged(user: &User, entries: usize) -> laravel::Result<Vec<Kind>> {
    for _ in 0..500 {
        let kinds = kinds_of(user).await?;
        if kinds.len() >= entries {
            return Ok(kinds);
        }
        laravel::task::sleep(10.milliseconds()).await;
    }

    kinds_of(user).await
}

fn assert_refused(response: &TestResponse, message: &str) {
    response.assert_unprocessable();
    assert_eq!(response.json()["errors"]["token"][0], message);
}

async fn signed_in_as(app: &Application, session: &TestResponse) -> String {
    app.get("/home").with_cookies_from(session).await.text()
}

async fn open_links() -> laravel::Result<u64> {
    db::table(TABLE).filter(col("used_at").is_null()).count().await
}

/// Turns two-factor sign-in on for `user` without a secret anyone could type: what matters here is only that a code is
/// asked for.
async fn with_second_factor(user: &User) -> laravel::Result<()> {
    let now = laravel::time::Timestamp::from(laravel::now());
    db::table("authentication_two_factor")
        .insert(values! { user_id: user.id, confirmed_at: now })
        .await?;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_link_signs_in_once_in_the_browser_that_asked_for_it(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    asked.assert_status(202);
    let token = mailed_token(&mail, 1).await;
    mail.assert_queued_where::<MagicLinkMail>(|queued| {
        queued.has_to("ada@example.com")
            && queued.text().is_some_and(|text| {
                text.contains("http://localhost/magic-link#token=")
                    && !text.contains('?')
                    && text.contains("10 minutes")
                    && text.contains("security@example.com")
            })
    });
    assert_eq!(token.len(), 64);

    let signed_in = redeem(&app, Some(&asked), &token).await;
    signed_in.assert_no_content();
    assert_eq!(signed_in_as(&app, &signed_in).await, "signed in as Ada");
    let again = redeem(&app, Some(&asked), &token).await;
    assert_refused(&again, INVALID_LINK);

    // The database keeps the token only as its digest, and the log knows of the link and the sign-in.
    let stored = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .value::<String>("token_hash")
        .await?
        .unwrap_or_default();
    let digest = Sha256::digest(token.as_bytes())
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
    assert_eq!(stored, digest);
    let kinds: Vec<Kind> = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(ada.id))
        .order_by(SecurityEvent::id.asc())
        .get()
        .await?
        .into_iter()
        .map(|event| event.kind)
        .collect();
    assert_eq!(kinds, [Kind::MagicLinkSent, Kind::MagicLinkUsed, Kind::SignedIn]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn another_browser_is_refused_and_the_link_keeps_working(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let token = mailed_token(&mail, 1).await;
    // A browser without the cookie, and one with another browser's cookie.
    assert_refused(&redeem(&app, None, &token).await, OTHER_BROWSER);
    let other = ask(&app, "nobody@example.com", None).await;
    assert_refused(&redeem(&app, Some(&other), &token).await, OTHER_BROWSER);

    redeem(&app, Some(&asked), &token).await.assert_no_content();

    Ok(())
}

#[cfg(feature = "ui")]
#[laravel::test(app = common::create)]
async fn opening_the_link_spends_nothing(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let token = mailed_token(&mail, 1).await;
    // A mail scanner fetches the link, with or without the browser's cookie; the fragment never reaches the server.
    let page = app.get("/magic-link").with_cookies_from(&asked).await;
    page.assert_ok();
    page.assert_header("referrer-policy", "no-referrer");
    app.get(format!("/magic-link?token={token}")).await.assert_ok();
    assert_eq!(open_links().await?, 1);

    redeem(&app, Some(&asked), &token).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_link_works_for_the_minutes_the_settings_say(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 5).await?;
    User::named("Ada").await?;
    User::named("Bob").await?;
    let mail = mail::fake();

    let ada = ask(&app, "ada@example.com", None).await;
    let ada_token = mailed_token(&mail, 1).await;
    let bob = ask(&app, "bob@example.com", None).await;
    let bob_token = mailed_token(&mail, 2).await;
    mail.assert_queued_where::<MagicLinkMail>(|queued| queued.text().is_some_and(|text| text.contains("5 minutes")));

    app.travel(299.seconds());
    redeem(&app, Some(&ada), &ada_token).await.assert_no_content();
    app.travel(2.seconds());
    assert_refused(&redeem(&app, Some(&bob), &bob_token).await, INVALID_LINK);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_second_factor_still_follows_the_link(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::WithSecondFactor, 10).await?;
    let ada = User::named("Ada").await?;
    with_second_factor(&ada).await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let token = mailed_token(&mail, 1).await;
    let waiting = redeem(&app, Some(&asked), &token).await;

    waiting.assert_ok();
    assert_eq!(waiting.json(), json!({ "two_factor": true }));
    assert_ne!(signed_in_as(&app, &waiting).await, "signed in as Ada");
    let wrong = app
        .post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .json(json!({ "code": "000000" }))
        .await;
    wrong.assert_unprocessable();
    assert_ne!(signed_in_as(&app, &wrong).await, "signed in as Ada");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn only_accounts_that_may_use_a_link_get_one_and_everyone_the_same_answer(
    app: Application,
) -> laravel::Result<()> {
    allow(&app, MagicLink::WithSecondFactor, 10).await?;
    let ada = User::named("Ada").await?;
    with_second_factor(&ada).await?;
    User::named("Bob").await?;
    let mut eve = User::named("Eve").await?;
    with_second_factor(&eve).await?;
    update!(eve { is_active: false }).await?;
    let mail = mail::fake();

    let answers = [
        ask(&app, "nobody@example.com", None).await,
        ask(&app, "bob@example.com", None).await,
        ask(&app, "eve@example.com", None).await,
        // Ada's link goes out after theirs were dealt with.
        ask(&app, "ada@example.com", None).await,
    ];
    mailed::mailed::<MagicLinkMail>(&mail, 1).await;
    laravel::task::sleep(50.milliseconds()).await;

    for answer in &answers {
        answer.assert_status(202);
        assert!(
            answer.cookie("authentication_magic_link").is_some(),
            "every answer gives the cookie"
        );
    }
    mail.assert_queued_times::<MagicLinkMail>(1);
    mail.assert_queued_where::<MagicLinkMail>(|queued| queued.has_to("ada@example.com"));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn everyone_gets_a_link_only_while_the_settings_say_so(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();

    ask(&app, "ada@example.com", None).await.assert_not_found();
    redeem(&app, None, "anything").await.assert_not_found();

    allow(&app, MagicLink::Everyone, 10).await?;
    laravel::cache::put(common::MAIL_BROKEN, true, 1.hours()).await?;
    ask(&app, "ada@example.com", None).await.assert_not_found();
    laravel::cache::forget(common::MAIL_BROKEN).await?;

    let asked = ask(&app, "ada@example.com", None).await;
    let token = mailed_token(&mail, 1).await;
    allow(&app, MagicLink::Off, 10).await?;
    redeem(&app, Some(&asked), &token).await.assert_not_found();
    allow(&app, MagicLink::WithSecondFactor, 10).await?;
    assert_refused(&redeem(&app, Some(&asked), &token).await, INVALID_LINK);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_account_that_changed_since_the_link_signs_in_no_more(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let mut ada = User::named("Ada").await?;
    let mut bob = User::named("Bob").await?;
    let mail = mail::fake();

    let ada_browser = ask(&app, "ada@example.com", None).await;
    let ada_token = mailed_token(&mail, 1).await;
    let bob_browser = ask(&app, "bob@example.com", None).await;
    let bob_token = mailed_token(&mail, 2).await;
    update!(ada {
        email: "ada@elsewhere.example"
    })
    .await?;
    update!(bob { is_active: false }).await?;

    assert_refused(&redeem(&app, Some(&ada_browser), &ada_token).await, INVALID_LINK);
    assert_refused(&redeem(&app, Some(&bob_browser), &bob_token).await, INVALID_LINK);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_password_and_revoking_drop_open_links(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    let mail = mail::fake();

    ask(&app, "ada@example.com", None).await;
    ask(&app, "bob@example.com", None).await;
    mailed::mailed::<MagicLinkMail>(&mail, 2).await;
    assert_eq!(open_links().await?, 2);

    app.scope(async || laravel_rust_authentication::revoke_everything(&ada).await)
        .await?;
    assert_eq!(open_links().await?, 1);

    let session = app
        .post("/login")
        .json(json!({ "email": "bob@example.com", "password": PASSWORD }))
        .await;
    let confirmed = app
        .post("/profile/confirm-password")
        .with_cookies_from(&session)
        .json(json!({ "password": PASSWORD }))
        .await;
    let new_password = "another long enough password";
    app.put("/profile/password")
        .with_cookies_from(&confirmed)
        .json(json!({ "password": new_password, "password_confirmation": new_password }))
        .await
        .assert_no_content();
    assert_eq!(open_links().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn signing_in_with_one_link_spends_the_others(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let first = ask(&app, "ada@example.com", None).await;
    let first_token = mailed_token(&mail, 1).await;
    app.travel(61.seconds());
    let second = ask(&app, "ada@example.com", None).await;
    let second_token = mailed_token(&mail, 2).await;

    redeem(&app, Some(&second), &second_token).await.assert_no_content();
    assert_refused(&redeem(&app, Some(&first), &first_token).await, INVALID_LINK);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn asking_again_in_the_same_browser_keeps_its_cookie(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let first = ask(&app, "ada@example.com", None).await;
    let first_token = mailed_token(&mail, 1).await;
    app.travel(61.seconds());
    let second = ask(&app, "ada@example.com", Some(&first)).await;
    mailed::mailed::<MagicLinkMail>(&mail, 2).await;

    redeem(&app, Some(&second), &first_token).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_address_gets_one_link_a_minute_and_five_an_hour(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    ask(&app, "ada@example.com", None).await;
    ask(&app, "ada@example.com", None).await;
    mailed::mailed::<MagicLinkMail>(&mail, 1).await;
    laravel::task::sleep(50.milliseconds()).await;
    mail.assert_queued_times::<MagicLinkMail>(1);

    for _ in 0..6 {
        app.travel(61.seconds());
        ask(&app, "ada@example.com", None).await;
    }
    laravel::task::sleep(100.milliseconds()).await;
    mail.assert_queued_times::<MagicLinkMail>(5);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn parallel_redeems_sign_in_once(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let token = mailed_token(&mail, 1).await;
    let answers = laravel::task::map(0..4, 4, async |_| {
        Ok::<_, laravel::Error>(redeem(&app, Some(&asked), &token).await.status())
    })
    .await?;

    assert_eq!(
        answers.iter().filter(|status| **status == 204).count(),
        1,
        "{answers:?}"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_link_passes_the_lock_on_new_devices(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    db::table("authentication_accounts")
        .insert(values! {
            user_id: ada.id,
            password_failures: 100,
            password_locked_at: laravel::time::Timestamp::from(laravel::now()),
        })
        .await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let token = mailed_token(&mail, 1).await;

    redeem(&app, Some(&asked), &token).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_answer_to_a_browser_goes_back_to_the_page_and_says_a_link_may_be_on_its_way(
    app: Application,
) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let _mail = mail::fake();
    // The page sends no `Referer`, and the session last saw another page.
    let elsewhere = app.get("/login").await;

    let asked = app
        .post("/magic-link")
        .with_cookies_from(&elsewhere)
        .form([("email", "nobody@example.com")])
        .await;

    asked.assert_redirect_to("http://localhost/magic-link");
    assert!(asked.cookie("authentication_magic_link").is_some());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn using_a_link_gives_the_session_a_new_id(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    with_second_factor(&bob).await?;
    let mail = mail::fake();
    let cookie = laravel::config().session.cookie.clone();

    // Signed in at once, and on the way to the code.
    for (nth, email) in [(1, "ada@example.com"), (2, "bob@example.com")] {
        let asked = ask(&app, email, None).await;
        let token = mailed_token(&mail, nth).await;
        let before = asked.cookie(&cookie).unwrap_or_default();

        let used = redeem(&app, Some(&asked), &token).await;

        let after = used.cookie(&cookie).unwrap_or_default();
        assert!(
            !before.is_empty() && !after.is_empty() && after != before,
            "a new session ID for {email}"
        );
    }

    Ok(())
}

fn over_https() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_SECURE_COOKIE", "true")])
        .create()
}

// RFC 6265bis §4.1.3: over HTTPS a page on a sibling subdomain can't plant its own browser cookie to receive a link
// someone else asked for.
#[laravel::test(app = over_https)]
async fn over_https_the_browser_cookie_is_bound_to_this_host(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    asked.assert_status(202);
    assert!(asked.cookie("__Host-authentication_magic_link").is_some());
    assert_eq!(asked.cookie("authentication_magic_link"), None);
    let token = mailed_token(&mail, 1).await;
    let signed_in = redeem(&app, Some(&asked), &token).await;
    signed_in.assert_no_content();
    assert_eq!(signed_in_as(&app, &signed_in).await, "signed in as Ada");
    let removal = signed_in
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-authentication_magic_link="))
        .unwrap_or_default();
    assert!(removal.contains("Max-Age=0") && removal.contains("Path=/"), "{removal}");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn signing_in_with_a_link_leaves_its_page_for_good(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    with_second_factor(&bob).await?;
    User::named("Carl").await?;
    let mail = mail::fake();
    let ada_asked = ask(&app, "ada@example.com", None).await;
    let ada_token = mailed_token(&mail, 1).await;
    let bob_asked = ask(&app, "bob@example.com", None).await;
    let bob_token = mailed_token(&mail, 2).await;
    let carl_asked = ask(&app, "carl@example.com", None).await;
    let carl_token = mailed_token(&mail, 3).await;
    let visit = |asked: &TestResponse, token: &str| {
        full_page::inertia_visit(app.post("/magic-link/redeem").json(json!({ "token": token })))
            .with_cookies_from(asked)
    };

    // Signed in, or on to the second factor: either page loads as a new document, without the link's policy.
    let signed_in = visit(&ada_asked, &ada_token).await;
    full_page::assert_full_page(&signed_in, "/home");
    assert_eq!(signed_in_as(&app, &signed_in).await, "signed in as Ada");
    assert!(
        signed_in
            .cookie("authentication_magic_link")
            .is_some_and(|value| value.is_empty()),
        "the browser's cookie for the link goes with it"
    );
    full_page::assert_full_page(&visit(&bob_asked, &bob_token).await, "/two-factor-challenge");
    // ...while a plain form still follows a redirect.
    app.post("/magic-link/redeem")
        .with_cookies_from(&carl_asked)
        .form([("token", carl_token.as_str())])
        .await
        .assert_redirect_to("/home");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_mails_code_signs_in_once_in_the_browser_that_asked(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    mail.assert_queued_where::<MagicLinkMail>(|queued| {
        queued.text().is_some_and(|text| {
            text.contains(&format!("\n\n{code}\n\n"))
                && text.contains("Type the code only on localhost")
                && text.contains("Never give it to anyone, we never ask for it")
                && text
                    .contains("If you didn't ask for a link, someone else typed your address. Give the code to no one")
        })
    });
    // Typed as the mail shows it, or as a reader splits it.
    let spaced = format!("{} {}", &code[..3], &code[3..]);

    let signed_in = type_code(&app, Some(&asked), &spaced).await;
    signed_in.assert_no_content();
    assert_eq!(signed_in_as(&app, &signed_in).await, "signed in as Ada");
    assert_code_refused(&type_code(&app, Some(&asked), &code).await, INVALID_CODE);
    assert_refused(
        &redeem(&app, Some(&asked), &token_of(&link(&mail, 1))).await,
        INVALID_LINK,
    );

    // The database keeps the code only with the browser's cookie in its digest.
    let stored = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .value::<String>("code_hash")
        .await?
        .unwrap_or_default();
    let digest = Sha256::digest(code.as_bytes())
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
    assert_eq!(stored.len(), 64);
    assert_ne!(stored, digest);
    assert_eq!(open_links().await?, 0);
    assert_eq!(
        kinds_of(&ada).await?,
        [Kind::MagicLinkSent, Kind::MagicCodeUsed, Kind::SignedIn]
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_signs_in_no_other_browser(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    // A browser that asked for nothing, and one that asked for a link of its own.
    assert_code_refused(&type_code(&app, None, &code).await, CODE_IN_OTHER_BROWSER);
    let other = ask(&app, "nobody@example.com", None).await;
    assert_code_refused(&type_code(&app, Some(&other), &code).await, INVALID_CODE);
    assert_eq!(code_failures(&ada).await?, (0, false), "no try at Ada's code");

    type_code(&app, Some(&asked), &code).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_browser_tries_a_code_at_its_newest_link_only(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let cy = User::named("Cy").await?;
    let mail = mail::fake();

    // One browser asks for links to three addresses, one after the other.
    let asked = ask(&app, "ada@example.com", None).await;
    let ada_code = code_mailed_to(&mail, 1, "ada@example.com").await;
    ask(&app, "bob@example.com", Some(&asked)).await.assert_status(202);
    mailed::mailed::<MagicLinkMail>(&mail, 2).await;
    ask(&app, "cy@example.com", Some(&asked)).await.assert_status(202);
    let cy_code = code_mailed_to(&mail, 3, "cy@example.com").await;

    let wrong = other_than(&cy_code);
    let wrong = if wrong == ada_code {
        "00000002".to_owned()
    } else {
        wrong
    };
    assert_code_refused(&type_code(&app, Some(&asked), &wrong).await, INVALID_CODE);
    assert_eq!(logged(&cy, 2).await?, [Kind::MagicLinkSent, Kind::MagicCodeFailed]);
    assert_eq!(
        code_failures(&cy).await?,
        (1, false),
        "one try, at the newest link's account"
    );
    for other in [&ada, &bob] {
        assert_eq!(code_failures(other).await?, (0, false));
        assert_eq!(kinds_of(other).await?, [Kind::MagicLinkSent]);
    }

    // So the code of an older link no longer signs in there, while its link still does.
    assert_code_refused(&type_code(&app, Some(&asked), &ada_code).await, INVALID_CODE);
    let signed_in = redeem(&app, Some(&asked), &token_of(&link_to(&mail, "ada@example.com"))).await;
    signed_in.assert_no_content();
    assert_eq!(signed_in_as(&app, &signed_in).await, "signed in as Ada");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_try_takes_the_same_statements_however_many_links_and_for_an_address_without_an_account(
    app: Application,
) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    let cy = User::named("Cy").await?;
    let mail = mail::fake();
    let one = ask(&app, "ada@example.com", None).await;
    mailed::mailed::<MagicLinkMail>(&mail, 1).await;
    let many = ask(&app, "bob@example.com", None).await;
    mailed::mailed::<MagicLinkMail>(&mail, 2).await;
    ask(&app, "cy@example.com", Some(&many)).await.assert_status(202);
    mailed::mailed::<MagicLinkMail>(&mail, 3).await;
    // The work after the answer ends by looking the address up and finding no account.
    let looked_up = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&looked_up);
    db::listen(move |query| {
        if query.sql.replace('`', "\"").contains("from \"users\"") {
            counting.fetch_add(1, Ordering::SeqCst);
        }
    });
    let none = ask(&app, "nobody@example.com", None).await;
    for _ in 0..500 {
        if looked_up.load(Ordering::SeqCst) > 0 {
            break;
        }
        laravel::task::sleep(10.milliseconds()).await;
    }
    assert_eq!(
        looked_up.load(Ordering::SeqCst),
        1,
        "the address was looked up once, after the answer"
    );

    let statements = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&statements);
    db::listen(move |query| seen.lock().unwrap().push(query.sql.clone()));
    // Every statement of a wrong try, also the log after the answer.
    let mut tries = Vec::new();
    for (browser, logged_for) in [(&one, Some(&ada)), (&many, Some(&cy)), (&none, None)] {
        statements.lock().unwrap().clear();
        assert_code_refused(&type_code(&app, Some(browser), "00000000").await, INVALID_CODE);
        // A wrong try logs after the answer for an account; for no account nothing comes after it.
        if let Some(user) = logged_for {
            logged(user, 2).await?;
        }
        tries.push(statements.lock().unwrap().clone());
    }
    // Leaving out what this test reads while it waits, and the client's count, which its earlier tries changed. MySQL
    // quotes names with backticks.
    let tries: Vec<Vec<String>> = tries
        .into_iter()
        .map(|statements| {
            statements
                .into_iter()
                .map(|sql| sql.replace('`', "\""))
                .filter(|sql| !sql.starts_with("select \"authentication_events\"") && !sql.contains("\"cache\""))
                .collect()
        })
        .collect();
    let [one, many, none] = <[Vec<String>; 3]>::try_from(tries).unwrap();

    assert_eq!(one, many, "three links cost what one does");
    // What the answer waits for is the same for an address without an account; only the log beside it differs.
    let of_the_code = |statements: &[String]| -> Vec<String> {
        statements
            .iter()
            .filter(|sql| sql.contains(TABLE) || sql.contains("authentication_accounts"))
            .cloned()
            .collect()
    };
    assert_eq!(of_the_code(&one).len(), 4);
    assert_eq!(of_the_code(&one), of_the_code(&many));
    assert_eq!(of_the_code(&one), of_the_code(&none));
    assert_eq!(none.len() + 3, one.len(), "the log, in a transaction beside the answer");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn five_wrong_tries_spend_the_code_while_the_link_keeps_working(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    for _ in 0..5 {
        assert_code_refused(&type_code(&app, Some(&asked), &other_than(&code)).await, INVALID_CODE);
    }
    app.travel(61.seconds());

    assert_code_refused(&type_code(&app, Some(&asked), &code).await, INVALID_CODE);
    assert_eq!(code_failures(&ada).await?, (5, false));
    assert_eq!(
        logged(&ada, 6).await?,
        [
            Kind::MagicLinkSent,
            Kind::MagicCodeFailed,
            Kind::MagicCodeFailed,
            Kind::MagicCodeFailed,
            Kind::MagicCodeFailed,
            Kind::MagicCodeFailed,
        ]
    );
    redeem(&app, Some(&asked), &token_of(&link(&mail, 1)))
        .await
        .assert_no_content();
    assert_eq!(code_failures(&ada).await?, (0, false), "the link starts the count anew");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn parallel_guesses_get_no_more_than_five_tries(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    let wrong = other_than(&code);
    laravel::task::map(0..6, 6, async |_| {
        Ok::<_, laravel::Error>(type_code(&app, Some(&asked), &wrong).await.status())
    })
    .await?;
    app.travel(61.seconds());

    assert_code_refused(&type_code(&app, Some(&asked), &code).await, INVALID_CODE);
    assert_eq!(code_failures(&ada).await?, (5, false));
    let checked = logged(&ada, 6)
        .await?
        .into_iter()
        .filter(|kind| *kind == Kind::MagicCodeFailed)
        .count();
    assert_eq!(checked, 5, "only tries that counted were checked");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_hundred_wrong_codes_in_a_row_stop_the_accounts_codes_until_a_link_signs_in(
    app: Application,
) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    db::table("authentication_accounts")
        .insert(values! { user_id: ada.id, code_failures: 99 })
        .await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    assert_code_refused(&type_code(&app, Some(&asked), &other_than(&code)).await, INVALID_CODE);
    // The stop is in the log once the answer is there, not only some time after it.
    assert_eq!(
        kinds_of(&ada).await?,
        [Kind::MagicLinkSent, Kind::MagicCodeFailed, Kind::MagicCodesStopped]
    );
    assert_eq!(code_failures(&ada).await?, (100, true));
    mail.assert_queued_where::<CodesFromMailStopped>(|queued| {
        queued.has_to("ada@example.com")
            && queued.subject() == "Codes from the mail stopped"
            && queued.text().is_some_and(|text| text.contains("100 times in a row"))
    });
    // Even the right code of a new link, from another browser.
    app.travel(61.seconds());
    let again = ask(&app, "ada@example.com", None).await;
    let new_code = mailed_code(&mail, 2).await;
    assert_code_refused(&type_code(&app, Some(&again), &new_code).await, INVALID_CODE);
    assert_eq!(
        logged(&ada, 4).await?,
        [
            Kind::MagicLinkSent,
            Kind::MagicCodeFailed,
            Kind::MagicCodesStopped,
            Kind::MagicLinkSent,
        ]
    );

    // The stop holds up the codes only: the owner still signs in with the link, and that lets the codes work again.
    redeem(&app, Some(&again), &token_of(&link(&mail, 2)))
        .await
        .assert_no_content();
    assert_eq!(code_failures(&ada).await?, (0, false));
    app.travel(61.seconds());
    let third = ask(&app, "ada@example.com", None).await;
    let third_code = mailed_code(&mail, 3).await;
    type_code(&app, Some(&third), &third_code).await.assert_no_content();

    Ok(())
}

// Two tries can read the count past 100 at once, so neither saw it reach 100: the next try that finds the codes stopped
// without a record of it records the stop, and tells the owner.
#[laravel::test(app = common::create)]
async fn a_stop_no_try_recorded_is_recorded_by_the_next_one(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let mut ada = User::named("Ada").await?;
    update!(ada { locale: "de" }).await?;
    db::table("authentication_accounts")
        .insert(values! { user_id: ada.id, code_failures: 100 })
        .await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    assert_code_refused(&type_code(&app, Some(&asked), &other_than(&code)).await, INVALID_CODE);

    assert_eq!(
        kinds_of(&ada).await?,
        [Kind::MagicLinkSent, Kind::MagicCodeFailed, Kind::MagicCodesStopped]
    );
    assert_eq!(code_failures(&ada).await?, (101, true));
    mail.assert_queued_where::<CodesFromMailStopped>(|queued| {
        queued.subject() == "Codes aus der Mail gesperrt"
            && queued
                .text()
                .is_some_and(|text| text.contains("100 Mal hintereinander"))
    });

    Ok(())
}

// The race itself: the try that counts the hundredth is slow to read its count back, and the tries waiting behind it
// count on meanwhile, so none of them reads exactly 100. The stop is still recorded, and once.
#[laravel::test(app = common::create)]
async fn tries_that_count_past_the_hundredth_together_record_the_stop_once(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    db::table("authentication_accounts")
        .insert(values! { user_id: ada.id, code_failures: 99 })
        .await?;
    let mail = mail::fake();
    let asked = ask(&app, "ada@example.com", None).await;
    let wrong = other_than(&mailed_code(&mail, 1).await);

    let mut hundredth = db::begin().await?;
    let placeholder = if hundredth.driver() == db::Driver::Postgres {
        "$1"
    } else {
        "?"
    };
    hundredth
        .query(AssertSqlSafe(format!(
            "UPDATE authentication_accounts SET code_failures = code_failures + 1 WHERE user_id = {placeholder}"
        )))
        .bind(ada.id)
        .statement()
        .await?;
    // The test runs on one connection, which the hundredth holds: the tries wait for it, and count once it commits.
    let (started, finished) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let tries = laravel::task::map(0..5, 5, async |_| {
        started.fetch_add(1, Ordering::SeqCst);
        let status = type_code(&app, Some(&asked), &wrong).await.status();
        finished.fetch_add(1, Ordering::SeqCst);
        Ok::<_, laravel::Error>(status)
    });
    let counted = async {
        while started.load(Ordering::SeqCst) < 5 {
            laravel::task::sleep(5.milliseconds()).await;
        }
        let behind = finished.load(Ordering::SeqCst) == 0;
        hundredth.commit().await?;
        Ok::<_, laravel::Error>(behind)
    };
    let (_, behind) = laravel::task::try_join!(tries, counted)?;

    assert!(behind, "no try was answered before the hundredth committed");

    let stops = kinds_of(&ada)
        .await?
        .into_iter()
        .filter(|kind| *kind == Kind::MagicCodesStopped)
        .count();
    assert_eq!(stops, 1);
    assert_eq!(code_failures(&ada).await?, (105, true));
    assert_eq!(mail.queued::<CodesFromMailStopped>().len(), 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_works_for_its_links_minutes(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 5).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    app.travel(301.seconds());

    assert_code_refused(&type_code(&app, Some(&asked), &code).await, INVALID_CODE);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_second_factor_still_follows_the_code(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::WithSecondFactor, 10).await?;
    let ada = User::named("Ada").await?;
    with_second_factor(&ada).await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    let waiting = type_code(&app, Some(&asked), &code).await;

    waiting.assert_ok();
    assert_eq!(waiting.json(), json!({ "two_factor": true }));
    assert_ne!(signed_in_as(&app, &waiting).await, "signed in as Ada");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_signs_in_only_while_the_settings_and_the_account_allow_it(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    User::named("Ada").await?;
    let mut bob = User::named("Bob").await?;
    let mail = mail::fake();

    type_code(&app, None, "12345678").await.assert_not_found();

    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = ask(&app, "ada@example.com", None).await;
    let ada_code = mailed_code(&mail, 1).await;
    let bob_browser = ask(&app, "bob@example.com", None).await;
    let bob_code = mailed_code(&mail, 2).await;
    allow(&app, MagicLink::Off, 10).await?;
    type_code(&app, Some(&ada), &ada_code).await.assert_not_found();
    // Ada has no second factor, and Bob may no longer sign in.
    allow(&app, MagicLink::WithSecondFactor, 10).await?;
    assert_code_refused(&type_code(&app, Some(&ada), &ada_code).await, INVALID_CODE);
    allow(&app, MagicLink::Everyone, 10).await?;
    update!(bob { is_active: false }).await?;
    assert_code_refused(&type_code(&app, Some(&bob_browser), &bob_code).await, INVALID_CODE);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_that_cant_be_one_is_refused_without_a_try(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    let missing = app
        .post("/magic-link/code")
        .with_cookies_from(&asked)
        .json(json!({}))
        .await;
    missing.assert_unprocessable();
    assert!(missing.json()["errors"]["code"][0].is_string());
    // Six digits are refused too: a code mailed before codes had eight no longer signs in, its link still does.
    for typed in ["1234567", "123456789", "1234567a", "١٢٣٤٥٦٧٨", "123456"] {
        assert_code_refused(&type_code(&app, Some(&asked), typed).await, INVALID_CODE);
    }
    assert_eq!(code_failures(&ada).await?, (0, false));

    type_code(&app, Some(&asked), &code).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_client_types_six_codes_a_minute(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    for _ in 0..6 {
        type_code(&app, Some(&asked), "12345").await.assert_unprocessable();
    }
    let throttled = type_code(&app, Some(&asked), &code).await;

    throttled.assert_status(429);
    assert!(throttled.header("retry-after").is_some());
    app.travel(61.seconds());
    type_code(&app, Some(&asked), &code).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn parallel_codes_sign_in_once(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    let answers = laravel::task::map(0..4, 4, async |_| {
        Ok::<_, laravel::Error>(type_code(&app, Some(&asked), &code).await.status())
    })
    .await?;

    assert_eq!(
        answers.iter().filter(|status| **status == 204).count(),
        1,
        "{answers:?}"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_german_account_gets_the_code_in_german(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let mut ada = User::named("Ada").await?;
    update!(ada { locale: "de" }).await?;
    let mail = mail::fake();

    ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;

    mail.assert_queued_where::<MagicLinkMail>(|queued| {
        queued.subject() == "Dein Link zum Anmelden"
            && queued.text().is_some_and(|text| {
                text.contains(&format!("\n\n{code}\n\n"))
                    && text.contains("Gib den Code nur auf localhost ein")
                    && text.contains("Gib ihn nie an jemanden weiter, wir fragen nie danach")
                    && text.contains("hat jemand anderes deine Adresse eingegeben. Gib den Code niemandem")
            })
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_account_without_a_language_gets_the_link_in_the_language_of_the_request(
    app: Application,
) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    for (name, locale) in [("Ada", ""), ("Grace", ""), ("Linus", "en")] {
        let mut user = User::named(name).await?;
        update!(user { locale: locale }).await?;
    }
    let mail = mail::fake();

    for (email, language) in [
        ("ada@example.com", "de-DE,de;q=0.9"),
        ("grace@example.com", "en"),
        ("linus@example.com", "de"),
    ] {
        app.post("/magic-link")
            .header("accept-language", language)
            .json(json!({ "email": email }))
            .await
            .assert_status(202);
    }
    mailed::mailed::<MagicLinkMail>(&mail, 3).await;

    let subject_to = |email: &str| {
        mail.queued::<MagicLinkMail>()
            .iter()
            .find(|queued| queued.has_to(email))
            .map(|queued| queued.subject().to_owned())
    };
    assert_eq!(subject_to("ada@example.com").as_deref(), Some("Dein Link zum Anmelden"));
    assert_eq!(subject_to("grace@example.com").as_deref(), Some("Your link to sign in"));
    assert_eq!(subject_to("linus@example.com").as_deref(), Some("Your link to sign in"));

    Ok(())
}

// The header is matched against the package's two languages, never taken as it is: by quality, and English for
// anything that asks for neither, also for rubbish and for a header far longer than a browser sends.
#[laravel::test(app = common::create)]
async fn the_request_language_is_one_of_the_packages_whatever_the_header_holds(
    app: Application,
) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    let overlong = format!("{},de", "x-".repeat(4000));
    let headers = [
        ("en;q=0.2, de;q=0.9", "Dein Link zum Anmelden"),
        ("de;q=0, fr", "Your link to sign in"),
        ("\"de\"; q=abc, ;;, de-xx-yy-zz-!!", "Your link to sign in"),
        (overlong.as_str(), "Your link to sign in"),
        ("dexter", "Your link to sign in"),
    ];
    for (nth, (header, _)) in headers.iter().enumerate() {
        let mut user = User::named(&format!("Tester{nth}")).await?;
        update!(user { locale: "" }).await?;
        let mail = mail::fake();

        app.post("/magic-link")
            .header("accept-language", *header)
            .json(json!({ "email": user.email }))
            .await
            .assert_status(202);
        mailed::mailed::<MagicLinkMail>(&mail, 1).await;

        let subject = mail
            .queued::<MagicLinkMail>()
            .first()
            .map(|queued| queued.subject().to_owned());
        assert_eq!(subject.as_deref(), Some(headers[nth].1), "{nth}");
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_typed_in_a_page_leaves_it_for_good(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();
    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;

    let signed_in = full_page::inertia_visit(app.post("/magic-link/code").json(json!({ "code": code })))
        .with_cookies_from(&asked)
        .await;

    full_page::assert_full_page(&signed_in, "/home");
    assert!(
        signed_in
            .cookie("authentication_magic_link")
            .is_some_and(|value| value.is_empty()),
        "the browser's cookie for the link goes with it"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn signing_in_with_the_password_lets_stopped_codes_work_again(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    allow(&app, MagicLink::Everyone, 10).await?;
    let ada = User::named("Ada").await?;
    db::table("authentication_accounts")
        .insert(values! {
            user_id: ada.id,
            code_failures: 100,
            codes_stopped_at: laravel::time::Timestamp::from(laravel::now()),
        })
        .await?;
    let mail = mail::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let code = mailed_code(&mail, 1).await;
    assert_code_refused(&type_code(&app, Some(&asked), &code).await, INVALID_CODE);

    app.post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await
        .assert_no_content();
    assert_eq!(code_failures(&ada).await?, (0, false));
    app.travel(61.seconds());
    let again = ask(&app, "ada@example.com", None).await;
    let new_code = mailed_code(&mail, 2).await;
    type_code(&app, Some(&again), &new_code).await.assert_no_content();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_framework_hears_of_a_link_sign_in_only_after_the_second_factor(app: Application) -> laravel::Result<()> {
    allow(&app, MagicLink::WithSecondFactor, 10).await?;
    let ada = User::named("Ada").await?;
    with_second_factor(&ada).await?;
    let mail = mail::fake();
    let events = event::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let token = mailed_token(&mail, 1).await;
    let waiting = redeem(&app, Some(&asked), &token).await;
    app.get("/home").with_cookies_from(&waiting).await;

    assert_eq!(waiting.json(), json!({ "two_factor": true }));
    events.assert_not_dispatched::<LoggedIn<User>>();
    events.assert_not_dispatched::<UserAuthenticated<User>>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_framework_hears_of_a_link_sign_in_without_a_second_factor_at_once(
    app: Application,
) -> laravel::Result<()> {
    allow(&app, MagicLink::Everyone, 10).await?;
    User::named("Ada").await?;
    let mail = mail::fake();
    let events = event::fake();

    let asked = ask(&app, "ada@example.com", None).await;
    let token = mailed_token(&mail, 1).await;
    redeem(&app, Some(&asked), &token).await.assert_no_content();

    events.assert_dispatched::<LoggedIn<User>>();

    Ok(())
}
