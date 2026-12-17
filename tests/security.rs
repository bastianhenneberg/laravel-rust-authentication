//! What the package tells: the security log, its events, the mails to an account's owner, and the console commands.

mod common;
mod mailed;

use common::{PASSWORD, User};
use laravel::event::{self, Event};
use laravel::mail;
use laravel::model::update;
use laravel::pagination::Paginator;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_authentication::events::{LockedOut, Sessions, SessionsEnded, SignInFailed, SignedIn, SignedOut};
use laravel_rust_authentication::passwords::INVALID_LINK;
use laravel_rust_authentication::security_log::{Kind, Reader, SecurityEntry, SecurityEvent, Whose, visible};
use laravel_rust_authentication::{NewDeviceSignIn, NewDevicesLockedOut, ResetPasswordLink, revoke_everything};
use laravel_rust_localization::LocalizationExt;
use serde_json::json;

const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";

async fn log_in(app: &Application, email: &str, password: &str) -> TestResponse {
    app.post("/login")
        .with_ip([198, 51, 100, 7])
        .header("user-agent", FIREFOX)
        .json(json!({ "email": email, "password": password }))
        .await
}

async fn kinds(user: &User) -> laravel::Result<Vec<Kind>> {
    Ok(SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(user.id))
        .order_by(SecurityEvent::id.asc())
        .get()
        .await?
        .into_iter()
        .map(|entry| entry.kind)
        .collect())
}

fn listed(response: &TestResponse) -> Vec<(i64, String)> {
    response.json()["data"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            (
                entry["user_id"].as_i64().unwrap_or_default(),
                entry["kind"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

#[laravel::test(app = common::create)]
async fn signing_in_and_out_is_logged_and_dispatched(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let events = event::fake();

    log_in(&app, "ada@example.com", "a wrong password").await;
    log_in(&app, "nobody@example.com", "a wrong password").await;
    let signed_in = log_in(&app, "ada@example.com", PASSWORD).await;
    app.post("/logout")
        .header("accept", "application/json")
        .with_cookies_from(&signed_in)
        .await
        .assert_no_content();

    assert_eq!(
        kinds(&ada).await?,
        [Kind::SignInFailed, Kind::SignedIn, Kind::SignedOut]
    );
    assert_eq!(
        SecurityEvent::query().count().await?,
        3,
        "an unknown address has no log"
    );
    let entry = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::SignedIn))
        .first()
        .await?;
    assert_eq!(
        entry.as_ref().and_then(|entry| entry.ip.as_deref()),
        Some("198.51.100.7")
    );
    assert_eq!(
        entry.as_ref().and_then(|entry| entry.user_agent.as_deref()),
        Some(FIREFOX)
    );

    events.assert_dispatched_times::<SignInFailed>(1);
    events.assert_dispatched_where::<SignedIn>(|event| event.user_id == ada.id && event.new_device);
    events.assert_dispatched_where::<SignedOut>(|event| event.user_id == ada.id);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn owner_sees_only_own_log(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    log_in(&app, "ada@example.com", PASSWORD).await;
    log_in(&app, "bob@example.com", "a wrong password").await;

    let mine = app
        .get("/profile/security-log")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    mine.assert_ok();
    assert_eq!(listed(&mine), [(ada.id, "signed_in".to_owned())]);

    app.get("/profile/security-log").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn admin_sees_all_logs(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    log_in(&app, "ada@example.com", PASSWORD).await;
    log_in(&app, "bob@example.com", "a wrong password").await;

    app.get("/admin/security-log").acting_as(&ada).await.assert_not_found();
    app.get("/admin/security-log")
        .header("accept", "application/json")
        .await
        .assert_unauthorized();

    update!(ada { is_admin: true }).await?;
    // A manager has to have a second factor to reach the log.
    laravel::db::table("authentication_two_factor")
        .insert(laravel::db::values! { user_id: ada.id, confirmed_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    let everyone = app
        .get("/admin/security-log")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    everyone.assert_ok();
    assert_eq!(
        listed(&everyone),
        [(bob.id, "sign_in_failed".to_owned()), (ada.id, "signed_in".to_owned())]
    );
    let bobs = app
        .get(format!("/admin/security-log?user={}", bob.id))
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    assert_eq!(listed(&bobs), [(bob.id, "sign_in_failed".to_owned())]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn prune_drops_entries_after_90_days(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    log_in(&app, "ada@example.com", "a wrong password").await;
    app.travel(89.days());
    log_in(&app, "ada@example.com", PASSWORD).await;
    app.travel(2.days());

    app.command("authentication:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Security log entries: 1,");

    assert_eq!(kinds(&ada).await?, [Kind::SignedIn]);

    Ok(())
}

// The scheduler runs a task deep in its own frames, which in a debug build take most of a test thread's 2 MiB: the
// pruning has to run in a task of its own to get through.
#[laravel::test(app = common::create)]
async fn the_scheduler_prunes_the_security_log_when_it_is_due(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    log_in(&app, "ada@example.com", "a wrong password").await;
    app.travel(89.days());
    log_in(&app, "ada@example.com", PASSWORD).await;
    app.travel_to((laravel::now() + 2.days()).in_tz("UTC")?.start_of_day()? + 3.hours() + 5.minutes());

    app.command("schedule:run").await.assert_successful();

    assert_eq!(kinds(&ada).await?, [Kind::SignedIn]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn new_device_sign_in_mails_the_owner(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada { locale: "de" }).await?;
    User::named("Bob").await?;
    let mail = mail::fake();

    log_in(&app, "ada@example.com", PASSWORD).await.assert_no_content();
    log_in(&app, "bob@example.com", PASSWORD).await.assert_no_content();

    mail.assert_queued_times::<NewDeviceSignIn>(2);
    mail.assert_queued_where::<NewDeviceSignIn>(|queued| {
        queued.has_to("ada@example.com")
            && queued.subject() == "Anmeldung von einem neuen Gerät"
            && queued.text().is_some_and(|text| {
                text.contains("Firefox / Linux")
                    && text.contains("198.51.100.7")
                    && text.contains("security@example.com")
            })
    });
    mail.assert_queued_where::<NewDeviceSignIn>(|queued| {
        queued.has_to("bob@example.com")
            && queued.subject() == "Sign-in from a new device"
            && queued
                .text()
                .is_some_and(|text| text.contains("If you have questions, reach security@example.com."))
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn known_device_sends_no_mail(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let first = log_in(&app, "ada@example.com", PASSWORD).await;
    let device = first.cookie("authentication_device").unwrap_or_default();
    app.travel(11.minutes());
    let mail = mail::fake();

    app.post("/login")
        .cookie("authentication_device", &device)
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await
        .assert_no_content();

    mail.assert_not_sent::<NewDeviceSignIn>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn one_mail_in_ten_minutes_however_many_new_devices(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let mail = mail::fake();

    log_in(&app, "ada@example.com", PASSWORD).await;
    log_in(&app, "ada@example.com", PASSWORD).await;
    mail.assert_queued_times::<NewDeviceSignIn>(1);

    app.travel(11.minutes());
    log_in(&app, "ada@example.com", PASSWORD).await;
    mail.assert_queued_times::<NewDeviceSignIn>(2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn new_device_mail_can_be_switched_off(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    app.scope(laravel_rust_authentication::Methods::current).await?;
    laravel::db::table("features")
        .filter(laravel::db::col("name").eq("authentication_methods"))
        .update(laravel::db::values! { value: json!({ "new_device_mail": false }).to_string() })
        .await?;
    let mail = mail::fake();

    log_in(&app, "ada@example.com", PASSWORD).await.assert_no_content();

    mail.assert_not_sent::<NewDeviceSignIn>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_newline_in_the_name_adds_no_header(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada {
        name: "Ada\r\nBcc: eve@example.com"
    })
    .await?;
    let mail = mail::fake();

    log_in(&app, "ada@example.com", PASSWORD).await.assert_no_content();

    mail.assert_queued_where::<NewDeviceSignIn>(|queued| {
        queued.has_to("ada@example.com")
            && !queued.has_bcc("eve@example.com")
            && !queued.has_to("eve@example.com")
            && queued.text().is_some_and(|text| !text.contains("eve@example.com"))
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_hundredth_wrong_password_mails_the_owner_once(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    log_in(&app, "ada@example.com", "a wrong password").await;
    laravel::db::query!("UPDATE authentication_accounts SET password_failures = 98 WHERE user_id = {ada.id}")
        .update()
        .await?;
    let mail = mail::fake();
    let events = event::fake();

    for address in 1..=3 {
        app.post("/login")
            .with_ip([203, 0, 113, address])
            .json(json!({ "email": "ada@example.com", "password": "a wrong password" }))
            .await;
    }

    mail.assert_queued_times::<NewDevicesLockedOut>(1);
    mail.assert_queued_where::<NewDevicesLockedOut>(|queued| {
        queued.has_to("ada@example.com")
            && queued.subject() == "Sign-in from new devices locked"
            && queued.text().is_some_and(|text| text.contains("security@example.com"))
    });
    events.assert_dispatched_times::<LockedOut>(1);
    assert_eq!(
        kinds(&ada)
            .await?
            .iter()
            .filter(|kind| **kind == Kind::LockedOut)
            .count(),
        1
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_cross_site_login_is_refused_also_as_json(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    app.post("/login")
        .header("sec-fetch-site", "cross-site")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await
        .assert_status(403)
        .assert_header("x-csrf-error", "token-mismatch")
        .assert_guest();

    Ok(())
}

fn with_database_sessions() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .create()
}

#[laravel::test(app = with_database_sessions)]
async fn end_sessions_of_one_account_or_all(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    User::named("Bob").await?;
    let adas = log_in(&app, "ada@example.com", PASSWORD).await;
    let bobs = log_in(&app, "bob@example.com", PASSWORD).await;
    let events = event::fake();

    app.command("authentication:end-sessions Ada@Example.com")
        .await
        .assert_successful()
        .assert_error_output_contains("Sessions of ada@example.com ended: 1.");
    app.get("/home")
        .with_cookies_from(&adas)
        .await
        .assert_redirect_to("/login");
    app.get("/home").with_cookies_from(&bobs).await.assert_ok();
    assert_eq!(kinds(&ada).await?.last(), Some(&Kind::SessionsEnded));

    app.command("authentication:end-sessions --all")
        .await
        .assert_successful();
    app.get("/home")
        .with_cookies_from(&bobs)
        .await
        .assert_redirect_to("/login");

    app.command("authentication:end-sessions nobody@example.com")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("No account has the address nobody@example.com.")
        .assert_error_output_missing("panic");
    events.assert_dispatched_times::<SessionsEnded>(2);
    events.assert_dispatched_where::<SessionsEnded>(|ended| ended.of == Sessions::Account(ada.id) && ended.ended == 1);
    events.assert_dispatched_where::<SessionsEnded>(|ended| ended.of == Sessions::Everyone && ended.ended == 1);

    Ok(())
}

/// The test application whose listener of [`SessionsEnded`] fails.
fn refusing_ended_sessions() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .with_events(|events, _| {
            events.listen_at_dispatch(async |_: Event<SessionsEnded>| -> laravel::Result<()> {
                Err(laravel::abort_with(500, "the listener refuses"))
            });
        })
        .create()
}

#[laravel::test(app = refusing_ended_sessions)]
async fn a_failing_listener_leaves_the_sessions(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let adas = log_in(&app, "ada@example.com", PASSWORD).await;

    app.command("authentication:end-sessions ada@example.com")
        .await
        .assert_failed();
    app.command("authentication:end-sessions --all").await.assert_failed();

    app.get("/home").with_cookies_from(&adas).await.assert_ok();
    assert_ne!(kinds(&ada).await?.last(), Some(&Kind::SessionsEnded));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn end_sessions_needs_database_sessions(app: Application) -> laravel::Result<()> {
    app.command("authentication:end-sessions --all")
        .await
        .assert_failed()
        .assert_error_output_contains("SESSION_DRIVER=database");

    Ok(())
}

const DEVICE: &str = "authentication_device";

async fn log_in_from(app: &Application, address: u8, device: Option<&str>) -> TestResponse {
    let mut request = app.post("/login").with_ip([198, 51, 100, address]);
    if let Some(device) = device {
        request = request.cookie(DEVICE, device);
    }
    let response = request
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    response.assert_no_content();
    response
}

/// The token in the link of the last reset mail.
fn reset_token(mail: &mail::MailFake) -> String {
    let queued = mail.queued::<ResetPasswordLink>();
    let text = queued.last().and_then(|queued| queued.text()).unwrap_or_default();
    let token = text.split("#token=").nth(1).unwrap_or_default();

    token.split('&').next().unwrap_or_default().to_owned()
}

#[laravel::test(app = with_database_sessions)]
async fn revoking_ends_every_session_and_the_reset_link(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let first = log_in_from(&app, 1, None).await;
    let second = log_in_from(&app, 2, None).await;
    let mail = mail::fake();
    app.post("/forgot-password")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    mailed::mailed::<ResetPasswordLink>(&mail, 1).await;
    let token = reset_token(&mail);

    app.scope(|| revoke_everything(&ada)).await?;

    for session in [&first, &second] {
        app.get("/home")
            .with_cookies_from(session)
            .await
            .assert_redirect_to("/login");
    }
    app.put("/reset-password")
        .json(json!({ "token": token, "email": "ada@example.com", "password": PASSWORD, "password_confirmation": PASSWORD }))
        .await
        .assert_invalid_messages(&[("email", INVALID_LINK)]);
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(Kind::Revoked))
        .filter(SecurityEvent::user_id.eq(ada.id))
        .count()
        .await?;
    assert_eq!(logged, 1);

    Ok(())
}

#[laravel::test(app = with_database_sessions)]
async fn revoking_makes_every_device_new_and_keeps_a_lock(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let device = log_in_from(&app, 1, None).await.cookie(DEVICE).unwrap_or_default();
    app.scope(|| revoke_everything(&ada)).await?;
    let events = event::fake();

    log_in_from(&app, 2, Some(&device)).await;
    events.assert_dispatched_where::<SignedIn>(|event| event.new_device);

    laravel::db::table("authentication_accounts")
        .filter(laravel::db::col("user_id").eq(ada.id))
        .update(laravel::db::values! { password_failures: 100, password_locked_at: laravel::time::Timestamp::from(laravel::now()) })
        .await?;
    app.scope(|| revoke_everything(&ada)).await?;
    let locked = laravel::db::query!(
        "SELECT count(*) FROM authentication_accounts WHERE user_id = {ada.id} AND password_locked_at IS NOT NULL"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(locked, Some(1), "the lock stays");

    Ok(())
}

/// Ada and Root manage accounts, both with a second factor; Root, the super admin, signed in and sent Bob a link with
/// token 5.
async fn root_among_managers() -> laravel::Result<(User, User, User)> {
    let mut ada = User::named("Ada").await?;
    let mut root = User::named("Root").await?;
    let bob = User::named("Bob").await?;
    update!(ada { is_admin: true }).await?;
    update!(root { is_admin: true }).await?;
    let now = laravel::time::Timestamp::from(laravel::now());
    for manager in [ada.id, root.id] {
        laravel::db::table("authentication_two_factor")
            .insert(laravel::db::values! { user_id: manager, confirmed_at: now })
            .await?;
    }
    laravel::db::table("authentication_events")
        .insert(laravel::db::values! { user_id: root.id, kind: "signed_in", ip: "203.0.113.9", created_at: now })
        .await?;
    laravel::db::table("authentication_events")
        .insert(laravel::db::values! {
            user_id: bob.id,
            by_user_id: root.id,
            by_token_id: 5,
            kind: "first_password_link_sent",
            created_at: now,
        })
        .await?;

    Ok((ada, root, bob))
}

#[laravel::test(app = common::create)]
async fn a_hidden_account_stays_out_of_everyones_log(app: Application) -> laravel::Result<()> {
    let (ada, root, bob) = root_among_managers().await?;
    let json = |user: &User, path: String| app.get(path).acting_as(user).header("accept", "application/json");

    // Ada doesn't see Root's entries, nor who sent Bob his link, only that someone else did.
    let everyone = json(&ada, "/admin/security-log".to_owned()).await;
    everyone.assert_ok();
    assert_eq!(listed(&everyone), [(bob.id, "first_password_link_sent".to_owned())]);
    let entry = &everyone.json()["data"][0];
    assert_eq!(entry["by_user_id"], json!(null));
    assert_eq!(entry["by_token_id"], json!(null));
    assert_eq!(entry["by_someone_else"], json!(true));
    assert!(!everyone.text().contains("203.0.113.9"));
    let hidden = json(&ada, format!("/admin/security-log?user={}", root.id)).await;
    hidden.assert_not_found();
    // ...and a key without an account answers alike, so trying keys tells nothing.
    let missing = json(&ada, "/admin/security-log?user=999999".to_owned()).await;
    missing.assert_not_found();
    assert_eq!(missing.json(), hidden.json());
    json(&root, "/admin/security-log?user=999999".to_owned())
        .await
        .assert_not_found();
    // ...nor does Bob in his own.
    let bobs = json(&bob, "/profile/security-log".to_owned()).await;
    assert_eq!(bobs.json()["data"][0]["by_user_id"], json!(null));
    assert_eq!(bobs.json()["data"][0]["by_someone_else"], json!(true));

    // ...while Root sees everything.
    let all = json(&root, "/admin/security-log".to_owned()).await;
    assert_eq!(
        listed(&all),
        [
            (bob.id, "first_password_link_sent".to_owned()),
            (root.id, "signed_in".to_owned())
        ]
    );
    assert_eq!(all.json()["data"][0]["by_user_id"], json!(root.id));
    assert_eq!(all.json()["data"][0]["by_token_id"], json!(5));
    json(&root, format!("/admin/security-log?user={}", root.id))
        .await
        .assert_ok();

    Ok(())
}

/// The entries `reader` may see, on page `page`, as [`visible`] lists them outside a request.
async fn visible_to(app: &Application, reader: &User, whose: Whose, page: u64) -> laravel::Result<Vec<SecurityEntry>> {
    app.scope(async || {
        Ok(visible::<User>(&Reader::of(reader).await?, whose, Some(page))
            .await?
            .into_items())
    })
    .await
}

/// The status a refused listing fails with.
fn refused(listed: laravel::Result<Vec<SecurityEntry>>) -> Option<u16> {
    listed.err().map(|error| error.status().as_u16())
}

// What an application lists, such as through MCP, follows the same rule as the pages, from the one function.
#[laravel::test(app = common::create)]
async fn the_entries_an_application_lists_follow_the_same_rule(app: Application) -> laravel::Result<()> {
    let (ada, root, bob) = root_among_managers().await?;

    let everyone = visible_to(&app, &ada, Whose::Everyone, 1).await?;
    assert_eq!(everyone.len(), 1);
    assert_eq!(
        (everyone[0].user_id, everyone[0].kind),
        (bob.id, Kind::FirstPasswordLinkSent)
    );
    assert_eq!((everyone[0].by_user_id, everyone[0].by_token_id), (None, None));
    assert!(everyone[0].by_someone_else);
    assert_eq!(visible_to(&app, &ada, Whose::Everyone, 2).await?, []);
    assert_eq!(
        refused(visible_to(&app, &ada, Whose::Account(root.id), 1).await),
        Some(404)
    );
    assert_eq!(
        refused(visible_to(&app, &ada, Whose::Account(999_999), 1).await),
        Some(404)
    );
    assert_eq!(refused(visible_to(&app, &bob, Whose::Everyone, 1).await), Some(403));
    assert_eq!(
        refused(visible_to(&app, &bob, Whose::Account(bob.id), 1).await),
        Some(403)
    );

    let own = visible_to(&app, &bob, Whose::Own, 1).await?;
    assert_eq!((own[0].by_user_id, own[0].by_someone_else), (None, true));
    let all = visible_to(&app, &root, Whose::Everyone, 1).await?;
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].by_user_id, all[0].by_token_id), (Some(root.id), Some(5)));

    // ...and a reader the application narrows, such as Root through a token that may not see Root's peers, or a
    // service account, which has no entries of its own.
    let peers = laravel::db::table("users")
        .select(["id"])
        .filter(laravel::db::col("id").eq(root.id));
    let narrowed = Reader::manager(Some(root.id)).hiding(peers);
    let seen = app
        .scope(async || {
            visible::<User>(&narrowed, Whose::Everyone, Some(1))
                .await
                .map(Paginator::into_items)
        })
        .await?;
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].user_id, seen[0].by_user_id), (bob.id, None));
    let service = Reader::manager(None);
    let own = app
        .scope(async || visible::<User>(&service, Whose::Own, Some(1)).await.map(|_| ()))
        .await;
    assert_eq!(own.err().map(|error| error.status().as_u16()), Some(403));
    // ...or Bob through a token that may read his own entries alone.
    let own_alone = Reader::account(bob.id);
    let everyone = app
        .scope(async || visible::<User>(&own_alone, Whose::Everyone, Some(1)).await.map(|_| ()))
        .await;
    assert_eq!(everyone.err().map(|error| error.status().as_u16()), Some(403));
    let own = app
        .scope(async || {
            visible::<User>(&own_alone, Whose::Own, Some(1))
                .await
                .map(Paginator::into_items)
        })
        .await?;
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].user_id, bob.id);

    Ok(())
}

/// The test application of an installation that speaks German, whose console commands then do too.
fn in_german() -> Application {
    common::configure()
        .with_localization()
        .with_envs([
            ("FEATURE_STORE", "database"),
            ("SESSION_DRIVER", "database"),
            ("APP_LOCALE", "de"),
        ])
        .create()
}

#[laravel::test(app = in_german)]
async fn the_commands_that_end_sessions_and_prune_speak_german_where_the_installation_does(
    app: Application,
) -> laravel::Result<()> {
    User::named("Ada").await?;
    log_in(&app, "ada@example.com", PASSWORD).await;

    app.command("authentication:end-sessions ada@example.com")
        .await
        .assert_successful()
        .assert_error_output_contains("Beendete Sitzungen von ada@example.com: 1.");
    app.command("authentication:end-sessions --all")
        .await
        .assert_successful()
        .assert_error_output_contains("Beendete Sitzungen: 0.");
    app.command("authentication:end-sessions nobody@example.com")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Kein Konto hat die Adresse nobody@example.com.");
    app.command("authentication:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Gelöscht, was nicht mehr gilt. Einträge im Sicherheitsprotokoll: 0,");

    Ok(())
}

fn pruning_at_dawn() -> Application {
    common::application_with(common::provider().prune_daily_at("05:20"))
        .refresh_database()
        .create()
}

/// The package's pruning in the schedule, as `schedule:list --json` shows it.
async fn scheduled_pruning(app: &Application) -> laravel::Result<Option<serde_json::Value>> {
    let listed = app.command("schedule:list --json").await;
    listed.assert_successful();
    let tasks: Vec<serde_json::Value> = serde_json::from_str(listed.output().trim())?;

    Ok(tasks.into_iter().find(|task| {
        task["command"]
            .as_str()
            .is_some_and(|command| command.ends_with(" authentication:prune"))
    }))
}

#[laravel::test(app = common::create)]
async fn the_package_prunes_every_day_on_one_runner(app: Application) -> laravel::Result<()> {
    let pruning = scheduled_pruning(&app).await?.unwrap();

    assert_eq!(pruning["expression"], "5 3 * * *");
    assert_eq!(pruning["on_one_server"], true);

    Ok(())
}

#[laravel::test(app = pruning_at_dawn)]
async fn the_pruning_runs_at_the_time_the_application_set(app: Application) -> laravel::Result<()> {
    assert_eq!(scheduled_pruning(&app).await?.unwrap()["expression"], "20 5 * * *");

    Ok(())
}
