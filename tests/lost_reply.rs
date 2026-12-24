//! What a sign-in writes when the database's reply is lost. laravel-rust runs a statement outside a transaction once
//! more on a new connection when the old one drops; one the database had already run would then count twice.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
mod losing_a_reply;
mod mailed;
#[expect(dead_code, reason = "nothing here waits for a lock")]
mod own_database;
mod signing_in;
#[expect(dead_code, reason = "this file needs PostgreSQL, not only row locks")]
mod skipping;

use common::User;
use laravel::db::{self, Driver, col, values};
use laravel::mail;
use laravel::testing::prelude::*;
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::{MagicLink, MagicLinkMail, Methods};
use losing_a_reply::Proxy;
use own_database::OwnDatabase;
use serde_json::json;
use signing_in::{signed_in, with_sudo};
use totp_rs::Totp;

/// The test application behind a [`Proxy`], on a database of its own.
struct Behind {
    app: Application,
    proxy: Proxy,
    database: OwnDatabase,
}

/// `None` on another database than PostgreSQL, whose protocol the proxy doesn't read.
async fn behind_a_proxy(name: &str) -> laravel::Result<Option<Behind>> {
    let on_postgres = db::default_connection()?.driver() == Driver::Postgres;
    if !skipping::skipped_unless(on_postgres, "PostgreSQL")? {
        return Ok(None);
    }
    let base = std::env::var("DATABASE_URL").unwrap_or_default();
    let server = base.rsplit_once('/').map_or(base.as_str(), |(server, _)| server);
    let proxy = Proxy::in_front_of(&format!("{server}/{name}"));
    let (app, database) = own_database::on_own_database(name, &[("DATABASE_URL", proxy.url.as_str())]).await?;

    Ok(Some(Behind { app, proxy, database }))
}

/// How many entries of `kind` the security log holds.
async fn logged(app: &Application, kind: Kind) -> laravel::Result<u64> {
    app.scope(async || {
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(kind))
            .count()
            .await
    })
    .await
}

/// The count in `column` of the only row of `table`, none while there is no row.
async fn counted(app: &Application, table: &str, column: &str) -> laravel::Result<i64> {
    let count = app.scope(async || db::table(table).value::<i64>(column).await).await?;

    Ok(count.unwrap_or_default())
}

async fn a_wrong_password_after_which_the_reply_is_lost(name: &str, sql: &'static str) -> laravel::Result<()> {
    let Some(Behind { app, proxy, database }) = behind_a_proxy(name).await? else {
        return Ok(());
    };
    app.scope(async || User::named("Ada").await).await?;
    proxy.cut_after(sql);

    let answer = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": "not the password" }))
        .await;

    let entries = logged(&app, Kind::SignInFailed).await?;
    let failures = counted(&app, "authentication_accounts", "password_failures").await?;
    assert_eq!(proxy.cuts(), 1, "the connection was cut after `{sql}`");
    answer.assert_server_error();
    assert_eq!(
        (entries, failures),
        (0, 0),
        "neither the entry nor the count, nor one of them twice"
    );

    database.drop_now().await
}

#[laravel::test(app = own_database::database_server)]
async fn a_wrong_password_is_never_logged_twice(_server: Application) -> laravel::Result<()> {
    a_wrong_password_after_which_the_reply_is_lost("lost_entry", "into \"authentication_events\"").await
}

#[laravel::test(app = own_database::database_server)]
async fn a_wrong_password_never_counts_twice(_server: Application) -> laravel::Result<()> {
    a_wrong_password_after_which_the_reply_is_lost("lost_count", "\"password_failures\" + ").await
}

// An entry with no change of its own around it, for the right password of an account that may not sign in.
#[laravel::test(app = own_database::database_server)]
async fn an_entry_on_its_own_is_never_written_twice(_server: Application) -> laravel::Result<()> {
    let Some(Behind { app, proxy, database }) = behind_a_proxy("lost_lone_entry").await? else {
        return Ok(());
    };
    let ada = app.scope(async || User::named("Ada").await).await?;
    app.scope(async || {
        db::table("users")
            .filter(col("id").eq(ada.id))
            .update(values! { is_active: false })
            .await
    })
    .await?;
    proxy.cut_after("into \"authentication_events\"");

    app.post("/login")
        .json(json!({ "email": "ada@example.com", "password": common::PASSWORD }))
        .await
        .assert_server_error();

    assert_eq!(proxy.cuts(), 1);
    assert_eq!(logged(&app, Kind::SignInRefused).await?, 0);

    database.drop_now().await
}

#[laravel::test(app = own_database::database_server)]
async fn a_wrong_password_from_a_known_device_never_counts_twice(_server: Application) -> laravel::Result<()> {
    let Some(Behind { app, proxy, database }) = behind_a_proxy("lost_device_count").await? else {
        return Ok(());
    };
    app.scope(async || User::named("Ada").await).await?;
    let known = signed_in(&app, "ada@example.com").await;
    let device = known.cookie("authentication_device").unwrap_or_default();
    proxy.cut_after("into \"authentication_devices\"");

    app.post("/login")
        .cookie("authentication_device", &device)
        .json(json!({ "email": "ada@example.com", "password": "not the password" }))
        .await
        .assert_server_error();

    assert_eq!(proxy.cuts(), 1);
    assert_eq!(counted(&app, "authentication_devices", "failures").await?, 0);
    assert_eq!(logged(&app, Kind::SignInFailed).await?, 0);

    database.drop_now().await
}

#[laravel::test(app = own_database::database_server)]
async fn a_wrong_code_of_the_app_never_counts_twice(_server: Application) -> laravel::Result<()> {
    let Some(Behind { app, proxy, database }) = behind_a_proxy("lost_app_count").await? else {
        return Ok(());
    };
    app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();
    let status = app.get("/profile/two-factor").with_cookies_from(&session).await.json();
    let totp = Totp::from_url(status["setup"]["otpauth_url"].as_str().unwrap_or_default()).ok();
    let now = u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default();
    let code = totp.map_or_default(|totp| totp.generate(now).to_string());
    app.put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": code }))
        .await
        .assert_ok();
    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": common::PASSWORD }))
        .await;
    proxy.cut_after("\"totp_failures\" + ");

    // The code that switched the app on works only once.
    app.post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .json(json!({ "code": code }))
        .await
        .assert_server_error();

    assert_eq!(proxy.cuts(), 1);
    assert_eq!(counted(&app, "authentication_two_factor", "totp_failures").await?, 0);
    assert_eq!(logged(&app, Kind::SecondFactorFailed).await?, 0);

    database.drop_now().await
}

/// A wrong code from the mail, after whose count in `table` the reply is lost, counts there once.
async fn a_code_from_the_mail(name: &str, sql: &'static str, table: &str) -> laravel::Result<()> {
    let Some(Behind { app, proxy, database }) = behind_a_proxy(name).await? else {
        return Ok(());
    };
    app.scope(async || {
        User::named("Ada").await?;
        Methods::current().await?;
        db::table("features")
            .filter(col("name").eq("authentication_methods"))
            .update(values! { value: serde_json::to_string(&Methods::default().with_magic_link(MagicLink::Everyone))? })
            .await
    })
    .await?;
    let mail = app.scope(async || mail::fake()).await;
    let asked = app
        .post("/magic-link")
        .json(json!({ "email": "ada@example.com" }))
        .await;
    mailed::mailed::<MagicLinkMail>(&mail, 1).await;
    proxy.cut_after(sql);

    app.post("/magic-link/code")
        .with_cookies_from(&asked)
        .json(json!({ "code": "00000000" }))
        .await
        .assert_server_error();

    assert_eq!(proxy.cuts(), 1);
    assert!(counted(&app, table, "code_failures").await? <= 1);

    database.drop_now().await
}

#[laravel::test(app = own_database::database_server)]
async fn a_wrong_code_from_the_mail_never_counts_twice_for_its_link(_server: Application) -> laravel::Result<()> {
    let sql = "\"authentication_magic_links\".\"code_failures\" + ";
    a_code_from_the_mail("lost_link_count", sql, "authentication_magic_links").await
}

#[laravel::test(app = own_database::database_server)]
async fn a_wrong_code_from_the_mail_never_counts_twice_for_its_account(_server: Application) -> laravel::Result<()> {
    let sql = "\"authentication_accounts\".\"code_failures\" + ";
    a_code_from_the_mail("lost_account_count", sql, "authentication_accounts").await
}
