//! Two saves of the sign-in settings at the same moment: the later compares with what the earlier stored, so it never
//! undoes a stricter setting without it being refused or logged.

mod common;
mod own_database;
mod skipping;

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use common::{PASSWORD, User};
use laravel::db::{self, col};
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::settings::CHANGED_MEANWHILE;
use laravel_rust_authentication::{Methods, TwoFactor};
use serde_json::{Value, json};

/// Every setting as the form sends them, with resetting by mail and the second factor as given.
fn form(password_reset: bool, two_factor: &str) -> Value {
    json!({
        "registration": false,
        "email_verification": true,
        "password_reset": password_reset,
        "two_factor": two_factor,
        "managers_need_second_factor": true,
        "magic_link": "off",
        "magic_link_minutes": 10,
        "new_device_mail": true,
    })
}

/// The session of `name`, signed in and with sudo.
async fn with_sudo(app: &Application, name: &str) -> laravel::Result<TestResponse> {
    let email = format!("{}@example.com", name.to_lowercase());
    app.scope(async || User::named(name).await).await?;
    let signed_in = app
        .post("/login")
        .json(json!({ "email": email, "password": PASSWORD }))
        .await;
    let confirmed = app
        .post("/profile/confirm-password")
        .with_cookies_from(&signed_in)
        .json(json!({ "password": PASSWORD }))
        .await;
    confirmed.assert_no_content();

    Ok(confirmed)
}

/// How many entries of opened settings `name`'s security log holds.
async fn opened_by(app: &Application, name: &str) -> laravel::Result<u64> {
    app.scope(async || {
        let Some(user) = User::query().filter(User::name.eq(name)).first().await? else {
            return Ok(0);
        };
        SecurityEvent::query()
            .filter(SecurityEvent::kind.eq(Kind::SettingLoosened))
            .filter(SecurityEvent::user_id.eq(user.id))
            .count()
            .await
    })
    .await
}

/// Sends `first`, and `second` once `first` waits for the settings, while a transaction of the test holds them; then
/// lets them go, so that `first` saves before `second`. Whatever either read before it waited is then older than what
/// `first` stored.
async fn one_after_the_other(
    app: &Application,
    first: TestRequest,
    second: TestRequest,
) -> laravel::Result<(TestResponse, TestResponse)> {
    // Stored, so that there is a row to hold.
    app.scope(Methods::current).await?;
    let step = AtomicU8::new(0);
    let held = async {
        let held = app.scope(async || {
            db::transaction(async |_| {
                db::table("features")
                    .filter(col("name").eq("authentication_methods"))
                    .select(["name"])
                    .lock_for_update()
                    .get::<(String,)>()
                    .await?;
                step.store(1, Ordering::SeqCst);
                own_database::wait_for_lock_waits(1).await?;
                step.store(2, Ordering::SeqCst);
                own_database::wait_for_lock_waits(2).await?;
                Ok(())
            })
            .await
        });
        let held = held.await;
        // Also when `first` never waited, so `second` is sent and the test ends with the holder's failure.
        step.store(2, Ordering::SeqCst);
        held
    };
    let at_step = async |at: u8, request: TestRequest| {
        while step.load(Ordering::SeqCst) < at {
            laravel::task::sleep(5.milliseconds()).await;
        }
        request.await
    };
    let (held, first, second) = laravel::task::join!(held, at_step(1, first), at_step(2, second));
    held?;

    Ok((first, second))
}

// Ada closes resetting by mail; Bob, who read the settings before, saves them with resetting on. His save opens it
// again, so it is logged as his.
#[laravel::test(app = own_database::database_server)]
async fn a_save_that_undoes_a_stricter_setting_is_logged_as_opening_it(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("settings_race_admins", &[]).await?;
    let ada = with_sudo(&app, "Ada").await?;
    let bob = with_sudo(&app, "Bob").await?;

    let (closed, reopened) = one_after_the_other(
        &app,
        app.put("/super-admin/authentication")
            .with_cookies_from(&ada)
            .json(form(false, "optional")),
        app.put("/super-admin/authentication")
            .with_cookies_from(&bob)
            .json(form(true, "required")),
    )
    .await?;

    closed.assert_no_content();
    reopened.assert_no_content();
    let methods = app.scope(Methods::current).await?;
    assert!(methods.password_reset());
    assert_eq!(opened_by(&app, "Ada").await?, 0);
    assert_eq!(opened_by(&app, "Bob").await?, 1, "the reopening is in Bob's log");

    database.drop_now().await
}

// Ada closes resetting by mail; a request without sudo, which read the settings before, saves them with only the
// second factor required. That would open resetting again, so it is refused, and resetting stays closed.
#[laravel::test(app = own_database::database_server)]
async fn a_save_without_sudo_never_undoes_a_stricter_setting(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("settings_race_token", &[]).await?;
    let ada = with_sudo(&app, "Ada").await?;
    let token = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;

    let (closed, refused) = one_after_the_other(
        &app,
        app.put("/super-admin/authentication")
            .with_cookies_from(&ada)
            .json(form(false, "optional")),
        app.post("/api-tool/settings/two-factor-required")
            .with_cookies_from(&token)
            .json(json!({})),
    )
    .await?;

    closed.assert_no_content();
    refused.assert_forbidden();
    let methods = app.scope(Methods::current).await?;
    assert!(!methods.password_reset(), "resetting stays closed");
    assert_eq!(methods.two_factor(), TwoFactor::Optional);
    assert_eq!(opened_by(&app, "Ada").await?, 0);

    database.drop_now().await
}

// Two API tools change one setting each at the same moment, one waiting while the other saves: both changes stay,
// as each lays its change onto the settings stored once held.
#[laravel::test(app = own_database::database_server)]
async fn two_updates_without_sudo_of_different_settings_both_stay(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("settings_race_updates", &[]).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let signed_in = app
        .post("/login")
        .json(json!({ "email": ada.email, "password": PASSWORD }))
        .await;

    let (closed, required) = one_after_the_other(
        &app,
        app.post("/api-tool/held/password-reset-off")
            .with_cookies_from(&signed_in)
            .json(json!({})),
        app.post("/api-tool/held/two-factor-required")
            .with_cookies_from(&signed_in)
            .json(json!({})),
    )
    .await?;

    closed.assert_no_content();
    required.assert_no_content();
    let methods = app.scope(Methods::current).await?;
    assert!(!methods.password_reset(), "resetting stays closed");
    assert_eq!(methods.two_factor(), TwoFactor::Required);

    database.drop_now().await
}

// Ada closes resetting by mail after sudo while an API tool requires a second factor: both changes stay, and as
// neither opens anything, nothing is logged as opened.
#[laravel::test(app = own_database::database_server)]
async fn an_update_after_sudo_keeps_what_another_saved_while_it_waited(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("settings_race_update_sudo", &[]).await?;
    let ada = with_sudo(&app, "Ada").await?;

    let (required, closed) = one_after_the_other(
        &app,
        app.post("/api-tool/held/two-factor-required")
            .with_cookies_from(&ada)
            .json(json!({})),
        app.post("/settings/held/password-reset-off")
            .with_cookies_from(&ada)
            .json(json!({})),
    )
    .await?;

    required.assert_no_content();
    closed.assert_no_content();
    let methods = app.scope(Methods::current).await?;
    assert!(!methods.password_reset(), "resetting is closed");
    assert_eq!(
        methods.two_factor(),
        TwoFactor::Required,
        "the second factor stays required"
    );
    assert_eq!(opened_by(&app, "Ada").await?, 0);

    database.drop_now().await
}

// One request reads the settings, another requires a second factor, and then the first closes resetting by mail with
// `update_without_sudo`: its change is laid onto what is stored then, so the second factor stays required. On every
// database, SQLite too.
#[laravel::test(app = common::create)]
async fn an_update_changes_the_settings_stored_then_not_those_read_before(app: Application) -> laravel::Result<()> {
    let ada = with_sudo(&app, "Ada").await?;

    let stored = app
        .scope(async || {
            Methods::current().await?;
            app.post("/api-tool/held/two-factor-required")
                .with_cookies_from(&ada)
                .json(json!({}))
                .await
                .assert_no_content();

            Methods::update_without_sudo(|held| held.with_password_reset(false)).await
        })
        .await?;

    assert!(!stored.password_reset());
    assert_eq!(
        stored.two_factor(),
        TwoFactor::Required,
        "what it returns is what it stored"
    );
    assert_eq!(app.scope(Methods::current).await?, stored);

    Ok(())
}

// An update without sudo that opens something is refused, and stores nothing.
#[laravel::test(app = common::create)]
async fn an_update_without_sudo_that_opens_something_is_refused(app: Application) -> laravel::Result<()> {
    app.scope(async || {
        Methods::update_without_sudo(|held| held.with_password_reset(false))
            .await
            .map(|_| ())
    })
    .await?;

    let refused = app
        .scope(async || Methods::update_without_sudo(|held| held.with_password_reset(true)).await)
        .await;

    assert_eq!(refused.map_err(|error| error.status().as_u16()), Err(403));
    assert!(!app.scope(Methods::current).await?.password_reset());

    Ok(())
}

// One request reads the settings, another closes resetting by mail, and then the first saves what it read with only
// the second factor required: compared with what is stored then, not with what it read, that is refused.
#[laravel::test(app = common::create)]
async fn a_save_compares_with_the_settings_stored_then_not_those_read_before(app: Application) -> laravel::Result<()> {
    let ada = with_sudo(&app, "Ada").await?;

    let refused = app
        .scope(async || {
            let read_before = Methods::current().await?;
            app.put("/super-admin/authentication")
                .with_cookies_from(&ada)
                .json(form(false, "optional"))
                .await
                .assert_no_content();

            read_before
                .with_two_factor(TwoFactor::Required)
                .save_without_sudo()
                .await
        })
        .await;

    assert_eq!(refused.map_err(|error| error.status().as_u16()), Err(403));
    assert!(!app.scope(Methods::current).await?.password_reset());

    Ok(())
}

// The saver's account is held first, as every change of it holds it, then the settings, with nothing read between:
// on MySQL and MariaDB the read of the settings is then the transaction's first, and sees the last save.
#[laravel::test(app = common::create)]
async fn a_save_holds_the_account_then_the_settings(app: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let ada = with_sudo(&app, "Ada").await?;
    app.scope(Methods::current).await?;
    let statements = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&statements);
    db::listen(move |query| {
        recorded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(query.sql.to_lowercase());
    });

    app.put("/super-admin/authentication")
        .with_cookies_from(&ada)
        .json(form(false, "optional"))
        .await
        .assert_no_content();

    let statements = statements.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let holds = |sql: &str, table: &str| sql.contains(table) && sql.contains("for update");
    let account = statements
        .iter()
        .position(|sql| holds(sql, "users"))
        .ok_or_else(|| laravel::abort(500))?;
    let next = statements[account + 1..]
        .iter()
        .find(|sql| !sql.starts_with("savepoint") && !sql.starts_with("release"));
    assert!(
        next.is_some_and(|sql| holds(sql, "features")),
        "after the account: {next:?}"
    );

    Ok(())
}

// Ada's account is deleted while her save waits for it: the save finds nothing left to hold, answers 404 and changes
// nothing, rather than storing the settings in the name of an account that is gone.
#[laravel::test(app = own_database::database_server)]
async fn a_save_by_an_account_deleted_while_it_waits_changes_nothing(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("settings_race_deleted", &[]).await?;
    let ada = with_sudo(&app, "Ada").await?;
    let deleting = AtomicU8::new(0);
    let deleted = app.scope(async || {
        db::transaction(async |_| {
            db::table("users").filter(col("name").eq("Ada")).delete().await?;
            deleting.store(1, Ordering::SeqCst);
            own_database::wait_for_lock_waits(1).await
        })
        .await
    });
    let save = async || {
        while deleting.load(Ordering::SeqCst) == 0 {
            laravel::task::sleep(5.milliseconds()).await;
        }
        app.put("/super-admin/authentication")
            .with_cookies_from(&ada)
            .json(form(false, "optional"))
            .await
    };

    let (deleted, saved) = laravel::task::join!(deleted, save());
    deleted?;

    saved.assert_not_found();
    assert!(app.scope(Methods::current).await?.password_reset());

    database.drop_now().await
}

// Ada closes resetting by mail and shortens the links while Bob's save waits. His page sends only what he changed:
// what she closed stays closed, and a choice he made on the older state is refused.
#[laravel::test(app = own_database::database_server)]
async fn a_page_opened_before_reopens_nothing(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    for (number, bobs, refused) in [
        (
            1,
            json!({ "two_factor": "required", "two_factor_seen": "optional" }),
            false,
        ),
        (
            2,
            json!({ "magic_link_minutes": 8, "magic_link_minutes_seen": 10 }),
            true,
        ),
    ] {
        let (app, database) = own_database::on_own_database(&format!("settings_race_page_{number}"), &[]).await?;
        let ada = with_sudo(&app, "Ada").await?;
        let bob = with_sudo(&app, "Bob").await?;

        let (closed, saved) = one_after_the_other(
            &app,
            app.put("/super-admin/authentication")
                .with_cookies_from(&ada)
                .json(json!({ "password_reset": false, "magic_link_minutes": 5, "magic_link_minutes_seen": 10 })),
            app.put("/super-admin/authentication")
                .with_cookies_from(&bob)
                .json(bobs),
        )
        .await?;

        closed.assert_no_content();
        let methods = app.scope(Methods::current).await?;
        if refused {
            saved.assert_invalid_messages(&[("magic_link_minutes", CHANGED_MEANWHILE)]);
        } else {
            saved.assert_no_content();
            assert_eq!(methods.two_factor(), TwoFactor::Required);
        }
        assert!(!methods.password_reset(), "resetting stays closed");
        assert_eq!(methods.magic_link_minutes().as_minutes(), 5);
        assert_eq!(opened_by(&app, "Bob").await?, 0);
        database.drop_now().await?;
    }

    Ok(())
}
