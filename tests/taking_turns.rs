//! Two sessions of the database that want the same rows in another order: neither ends in the database's own error.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
mod own_database;
mod skipping;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::{PASSWORD, User};
use laravel::db::{self, col, values};
use laravel::event::Event;
use laravel::mail;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_authentication::StolenRememberCookie;
use laravel_rust_authentication::events::SessionsEnded;
use laravel_rust_authentication::passwords::INVALID_FIRST_PASSWORD_LINK;
use laravel_rust_authentication::sessions::FAILED;
use serde_json::json;

const CHOSEN: &str = "a long enough first password";

/// How many rows the table holds for the account.
async fn rows_of(table: &str, user_id: i64) -> laravel::Result<u64> {
    db::table(table).filter(col("user_id").eq(user_id)).count().await
}

/// The token of the link `authentication:first-password-link` prints for `email`.
async fn token_shown(app: &Application, email: &str) -> String {
    let shown = app
        .command(&format!("authentication:first-password-link {email}"))
        .await;
    shown.assert_successful();
    let (_, after) = shown.output().split_once("#token=").unwrap_or_default();

    after.split('&').next().unwrap_or_default().to_owned()
}

/// Waits until `flag` is set.
async fn until(flag: &AtomicBool) {
    while !flag.load(Ordering::SeqCst) {
        laravel::task::sleep(5.milliseconds()).await;
    }
}

// An administrator deletes an account while its owner chooses the first password with a link from the console. The
// deletion holds the account's row and takes the link with it. Before, the owner's request took the link first and
// wanted the account after it: each waited for the other, and the database canceled one of them with a 500.
#[laravel::test(app = own_database::database_server)]
async fn an_account_deleted_while_its_first_password_is_chosen_takes_the_link_along(
    _server: Application,
) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("first_password_deleted", &[]).await?;
    let newcomer = app.scope(async || User::named("Newcomer").await).await?;
    let token = token_shown(&app, "newcomer@example.com").await;
    let holding = AtomicBool::new(false);

    let deleting = async {
        let deleted = app.scope(async || {
            db::transaction(async |_| {
                db::table("users")
                    .filter(col("id").eq(newcomer.id))
                    .select(["id"])
                    .lock_for_update()
                    .get::<(i64,)>()
                    .await?;
                holding.store(true, Ordering::SeqCst);
                own_database::wait_for_lock_waits(1).await?;
                db::table("users").filter(col("id").eq(newcomer.id)).delete().await
            })
            .await
        });
        let deleted = deleted.await;
        // Also when the row was never held, so the request runs and the test ends with the deletion's failure.
        holding.store(true, Ordering::SeqCst);
        deleted
    };
    let choosing = async {
        until(&holding).await;
        choose(&app, &token).await
    };
    let (deleted, chosen) = laravel::task::join!(deleting, choosing);

    assert_eq!(deleted?, 1, "the account is deleted");
    chosen.assert_invalid_messages(&[("email", INVALID_FIRST_PASSWORD_LINK)]);

    database.drop_now().await
}

/// Chooses the newcomer's first password with `token`, as the page opened from its link does.
async fn choose(app: &Application, token: &str) -> TestResponse {
    app.put("/reset-password")
        .json(json!({
            "token": token,
            "email": "newcomer@example.com",
            "password": CHOSEN,
            "password_confirmation": CHOSEN,
            "first": true,
        }))
        .await
}

// The same deletion while the console makes the account another link, which first drops the one it has.
#[laravel::test(app = own_database::database_server)]
async fn an_account_deleted_while_the_console_makes_it_a_link_gets_none(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("first_password_link_deleted", &[]).await?;
    let newcomer = app.scope(async || User::named("Newcomer").await).await?;
    token_shown(&app, "newcomer@example.com").await;
    let holding = AtomicBool::new(false);

    let deleting = async {
        let deleted = app.scope(async || {
            db::transaction(async |_| {
                db::table("users")
                    .filter(col("id").eq(newcomer.id))
                    .select(["id"])
                    .lock_for_update()
                    .get::<(i64,)>()
                    .await?;
                holding.store(true, Ordering::SeqCst);
                own_database::wait_for_lock_waits(1).await?;
                db::table("users").filter(col("id").eq(newcomer.id)).delete().await
            })
            .await
        });
        let deleted = deleted.await;
        holding.store(true, Ordering::SeqCst);
        deleted
    };
    let showing = async {
        until(&holding).await;
        app.command("authentication:first-password-link newcomer@example.com")
            .await
    };
    let (deleted, shown) = laravel::task::join!(deleting, showing);

    assert_eq!(deleted?, 1, "the deletion isn't canceled for the console");
    shown
        .assert_exit_code(1)
        .assert_output_missing("#token=")
        .assert_error_output_contains("No account has the address newcomer@example.com.");

    database.drop_now().await
}

// Another session holds a remembered browser and then wants a session, while the console ends everyone's sessions
// first and their remembered browsers after them: each waits for the other, and the database cancels the console. It
// starts over and ends them all. Before, it stopped with the database's error and everyone stayed signed in.
#[laravel::test(app = own_database::database_server)]
async fn ending_everyones_sessions_starts_over_when_the_database_cancels_it(
    _server: Application,
) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database(
        "everyone_canceled",
        &[("DB_MAX_CONNECTIONS", "10"), ("SESSION_DRIVER", "database")],
    )
    .await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    app.post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
        .await
        .assert_no_content();
    let holding = AtomicBool::new(false);

    let other = async {
        let crossed = app.scope(async || {
            db::transaction(async |_| {
                // MySQL and MariaDB cancel whichever of the two changed fewer rows: not this one.
                for n in 0..50 {
                    db::table("cache")
                        .insert(values! { key: format!("weight:{n}"), value: "x", expiration: Timestamp::from(laravel::now()) })
                        .await?;
                }
                db::table("authentication_remembered_devices")
                    .filter(col("user_id").eq(ada.id))
                    .update(values! { user_agent: "renewed" })
                    .await?;
                holding.store(true, Ordering::SeqCst);
                own_database::wait_for_lock_waits(1).await?;
                db::table("sessions")
                    .filter(col("user_id").eq(ada.id))
                    .update(values! { user_agent: "renewed" })
                    .await
            })
            .await
        });
        let crossed = crossed.await;
        holding.store(true, Ordering::SeqCst);
        crossed
    };
    let ending = async {
        until(&holding).await;
        app.command("authentication:end-sessions --all").await
    };
    let (crossed, ended) = laravel::task::join!(other, ending);

    assert_eq!(crossed?, 1, "the console was the one canceled");
    ended
        .assert_exit_code(0)
        .assert_error_output_contains("Sessions ended: 1.");
    let left = app.scope(async || {
        Ok::<_, laravel::Error>((
            rows_of("sessions", ada.id).await?,
            rows_of("authentication_remembered_devices", ada.id).await?,
        ))
    });
    assert_eq!(left.await?, (0, 0));

    database.drop_now().await
}

/// The answer to `request`, which signs `user` in, while their account is deleted: the deletion holds the account's
/// row, and goes through once the request waits for it to store something that names the account.
async fn deleted_meanwhile(
    app: &Application,
    user: &User,
    request: impl Future<Output = TestResponse>,
) -> laravel::Result<TestResponse> {
    let holding = AtomicBool::new(false);
    let deleting = async {
        let deleted = app.scope(async || {
            db::transaction(async |_| {
                db::table("users")
                    .filter(col("id").eq(user.id))
                    .select(["id"])
                    .lock_for_update()
                    .get::<(i64,)>()
                    .await?;
                holding.store(true, Ordering::SeqCst);
                own_database::wait_for_lock_waits(1).await?;
                db::table("users").filter(col("id").eq(user.id)).delete().await
            })
            .await
        });
        let deleted = deleted.await;
        // Also when the row was never held, so the request runs and the test ends with the deletion's failure.
        holding.store(true, Ordering::SeqCst);
        deleted
    };
    let signing_in = async {
        until(&holding).await;
        request.await
    };
    let (deleted, answer) = laravel::task::join!(deleting, signing_in);
    assert_eq!(deleted?, 1, "the account is deleted while the request waits");

    Ok(answer)
}

// An administrator deletes an account while someone signs in to it: what the sign-in stores names the account, which
// the database refuses then. Before, the answer was a 500; now it is the one to a wrong password, as for an account
// that never was, and nobody is signed in.
#[laravel::test(app = own_database::database_server)]
async fn an_account_deleted_while_it_signs_in_fails_as_a_wrong_password(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("sign_in_deleted", &[]).await?;
    let named = async |name: &'static str| app.scope(async || User::named(name).await).await;

    for (name, email, password) in [
        ("Ada", "ada@example.com", PASSWORD),
        ("Bob", "bob@example.com", "a wrong password"),
    ] {
        let user = named(name).await?;
        let login = async {
            app.post("/login")
                .json(json!({ "email": email, "password": password, "remember": true }))
                .await
        };
        let answer = deleted_meanwhile(&app, &user, login).await?;
        answer.assert_unprocessable().assert_guest();
        assert_eq!(answer.json()["errors"]["email"][0], FAILED, "{email}");
        app.get("/home")
            .with_cookies_from(&answer)
            .await
            .assert_redirect_to("/login");
    }

    let eve = named("Eve").await?;
    let form = async {
        app.post("/login")
            .form([("email", "eve@example.com"), ("password", PASSWORD)])
            .await
    };
    deleted_meanwhile(&app, &eve, form)
        .await?
        .assert_redirect_to("/login")
        .assert_invalid_messages(&[("email", FAILED)])
        .assert_guest();

    let zoe = named("Zoe").await?;
    let signed_in = app
        .post("/login")
        .json(json!({ "email": "zoe@example.com", "password": PASSWORD, "remember": true }))
        .await;
    let remember = signed_in.cookie("authentication_remember").unwrap_or_default();
    let coming_back = async { app.get("/home").cookie("authentication_remember", &remember).await };
    deleted_meanwhile(&app, &zoe, coming_back)
        .await?
        .assert_redirect_to("/login")
        .assert_guest();

    database.drop_now().await
}

/// How often the console announced that every session ended: once for each time it tried.
static ANNOUNCED: AtomicUsize = AtomicUsize::new(0);

// The application's listener writes to every account once their sessions ended, such as to end their tokens, while a
// change of one account holds it and goes on to its sessions. The console holds every account before the sessions, so
// it waits for the change and neither is canceled. Before, it held the sessions while it waited for the account.
#[laravel::test(app = own_database::database_server)]
async fn ending_everyones_sessions_waits_for_a_change_of_one_account(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let marking = common::application().with_events(|events, _| {
        events.listen_at_dispatch(async |_: Event<SessionsEnded>| -> laravel::Result<()> {
            ANNOUNCED.fetch_add(1, Ordering::SeqCst);
            db::table("users").update(values! { locale: "xx" }).await?;

            Ok(())
        });
    });
    let (app, database) =
        own_database::with_own_database(marking, "everyone_held", &[("SESSION_DRIVER", "database")]).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    app.scope(async || User::named("Bob").await).await?;
    for email in ["ada@example.com", "bob@example.com"] {
        app.post("/login")
            .json(json!({ "email": email, "password": PASSWORD }))
            .await
            .assert_no_content();
    }
    let holding = AtomicBool::new(false);

    let changing = async {
        let changed = app.scope(async || {
            db::transaction(async |_| {
                db::table("users")
                    .filter(col("id").eq(ada.id))
                    .select(["id"])
                    .lock_for_update()
                    .get::<(i64,)>()
                    .await?;
                holding.store(true, Ordering::SeqCst);
                own_database::wait_for_lock_waits(1).await?;
                db::table("sessions").filter(col("user_id").eq(ada.id)).delete().await
            })
            .await
        });
        let changed = changed.await;
        holding.store(true, Ordering::SeqCst);
        changed
    };
    let ending = async {
        until(&holding).await;
        app.command("authentication:end-sessions --all").await
    };
    let (changed, ended) = laravel::task::join!(changing, ending);

    assert_eq!(changed?, 1, "the change isn't canceled for the console");
    ended
        .assert_exit_code(0)
        .assert_error_output_contains("Sessions ended: 1.");
    assert_eq!(ANNOUNCED.load(Ordering::SeqCst), 1, "the console isn't canceled either");
    let left = app.scope(async || {
        let sessions = db::table("sessions")
            .filter(col("user_id").is_not_null())
            .count()
            .await?;
        let marked = db::table("users").filter(col("locale").eq("xx")).count().await?;
        Ok::<_, laravel::Error>((sessions, marked))
    });
    assert_eq!(left.await?, (0, 2));

    database.drop_now().await
}

// Twelve wrong passwords for one account at the same moment, each on a connection of its own, the first of them making
// the account's row: every one is counted and logged, and none ends in the database's own error.
#[laravel::test(app = own_database::database_server)]
async fn wrong_passwords_at_the_same_moment_are_each_counted_and_logged(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) =
        own_database::on_own_database("wrong_passwords_at_once", &[("DB_MAX_CONNECTIONS", "16")]).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;

    let answers = laravel::task::map(1..=12u8, 12, async |client| {
        let answer = app
            .post("/login")
            .with_ip([203, 0, 113, client])
            .json(json!({ "email": "ada@example.com", "password": "not the password" }))
            .await;
        Ok::<_, laravel::Error>(answer.status().as_u16())
    })
    .await?;

    assert_eq!(answers, [422; 12]);
    let kept = app.scope(async || {
        let failures = db::table("authentication_accounts")
            .filter(col("user_id").eq(ada.id))
            .value::<i64>("password_failures")
            .await?;
        Ok::<_, laravel::Error>((failures, rows_of("authentication_events", ada.id).await?))
    });
    assert_eq!(kept.await?, (Some(12), 12));

    database.drop_now().await
}

/// A change of `ada`'s account holds it, waits until `guess` waits too, and goes on to the count in `failures` of
/// `table`, which it starts `anew`: neither is canceled, and the guess counts after the change.
async fn a_guess_waits_for_a_change(
    app: &Application,
    ada: &User,
    (table, failures): (&str, &str),
    anew: db::Values,
    guess: impl Future<Output = TestResponse>,
) -> laravel::Result<()> {
    let logged = app
        .scope(async || rows_of("authentication_events", ada.id).await)
        .await?;
    let holding = AtomicBool::new(false);

    let changing = async {
        let changed = app.scope(async || {
            db::transaction(async |_| {
                db::table("users")
                    .filter(col("id").eq(ada.id))
                    .select(["id"])
                    .lock_for_update()
                    .get::<(i64,)>()
                    .await?;
                holding.store(true, Ordering::SeqCst);
                own_database::wait_for_lock_waits(1).await?;
                db::table(table)
                    .filter(col("user_id").eq(ada.id))
                    .update(anew.clone())
                    .await
            })
            .await
        });
        let changed = changed.await;
        holding.store(true, Ordering::SeqCst);
        changed
    };
    let guessing = async {
        until(&holding).await;
        guess.await
    };
    let (changed, guessed) = laravel::task::join!(changing, guessing);

    assert_eq!(changed?, 1, "the change isn't canceled for the guess");
    guessed.assert_status(422);
    let kept = app.scope(async || {
        let counted = db::table(table)
            .filter(col("user_id").eq(ada.id))
            .value::<i64>(failures)
            .await?;
        Ok::<_, laravel::Error>((counted, rows_of("authentication_events", ada.id).await?))
    });
    assert_eq!(
        kept.await?,
        (Some(1), logged + 1),
        "counted after the change, and logged"
    );

    Ok(())
}

// A wrong password arrives while a change holds its account and goes on to the row of the count. The entry in the log
// refers to the account and waits for it, so it comes before the count: the other way round, the request would hold the
// count while it waits for the account, and PostgreSQL would cancel one of the two. MySQL and MariaDB check the count's
// own reference to the account before they take its row, so there both orders do; the wrong code below tells them
// apart.
#[laravel::test(app = own_database::database_server)]
async fn a_wrong_password_waits_for_a_change_of_its_account_without_holding_the_count(
    _server: Application,
) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("wrong_password_changed", &[]).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    // The first one makes the account's row, which both go for next.
    wrong_password(&app).await.assert_status(422);

    let count = ("authentication_accounts", "password_failures");
    a_guess_waits_for_a_change(
        &app,
        &ada,
        count,
        values! { password_failures: 0 },
        wrong_password(&app),
    )
    .await?;

    database.drop_now().await
}

// The same with a wrong code of the second factor, whose count is a plain update: in the wrong order every one of the
// databases cancels one of the two.
#[laravel::test(app = own_database::database_server)]
async fn a_wrong_code_waits_for_a_change_of_its_account_without_holding_the_count(
    _server: Application,
) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("wrong_code_changed", &[]).await?;
    let ada = app
        .scope(async || {
            let ada = User::named("Ada").await?;
            let now = Timestamp::from(laravel::now());
            db::table("authentication_two_factor")
                .insert(values! {
                    user_id: ada.id,
                    secret: laravel::crypt::encrypt_string("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")?,
                    confirmed_at: now,
                    created_at: now,
                    updated_at: now,
                })
                .await?;
            Ok::<_, laravel::Error>(ada)
        })
        .await?;
    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    waiting.assert_ok();

    let count = ("authentication_two_factor", "totp_failures");
    let wrong_code = async || {
        app.post("/two-factor-challenge")
            .with_cookies_from(&waiting)
            .json(json!({ "code": "000000" }))
            .await
    };
    // Counted once already, so the change has something to set back: MySQL and MariaDB report only the rows it changes.
    wrong_code().await.assert_status(422);
    a_guess_waits_for_a_change(&app, &ada, count, values! { totp_failures: 0 }, wrong_code()).await?;

    database.drop_now().await
}

/// Signs in to Ada's account with a wrong password.
async fn wrong_password(app: &Application) -> TestResponse {
    app.post("/login")
        .json(json!({ "email": "ada@example.com", "password": "not the password" }))
        .await
}

// A page loads five things at once with a remember cookie that was stolen and used: every request finds the old cookie
// before the first ends everything. The owner hears of it once.
#[laravel::test(app = own_database::database_server)]
async fn an_old_cookie_in_five_requests_at_once_is_one_theft(_server: Application) -> laravel::Result<()> {
    const COOKIE: &str = "authentication_remember";
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) =
        own_database::on_own_database("stolen_cookie_at_once", &[("DB_MAX_CONNECTIONS", "16")]).await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let signed_in = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
        .await;
    let old = signed_in.cookie(COOKIE).unwrap_or_default();
    app.get("/home").cookie(COOKIE, &old).await.assert_ok();
    app.travel(2.minutes());
    let mail = app.scope(async || mail::fake()).await;
    let holding = AtomicBool::new(false);

    let held = app.scope(async || {
        db::transaction(async |_| {
            db::table("users")
                .filter(col("id").eq(ada.id))
                .select(["id"])
                .lock_for_update()
                .get::<(i64,)>()
                .await?;
            holding.store(true, Ordering::SeqCst);
            own_database::wait_for_lock_waits(5).await
        })
        .await
    });
    let thefts = laravel::task::map(0..5, 5, async |_| {
        until(&holding).await;
        Ok::<_, laravel::Error>(app.get("/home").cookie(COOKIE, &old).await)
    });
    let (held, thefts) = laravel::task::join!(held, thefts);

    held?;
    for theft in thefts? {
        theft.assert_redirect_to("/login");
    }
    mail.assert_queued_times::<StolenRememberCookie>(1);
    let logged = app.scope(async || {
        db::table("authentication_events")
            .filter(col("user_id").eq(ada.id))
            .filter(col("kind").eq("remember_cookie_stolen"))
            .count()
            .await
    });
    assert_eq!(logged.await?, 1);

    database.drop_now().await
}
