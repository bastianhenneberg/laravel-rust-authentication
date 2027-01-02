//! An account deleted while someone signs in to it, in every way there is: what the sign-in stores names the account,
//! which the database refuses then. The answer is the one of a sign-in that failed, not a `404` or `500`.

#[cfg(feature = "passkeys")]
#[expect(dead_code, reason = "the passkey of the tests; this file takes only part of it")]
mod authenticator;
#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
mod mailed;
mod own_database;
mod signing_in;
mod skipping;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{PASSWORD, User};
use laravel::auth::social::{self, User as Person};
use laravel::db::{self, col, values};
use laravel::mail;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_authentication::magic_link::code::INVALID_CODE;
use laravel_rust_authentication::sessions::FAILED;
use laravel_rust_authentication::two_factor::challenge::EXPIRED;
use laravel_rust_authentication::{MagicLink, MagicLinkMail, Methods, SocialLogin};
use laravel_rust_support::sha256_hex;
use own_database::OwnDatabase;
use serde_json::json;
use signing_in::{signed_in, with_sudo};
use totp_rs::Totp;

/// The test application on a database of its own, where people sign in with a password, a link by mail, Google and
/// passkeys.
async fn with_every_way(database: &str) -> laravel::Result<(Application, OwnDatabase)> {
    let google = [("GOOGLE_CLIENT_ID", "id"), ("GOOGLE_CLIENT_SECRET", "secret")];
    let (app, database) = own_database::on_own_database(database, &google).await?;
    app.scope(async || {
        Methods::current().await?;
        let methods = Methods::default()
            .with_passkeys(true)
            .with_magic_link(MagicLink::Everyone)
            .with_social_login("google", SocialLogin::WithSecondFactor);
        db::table("features")
            .filter(col("name").eq("authentication_methods"))
            .update(values! { value: serde_json::to_string(&methods)? })
            .await
    })
    .await?;

    Ok((app, database))
}

async fn named(app: &Application, name: &str) -> laravel::Result<User> {
    app.scope(async || User::named(name).await).await
}

async fn deactivate(app: &Application, user: &User) -> laravel::Result<u64> {
    app.scope(async || {
        db::table("users")
            .filter(col("id").eq(user.id))
            .update(values! { is_active: false })
            .await
    })
    .await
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
        while !holding.load(Ordering::SeqCst) {
            laravel::task::sleep(5.milliseconds()).await;
        }
        request.await
    };
    let (deleted, answer) = laravel::task::join!(deleting, signing_in);
    assert_eq!(deleted?, 1, "the account is deleted while the request waits");

    Ok(answer)
}

// The answer is the one to a wrong password, as for an account that never was, and nobody is signed in.
#[laravel::test(app = own_database::database_server)]
async fn with_its_password_or_a_remembered_browser(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("sign_in_deleted", &[]).await?;

    for (name, email, password) in [
        ("Ada", "ada@example.com", PASSWORD),
        ("Bob", "bob@example.com", "a wrong password"),
    ] {
        let user = named(&app, name).await?;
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

    let eve = named(&app, "Eve").await?;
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

    let zoe = named(&app, "Zoe").await?;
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

/// A code of the app set up with `otpauth_url`, for the time on the application's clock.
async fn code_now(app: &Application, otpauth_url: &str) -> String {
    let second = app.scope(async || laravel::now().timestamp().as_second()).await;

    // No code for a broken link, which no right code matches.
    Totp::from_url(otpauth_url)
        .map_or_default(|totp| totp.generate(u64::try_from(second).unwrap_or_default()).to_string())
}

// What was typed is spent or counted for the account, and logged. An account from before the package's recovery codes
// gets its first set after a right code.
#[laravel::test(app = own_database::database_server)]
async fn with_its_second_factor(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = own_database::on_own_database("deleted_second_factor", &[]).await?;

    for (name, typed) in [
        ("Ada", "a wrong code"),
        ("Bob", "a recovery code"),
        ("Eve", "a code of the app"),
    ] {
        let user = named(&app, name).await?;
        let session = with_sudo(&app, &signed_in(&app, &user.email).await).await;
        app.post("/profile/two-factor")
            .with_cookies_from(&session)
            .json(json!({}))
            .await
            .assert_created();
        let status = app.get("/profile/two-factor").with_cookies_from(&session).await.json();
        let otpauth_url = status["setup"]["otpauth_url"].as_str().unwrap_or_default();
        let enabled = app
            .put("/profile/two-factor")
            .with_cookies_from(&session)
            .json(json!({ "code": code_now(&app, otpauth_url).await }))
            .await;
        enabled.assert_ok();
        // The next time step: a code works once.
        app.travel(30.seconds());
        let code = match typed {
            "a wrong code" => "wrong".to_owned(),
            "a recovery code" => enabled.json()["recovery_codes"][0]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            _ => {
                app.scope(async || {
                    db::table("authentication_recovery_codes")
                        .filter(col("user_id").eq(user.id))
                        .delete()
                        .await
                })
                .await?;
                code_now(&app, otpauth_url).await
            }
        };
        let waiting = app
            .post("/login")
            .json(json!({ "email": user.email, "password": PASSWORD }))
            .await;
        assert_eq!(waiting.json()["two_factor"], true);

        let challenge = async {
            app.post("/two-factor-challenge")
                .with_cookies_from(&waiting)
                .json(json!({ "code": code }))
                .await
        };
        let answer = deleted_meanwhile(&app, &user, challenge).await?;
        answer.assert_unprocessable().assert_guest();
        assert_eq!(answer.json()["errors"]["code"][0], EXPIRED, "{typed}");
    }

    database.drop_now().await
}

// The link signs in, its code stops the account's codes with the hundredth wrong one in a row.
#[laravel::test(app = own_database::database_server)]
async fn with_a_link_or_code_by_mail(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = with_every_way("deleted_mail").await?;
    let mails = app.scope(async || mail::fake()).await;
    let ask = async |user: &User| app.post("/magic-link").json(json!({ "email": user.email })).await;

    let ada = named(&app, "Ada").await?;
    let browser = ask(&ada).await;
    mailed::mailed::<MagicLinkMail>(&mails, 1).await;
    let sent = mails.queued::<MagicLinkMail>();
    let text = sent.first().and_then(|mail| mail.text()).unwrap_or_default();
    let (_, token) = text
        .split_whitespace()
        .find_map(|word| word.split_once("#token="))
        .unwrap_or_default();
    let redeem = async {
        app.post("/magic-link/redeem")
            .with_cookies_from(&browser)
            .json(json!({ "token": token }))
            .await
    };
    let answer = deleted_meanwhile(&app, &ada, redeem).await?;
    answer.assert_unprocessable().assert_guest();
    assert_eq!(answer.json()["errors"]["email"][0], FAILED);

    let bob = named(&app, "Bob").await?;
    let browser = ask(&bob).await;
    mailed::mailed::<MagicLinkMail>(&mails, 2).await;
    app.scope(async || {
        db::table("authentication_accounts")
            .filter(col("user_id").eq(bob.id))
            .update(values! { code_failures: 99 })
            .await
    })
    .await?;
    let guess = async {
        app.post("/magic-link/code")
            .with_cookies_from(&browser)
            .json(json!({ "code": "00000000" }))
            .await
    };
    let answer = deleted_meanwhile(&app, &bob, guess).await?;
    answer.assert_unprocessable().assert_guest();
    assert_eq!(answer.json()["errors"]["code"][0], INVALID_CODE);

    database.drop_now().await
}

// Also an account that may not sign in: the log would name it as refused.
#[laravel::test(app = own_database::database_server)]
async fn with_an_account_at_a_provider(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = with_every_way("deleted_provider").await?;

    for (name, active) in [("Ada", true), ("Bob", false)] {
        let user = named(&app, name).await?;
        let google = Person::fake(name)
            .verified_email(&user.email)
            .raw(json!({ "hd": "example.com" }));
        let _google = app.scope(async || social::fake().with("google", google)).await;
        app.scope(async || {
            db::table("authentication_identities")
                .insert(values! {
                    user_id: user.id,
                    provider: "google",
                    subject_hash: sha256_hex(json!(["google", null, name]).to_string()),
                    created_at: Timestamp::from(laravel::now()),
                })
                .await
        })
        .await?;
        if !active {
            deactivate(&app, &user).await?;
        }
        let left = app.post("/login/social/google").form(json!({})).await;

        let coming_back = async { app.get("/auth/google/callback").with_cookies_from(&left).await };
        deleted_meanwhile(&app, &user, coming_back)
            .await?
            .assert_redirect_to("/login")
            .assert_guest();
    }

    database.drop_now().await
}

#[cfg(feature = "passkeys")]
#[laravel::test(app = own_database::database_server)]
async fn with_its_passkey(_server: Application) -> laravel::Result<()> {
    if !skipping::with_row_locks()? {
        return Ok(());
    }
    let (app, database) = with_every_way("deleted_passkey").await?;

    for (seed, name, active) in [(1, "Ada", true), (2, "Bob", false)] {
        let user = named(&app, name).await?;
        let session = with_sudo(&app, &signed_in(&app, &user.email).await).await;
        let mut key = authenticator::Authenticator::new(seed);
        let options = app
            .post("/profile/passkeys/options")
            .with_cookies_from(&session)
            .json(json!({}))
            .await;
        let credential = key.register(&options.json());
        app.post("/profile/passkeys")
            .with_cookies_from(&session)
            .json(json!({ "name": "MacBook", "credential": credential }))
            .await
            .assert_created();
        if !active {
            deactivate(&app, &user).await?;
        }
        let options = app.post("/login/passkey/options").json(json!({})).await;
        let signed = key.sign(&options.json());

        let signing_in = async {
            app.post("/login/passkey")
                .with_cookies_from(&options)
                .json(json!({ "credential": signed }))
                .await
        };
        let answer = deleted_meanwhile(&app, &user, signing_in).await?;
        answer.assert_unprocessable().assert_guest();
        assert_eq!(
            answer.json()["errors"]["passkey"][0],
            laravel_rust_authentication::passkeys::FAILED,
            "{name}"
        );
    }

    database.drop_now().await
}
