//! The application's listeners fail or panic, and so does its mail: guesses still count, locks still close, signing out
//! still signs out, and the answers tell a guesser nothing.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
mod failing_log;
mod signing_in;

use common::{PASSWORD, User};
use failing_log::break_the_security_log;
use laravel::db::{self, col, values};
use laravel::event::Event;
use laravel::mail;
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_authentication::events::{
    DeviceForgotten, LockedOut, SecondFactorFailed, SecondFactorSpent, SignInFailed, SignInRefused, SignedIn, SignedOut,
};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::sessions::{FAILED, MAY_NOT_SIGN_IN};
use laravel_rust_authentication::two_factor::WRONG_CODE;
use laravel_rust_authentication::{ForgottenDevice, NewDevicesLockedOut, TwoFactorNotice};
use serde_json::json;
use signing_in::{signed_in, with_sudo};
use totp_rs::Totp;

const DEVICE: &str = "authentication_device";
const ACCOUNTS: &str = "authentication_accounts";
const SECOND_FACTORS: &str = "authentication_two_factor";

/// Registers a failing listener for each event, with `$listen`.
macro_rules! failing {
    ($events:ident.$listen:ident: $($event:ty),+ $(,)?) => {
        $($events.$listen(async |_: Event<$event>| -> laravel::Result<()> {
            Err(laravel::abort_with(500, "the listener refuses"))
        });)+
    };
}

/// The test application whose listeners fail, outside a transaction at once and inside one after the commit.
fn failing_listeners() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            failing!(events.listen: SignInFailed, LockedOut, SignInRefused, DeviceForgotten, SignedOut);
            failing!(events.listen: SecondFactorFailed, SecondFactorSpent);
        })
        .create()
}

/// The test application whose listeners fail inside the transaction of the event, such as an audit log's.
fn failing_at_dispatch() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            failing!(events.listen_at_dispatch: SignInFailed, LockedOut, SignInRefused, DeviceForgotten, SignedOut);
            failing!(events.listen_at_dispatch: SecondFactorFailed, SecondFactorSpent);
        })
        .create()
}

/// Registers a panicking listener for each event, with `$listen`.
macro_rules! panicking {
    ($events:ident.$listen:ident: $($event:ty),+ $(,)?) => {
        $($events.$listen(async |_: Event<$event>| -> laravel::Result<()> { panic!("the listener panics") });)+
    };
}

/// The test application whose listeners panic.
fn panicking_listeners() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            panicking!(events.listen: SignInFailed, LockedOut, SignInRefused, DeviceForgotten, SignedOut);
            panicking!(events.listen: SecondFactorFailed, SecondFactorSpent);
        })
        .create()
}

/// The test application whose mails can't be queued: the table for the jobs is missing.
fn failing_mail() -> Application {
    common::configure()
        .with_envs([
            ("FEATURE_STORE", "database"),
            ("QUEUE_CONNECTION", "database"),
            ("DB_QUEUE_TABLE", "no_such_table"),
        ])
        .create()
}

/// A login from a browser at `198.51.100.<address>`, on `device` if it holds the cookie of one.
async fn log_in(app: &Application, address: u8, device: Option<&str>, email: &str, password: &str) -> TestResponse {
    let mut request = app.post("/login").with_ip([198, 51, 100, address]);
    if let Some(device) = device {
        request = request.cookie(DEVICE, device);
    }

    request.json(json!({ "email": email, "password": password })).await
}

fn assert_failed(answer: &TestResponse) {
    answer.assert_unprocessable().assert_guest();
    assert_eq!(answer.json()["errors"]["email"][0], FAILED);
}

/// What `column` of `table` holds for `user`.
async fn count(table: &str, column: &str, user: &User) -> laravel::Result<Option<i64>> {
    db::table(table)
        .filter(col("user_id").eq(user.id))
        .value::<i64>(column)
        .await
}

/// Whether the moment in `column` of `table` is noted for `user`.
async fn noted(table: &str, column: &str, user: &User) -> laravel::Result<bool> {
    db::table(table)
        .filter(col("user_id").eq(user.id))
        .filter(col(column).is_not_null())
        .exists()
        .await
}

async fn logged(kind: Kind) -> laravel::Result<u64> {
    SecurityEvent::query()
        .filter(SecurityEvent::kind.eq(kind))
        .count()
        .await
}

/// `user` with `failures` wrong passwords in a row from new devices.
async fn after_wrong_passwords(user: &User, failures: i64) -> laravel::Result<()> {
    let now = Timestamp::from(laravel::now());
    db::table(ACCOUNTS)
        .upsert(
            values! { user_id: user.id, password_failures: failures, created_at: now, updated_at: now },
            ["user_id"],
            values! { password_failures: failures },
        )
        .await?;

    Ok(())
}

/// Switches the authenticator app on for the account of `email`; the link its codes come from.
async fn with_app(app: &Application, email: &str) -> String {
    let session = with_sudo(app, &signed_in(app, email).await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();
    let status = app.get("/profile/two-factor").with_cookies_from(&session).await.json();
    let otpauth_url = status["setup"]["otpauth_url"].as_str().unwrap_or_default().to_owned();
    app.put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": code_now(&otpauth_url) }))
        .await
        .assert_ok();

    otpauth_url
}

fn code_now(otpauth_url: &str) -> String {
    let now = u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default();

    Totp::from_url(otpauth_url).map_or_else(|_| String::new(), |totp| totp.generate(now).to_string())
}

/// The right password from `address`, on `device` if it holds the cookie of one, and then `code`.
async fn with_code(app: &Application, address: u8, device: Option<&str>, code: &str) -> TestResponse {
    let waiting = log_in(app, address, device, "ada@example.com", PASSWORD).await;
    waiting.assert_ok();
    let mut request = app
        .post("/two-factor-challenge")
        .with_ip([198, 51, 100, address])
        .with_cookies_from(&waiting);
    if let Some(device) = device {
        request = request.cookie(DEVICE, device);
    }

    request.json(json!({ "code": code })).await
}

fn assert_wrong_code(answer: &TestResponse) {
    answer.assert_unprocessable();
    assert_eq!(answer.json()["errors"]["code"][0], WRONG_CODE);
}

/// One wrong password counts and is logged, and its answer is the one for an address no account has.
async fn a_wrong_password_counts(app: &Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;

    let wrong = log_in(app, 1, None, "ada@example.com", "a wrong password").await;
    let nobody = log_in(app, 2, None, "nobody@example.com", "a wrong password").await;

    assert_eq!(count(ACCOUNTS, "password_failures", &ada).await?, Some(1));
    assert_eq!(logged(Kind::SignInFailed).await?, 1);
    assert_failed(&wrong);
    assert_failed(&nobody);
    assert_eq!(wrong.text(), nobody.text());

    Ok(())
}

#[laravel::test(app = failing_listeners)]
async fn a_wrong_password_counts_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    a_wrong_password_counts(&app).await
}

#[laravel::test(app = failing_at_dispatch)]
async fn a_wrong_password_counts_when_a_listener_fails_at_dispatch(app: Application) -> laravel::Result<()> {
    a_wrong_password_counts(&app).await
}

#[laravel::test(app = panicking_listeners)]
async fn a_wrong_password_counts_when_a_listener_panics(app: Application) -> laravel::Result<()> {
    a_wrong_password_counts(&app).await
}

/// The hundredth wrong password locks new devices out and is logged as the lock.
async fn the_hundredth_locks(app: &Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    after_wrong_passwords(&ada, 99).await?;

    let hundredth = log_in(app, 1, None, "ada@example.com", "a wrong password").await;

    assert_eq!(count(ACCOUNTS, "password_failures", &ada).await?, Some(100));
    assert!(noted(ACCOUNTS, "password_locked_at", &ada).await?);
    assert_eq!(logged(Kind::LockedOut).await?, 1);
    assert_failed(&hundredth);
    assert_failed(&log_in(app, 2, None, "ada@example.com", PASSWORD).await);

    Ok(())
}

#[laravel::test(app = failing_listeners)]
async fn the_lock_closes_and_is_mailed_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    the_hundredth_locks(&app).await?;
    mail.assert_queued_times::<NewDevicesLockedOut>(1);

    Ok(())
}

#[laravel::test(app = failing_at_dispatch)]
async fn the_lock_closes_and_is_mailed_when_a_listener_fails_at_dispatch(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    the_hundredth_locks(&app).await?;
    mail.assert_queued_times::<NewDevicesLockedOut>(1);

    Ok(())
}

#[laravel::test(app = panicking_listeners)]
async fn the_lock_closes_and_is_mailed_when_a_listener_panics(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    the_hundredth_locks(&app).await?;
    mail.assert_queued_times::<NewDevicesLockedOut>(1);

    Ok(())
}

#[laravel::test(app = failing_mail)]
async fn the_lock_closes_when_its_mail_cannot_be_queued(app: Application) -> laravel::Result<()> {
    the_hundredth_locks(&app).await
}

/// The tenth wrong password in a row from a known device, such as with a stolen cookie, forgets the device.
async fn the_tenth_forgets_the_device(app: &Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let device = signed_in(app, "ada@example.com")
        .await
        .cookie(DEVICE)
        .unwrap_or_default();
    let mail = mail::fake();

    let mut answers = Vec::new();
    for tries in 1..=10 {
        answers.push(log_in(app, 1, Some(&device), "ada@example.com", "a wrong password").await);
        if tries % 5 == 0 {
            app.travel(1.minutes());
        }
    }

    assert!(noted("authentication_devices", "forgotten_at", &ada).await?);
    assert_eq!(logged(Kind::DeviceForgotten).await?, 1);
    answers.iter().for_each(assert_failed);
    mail.assert_queued_times::<ForgottenDevice>(1);
    // It counts as new from then on.
    log_in(app, 1, Some(&device), "ada@example.com", "a wrong password").await;
    assert_eq!(count(ACCOUNTS, "password_failures", &ada).await?, Some(1));

    Ok(())
}

#[laravel::test(app = failing_listeners)]
async fn a_device_is_forgotten_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    the_tenth_forgets_the_device(&app).await
}

#[laravel::test(app = failing_at_dispatch)]
async fn a_device_is_forgotten_when_a_listener_fails_at_dispatch(app: Application) -> laravel::Result<()> {
    the_tenth_forgets_the_device(&app).await
}

/// The hundredth wrong code from new devices spends its kind for them, logged and mailed.
async fn the_hundredth_code_spends(app: &Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let otpauth_url = with_app(app, "ada@example.com").await;
    db::table(SECOND_FACTORS)
        .filter(col("user_id").eq(ada.id))
        .update(values! { totp_failures: 99, recovery_failures: 99 })
        .await?;
    app.travel(1.minutes());

    let answers = [
        with_code(app, 1, None, "000000").await,
        with_code(app, 2, None, "AAAA-AAAAAA-AAAAAAAA").await,
    ];

    for (failures, spent_at) in [
        ("totp_failures", "totp_spent_at"),
        ("recovery_failures", "recovery_spent_at"),
    ] {
        assert_eq!(count(SECOND_FACTORS, failures, &ada).await?, Some(100), "{failures}");
        assert!(noted(SECOND_FACTORS, spent_at, &ada).await?, "{spent_at}");
    }
    assert_eq!(logged(Kind::SecondFactorFailed).await?, 2);
    assert_eq!(logged(Kind::SecondFactorSpent).await?, 2);
    answers.iter().for_each(assert_wrong_code);
    assert_wrong_code(&with_code(app, 3, None, &code_now(&otpauth_url)).await);

    Ok(())
}

#[laravel::test(app = failing_listeners)]
async fn a_second_factor_is_spent_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    the_hundredth_code_spends(&app).await?;
    // Switched on, warned of wrong codes once an hour, and each kind spent.
    assert_eq!(mail.queued::<TwoFactorNotice>().len(), 4);

    Ok(())
}

#[laravel::test(app = failing_at_dispatch)]
async fn a_second_factor_is_spent_when_a_listener_fails_at_dispatch(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    the_hundredth_code_spends(&app).await?;
    assert_eq!(mail.queued::<TwoFactorNotice>().len(), 4);

    Ok(())
}

#[laravel::test(app = panicking_listeners)]
async fn a_second_factor_is_spent_when_a_listener_panics(app: Application) -> laravel::Result<()> {
    the_hundredth_code_spends(&app).await
}

/// Wrong codes from a known device forget it as wrong passwords do.
async fn wrong_codes_forget_the_device(app: &Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let device = signed_in(app, "ada@example.com")
        .await
        .cookie(DEVICE)
        .unwrap_or_default();
    with_app(app, "ada@example.com").await;
    let mail = mail::fake();

    let mut answers = Vec::new();
    for tries in 1..=10 {
        answers.push(with_code(app, 1, Some(&device), "000000").await);
        if tries % 5 == 0 {
            app.travel(1.minutes());
        }
    }

    assert!(noted("authentication_devices", "forgotten_at", &ada).await?);
    assert_eq!(logged(Kind::DeviceForgotten).await?, 1);
    answers.iter().for_each(assert_wrong_code);
    mail.assert_queued_times::<ForgottenDevice>(1);

    Ok(())
}

#[laravel::test(app = failing_listeners)]
async fn wrong_codes_forget_the_device_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    wrong_codes_forget_the_device(&app).await
}

#[laravel::test(app = failing_at_dispatch)]
async fn wrong_codes_forget_the_device_when_a_listener_fails_at_dispatch(app: Application) -> laravel::Result<()> {
    wrong_codes_forget_the_device(&app).await
}

// The fifth wrong code in a row mails the owner; without the mail it still counts.
#[laravel::test(app = failing_mail)]
async fn a_wrong_code_counts_when_its_warning_cannot_be_queued(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let now = Timestamp::from(laravel::now());
    // Without the pages: switching the app on would mail too.
    db::table(SECOND_FACTORS)
        .insert(values! {
            user_id: ada.id,
            secret: laravel::crypt::encrypt_string("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")?,
            confirmed_at: now,
            totp_failures: 4,
            created_at: now,
            updated_at: now,
        })
        .await?;

    let wrong = with_code(&app, 1, None, "000000").await;

    assert_eq!(count(SECOND_FACTORS, "totp_failures", &ada).await?, Some(5));
    assert_wrong_code(&wrong);

    Ok(())
}

/// The right password of a locked account answers as a wrong one: anything else would tell it. That of a deactivated
/// one hears so, whatever the listeners do.
async fn a_refused_password_answers_as_a_wrong_one(app: &Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    after_wrong_passwords(&ada, 100).await?;
    db::table(ACCOUNTS)
        .filter(col("user_id").eq(ada.id))
        .update(values! { password_locked_at: Timestamp::from(laravel::now()) })
        .await?;
    let mut bob = User::named("Bob").await?;
    update!(bob { is_active: false }).await?;

    let wrong = log_in(app, 1, None, "ada@example.com", "a wrong password").await;
    assert_failed(&wrong);
    let right = log_in(app, 2, None, "ada@example.com", PASSWORD).await;
    assert_failed(&right);
    assert_eq!(right.text(), wrong.text());
    log_in(app, 3, None, "bob@example.com", PASSWORD)
        .await
        .assert_invalid_messages(&[("email", MAY_NOT_SIGN_IN)])
        .assert_guest();
    assert_eq!(logged(Kind::SignInRefused).await?, 2);

    Ok(())
}

#[laravel::test(app = failing_listeners)]
async fn a_refused_password_answers_the_same_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    a_refused_password_answers_as_a_wrong_one(&app).await
}

#[laravel::test(app = failing_at_dispatch)]
async fn a_refused_password_answers_the_same_when_a_listener_fails_at_dispatch(
    app: Application,
) -> laravel::Result<()> {
    a_refused_password_answers_as_a_wrong_one(&app).await
}

#[laravel::test(app = panicking_listeners)]
async fn a_refused_password_answers_the_same_when_a_listener_panics(app: Application) -> laravel::Result<()> {
    a_refused_password_answers_as_a_wrong_one(&app).await
}

#[laravel::test(app = failing_listeners)]
async fn signing_out_signs_out_when_a_listener_fails(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;

    let signed_out = app
        .post("/logout")
        .header("accept", "application/json")
        .with_cookies_from(&session)
        .await;

    // The session as it was: a copy of its cookie is worth nothing any more.
    app.get("/home")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/login");
    signed_out.assert_no_content().assert_guest();
    assert_eq!(logged(Kind::SignedOut).await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn signing_out_signs_out_when_the_log_fails(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;
    break_the_security_log().await?;

    app.post("/logout")
        .header("accept", "application/json")
        .with_cookies_from(&session)
        .await
        .assert_no_content()
        .assert_guest();

    app.get("/home")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

/// The test application whose listener of a sign-in fails.
fn failing_sign_in() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_events(|events, _| {
            failing!(events.listen: SignedIn);
        })
        .create()
}

// Only an account that is gone answers as a wrong password does: any other failure stays one, for the log to tell.
#[laravel::test(app = failing_sign_in)]
async fn a_sign_in_that_fails_for_another_reason_is_no_wrong_password(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;

    log_in(&app, 1, None, "ada@example.com", PASSWORD)
        .await
        .assert_status(500);

    Ok(())
}
