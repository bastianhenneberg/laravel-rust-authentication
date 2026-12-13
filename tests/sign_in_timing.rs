//! How long a wrong password takes: as long with an account as without one. In a file of its own, so no other test of
//! the same binary runs beside it and slows one side of the comparison down.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;

use std::time::{Duration, Instant};

use common::User;
use laravel::db::{self, col, values};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_authentication::sessions::FAILED;
use serde_json::json;

async fn log_in(app: &Application, address: u8, email: &str, password: &str) -> TestResponse {
    app.post("/login")
        .with_ip([198, 51, 100, address])
        .json(json!({ "email": email, "password": password }))
        .await
}

fn failed(response: &TestResponse) -> bool {
    response.status() == 422 && response.json()["errors"]["email"][0] == FAILED
}

fn real_hashing() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("BCRYPT_ROUNDS", "12")])
        .create()
}

/// The quickest of ten wrong logins with `password` for each address in `emails`, taken in turns and each from an IP
/// address of its own, so no budget runs out: the quickest, since a busy machine only ever makes an answer slower, and
/// in turns, so a busy moment slows every address alike.
async fn quickest_failures<const N: usize>(
    app: &Application,
    first_address: u8,
    emails: [&str; N],
    password: &str,
) -> [Duration; N] {
    let mut quickest = [Duration::MAX; N];
    let mut address = first_address;
    for _ in 0..10 {
        for (email, quickest) in emails.iter().zip(&mut quickest) {
            let started = Instant::now();
            let response = log_in(app, address, email, password).await;
            *quickest = (*quickest).min(started.elapsed());
            assert!(failed(&response), "{}", response.text());
            address += 1;
        }
    }

    quickest
}

fn assert_as_long(account: Duration, unknown: Duration, what: &str) {
    let ratio = account.as_secs_f64() / unknown.as_secs_f64();
    assert!(
        (0.67..1.5).contains(&ratio),
        "{what} answers in {account:?}, an unknown address in {unknown:?}"
    );
}

#[laravel::test(app = real_hashing)]
async fn a_wrong_password_takes_as_long_with_or_without_an_account(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    // Bob awaits his first password: what is stored is no bcrypt hash at all.
    db::table("users")
        .filter(col("id").eq(bob.id))
        .update(values! { password: format!("!{}", "x".repeat(40)) })
        .await?;
    // "ﬀ" is "ff" in NFKC, so the sign-in also tries the password in that form. Ten tries with each password are the 20
    // an hour an address may take.
    for (round, password) in [(0, "a wrong password typed plainly"), (1, "a wrong password with an ﬀ")] {
        let [unknown, ada, bob] = quickest_failures(
            &app,
            round * 100 + 1,
            ["nobody@example.com", "ada@example.com", "bob@example.com"],
            password,
        )
        .await;

        assert_as_long(ada, unknown, &format!("An account with {password:?}"));
        assert_as_long(
            bob,
            unknown,
            &format!("An account without a password with {password:?}"),
        );
    }

    Ok(())
}
