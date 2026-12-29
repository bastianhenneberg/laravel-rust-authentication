//! Linked accounts changed twice at the same moment: nobody loses the last way in, and one account at a provider never
//! belongs to two accounts here.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
mod own_database;
mod signing_in;

use std::sync::atomic::{AtomicBool, Ordering};

use common::User;
use laravel::auth::social::{self, User as Person};
use laravel::db::{self, col, values};
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use laravel::time::Timestamp;
use laravel_rust_authentication::identities::{LAST_WAY_IN, LINKED_ELSEWHERE};
use laravel_rust_authentication::social::sign_up::TAKEN;
use laravel_rust_authentication::{Methods, SocialLogin};
use laravel_rust_support::sha256_hex;
use own_database::OwnDatabase;
use serde_json::json;
use signing_in::{signed_in, with_sudo};

const TABLE: &str = "authentication_identities";

const GOOGLE: [(&str, &str); 2] = [("GOOGLE_CLIENT_ID", "id"), ("GOOGLE_CLIENT_SECRET", "secret")];

/// The test application on a database of its own, where people sign in with Google and with passkeys, and Ada in it,
/// signed in with sudo.
async fn with_ada(database: &str) -> laravel::Result<(Application, OwnDatabase, User, TestResponse)> {
    let (app, database) = own_database::on_own_database(database, &GOOGLE).await?;
    app.scope(async || {
        Methods::current().await?;
        let methods = Methods::default()
            .with_passkeys(true)
            .with_social_login("google", SocialLogin::WithSecondFactor);
        db::table("features")
            .filter(col("name").eq("authentication_methods"))
            .update(values! { value: serde_json::to_string(&methods)? })
            .await
    })
    .await?;
    let ada = app.scope(async || User::named("Ada").await).await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    Ok((app, database, ada, session))
}

/// Someone new, whose address Google hosts.
fn grace_at_google() -> social::FakeUser {
    Person::fake("9")
        .verified_email("grace@example.com")
        .raw(json!({ "hd": "example.com" }))
}

/// Opens registration beside signing in with Google.
async fn open_registration(app: &Application) -> laravel::Result<()> {
    app.scope(async || {
        let methods = Methods::default()
            .with_registration(true)
            .with_social_login("google", SocialLogin::WithSecondFactor);
        db::table("features")
            .filter(col("name").eq("authentication_methods"))
            .update(values! { value: serde_json::to_string(&methods)? })
            .await
    })
    .await?;

    Ok(())
}

/// Links the account `subject` at Google to `user_id`, and gives the link's key.
async fn linked(user_id: i64, subject: &str) -> laravel::Result<i64> {
    db::table(TABLE)
        .insert_get_id(
            values! {
                user_id: user_id,
                provider: "google",
                subject_hash: sha256_hex(json!(["google", null, subject]).to_string()),
                created_at: Timestamp::from(laravel::now()),
            },
            "id",
        )
        .await
}

/// Takes the password of `user` away, as an account made with a provider has none anyone knows.
async fn without_password(app: &Application, user: &User) -> laravel::Result<()> {
    let digest = sha256_hex(user.password.as_str());
    let now = Timestamp::from(laravel::now());
    app.scope(async || {
        db::table("authentication_accounts")
            .upsert(
                values! { user_id: user.id, unknown_password_digest: &digest, created_at: now, updated_at: now },
                ["user_id"],
                values! { unknown_password_digest: &digest },
            )
            .await
    })
    .await?;

    Ok(())
}

/// Runs `first` and `second` at once, while the test holds the row of the account: whatever each reads before it
/// waits, it reads before the other has written.
async fn at_once(
    app: &Application,
    user_id: i64,
    first: TestRequest,
    second: TestRequest,
) -> laravel::Result<(TestResponse, TestResponse)> {
    let locked = AtomicBool::new(false);
    let held = app.scope(async || {
        db::transaction(async |_| {
            db::table("users")
                .filter(col("id").eq(user_id))
                .select(["id"])
                .lock_for_update()
                .get::<(i64,)>()
                .await?;
            locked.store(true, Ordering::SeqCst);
            own_database::wait_for_lock_waits(2).await
        })
        .await
    });
    let once_locked = async |request: TestRequest| {
        until(&locked).await;
        request.await
    };
    let (held, first, second) = laravel::task::join!(held, once_locked(first), once_locked(second));
    held?;

    Ok((first, second))
}

async fn until(flag: &AtomicBool) {
    while !flag.load(Ordering::SeqCst) {
        laravel::task::sleep(5.milliseconds()).await;
    }
}

/// Checks that one of the two went through and the other was refused as the last way in.
fn assert_one_refused(first: &TestResponse, second: &TestResponse, field: &str) {
    let refused = match (first.status().as_u16(), second.status().as_u16()) {
        (204, 422) => second,
        (422, 204) => first,
        both => panic!("one goes and one stays, not {both:?}"),
    };
    refused.assert_invalid_messages(&[(field, LAST_WAY_IN)]);
}

#[laravel::test(app = own_database::database_server)]
async fn of_two_last_linked_accounts_unlinked_at_once_one_stays(_server: Application) -> laravel::Result<()> {
    let (app, database, ada, session) = with_ada("social_two_last").await?;
    let first = app.scope(async || linked(ada.id, "1").await).await?;
    let second = app.scope(async || linked(ada.id, "2").await).await?;
    without_password(&app, &ada).await?;
    let unlink = |id: i64| {
        app.delete(format!("/profile/identities/{id}"))
            .with_cookies_from(&session)
            .json(json!({}))
    };

    let (first, second) = at_once(&app, ada.id, unlink(first), unlink(second)).await?;

    assert_one_refused(&first, &second, "identity");
    assert_eq!(app.scope(async || db::table(TABLE).count().await).await?, 1);

    database.drop_now().await
}

// Each is the way in the other counts on.
#[cfg(feature = "passkeys")]
#[laravel::test(app = own_database::database_server)]
async fn of_the_last_passkey_and_the_last_linked_account_one_stays(_server: Application) -> laravel::Result<()> {
    let (app, database, ada, session) = with_ada("social_and_passkey").await?;
    let identity = app.scope(async || linked(ada.id, "1").await).await?;
    let passkey = app
        .scope(async || {
            db::table("authentication_passkeys")
                .insert_get_id(
                    values! {
                        user_id: ada.id, credential_hash: sha256_hex("a key"), passkey: "{}", counter: 0, name: "Key",
                        backup_eligible: false, backup_state: false, created_at: Timestamp::from(laravel::now()),
                    },
                    "id",
                )
                .await
        })
        .await?;
    without_password(&app, &ada).await?;
    let remove = |path: String| app.delete(path).with_cookies_from(&session).json(json!({}));

    let (first, second) = at_once(
        &app,
        ada.id,
        remove(format!("/profile/identities/{identity}")),
        remove(format!("/profile/passkeys/{passkey}")),
    )
    .await?;

    let field = if first.status().as_u16() == 422 {
        "identity"
    } else {
        "passkey"
    };
    assert_one_refused(&first, &second, field);

    database.drop_now().await
}

// The other account's link isn't there to be read yet: only the unique index tells, and the answer is still a sentence.
#[laravel::test(app = own_database::database_server)]
async fn an_account_at_a_provider_linked_elsewhere_at_the_same_moment_is_refused(
    _server: Application,
) -> laravel::Result<()> {
    let (app, database, ada, session) = with_ada("social_same_identity").await?;
    let grace = app.scope(async || User::named("Grace").await).await?;
    let _fake = app
        .scope(async || social::fake().with("google", Person::fake("1").verified_email("ada@provider.example")))
        .await;
    let left = app
        .post("/profile/identities")
        .with_cookies_from(&session)
        .json(json!({ "provider": "google" }))
        .await;
    left.assert_ok();
    let stored = AtomicBool::new(false);

    let elsewhere = app.scope(async || {
        db::transaction(async |_| {
            linked(grace.id, "1").await?;
            stored.store(true, Ordering::SeqCst);
            own_database::wait_for_lock_waits(1).await
        })
        .await
    });
    let coming_back = async {
        until(&stored).await;
        app.get("/auth/google/callback").with_cookies_from(&left).await
    };
    let (elsewhere, answer) = laravel::task::join!(elsewhere, coming_back);
    elsewhere?;

    answer.assert_invalid_messages(&[("social", &LINKED_ELSEWHERE.replace(":provider", "Google"))]);
    let owners = app
        .scope(async || db::table(TABLE).pluck::<i64>("user_id").await)
        .await?;
    assert_eq!(owners, [grace.id], "Ada {} got none", ada.id);

    database.drop_now().await
}

// Two browsers with the same new person: each reads that the address is free, and one account comes of it.
#[laravel::test(app = own_database::database_server)]
async fn of_two_sign_ups_with_one_account_at_a_provider_one_is_made(_server: Application) -> laravel::Result<()> {
    let (app, database, ..) = with_ada("social_two_sign_ups").await?;
    let _fake = app
        .scope(async || social::fake().with("google", grace_at_google()))
        .await;
    open_registration(&app).await?;
    let waiting = async || {
        let left = app.post("/login/social/google").form(json!({})).await;
        let waiting = app.get("/auth/google/callback").with_cookies_from(&left).await;
        waiting.assert_redirect_to("/register/social");
        waiting
    };
    let (one, other) = (waiting().await, waiting().await);
    let sign_up = |waiting: &TestResponse| {
        app.post("/register/social")
            .with_cookies_from(waiting)
            .json(json!({ "name": "Grace" }))
    };
    let made = AtomicBool::new(false);

    // An account with the address that isn't there to be read yet, so both sign-ups wait at the unique index.
    let elsewhere = app.scope(async || {
        db::transaction(async |_| {
            User::named("Grace").await?;
            made.store(true, Ordering::SeqCst);
            own_database::wait_for_lock_waits(2).await
        })
        .await
    });
    let once_made = async |request: TestRequest| {
        until(&made).await;
        request.await
    };
    let (elsewhere, one, other) = laravel::task::join!(elsewhere, once_made(sign_up(&one)), once_made(sign_up(&other)));
    elsewhere?;

    for answer in [one, other] {
        answer.assert_invalid_messages(&[("name", TAKEN)]);
    }
    let accounts = app.scope(async || User::query().count().await).await?;
    assert_eq!(accounts, 2, "Ada and the one Grace");
    assert_eq!(app.scope(async || db::table(TABLE).count().await).await?, 0);

    database.drop_now().await
}

#[laravel::test(app = own_database::database_server)]
async fn of_two_sign_ups_at_once_one_signs_in(_server: Application) -> laravel::Result<()> {
    let (app, database, ..) = with_ada("social_sign_ups_at_once").await?;
    let _fake = app
        .scope(async || social::fake().with("google", grace_at_google()))
        .await;
    open_registration(&app).await?;
    let sign_up = async || {
        let left = app.post("/login/social/google").form(json!({})).await;
        let waiting = app.get("/auth/google/callback").with_cookies_from(&left).await;
        app.post("/register/social")
            .with_cookies_from(&waiting)
            .json(json!({ "name": "Grace" }))
            .await
    };

    let (one, other) = laravel::task::join!(sign_up(), sign_up());

    let mut statuses = [one.status().as_u16(), other.status().as_u16()];
    statuses.sort_unstable();
    assert!(matches!(statuses, [204, 422]), "{statuses:?}");
    assert_eq!(app.scope(async || db::table(TABLE).count().await).await?, 1);

    database.drop_now().await
}
