//! An application whose accounts enrolled in the framework's own second factor: it doesn't start with the package while
//! its user type has that field, and the guide's migration moves the accounts over, their authenticator apps included.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
#[path = "framework_two_factor/move_two_factor.rs"]
mod move_two_factor;
#[expect(dead_code, reason = "shared with tests that need sudo, too; this file only signs in")]
mod signing_in;

use std::collections::HashMap;

use common::PASSWORD;
use laravel::auth::{Authenticatable, TwoFactorCredentials};
use laravel::crypt::Encrypted;
use laravel::db::{self, col, values};
use laravel::hash::PasswordHash;
use laravel::model::{model, update};
use laravel::testing::prelude::*;
use laravel_rust_authentication::two_factor::has_second_factor;
use laravel_rust_authentication::{AuthenticationServiceProvider, AuthenticationUser, EmailAddress, Locale, SignUp};
use serde_json::json;
use signing_in::signed_in;

/// A user type that keeps the framework's two-factor credentials when `ENROLLS` says so.
#[derive(Clone)]
struct Member<const ENROLLS: bool>;

impl<const ENROLLS: bool> Authenticatable for Member<ENROLLS> {
    type Id = i64;

    const TWO_FACTOR_FIELD: Option<&'static str> = if ENROLLS { Some("two_factor") } else { None };

    fn auth_id(&self) -> i64 {
        1
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl<const ENROLLS: bool> AuthenticationUser for Member<ENROLLS> {
    fn email(&self) -> &'static str {
        "ada@example.com"
    }

    fn name(&self) -> &'static str {
        "Ada"
    }

    fn may_sign_in(&self) -> bool {
        true
    }

    fn manages_accounts(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(false))
    }

    fn may_change_sign_in_settings(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(false))
    }

    fn mail_locale(&self) -> Locale {
        Locale::English
    }

    async fn find_by_email(_: &EmailAddress) -> laravel::Result<Option<Self>> {
        Ok(None)
    }

    async fn find_by_id(_: i64) -> laravel::Result<Option<Self>> {
        Ok(None)
    }

    async fn emails_of(_: &[i64]) -> laravel::Result<HashMap<i64, String>> {
        Ok(HashMap::new())
    }

    fn hidden_accounts(&self) -> Option<db::Builder> {
        None
    }

    async fn register(_: SignUp) -> laravel::Result<Self> {
        Err(laravel::abort(403))
    }
}

/// An application with the package for users of type `U`.
fn application_of<U: AuthenticationUser>() -> Application {
    Application::configure()
        .for_testing(concat!(env!("CARGO_MANIFEST_DIR"), "/tests"))
        .with_providers(|providers| {
            providers.add(AuthenticationServiceProvider::<U>::new());
        })
        .create()
}

#[laravel::test]
async fn boot_refuses_a_user_type_with_the_frameworks_second_factor() -> laravel::Result<()> {
    let error = application_of::<Member<true>>()
        .boot()
        .await
        .expect_err("whoever enrolled with the framework would sign in with the password alone");
    assert!(error.to_string().contains("`two_factor`"), "{error}");

    application_of::<Member<false>>().boot().await?;

    Ok(())
}

#[test]
fn the_guide_shows_the_migration_these_tests_run() {
    let guide = include_str!("../docs/guide.md");

    assert!(guide.contains(include_str!("framework_two_factor/move_two_factor.rs")));
}

/// The users as the application had them, with the framework's field.
#[model(table = "users")]
struct EnrolledUser {
    id: i64,
    #[serde(skip)]
    two_factor: Option<Encrypted<TwoFactorCredentials>>,
}

/// Stores `credentials` for the account, as confirming the framework's setup does.
async fn enroll_with_the_framework(user: &common::User, credentials: TwoFactorCredentials) -> laravel::Result<()> {
    let mut enrolled = EnrolledUser::find_or_fail(user.id).await?;
    update!(enrolled {
        two_factor: Some(credentials)
    })
    .await?;

    Ok(())
}

/// Adds the framework's column to the users, as its guide has it.
async fn add_the_frameworks_column() -> laravel::Result<()> {
    let mut tx = db::begin().await?;
    tx.schema()
        .alter("users", |table| {
            table.text("two_factor").nullable();
        })
        .await?;
    tx.commit().await
}

#[laravel::test(app = common::create)]
async fn the_guides_migration_moves_an_enrolled_app(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    add_the_frameworks_column().await?;
    let ada = common::User::named("Ada").await?;
    let bob = common::User::named("Bob").await?;
    let enrolled = TwoFactorCredentials::generate()?;
    enroll_with_the_framework(&ada, enrolled.clone()).await?;
    // What this is about: with the framework's enrollment alone, the password signs in.
    assert!(!has_second_factor(ada.id).await?);

    db::transaction(async |tx| move_two_factor::migrate(tx).await).await?;

    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    waiting.assert_ok().assert_guest();
    app.post("/two-factor-challenge")
        .with_cookies_from(&waiting)
        .json(json!({ "code": enrolled.current_code() }))
        .await
        .assert_authenticated();
    // Bob never enrolled.
    assert!(!has_second_factor(bob.id).await?);
    signed_in(&app, "bob@example.com").await.assert_authenticated();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_guides_migration_leaves_an_app_set_up_with_the_package(_app: Application) -> laravel::Result<()> {
    add_the_frameworks_column().await?;
    let ada = common::User::named("Ada").await?;
    enroll_with_the_framework(&ada, TwoFactorCredentials::generate()?).await?;
    db::table("authentication_two_factor")
        .insert(values! {
            user_id: ada.id,
            secret: "set up with the package",
            confirmed_at: laravel::time::Timestamp::from(laravel::now()),
        })
        .await?;

    db::transaction(async |tx| move_two_factor::migrate(tx).await).await?;

    let kept: Option<String> = db::table("authentication_two_factor")
        .filter(col("user_id").eq(ada.id))
        .value("secret")
        .await?;
    assert_eq!(kept.as_deref(), Some("set up with the package"));

    Ok(())
}
