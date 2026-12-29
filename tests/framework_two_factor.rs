//! An application whose accounts enrolled in the framework's own second factor: it doesn't start with the package while
//! its user type has that field, a user type written by hand signs none of them in, and the guide's migration moves the
//! accounts over, their authenticator apps included.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
#[path = "framework_two_factor/move_two_factor.rs"]
mod move_two_factor;
#[expect(dead_code, reason = "shared with tests that need sudo, too; this file only signs in")]
mod signing_in;

use std::collections::HashMap;

use common::PASSWORD;
use laravel::auth::{Authenticatable, Authenticate, TwoFactorCredentials, UserProvider};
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

    fn find_by_email(_: &EmailAddress) -> impl Future<Output = laravel::Result<Option<Self>>> + Send {
        std::future::ready(Ok(None))
    }

    fn find_by_id(_: i64) -> impl Future<Output = laravel::Result<Option<Self>>> + Send {
        std::future::ready(Ok(None))
    }

    fn emails_of(_: &[i64]) -> impl Future<Output = laravel::Result<HashMap<i64, String>>> + Send {
        std::future::ready(Ok(HashMap::new()))
    }

    fn hidden_accounts(&self) -> Option<db::Builder> {
        None
    }

    fn register(_: SignUp) -> impl Future<Output = laravel::Result<Self>> + Send {
        std::future::ready(Err(laravel::abort(403)))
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
    let message = error.to_string();
    assert!(message.contains("`two_factor`"), "{message}");
    // Without the migration, or with a request before it, accounts would come in with their password alone.
    let steps = ["add the migration", "take the field off", "`laravel migrate`"].map(|step| message.find(step));
    assert!(steps.iter().all(Option::is_some) && steps.is_sorted(), "{message}");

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

/// Notes the current code of the account's app as used, as the framework does when it accepts one.
async fn used_the_current_code(user: &common::User) -> laravel::Result<()> {
    let row = db::table("users").filter(col("id").eq(user.id));
    let encrypted: String = row.clone().value("two_factor").await?.unwrap_or_default();
    let mut stored: serde_json::Value = laravel::crypt::decrypt(&encrypted)?;
    stored["last_step"] = json!(laravel::now().timestamp().as_second().div_euclid(30));
    let encrypted = laravel::crypt::encrypt(&stored)?;
    row.update(values! { two_factor: encrypted }).await?;

    Ok(())
}

// In a migration, not in the tests: MySQL and MariaDB commit a test's transaction when it changes a table.
laravel::db::migrations!(fn the_frameworks_column = "tests/framework_two_factor/migrations");

/// The shared test application, its users with the framework's column.
fn with_the_frameworks_column() -> Application {
    common::configure()
        .with_migrations(the_frameworks_column())
        .with_envs([("FEATURE_STORE", "database")])
        .create()
}

#[laravel::test(app = with_the_frameworks_column)]
async fn the_guides_migration_moves_an_enrolled_app(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = common::User::named("Ada").await?;
    let bob = common::User::named("Bob").await?;
    let enrolled = TwoFactorCredentials::generate()?;
    enroll_with_the_framework(&ada, enrolled.clone()).await?;
    used_the_current_code(&ada).await?;
    // What this is about: with the framework's enrollment alone, the password signs in.
    assert!(!has_second_factor(ada.id).await?);

    db::transaction(async |tx| move_two_factor::migrate(tx).await).await?;

    let waiting = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD }))
        .await;
    waiting.assert_ok().assert_guest();
    let answer = async || {
        app.post("/two-factor-challenge")
            .with_cookies_from(&waiting)
            .json(json!({ "code": enrolled.current_code() }))
            .await
    };
    // The code the framework accepted doesn't work a second time.
    answer().await.assert_unprocessable().assert_guest();
    app.travel(30.seconds());
    let signed_in_with_the_app = answer().await;
    signed_in_with_the_app.assert_authenticated();
    let recovery_codes = &signed_in_with_the_app.json()["recovery_codes"];
    assert_eq!(
        recovery_codes.as_array().map(Vec::len),
        Some(8),
        "in place of those left behind"
    );
    // Bob never enrolled.
    assert!(!has_second_factor(bob.id).await?);
    signed_in(&app, "bob@example.com").await.assert_authenticated();

    Ok(())
}

#[laravel::test(app = with_the_frameworks_column)]
async fn the_guides_migration_leaves_an_app_set_up_with_the_package(_app: Application) -> laravel::Result<()> {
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

/// The same users, for an application that implements `Authenticatable` by hand: it hands out the framework's
/// credentials without naming their field, so the start can't tell.
#[model(table = "users")]
struct ByHand {
    id: i64,
    name: String,
    email: String,
    #[serde(skip)]
    password: PasswordHash,
    #[serde(skip)]
    two_factor: Option<Encrypted<TwoFactorCredentials>>,
}

impl Authenticatable for ByHand {
    type Id = i64;

    fn two_factor(&self) -> Option<&TwoFactorCredentials> {
        self.two_factor.as_deref()
    }

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        Some(&self.password)
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl AuthenticationUser for ByHand {
    fn email(&self) -> &str {
        &self.email
    }

    fn name(&self) -> &str {
        &self.name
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

    async fn find_by_email(email: &EmailAddress) -> laravel::Result<Option<Self>> {
        Self::query().filter(Self::email.eq(email.as_str())).first().await
    }

    async fn find_by_id(id: i64) -> laravel::Result<Option<Self>> {
        Self::find(id).await
    }

    fn emails_of(_: &[i64]) -> impl Future<Output = laravel::Result<HashMap<i64, String>>> + Send {
        std::future::ready(Ok(HashMap::new()))
    }

    fn hidden_accounts(&self) -> Option<db::Builder> {
        None
    }

    fn register(_: SignUp) -> impl Future<Output = laravel::Result<Self>> + Send {
        std::future::ready(Err(laravel::abort(403)))
    }
}

struct UsersByHand;

impl UserProvider for UsersByHand {
    type User = ByHand;

    async fn find(&self, id: &i64) -> laravel::Result<Option<ByHand>> {
        ByHand::find(*id).await
    }

    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<ByHand>> {
        ByHand::query().filter(ByHand::email.eq(login)).first().await
    }

    fn update_password(&self, _: &ByHand, _: &PasswordHash) -> impl Future<Output = laravel::Result<()>> + Send {
        std::future::ready(Err(laravel::abort(500)))
    }

    fn update_remember_token(&self, _: &ByHand, _: &str) -> impl Future<Output = laravel::Result<()>> + Send {
        std::future::ready(Err(laravel::abort(500)))
    }
}

async fn home(user: Authenticated<ByHand>) -> String {
    format!("signed in as {}", user.name)
}

/// An application whose user type is written by hand.
fn by_hand() -> Application {
    Application::configure()
        .for_testing(concat!(env!("CARGO_MANIFEST_DIR"), "/tests"))
        .with_migrations(common::migrations())
        .with_migrations(the_frameworks_column())
        .refresh_database()
        .with_envs([
            ("CACHE_STORE", "database"),
            ("FEATURE_STORE", "database"),
            ("MAIL_MAILER", "log"),
        ])
        .with_auth(|auth, _| {
            auth.session::<UsersByHand>();
        })
        .with_services(|app| {
            app.instance(UsersByHand);
        })
        .with_providers(|providers| {
            providers.add(AuthenticationServiceProvider::<ByHand>::new().fake_breach_service());
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                laravel_rust_authentication::routes::<ByHand>(route);
                route.get("/home", home).middleware(Authenticate);
            });
        })
        .create()
}

#[laravel::test(app = by_hand)]
async fn an_account_enrolled_with_the_framework_signs_in_neither_with_its_password_nor_its_cookie(
    app: Application,
) -> laravel::Result<()> {
    let ada = common::User::named("Ada").await?;
    let sign_in = async || {
        app.post("/login")
            .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
            .await
    };
    let come_back = async |cookie: &str| {
        app.get("/home")
            .header("accept", "application/json")
            .cookie("authentication_remember", cookie)
            .await
    };
    let signed_in = sign_in().await;
    signed_in.assert_no_content().assert_authenticated();
    let cookie = signed_in.cookie("authentication_remember").unwrap_or_default();

    enroll_with_the_framework(&ada, TwoFactorCredentials::generate()?).await?;

    sign_in().await.assert_server_error().assert_guest();
    come_back(&cookie).await.assert_unauthorized().assert_guest();
    // Refused before the cookie was renewed: later than requests that crossed, it still isn't taken for a stolen one.
    app.travel(2.minutes());

    // Once the account moved over, the browser it left comes back with the same cookie.
    db::table("users")
        .update(values! { two_factor: None::<String> })
        .await?;
    come_back(&cookie).await.assert_ok().assert_see("signed in as Ada");

    Ok(())
}
