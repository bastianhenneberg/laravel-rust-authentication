use laravel::auth::{Auth, Authenticatable, Authenticate, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;

use laravel_rust_authentication::AuthenticationServiceProvider;

laravel::db::migrations!(fn migrations = "tests/migrations");

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

impl User {
    pub async fn named(name: &str) -> laravel::Result<Self> {
        let email = format!("{}@example.com", name.to_lowercase());
        create!(User {
            name: name,
            email: email,
            password: "a long enough password"
        })
        .await
    }
}

#[laravel::auth::page(login)]
async fn login() -> &'static str {
    "the login page"
}

async fn home(user: Authenticated<User>) -> String {
    format!("signed in as {}", user.name)
}

#[laravel::input]
#[validate(anyone)]
struct Around {
    name: String,
    remember: bool,
}

/// Signs a user in as application code can, without the package: what the package must catch.
async fn around(auth: Auth<User>, input: Valid<Around>) -> laravel::Result<&'static str> {
    let Some(user) = User::query().filter(User::name.eq(&input.name)).first().await? else {
        return Err(laravel::abort(404));
    };
    auth.login(&user).remember(input.remember).await?;

    Ok("signed in around the package")
}

#[laravel::input]
#[validate(anyone)]
struct Marked {
    name: String,
    marker: serde_json::Value,
}

/// Signs a user in with `marker` where the package keeps its sign-in in the session, as a forged or stale one would be.
async fn marked(auth: Auth<User>, session: Session, input: Valid<Marked>) -> laravel::Result<&'static str> {
    let Some(user) = User::query().filter(User::name.eq(&input.name)).first().await? else {
        return Err(laravel::abort(404));
    };
    auth.login(&user).await?;
    session.put("authentication.assurance", serde_json::json!({ "user": input.marker }));

    Ok("signed in with a marker")
}

/// Puts the application's own data under the session key `authentication`.
async fn overwrite(session: Session) -> &'static str {
    session.put("authentication", serde_json::json!({ "note": "app data" }));
    "overwritten"
}

/// The test application without its database, to start it as another environment would.
pub fn application() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_migrations(migrations())
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
            // The pages are marked in the test binary, not in an `app` crate...
            auth.discover(env!("CARGO_CRATE_NAME"));
        })
        .with_providers(|providers| {
            providers.add(AuthenticationServiceProvider::<User>::new());
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/login", login);
                route.post("/around", around);
                route.post("/marked", marked);
                route.post("/overwrite", overwrite);
                route.get("/home", home).middleware(Authenticate);
            });
        })
        .with_envs([
            ("DB_CONNECTION", "postgres"),
            ("CACHE_STORE", "database"),
            ("MAIL_MAILER", "log"),
            ("SESSION_DRIVER", "memory"),
        ])
}

pub fn configure() -> ApplicationBuilder {
    application().refresh_database()
}

/// The test application, its feature flags stored in the database as in production.
pub fn create() -> Application {
    configure().with_envs([("FEATURE_STORE", "database")]).create()
}
