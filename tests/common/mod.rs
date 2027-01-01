use std::collections::HashMap;

use laravel::auth::{Auth, Authenticatable, Authenticate, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::Next;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;

use laravel_rust_authentication::passwords;
use laravel_rust_authentication::two_factor::RequireSecondFactor;
use laravel_rust_authentication::{
    AuthenticationServiceProvider, AuthenticationUser, EmailAddress, Locale, ManageProof, Methods, SignUp, Sudo,
    TwoFactor,
};

laravel::db::migrations!(pub fn migrations = "tests/migrations");

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    pub is_active: bool,
    pub is_admin: bool,
    pub locale: String,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

/// The password every test user has.
pub const PASSWORD: &str = "a long enough password";

/// The credential ID of a passkey the test application keeps itself, to approve payments with.
pub const APPROVES_PAYMENTS: &[u8] = b"approves-payments";

/// A credential ID the test application fails to look up.
pub const LOOKUP_FAILS: &[u8] = b"lookup-fails";

impl AuthenticationUser for User {
    fn email(&self) -> &str {
        &self.email
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn context_words(&self) -> Vec<String> {
        vec!["Lighthouse".to_owned()]
    }

    fn may_sign_in(&self) -> bool {
        self.is_active
    }

    /// An administrator created the account named Newcomer, which waits for its first password.
    fn awaits_first_password(&self) -> bool {
        self.name == "Newcomer"
    }

    fn manages_accounts(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self.is_admin))
    }

    /// Anyone but Eve: the settings tests needn't make their account a manager, of whom the manager rule would ask a
    /// second factor.
    fn may_change_sign_in_settings(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self.name != "Eve"))
    }

    /// A manager may weaken any account but another manager's; Root, the super admin, every account.
    fn may_manage(&self, other: &Self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self.name == "Root" || !other.is_admin))
    }

    fn mail_locale(&self) -> Locale {
        if self.locale == "de" {
            Locale::German
        } else {
            Locale::English
        }
    }

    /// An empty locale: the account never chose one.
    fn chosen_mail_locale(&self) -> Option<Locale> {
        (!self.locale.is_empty()).then(|| self.mail_locale())
    }

    async fn find_by_email(email: &EmailAddress) -> laravel::Result<Option<Self>> {
        User::query().filter(User::email.eq(email.as_str())).first().await
    }

    async fn find_by_id(id: i64) -> laravel::Result<Option<Self>> {
        User::find(id).await
    }

    async fn hold_everyone() -> laravel::Result<()> {
        User::query()
            .order_by(User::id)
            .lock_for_no_key_update()
            .pluck(User::id)
            .await?;

        Ok(())
    }

    fn uses_passkey_elsewhere(credential_id: &[u8]) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(if credential_id == LOOKUP_FAILS {
            Err(laravel::abort(StatusCode::INTERNAL_SERVER_ERROR))
        } else {
            Ok(credential_id == APPROVES_PAYMENTS)
        })
    }

    async fn emails_of(ids: &[i64]) -> laravel::Result<HashMap<i64, String>> {
        let found = User::query().filter(User::id.is_in(ids.to_vec())).get().await?;

        Ok(found.into_iter().map(|user| (user.id, user.email)).collect())
    }

    /// Root, the super admin, stays hidden from every other manager.
    fn hidden_accounts(&self) -> Option<laravel::db::Builder> {
        (self.name != "Root").then(|| {
            laravel::db::table("users")
                .select(["id"])
                .filter(laravel::db::col("name").eq("Root"))
        })
    }

    async fn register(sign_up: SignUp) -> laravel::Result<Self> {
        create!(User {
            name: sign_up.name,
            email: sign_up.email.as_str(),
            password: sign_up.password,
            is_active: true,
            is_admin: false,
            locale: sign_up.locale.code()
        })
        .await
    }
}

impl User {
    pub async fn named(name: &str) -> laravel::Result<Self> {
        let email = format!("{}@example.com", name.to_lowercase());
        create!(User {
            name: name,
            email: email,
            password: PASSWORD,
            is_active: true,
            is_admin: false,
            locale: "en"
        })
        .await
    }
}

/// The application's own login page, while the package brings none.
#[cfg(not(feature = "ui"))]
#[laravel::auth::page(login)]
async fn login() -> &'static str {
    "the login page"
}

pub async fn home(user: Authenticated<User>) -> String {
    format!("signed in as {}", user.name)
}

async fn reports() -> &'static str {
    "the reports"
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

/// Signs a user in with a marker for the account `marker` where the package keeps its sign-in in the session, as a
/// forged or stale one would be.
async fn marked(auth: Auth<User>, session: Session, input: Valid<Marked>) -> laravel::Result<&'static str> {
    let Some(user) = User::query().filter(User::name.eq(&input.name)).first().await? else {
        return Err(laravel::abort(404));
    };
    auth.login(&user).await?;
    session.put(
        "authentication.assurance",
        serde_json::json!({ "user": input.marker, "signed_in_at": laravel::time::Timestamp::from(laravel::now()), "factors": ["password"] }),
    );

    Ok("signed in with a marker")
}

/// The application's page for setting up a second factor.
pub async fn two_factor_setup() -> &'static str {
    "set up two-factor sign-in"
}

/// A page of the application that an account without its required second factor still reaches.
/// A script of the developer tools, which have a sign-in of their own.
async fn devtools_launcher() -> &'static str {
    "export {};"
}

async fn why_two_factor() -> &'static str {
    "why two-factor sign-in"
}

/// The recovery code that replaced the one this browser signed in with, as a page shows it once.
async fn recovery_code(session: Session) -> String {
    laravel_rust_authentication::two_factor::challenge::new_recovery_code(&session).unwrap_or_default()
}

/// Puts the application's own data under the session key `authentication`.
async fn overwrite(session: Session) -> &'static str {
    session.put("authentication", serde_json::json!({ "note": "app data" }));
    "overwritten"
}

/// The application's mail with the link to a first password.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Welcome {
    pub url: String,
}

impl laravel::mail::Mailable for Welcome {
    fn build(&self) -> laravel::Result<laravel::mail::Message> {
        Ok(laravel::mail::Message::new()
            .subject("Welcome")
            .text(format!("Choose your password: {}", self.url)))
    }
}

/// An administrator mails an account the link to its first password, in the application's mail.
async fn first_password_link(
    admin: Authenticated<User>,
    session: Session,
    passwords: laravel::auth::Passwords<User>,
    Params(id): Params<i64>,
    request: Request,
) -> laravel::Result<Response> {
    let Some(sudo) = Sudo::current(&session, &*admin) else {
        return Ok(StatusCode::LOCKED.into_response());
    };
    let Some(user) = User::find(id).await? else {
        return Err(laravel::abort(404));
    };
    let Some(proof) = ManageProof::confirmed(&sudo, &user).await? else {
        return Err(laravel::abort(403));
    };
    let sent = passwords::send_first_password_link(&proof, &passwords, |_, url| Welcome { url }, &request).await?;

    Ok(format!("{sent:?}").into_response())
}

/// The application's own console command for the link to a first password, as an application builds one around the
/// account it just created: it prints only the link.
#[laravel::console::command("app:first-password-link")]
async fn first_password_link_at_console(email: String, console: &mut laravel::console::Console) -> laravel::Result<u8> {
    let Some(user) = User::query().filter(User::email.eq(email)).first().await? else {
        return Ok(1);
    };
    let Some(link) = passwords::first_password_link_at_console(console, &user).await? else {
        return Ok(2);
    };
    console.line(link.expose());

    Ok(0)
}

/// The application's change of an address, after sudo: the address itself is the application's.
async fn moved(
    actor: Authenticated<User>,
    session: Session,
    Params(id): Params<i64>,
    request: Request,
) -> laravel::Result<StatusCode> {
    let Some(sudo) = Sudo::current(&session, &*actor) else {
        return Ok(StatusCode::LOCKED);
    };
    let account = User::find(id).await?.ok_or_else(|| laravel::abort(404))?;
    laravel_rust_authentication::security_log::address_changed(&account, &sudo, &request).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// A change of the application that takes the account's authenticator app away, after the check for a second factor
/// read it in the same request: whether the account has one now.
async fn app_taken_away(user: Authenticated<User>) -> laravel::Result<String> {
    laravel::db::table("authentication_two_factor")
        .filter(laravel::db::col("user_id").eq(user.id))
        .delete()
        .await?;

    Ok(laravel_rust_authentication::two_factor::has_second_factor(user.id)
        .await?
        .to_string())
}

/// The application's change of its own address, when the link to the new one is opened: no sudo.
async fn confirmed_address(user: Authenticated<User>, request: Request) -> laravel::Result<StatusCode> {
    laravel_rust_authentication::security_log::address_confirmed(&*user, &request).await?;

    Ok(StatusCode::NO_CONTENT)
}

#[laravel::input]
#[validate(anyone)]
struct KeyRequest {
    password: laravel::hash::Password,
}

/// A change of the application that asks for the password alone, such as creating an API key.
async fn create_key(
    user: Authenticated<User>,
    input: laravel::validation::ValidRequest<KeyRequest>,
) -> laravel::Result<String> {
    let checked = passwords::check(&*user, &input.password, input.request()).await?;

    Ok(format!("{checked:?}"))
}

/// The settings page of the application: it turns the rule for managers off, after sudo.
async fn managers_rule_off(
    user: Authenticated<User>,
    session: Session,
    request: Request,
) -> laravel::Result<StatusCode> {
    let Some(sudo) = Sudo::current(&session, &*user) else {
        return Ok(StatusCode::LOCKED);
    };
    Methods::current()
        .await?
        .with_managers_need_second_factor(false)
        .save(&sudo, &request)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// An API tool of the application, as with an MCP token: nobody confirmed who they are.
async fn managers_rule_off_by_token() -> laravel::Result<StatusCode> {
    Methods::current()
        .await?
        .with_managers_need_second_factor(false)
        .save_without_sudo()
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn two_factor_required_by_token() -> laravel::Result<StatusCode> {
    Methods::current()
        .await?
        .with_two_factor(TwoFactor::Required)
        .save_without_sudo()
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// A settings page of the application that changes one setting after sudo: it closes resetting by mail, keeping what
/// another save stored while it waited.
async fn password_reset_off_onto_held(
    user: Authenticated<User>,
    session: Session,
    request: Request,
) -> laravel::Result<StatusCode> {
    let Some(sudo) = Sudo::current(&session, &*user) else {
        return Ok(StatusCode::LOCKED);
    };
    Methods::update(|held| held.with_password_reset(false), &sudo, &request).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// The settings page of the application, changing one setting after sudo: it opens resetting by mail again, keeping
/// what another save stored while it waited.
async fn password_reset_on_onto_held(
    user: Authenticated<User>,
    session: Session,
    request: Request,
) -> laravel::Result<StatusCode> {
    let Some(sudo) = Sudo::current(&session, &*user) else {
        return Ok(StatusCode::LOCKED);
    };
    Methods::update(|held| held.with_password_reset(true), &sudo, &request).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// An API tool of the application that changes one setting: it requires a second factor of everyone, keeping what
/// another save stored while it waited.
async fn two_factor_required_onto_held() -> laravel::Result<StatusCode> {
    Methods::update_without_sudo(|held| held.with_two_factor(TwoFactor::Required)).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// An API tool of the application that changes one setting: it closes resetting by mail.
async fn password_reset_off_onto_held_by_token() -> laravel::Result<StatusCode> {
    Methods::update_without_sudo(|held| held.with_password_reset(false)).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// The provider of the test application; it asks no breach service, so no test goes onto the network unfaked.
pub fn provider() -> AuthenticationServiceProvider<User> {
    AuthenticationServiceProvider::<User>::new()
        .home(home)
        .two_factor_setup(two_factor_setup)
        .security_contact("security@example.com")
        .fake_breach_service()
        .mail_works(|| async { Ok(!laravel::cache::has(MAIL_BROKEN).await?) })
}

/// While the cache holds this key, the test application says mail doesn't go out.
pub const MAIL_BROKEN: &str = "test:mail-broken";

/// Answers in the language the browser asks for first.
#[laravel::http::middleware]
async fn localize(request: Request, next: Next) -> Response {
    let first = request
        .header("accept-language")
        .and_then(|header| header.split([',', ';']).next());
    if let Some(language) = first {
        laravel::lang::set_locale(language);
    }

    next.run(request).await
}

/// The test application without its database, to start it as another environment would.
pub fn application() -> ApplicationBuilder {
    application_with(provider())
}

/// The test application with the package registered as `provider`, without its database.
pub fn application_with(provider: AuthenticationServiceProvider<User>) -> ApplicationBuilder {
    Application::configure()
        // Not the crate's own directory, whose `lang` the application would read as its own: the German texts must come
        // from the package.
        .for_testing(concat!(env!("CARGO_MANIFEST_DIR"), "/tests"))
        .with_migrations(migrations())
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
            // The pages are marked in the test binary, not in an `app` crate.
            auth.discover(env!("CARGO_CRATE_NAME"));
            #[cfg(feature = "ui")]
            auth.discover("laravel_rust_authentication");
        })
        .with_commands(|commands, _| {
            commands.discover(env!("CARGO_CRATE_NAME"));
        })
        .with_providers(move |providers| {
            providers.add(provider);
            #[cfg(feature = "ui")]
            providers.add(laravel_rust_wayfinder::WayfinderServiceProvider::new());
        })
        .with_middleware(|middleware, _| {
            middleware.append(localize);
            #[cfg(feature = "ui")]
            middleware.web(|web| {
                web.append(laravel::inertia::middleware(Pages));
            });
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                laravel_rust_authentication::routes::<User>(route);
                #[cfg(not(feature = "ui"))]
                route.get("/login", login);
                route.post("/around", around);
                route.post("/marked", marked);
                route.post("/overwrite", overwrite);
                route.get("/recovery-code", recovery_code);
                route
                    .get("/two-factor-setup", two_factor_setup)
                    .middleware(Authenticate);
                route
                    .post("/two-factor-setup", two_factor_setup)
                    .middleware(Authenticate);
                route
                    .get("/why-two-factor", why_two_factor)
                    .middleware(Authenticate)
                    .without_middleware::<RequireSecondFactor<User>>();
                route.get("/home", home).middleware(Authenticate);
                route.get("/_devtools/launcher.js", devtools_launcher);
                route
                    .post("/settings/managers-rule-off", managers_rule_off)
                    .middleware(Authenticate);
                route
                    .post("/api-tool/settings/managers-rule-off", managers_rule_off_by_token)
                    .middleware(Authenticate);
                route
                    .post("/api-tool/settings/two-factor-required", two_factor_required_by_token)
                    .middleware(Authenticate);
                route
                    .post("/settings/held/password-reset-off", password_reset_off_onto_held)
                    .middleware(Authenticate);
                route
                    .post("/settings/held/password-reset-on", password_reset_on_onto_held)
                    .middleware(Authenticate);
                route
                    .post("/api-tool/held/two-factor-required", two_factor_required_onto_held)
                    .middleware(Authenticate);
                route
                    .post(
                        "/api-tool/held/password-reset-off",
                        password_reset_off_onto_held_by_token,
                    )
                    .middleware(Authenticate);
                route.get("/reports", reports).middleware(Authenticate);
                route
                    .post("/users/{id}/first-password-link", first_password_link)
                    .middleware(Authenticate);
                route.post("/keys", create_key).middleware(Authenticate);
                route.post("/users/{id}/moved", moved).middleware(Authenticate);
                route
                    .post("/address-confirmed", confirmed_address)
                    .middleware(Authenticate);
                route.post("/app-taken-away", app_taken_away).middleware(Authenticate);
                route
                    .prefix("/profile")
                    .group(laravel_rust_authentication::account_routes::<User>);
                route
                    .prefix("/admin")
                    .group(laravel_rust_authentication::admin_routes::<User>);
                route
                    .prefix("/super-admin")
                    .group(laravel_rust_authentication::settings_routes::<User>);
            });
        })
        .with_envs([
            ("DB_CONNECTION", "postgres"),
            ("CACHE_STORE", "database"),
            ("MAIL_MAILER", "log"),
            ("SESSION_DRIVER", "memory"),
        ])
}

/// The page around the package's pages: what an application's root view holds, without its scripts.
#[cfg(feature = "ui")]
struct Pages;

#[cfg(feature = "ui")]
impl laravel::inertia::Middleware for Pages {
    fn root_view(&self, page: &laravel::inertia::RootPage<'_>) -> laravel::Result<laravel::view::Html> {
        Ok(laravel::view::Html::raw(format!(
            "<html><head>{}</head><body>{}</body></html>",
            page.head(),
            page.body()
        )))
    }
}

pub fn configure() -> ApplicationBuilder {
    application().refresh_database()
}

/// The test application, its feature flags stored in the database as in production.
pub fn create() -> Application {
    configure().with_envs([("FEATURE_STORE", "database")]).create()
}
