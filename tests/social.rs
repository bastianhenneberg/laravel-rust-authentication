//! Signing in with a provider: which of them the settings offer, whose account a sign-in opens, linking and unlinking,
//! and that nobody is let in by an equal address, without their second factor, or loses the last way in.

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;
mod signing_in;

use common::{PASSWORD, User};
use laravel::auth::social::{self, SocialFake, User as Person};
use laravel::db::{self, col, values};
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::{event, mail};
use laravel_rust_authentication::events::{IdentityLinked, IdentityUnlinked};
use laravel_rust_authentication::identities::{self, LAST_WAY_IN, LINKED_ELSEWHERE, TOO_MANY};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::sessions::MAY_NOT_SIGN_IN;
use laravel_rust_authentication::settings::CHANGED_MEANWHILE;
use laravel_rust_authentication::social::confirm::{HAS_PASSWORD, NOT_FRESH, NOT_YOURS};
use laravel_rust_authentication::social::sign_up::{TAKEN, WRONG_CODE};
use laravel_rust_authentication::social::{CANCELED, EXPIRED, NOT_LINKED, PROVIDER_FAILED};
use laravel_rust_authentication::two_factor::challenge;
use laravel_rust_authentication::{
    IdentityNotice, Loosening, Methods, PasswordChangedNotice, SocialLogin, SocialSignUpCode, TwoFactor, sudo,
};
use serde_json::json;
use signing_in::{signed_in, with_sudo};

const TABLE: &str = "authentication_identities";

const CREDENTIALS: [(&str, &str); 4] = [
    ("GOOGLE_CLIENT_ID", "google-id"),
    ("GOOGLE_CLIENT_SECRET", "google-secret"),
    ("MICROSOFT_CLIENT_ID", "microsoft-id"),
    ("MICROSOFT_CLIENT_SECRET", "microsoft-secret"),
];

/// The test application with a client at Google and at Microsoft, and none at GitHub.
fn create() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database")])
        .with_envs(CREDENTIALS)
        .create()
}

/// Stores `methods` as they are, past every check of the settings page.
async fn store_methods(app: &Application, methods: Methods) -> laravel::Result<()> {
    app.scope(async || {
        Methods::current().await?;
        db::table("features")
            .filter(col("name").eq("authentication_methods"))
            .update(values! { value: serde_json::to_string(&methods)? })
            .await
    })
    .await?;

    Ok(())
}

async fn offer(app: &Application, provider: &str, login: SocialLogin) -> laravel::Result<()> {
    store_methods(app, Methods::default().with_social_login(provider, login)).await
}

/// Someone at the provider whose key there is `id`, with an address the provider checked and, at Google, hosts.
fn person(id: &str, email: &str) -> social::FakeUser {
    with_a_foreign_address(id, email).raw(json!({ "hd": "example.com" }))
}

/// The same with an address that Google checked once, but another host gives out.
fn with_a_foreign_address(id: &str, email: &str) -> social::FakeUser {
    Person::fake(id).name("Ada at the provider").verified_email(email)
}

/// Links the account `id` at Google to `session`'s account, on the page a browser would do it on.
async fn link(app: &Application, session: &TestResponse) -> TestResponse {
    let left = app
        .post("/profile/identities")
        .with_cookies_from(session)
        .from("/profile/security")
        .form(json!({ "provider": "google" }))
        .await;

    back_from(app, "google", &left).await
}

/// Comes back from `provider` in the browser that `left` for it.
async fn back_from(app: &Application, provider: &str, left: &TestResponse) -> TestResponse {
    app.get(format!("/auth/{provider}/callback"))
        .with_cookies_from(left)
        .await
}

/// Signs in with Google in a browser of its own.
async fn sign_in(app: &Application) -> TestResponse {
    let left = app.post("/login/social/google").form(json!({})).await;

    back_from(app, "google", &left).await
}

/// Stores a link of `user_id`, as one made on the page before.
async fn linked(app: &Application, user_id: i64, provider: &str, subject: &str) -> laravel::Result<i64> {
    let hash = laravel_rust_support::sha256_hex(json!([provider, null, subject]).to_string());
    app.scope(async || {
        db::table(TABLE)
            .insert_get_id(
                values! {
                    user_id: user_id, provider: provider, subject_hash: hash.clone(), shown_as: "ada@provider.example",
                    created_at: laravel::time::Timestamp::from(laravel::now()),
                },
                "id",
            )
            .await
    })
    .await
}

async fn kinds(user_id: i64) -> laravel::Result<Vec<Kind>> {
    let entries = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(user_id))
        .order_by(SecurityEvent::id.asc())
        .get()
        .await?;

    Ok(entries.into_iter().map(|entry| entry.kind).collect())
}

/// Takes the password of `user` away, as an account made with a provider has none anyone knows.
async fn without_password(user: &User) -> laravel::Result<()> {
    let digest = laravel_rust_support::sha256_hex(user.password.as_str());
    let now = laravel::time::Timestamp::from(laravel::now());
    db::table("authentication_accounts")
        .upsert(
            values! { user_id: user.id, unknown_password_digest: &digest, created_at: now, updated_at: now },
            ["user_id"],
            values! { unknown_password_digest: &digest },
        )
        .await?;

    Ok(())
}

#[laravel::test(app = create)]
async fn a_provider_the_settings_have_off_answers_404_everywhere(app: Application) -> laravel::Result<()> {
    let fake: SocialFake = social::fake().with("google", person("1", "ada@example.com"));
    let ada = User::named("Ada").await?;
    linked(&app, ada.id, "google", "1").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    app.post("/login/social/google")
        .form(json!({}))
        .await
        .assert_not_found();
    app.get("/auth/google/callback").await.assert_not_found();
    app.post("/profile/identities")
        .with_cookies_from(&session)
        .json(json!({ "provider": "google" }))
        .await
        .assert_not_found();
    drop(fake);

    Ok(())
}

// GitHub has no client ID here, and nobody has heard of the last one.
#[laravel::test(app = create)]
async fn a_provider_that_cannot_work_here_is_off_whatever_is_stored(app: Application) -> laravel::Result<()> {
    let methods = Methods::default()
        .with_social_login("github", SocialLogin::Trusted)
        .with_social_login("nowhere", SocialLogin::Trusted);
    store_methods(&app, methods).await?;

    for provider in ["github", "nowhere"] {
        app.post(format!("/login/social/{provider}"))
            .json(json!({}))
            .await
            .assert_not_found();
    }
    let in_effect = app.scope(Methods::in_effect).await?;
    assert_eq!(in_effect.social_logins().count(), 0);

    Ok(())
}

#[laravel::test(app = create)]
async fn a_linked_account_signs_in(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "other@provider.example"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let id = linked(&app, ada.id, "google", "1").await?;

    let answer = sign_in(&app).await;

    answer.assert_redirect_to("/home");
    app.get("/home")
        .with_cookies_from(&answer)
        .await
        .assert_ok()
        .assert_see("signed in as Ada");
    assert_eq!(kinds(ada.id).await?, [Kind::IdentityUsed, Kind::SignedIn]);
    let (shown_as, last_used): (Option<String>, Option<laravel::time::Timestamp>) = db::table(TABLE)
        .filter(col("id").eq(id))
        .select(["shown_as", "last_used_at"])
        .first()
        .await?
        .expect("the link is still there");
    assert_eq!(shown_as.as_deref(), Some("other@provider.example"));
    assert!(last_used.is_some());

    Ok(())
}

// OpenID Connect Core §5.7: an address is no key, however well the provider checked it.
#[laravel::test(app = create)]
async fn an_equal_address_opens_no_account(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::Trusted).await?;
    let ada = User::named("Ada").await?;

    let answer = sign_in(&app).await;

    answer.assert_redirect_to("/login");
    answer.assert_invalid_messages(&[("social", &NOT_LINKED.replace(":provider", "Google"))]);
    app.get("/home")
        .with_cookies_from(&answer)
        .await
        .assert_redirect_to("/login");
    assert_eq!(kinds(ada.id).await?, []);
    assert_eq!(db::table(TABLE).count().await?, 0);

    Ok(())
}

// The same key at another provider is another person.
#[laravel::test(app = create)]
async fn the_same_key_at_another_provider_signs_nobody_in(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    linked(&app, ada.id, "microsoft", "1").await?;

    sign_in(&app).await.assert_redirect_to("/login");

    Ok(())
}

// Each Microsoft tenant gives out its own keys: the same one of another tenant is another person.
#[laravel::test(app = create)]
async fn the_same_key_in_another_microsoft_tenant_signs_nobody_in(app: Application) -> laravel::Result<()> {
    offer(&app, "microsoft", SocialLogin::WithSecondFactor).await?;
    User::named("Ada").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let of_tenant = |tenant: &str| person("1", "ada@example.com").raw(json!({ "tid": tenant, "oid": "1" }));

    let own = social::fake().with("microsoft", of_tenant("a"));
    let left = app
        .post("/profile/identities")
        .with_cookies_from(&session)
        .from("/profile/security")
        .form(json!({ "provider": "microsoft" }))
        .await;
    back_from(&app, "microsoft", &left)
        .await
        .assert_redirect_to("/profile/security");
    drop(own);

    for (tenant, page) in [("b", "/login"), ("a", "/home")] {
        let _fake = social::fake().with("microsoft", of_tenant(tenant));
        let left = app.post("/login/social/microsoft").form(json!({})).await;
        back_from(&app, "microsoft", &left).await.assert_redirect_to(page);
    }

    Ok(())
}

// An office sends many people's sign-ins from one address.
#[laravel::test(app = create)]
async fn thirty_people_of_one_network_leave_for_a_provider_in_a_minute(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let leave = || app.post("/login/social/google").json(json!({}));

    for _ in 0..30 {
        leave().await.assert_ok();
    }
    leave().await.assert_too_many_requests();

    Ok(())
}

// Whoever types the address of the way back writes nothing into the log with it.
#[laravel::test(app = create)]
async fn an_error_nobody_left_for_is_only_an_expired_way_back(app: Application) -> laravel::Result<()> {
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;

    app.get("/auth/google/callback?error=server_error&error_description=made+up")
        .await
        .assert_invalid_messages(&[("social", EXPIRED)]);

    Ok(())
}

// Whoever did leave learns that it was the provider, on the page they left from, and signs in with nothing.
#[laravel::test(app = create)]
async fn an_error_of_the_provider_is_said_to_whoever_left_for_it(app: Application) -> laravel::Result<()> {
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let left = app.post("/login/social/google").form(json!({})).await;

    let back = app
        .get("/auth/google/callback?error=server_error&error_description=try%0D%0Alater")
        .with_cookies_from(&left)
        .await;

    back.assert_redirect_to("/login");
    back.assert_invalid_messages(&[("social", &PROVIDER_FAILED.replace(":provider", "Google"))]);
    back_from(&app, "google", &back)
        .await
        .assert_invalid_messages(&[("social", EXPIRED)]);

    Ok(())
}

#[laravel::test(app = create)]
async fn a_deactivated_account_learns_so_from_its_provider(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let mut ada = User::named("Ada").await?;
    linked(&app, ada.id, "google", "1").await?;
    update!(ada { is_active: false }).await?;

    sign_in(&app)
        .await
        .assert_invalid_messages(&[("social", MAY_NOT_SIGN_IN)]);
    assert_eq!(kinds(ada.id).await?, [Kind::SignInRefused]);

    Ok(())
}

#[laravel::test(app = create)]
async fn whoever_cancels_or_never_left_learns_it_on_the_login(app: Application) -> laravel::Result<()> {
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;

    let denied = social::fake().denied("google");
    let answer = sign_in(&app).await;
    answer.assert_redirect_to("/login");
    answer.assert_invalid_messages(&[("social", &CANCELED.replace(":provider", "Google"))]);
    drop(denied);

    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    let ada = User::named("Ada").await?;
    linked(&app, ada.id, "google", "1").await?;
    let answer = app.get("/auth/google/callback").await;
    answer.assert_redirect_to("/login");
    answer.assert_invalid_messages(&[("social", EXPIRED)]);

    let left = app.post("/login/social/google").form(json!({})).await;
    app.travel(11.minutes());
    back_from(&app, "google", &left)
        .await
        .assert_invalid_messages(&[("social", EXPIRED)]);

    Ok(())
}

#[laravel::test(app = create)]
async fn linking_needs_a_fresh_confirmation_and_tells_the_owner(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "other@provider.example"));
    let (mails, events) = (mail::fake(), event::fake());
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    app.post("/profile/identities")
        .json(json!({ "provider": "google" }))
        .await
        .assert_unauthorized();
    let session = signed_in(&app, "ada@example.com").await;
    app.post("/profile/identities")
        .with_cookies_from(&session)
        .json(json!({ "provider": "google" }))
        .await
        .assert_status(423)
        .assert_json(json!({ "message": sudo::REQUIRED }));
    app.post("/profile/identities")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_invalid(&["provider"]);
    let session = with_sudo(&app, &session).await;

    link(&app, &session).await.assert_redirect_to("/profile/security");

    let links = app.scope(async || identities::of(&ada).await).await?;
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].provider_name(), "Google");
    assert_eq!(links[0].shown_as(), Some("other@provider.example"));
    assert!(links[0].signs_in());
    assert_eq!(kinds(ada.id).await?, [Kind::SignedIn, Kind::IdentityLinked]);
    events.assert_dispatched_where::<IdentityLinked>(|linked| linked.user_id == ada.id && linked.provider == "google");
    mails.assert_queued_where::<IdentityNotice>(|notice| notice.has_to("ada@example.com"));

    // Once more changes nothing, and says so to nobody.
    link(&app, &session).await.assert_redirect_to("/profile/security");
    assert_eq!(db::table(TABLE).count().await?, 1);
    mails.assert_queued_times::<IdentityNotice>(1);

    Ok(())
}

#[laravel::test(app = create)]
async fn an_account_at_a_provider_belongs_to_one_account_here(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "other@provider.example"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let grace = User::named("Grace").await?;
    linked(&app, ada.id, "google", "1").await?;
    let session = with_sudo(&app, &signed_in(&app, "grace@example.com").await).await;

    link(&app, &session)
        .await
        .assert_invalid_messages(&[("social", &LINKED_ELSEWHERE.replace(":provider", "Google"))]);

    assert_eq!(
        db::table(TABLE).filter(col("user_id").eq(grace.id)).count().await?,
        0,
        "nothing moves"
    );

    Ok(())
}

// Whoever signs in meanwhile in the same browser never confirmed that they want the link.
#[laravel::test(app = create)]
async fn a_link_started_by_another_account_is_not_made(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "other@provider.example"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    User::named("Ada").await?;
    User::named("Grace").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let left = app
        .post("/profile/identities")
        .with_cookies_from(&session)
        .json(json!({ "provider": "google" }))
        .await;
    left.assert_ok();
    let grace = app
        .post("/login")
        .with_cookies_from(&left)
        .json(json!({ "email": "grace@example.com", "password": PASSWORD }))
        .await;

    back_from(&app, "google", &grace).await.assert_redirect_to("/login");

    assert_eq!(db::table(TABLE).count().await?, 0);

    Ok(())
}

#[laravel::test(app = create)]
async fn an_account_links_ten_at_most(app: Application) -> laravel::Result<()> {
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    for subject in 0..10 {
        linked(&app, ada.id, "google", &subject.to_string()).await?;
    }
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    app.post("/profile/identities")
        .with_cookies_from(&session)
        .json(json!({ "provider": "google" }))
        .await
        .assert_invalid_messages(&[("social", TOO_MANY)]);

    Ok(())
}

#[laravel::test(app = create)]
async fn unlinking_ends_the_other_sessions_and_tells_the_owner(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    let (mails, events) = (mail::fake(), event::fake());
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let grace = User::named("Grace").await?;
    let id = linked(&app, ada.id, "google", "1").await?;
    let foreign = linked(&app, grace.id, "google", "2").await?;
    let session = signed_in(&app, "ada@example.com").await;
    let unlink = |id: i64, session: &TestResponse| {
        app.delete(format!("/profile/identities/{id}"))
            .with_cookies_from(session)
            .json(json!({}))
    };

    unlink(foreign, &session).await.assert_not_found();
    unlink(id, &session).await.assert_status(423);
    let session = with_sudo(&app, &session).await;
    unlink(foreign, &session).await.assert_not_found();
    unlink(id, &session).await.assert_no_content();

    assert_eq!(db::table(TABLE).pluck::<i64>("id").await?, [foreign]);
    assert_eq!(kinds(ada.id).await?, [Kind::SignedIn, Kind::IdentityUnlinked]);
    events.assert_dispatched_where::<IdentityUnlinked>(|gone| gone.identity_id == id);
    mails.assert_queued_where::<IdentityNotice>(|notice| notice.has_to("ada@example.com"));
    sign_in(&app).await.assert_redirect_to("/login");

    Ok(())
}

/// The test application whose listeners end the agents' access, as it says.
fn ending_agent_access() -> Application {
    common::application_with(common::provider().ends_agent_access())
        .refresh_database()
        .with_envs([("FEATURE_STORE", "database")])
        .with_envs(CREDENTIALS)
        .create()
}

/// What the mails say about the agents after unlinking an account and after a new password, in this order.
async fn mails_about_agents(app: &Application) -> laravel::Result<[bool; 2]> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    let mails = mail::fake();
    offer(app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let id = linked(app, ada.id, "google", "1").await?;
    let session = with_sudo(app, &signed_in(app, "ada@example.com").await).await;
    app.delete(format!("/profile/identities/{id}"))
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_no_content();
    let chosen = "another long enough password";
    app.put("/profile/password")
        .with_cookies_from(&session)
        .json(json!({ "password": chosen, "password_confirmation": chosen }))
        .await
        .assert_no_content();

    let named = |text: Option<&str>| {
        text.is_some_and(|text| text.contains(" Any tokens and connected agents you had ended, too."))
    };
    let unlinked = mails.queued::<IdentityNotice>();
    let changed = mails.queued::<PasswordChangedNotice>();
    assert_eq!((unlinked.len(), changed.len()), (1, 1));

    Ok([named(unlinked[0].text()), named(changed[0].text())])
}

#[laravel::test(app = ending_agent_access)]
async fn the_mails_name_the_agents_where_their_access_ends(app: Application) -> laravel::Result<()> {
    assert_eq!(mails_about_agents(&app).await?, [true, true]);

    Ok(())
}

#[laravel::test(app = create)]
async fn the_mails_keep_quiet_about_agents_elsewhere(app: Application) -> laravel::Result<()> {
    assert_eq!(mails_about_agents(&app).await?, [false, false]);

    Ok(())
}

/// Unlinks an account on the security page, which then shows the toast `message`.
#[cfg(feature = "ui")]
async fn unlinking_shows(app: &Application, message: &str) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let id = linked(app, ada.id, "google", "1").await?;
    let session = with_sudo(app, &signed_in(app, "ada@example.com").await).await;

    app.delete(format!("/profile/identities/{id}"))
        .with_cookies_from(&session)
        .header("referer", "http://localhost/profile/security")
        .header("accept", "text/html")
        .follow_redirects()
        .await
        .assert_inertia()
        .component("vendor/authentication/Security")
        .flash("toast", json!({ "type": "success", "message": message }));

    Ok(())
}

#[cfg(feature = "ui")]
#[laravel::test(app = ending_agent_access)]
async fn the_toast_names_the_agents_where_their_access_ends(app: Application) -> laravel::Result<()> {
    unlinking_shows(&app, "authentication.toasts.identity_unlinked_and_agents_ended").await
}

#[cfg(feature = "ui")]
#[laravel::test(app = create)]
async fn the_toast_keeps_quiet_about_agents_elsewhere(app: Application) -> laravel::Result<()> {
    unlinking_shows(&app, "authentication.toasts.identity_unlinked").await
}

#[laravel::test(app = create)]
async fn the_last_way_in_stays(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let google = linked(&app, ada.id, "google", "1").await?;
    // Microsoft is switched off, so it is no way in.
    linked(&app, ada.id, "microsoft", "1").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    without_password(&ada).await?;
    let unlink = || {
        app.delete(format!("/profile/identities/{google}"))
            .with_cookies_from(&session)
            .json(json!({}))
    };

    unlink().await.assert_invalid_messages(&[("identity", LAST_WAY_IN)]);
    assert_eq!(db::table(TABLE).count().await?, 2);

    let both = Methods::default()
        .with_social_login("google", SocialLogin::WithSecondFactor)
        .with_social_login("microsoft", SocialLogin::WithSecondFactor);
    store_methods(&app, both).await?;
    unlink().await.assert_no_content();

    Ok(())
}

/// Switches the authenticator app of `email` on, and gives its recovery codes, any of which signs in once.
async fn app_on(app: &Application, email: &str) -> Vec<String> {
    let session = with_sudo(app, &signed_in(app, email).await).await;
    app.post("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({}))
        .await
        .assert_created();
    let setup = app.get("/profile/two-factor").with_cookies_from(&session).await.json();
    let url = setup["setup"]["otpauth_url"].as_str().unwrap_or_default().to_owned();
    let now = u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default();
    let code = totp_rs::Totp::from_url(&url).map_or_default(|totp| totp.generate(now).to_string());
    let on = app
        .put("/profile/two-factor")
        .with_cookies_from(&session)
        .json(json!({ "code": code }))
        .await;
    on.assert_ok();

    serde_json::from_value(on.json()["recovery_codes"].clone()).unwrap_or_default()
}

/// Types `code` as the second step of the sign-in that `waiting` started.
async fn second_step(app: &Application, waiting: &TestResponse, code: &str) -> TestResponse {
    app.post("/two-factor-challenge")
        .with_cookies_from(waiting)
        .json(json!({ "code": code }))
        .await
}

// OWASP ASVS 6.8.4: the provider only takes the password's place.
#[laravel::test(app = create)]
async fn an_account_with_a_second_factor_is_still_asked_for_it(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let codes = app_on(&app, "ada@example.com").await;
    linked(&app, ada.id, "google", "1").await?;

    let waiting = sign_in(&app).await;

    waiting.assert_redirect_to("/two-factor-challenge");
    app.get("/home")
        .with_cookies_from(&waiting)
        .await
        .assert_redirect_to("/login");
    let signed_in = second_step(&app, &waiting, &codes[0]).await;
    signed_in.assert_ok();
    app.get("/home").with_cookies_from(&signed_in).await.assert_ok();

    Ok(())
}

#[laravel::test(app = create)]
async fn a_link_that_goes_while_the_code_is_typed_signs_nobody_in(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let codes = app_on(&app, "ada@example.com").await;
    let id = linked(&app, ada.id, "google", "1").await?;

    let waiting = sign_in(&app).await;
    store_methods(&app, Methods::default()).await?;
    second_step(&app, &waiting, &codes[0])
        .await
        .assert_invalid_messages(&[("code", challenge::EXPIRED)]);

    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let waiting = sign_in(&app).await;
    waiting.assert_redirect_to("/two-factor-challenge");
    db::table(TABLE).filter(col("id").eq(id)).delete().await?;
    second_step(&app, &waiting, &codes[0])
        .await
        .assert_invalid_messages(&[("code", challenge::EXPIRED)]);

    Ok(())
}

#[laravel::test(app = create)]
async fn a_trusted_provider_takes_the_second_factors_place_unless_it_names_none(
    app: Application,
) -> laravel::Result<()> {
    offer(&app, "google", SocialLogin::Trusted).await?;
    let ada = User::named("Ada").await?;
    app_on(&app, "ada@example.com").await;
    linked(&app, ada.id, "google", "1").await?;
    let says = |claims: serde_json::Value| person("1", "ada@example.com").raw(claims);

    for (claims, to) in [
        (json!({ "sub": "1" }), "/home"),
        (json!({ "amr": ["pwd", "mfa"] }), "/home"),
        (json!({ "amr": ["pwd"] }), "/two-factor-challenge"),
    ] {
        let _fake = social::fake().with("google", says(claims));
        sign_in(&app).await.assert_redirect_to(to);
    }

    Ok(())
}

#[test]
fn switching_a_provider_on_and_trusting_it_are_loosenings() {
    let off = Methods::default();
    let on = off.clone().with_social_login("google", SocialLogin::WithSecondFactor);
    let trusted = off.clone().with_social_login("google", SocialLogin::Trusted);
    let second = on.clone().with_social_login("github", SocialLogin::WithSecondFactor);

    assert_eq!(on.loosens(&off), [Loosening::SocialLoginOn]);
    assert_eq!(second.loosens(&on), [Loosening::SocialLoginOn]);
    assert_eq!(trusted.loosens(&on), [Loosening::SocialLoginTrusted]);
    assert_eq!(
        trusted.loosens(&off),
        [Loosening::SocialLoginOn, Loosening::SocialLoginTrusted]
    );
    assert_eq!(on.loosens(&trusted), []);
    assert_eq!(off.loosens(&trusted), []);
    assert_eq!(trusted.with_social_login("google", SocialLogin::Off), off);
}

// What can't be read is off, and closes no provider beside it.
#[laravel::test(app = create)]
async fn an_unreadable_choice_is_off(app: Application) -> laravel::Result<()> {
    app.scope(Methods::current).await?;
    let stored = json!({ "social": { "google": "with_second_factor", "microsoft": "always" } });
    db::table("features")
        .filter(col("name").eq("authentication_methods"))
        .update(values! { value: stored.to_string() })
        .await?;

    let methods = app.scope(Methods::current).await?;
    assert_eq!(methods.social_login("google"), SocialLogin::WithSecondFactor);
    assert_eq!(methods.social_login("microsoft"), SocialLogin::Off);

    Ok(())
}

/// An account without a password, linked at Google and signed in with it: its session and itself.
async fn passwordless(app: &Application) -> laravel::Result<(User, TestResponse)> {
    let ada = User::named("Ada").await?;
    linked(app, ada.id, "google", "1").await?;
    without_password(&ada).await?;
    let session = sign_in(app).await;
    session.assert_redirect_to("/home");

    Ok((ada, session))
}

/// Leaves for `provider` to confirm who `session`'s account is, and comes back.
async fn confirm_with(app: &Application, session: &TestResponse, provider: &str) -> TestResponse {
    let left = app
        .post(format!("/profile/confirm-password/social/{provider}"))
        .with_cookies_from(session)
        .from("/profile/security")
        .form(json!({}))
        .await;
    left.assert_redirect();

    back_from(app, provider, &left).await
}

/// Whether `session` has sudo: a change that needs it, which changes nothing.
async fn has_sudo(app: &Application, session: &TestResponse) -> bool {
    let left = app
        .post("/profile/identities")
        .with_cookies_from(session)
        .json(json!({ "provider": "google" }))
        .await;

    left.status().as_u16() == 200
}

#[laravel::test(app = create)]
async fn an_account_without_a_password_confirms_with_its_provider(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let (_, session) = passwordless(&app).await?;
    assert!(!has_sudo(&app, &session).await);

    let confirmed = confirm_with(&app, &session, "google").await;

    confirmed.assert_redirect_to("/profile/security");
    assert!(has_sudo(&app, &confirmed).await);

    Ok(())
}

// A stranger at an unlocked browser has an account at Google, too.
#[laravel::test(app = create)]
async fn another_account_at_the_provider_confirms_nothing(app: Application) -> laravel::Result<()> {
    let own = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let (_, session) = passwordless(&app).await?;
    let grace = User::named("Grace").await?;
    linked(&app, grace.id, "google", "2").await?;
    drop(own);

    for stranger in ["2", "3"] {
        let _fake = social::fake().with("google", person(stranger, "ada@example.com"));
        let refused = confirm_with(&app, &session, "google").await;
        refused.assert_redirect_to("/profile/security");
        refused.assert_invalid_messages(&[("social", &NOT_YOURS.replace(":provider", "Google"))]);
        assert!(!has_sudo(&app, &refused).await);
    }

    Ok(())
}

// The way out to sign in is no confirmation, whoever comes back from it.
#[laravel::test(app = create)]
async fn an_account_with_a_password_confirms_with_that(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    linked(&app, ada.id, "google", "1").await?;
    let session = sign_in(&app).await;
    let confirm = |provider: &str| {
        app.post(format!("/profile/confirm-password/social/{provider}"))
            .with_cookies_from(&session)
            .json(json!({}))
    };

    confirm("google").await.assert_not_found();
    without_password(&ada).await?;
    let both = Methods::default()
        .with_social_login("google", SocialLogin::WithSecondFactor)
        .with_social_login("microsoft", SocialLogin::WithSecondFactor);
    store_methods(&app, both).await?;
    confirm("microsoft").await.assert_not_found();
    confirm("google").await.assert_ok();
    app.post("/profile/confirm-password/social/google")
        .json(json!({}))
        .await
        .assert_unauthorized();
    assert!(!has_sudo(&app, &session).await);

    Ok(())
}

#[laravel::test(app = create)]
async fn an_account_with_a_second_factor_types_its_code_after_the_provider(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::Trusted).await?;
    let ada = User::named("Ada").await?;
    let codes = app_on(&app, "ada@example.com").await;
    linked(&app, ada.id, "google", "1").await?;
    without_password(&ada).await?;
    let session = sign_in(&app).await;
    let type_code = |session: &TestResponse, code: &str| {
        app.post("/profile/confirm-password/code")
            .with_cookies_from(session)
            .json(json!({ "code": code }))
    };

    type_code(&session, &codes[0])
        .await
        .assert_invalid_messages(&[("code", EXPIRED)]);
    let waiting = confirm_with(&app, &session, "google").await;
    waiting.assert_redirect_to("/profile/security");
    assert!(!has_sudo(&app, &waiting).await, "the provider alone isn't enough");
    type_code(&waiting, "000000").await.assert_invalid(&["code"]);
    let confirmed = type_code(&waiting, &codes[0]).await;
    confirmed.assert_ok();
    assert!(confirmed.json()["recovery_code"].is_string());
    assert!(has_sudo(&app, &confirmed).await);

    // Once, and in five minutes.
    type_code(&confirmed, &codes[1])
        .await
        .assert_invalid_messages(&[("code", EXPIRED)]);
    let waiting = confirm_with(&app, &confirmed, "google").await;
    app.travel(6.minutes());
    type_code(&waiting, &codes[1])
        .await
        .assert_invalid_messages(&[("code", EXPIRED)]);

    Ok(())
}

#[laravel::test(app = create)]
async fn microsoft_has_to_have_signed_the_person_in_again(app: Application) -> laravel::Result<()> {
    let _google = social::fake().with("google", person("1", "ada@example.com"));
    let both = Methods::default()
        .with_social_login("google", SocialLogin::WithSecondFactor)
        .with_social_login("microsoft", SocialLogin::WithSecondFactor);
    store_methods(&app, both).await?;
    let (ada, session) = passwordless(&app).await?;
    linked(&app, ada.id, "microsoft", "1").await?;
    let now = laravel::now().timestamp().as_second();

    for (signed_in_at, sudo) in [(now - 3600, false), (now, true)] {
        let claims = json!({ "auth_time": signed_in_at });
        let _fake = social::fake().with("microsoft", person("1", "ada@example.com").raw(claims));
        let back = confirm_with(&app, &session, "microsoft").await;
        assert_eq!(has_sudo(&app, &back).await, sudo, "signed in at {signed_in_at}");
        if !sudo {
            back.assert_invalid_messages(&[("social", &NOT_FRESH.replace(":provider", "Microsoft"))]);
        }
    }

    Ok(())
}

// Else an account that has to set up a second factor, and has no password, could never confirm to do it.
#[laravel::test(app = create)]
async fn an_account_that_has_to_set_up_a_second_factor_can_confirm(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let (_, session) = passwordless(&app).await?;
    let required = Methods::default()
        .with_social_login("google", SocialLogin::WithSecondFactor)
        .with_two_factor(TwoFactor::Required);
    store_methods(&app, required).await?;

    let confirmed = confirm_with(&app, &session, "google").await;

    confirmed.assert_redirect_to("/profile/security");
    app.post("/profile/two-factor")
        .with_cookies_from(&confirmed)
        .json(json!({}))
        .await
        .assert_created();

    Ok(())
}

// With a password the account counts as one that has it from then on, without anything else to change.
#[laravel::test(app = create)]
async fn a_first_password_is_set_after_confirming(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    let mails = mail::fake();
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let (ada, session) = passwordless(&app).await?;
    let id = db::table(TABLE)
        .filter(col("user_id").eq(ada.id))
        .value::<i64>("id")
        .await?
        .unwrap_or_default();
    let confirmed = confirm_with(&app, &session, "google").await;
    let chosen = "another long enough password";

    let changed = app
        .put("/profile/password")
        .with_cookies_from(&confirmed)
        .json(json!({ "password": chosen, "password_confirmation": chosen }))
        .await;
    changed.assert_no_content();

    mails.assert_queued_where::<PasswordChangedNotice>(|notice| {
        notice.text().is_some_and(|text| text.contains("Still linked: Google."))
    });
    app.delete(format!("/profile/identities/{id}"))
        .with_cookies_from(&changed)
        .json(json!({}))
        .await
        .assert_no_content();

    Ok(())
}

/// Google and an open registration.
async fn registration_open(app: &Application) -> laravel::Result<()> {
    let methods = Methods::default()
        .with_registration(true)
        .with_social_login("google", SocialLogin::WithSecondFactor);

    store_methods(app, methods).await
}

async fn create_account(app: &Application, waiting: &TestResponse, name: &str) -> TestResponse {
    app.post("/register/social")
        .with_cookies_from(waiting)
        .json(json!({ "name": name }))
        .await
}

#[laravel::test(app = create)]
async fn someone_new_gets_an_account_after_saying_so(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    let mails = mail::fake();
    registration_open(&app).await?;

    let waiting = sign_in(&app).await;

    waiting.assert_redirect_to("/register/social");
    assert_eq!(User::query().count().await?, 0, "nothing is made without their word");
    create_account(&app, &waiting, "").await.assert_invalid(&["name"]);
    create_account(&app, &waiting, "A\u{202e}da")
        .await
        .assert_invalid(&["name"]);
    let signed_in = create_account(&app, &waiting, "Ada Lovelace").await;
    signed_in.assert_no_content();
    app.get("/home")
        .with_cookies_from(&signed_in)
        .await
        .assert_see("signed in as Ada Lovelace");

    let ada = User::query().first().await?.expect("the account is there");
    assert_eq!(ada.email, "ada@example.com");
    assert_eq!(
        kinds(ada.id).await?,
        [Kind::Registered, Kind::IdentityLinked, Kind::SignedIn]
    );
    mails.assert_queued_where::<IdentityNotice>(|notice| notice.has_to("ada@example.com"));
    // It has no password: its only link is its last way in.
    let id = db::table(TABLE).value::<i64>("id").await?.unwrap_or_default();
    let confirmed = confirm_with(&app, &signed_in, "google").await;
    app.delete(format!("/profile/identities/{id}"))
        .with_cookies_from(&confirmed)
        .json(json!({}))
        .await
        .assert_invalid_messages(&[("identity", LAST_WAY_IN)]);
    // And signs in with it from now on.
    sign_in(&app).await.assert_redirect_to("/home");

    Ok(())
}

/// The code the newest mail to a new account's address carries.
fn sign_up_code(mails: &mail::MailFake) -> String {
    let queued = mails.queued::<SocialSignUpCode>();
    let text = queued.last().and_then(|mail| mail.text()).unwrap_or_default();

    text.lines()
        .find(|line| line.len() == 8 && line.bytes().all(|byte| byte.is_ascii_digit()))
        .unwrap_or_default()
        .to_owned()
}

async fn create_with_code(app: &Application, waiting: &TestResponse, code: &str) -> TestResponse {
    app.post("/register/social")
        .with_cookies_from(waiting)
        .json(json!({ "name": "Ada", "code": code }))
        .await
}

// Google goes on calling an address verified that belongs to someone else by now: only its mailbox tells.
#[laravel::test(app = create)]
async fn an_address_google_does_not_host_is_confirmed_by_mail_first(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", with_a_foreign_address("1", "ada@example.com"));
    let mails = mail::fake();
    registration_open(&app).await?;
    let waiting = sign_in(&app).await;
    waiting.assert_redirect_to("/register/social");

    create_with_code(&app, &waiting, "12345678")
        .await
        .assert_invalid_messages(&[("code", WRONG_CODE)]);
    let asked = create_account(&app, &waiting, "Ada").await;
    asked.assert_status(202);
    assert_eq!(asked.json(), json!({ "code_needed": true }));
    let code = sign_up_code(&mails);
    mails.assert_queued_where::<SocialSignUpCode>(|mail| {
        mail.has_to("ada@example.com") && mail.text().is_some_and(|text| text.contains("a Google account"))
    });
    let wrong = if code == "00000000" { "00000001" } else { "00000000" };
    create_with_code(&app, &waiting, wrong)
        .await
        .assert_invalid_messages(&[("code", WRONG_CODE)]);
    assert_eq!(User::query().count().await?, 0, "nothing is made before the code");

    // As people type it.
    let signed_in = create_with_code(&app, &waiting, &format!("{} {}", &code[..4], &code[4..])).await;
    signed_in.assert_no_content();
    app.get("/home").with_cookies_from(&signed_in).await.assert_ok();
    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = create)]
async fn a_browser_types_the_code_on_the_page_it_is_on(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", with_a_foreign_address("1", "ada@example.com"));
    let mails = mail::fake();
    registration_open(&app).await?;
    let waiting = sign_in(&app).await;

    let asked = app
        .post("/register/social")
        .with_cookies_from(&waiting)
        .form(json!({ "name": "Ada", "code": "" }))
        .await;

    asked.assert_redirect_to("/register/social");
    mails.assert_queued_times::<SocialSignUpCode>(1);
    #[cfg(feature = "ui")]
    app.get("/register/social")
        .with_cookies_from(&asked)
        .await
        .assert_inertia()
        .equals("code_sent", true);
    #[cfg(not(feature = "ui"))]
    assert_eq!(
        app.get("/register/social/waiting")
            .with_cookies_from(&asked)
            .await
            .json()["code_sent"],
        json!(true)
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn five_tries_spend_a_code_and_a_new_one_takes_its_place(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", with_a_foreign_address("1", "ada@example.com"));
    let mails = mail::fake();
    app.freeze_second();
    registration_open(&app).await?;
    let waiting = sign_in(&app).await;
    create_account(&app, &waiting, "Ada").await.assert_status(202);
    let first = sign_up_code(&mails);

    let too_soon = create_account(&app, &waiting, "Ada").await;
    too_soon.assert_status(429);
    assert!(too_soon.header("retry-after").is_some());
    app.travel(61.seconds());
    let wrong = if first == "00000000" { "00000001" } else { "00000000" };
    for _ in 0..5 {
        create_with_code(&app, &waiting, wrong).await.assert_unprocessable();
    }
    create_with_code(&app, &waiting, &first)
        .await
        .assert_invalid_messages(&[("code", WRONG_CODE)]);

    app.travel(61.seconds());
    create_account(&app, &waiting, "Ada").await.assert_status(202);
    let second = sign_up_code(&mails);
    create_with_code(&app, &waiting, &first).await.assert_unprocessable();
    create_with_code(&app, &waiting, &second).await.assert_no_content();
    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

// An office sends many people's sign-ups from one address.
#[laravel::test(app = create)]
async fn seven_people_of_one_network_sign_up_in_a_minute(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    registration_open(&app).await?;

    for number in 1..=7 {
        let newcomer = person(&number.to_string(), &format!("ada{number}@example.com"));
        let _fake = social::fake().with("google", newcomer);
        let waiting = sign_in(&app).await;
        create_account(&app, &waiting, "Ada").await.assert_no_content();
    }

    Ok(())
}

// Whoever has an account with the address learns no more than anyone else.
#[laravel::test(app = create)]
async fn nobody_new_gets_an_account_that_may_not_have_one(app: Application) -> laravel::Result<()> {
    let not_linked = NOT_LINKED.replace(":provider", "Google");
    User::named("Ada").await?;

    registration_open(&app).await?;
    for nobody in [
        person("1", "ada@example.com"),
        Person::fake("1").name("Grace").unverified_email("grace@example.com"),
        Person::fake("1").name("Grace"),
    ] {
        let _fake = social::fake().with("google", nobody);
        let answer = sign_in(&app).await;
        answer.assert_redirect_to("/login");
        answer.assert_invalid_messages(&[("social", &not_linked)]);
        create_account(&app, &answer, "Grace")
            .await
            .assert_invalid_messages(&[("name", EXPIRED)]);
    }

    let _fake = social::fake().with("google", person("1", "grace@example.com"));
    offer(&app, "google", SocialLogin::Trusted).await?;
    sign_in(&app).await.assert_redirect_to("/login");
    app.post("/register/social")
        .json(json!({ "name": "Grace" }))
        .await
        .assert_not_found();
    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = create)]
async fn the_page_for_a_new_account_answers_for_ten_minutes_and_only_while_it_may(
    app: Application,
) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    registration_open(&app).await?;

    let waiting = sign_in(&app).await;
    app.travel(11.minutes());
    create_account(&app, &waiting, "Ada")
        .await
        .assert_invalid_messages(&[("name", EXPIRED)]);

    let waiting = sign_in(&app).await;
    store_methods(&app, Methods::default().with_registration(true)).await?;
    create_account(&app, &waiting, "Ada").await.assert_not_found();

    registration_open(&app).await?;
    let waiting = sign_in(&app).await;
    User::named("Ada").await?;
    create_account(&app, &waiting, "Ada")
        .await
        .assert_invalid_messages(&[("name", TAKEN)]);
    assert_eq!(User::query().count().await?, 1);
    assert_eq!(db::table(TABLE).count().await?, 0);

    Ok(())
}

// Once the provider is switched off, "Forgot password" still leads in, and so does an administrator's link.
#[laravel::test(app = create)]
async fn an_account_without_a_password_gets_a_link_to_its_first(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let made = |app: &Application| app.command("authentication:first-password-link ada@example.com");
    made(&app).await.assert_exit_code(1);

    without_password(&ada).await?;

    made(&app).await.assert_successful();

    Ok(())
}

// A tool without a browser has no sudo: it may close a provider, and never open one.
#[laravel::test(app = create)]
async fn nothing_switches_a_provider_on_without_sudo(app: Application) -> laravel::Result<()> {
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    app.scope(async || {
        let methods = Methods::current().await?;
        for opened in [
            methods.clone().with_social_login("google", SocialLogin::Trusted),
            methods
                .clone()
                .with_social_login("microsoft", SocialLogin::WithSecondFactor),
        ] {
            assert!(opened.save_without_sudo().await.is_err());
        }
        methods
            .clone()
            .with_social_login("google", SocialLogin::Off)
            .save_without_sudo()
            .await?;
        assert_eq!(Methods::current().await?.social_login("google"), SocialLogin::Off);

        Ok(())
    })
    .await
}

/// The queries `page` costs, without the cache's own.
#[cfg(feature = "ui")]
async fn queries_of(app: &Application, page: &str, session: Option<&TestResponse>) -> (TestResponse, Vec<String>) {
    use std::sync::{Arc, Mutex};

    let queries = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&queries);
    db::listen(move |query| {
        if !query.sql.contains("cache") && !query.sql.contains("expiration") {
            recorded.lock().unwrap().push(query.sql.clone());
        }
    });
    let mut visit = app.get(page).header("accept", "text/html");
    if let Some(session) = session {
        visit = visit.with_cookies_from(session);
    }
    let shown = visit.await;
    let queries = std::mem::take(&mut *queries.lock().unwrap());

    (shown, queries)
}

#[cfg(feature = "ui")]
#[laravel::test(app = create)]
async fn the_pages_for_guests_name_the_providers_at_no_cost(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    app.scope(Methods::current).await?;
    // The application's first request also checks how it is set up.
    app.get("/login").await.assert_ok();
    let (page, before) = queries_of(&app, "/login", None).await;
    page.assert_inertia().equals("providers", json!([]));
    registration_open(&app).await?;

    let google = json!([{ "name": "Google", "action": "/login/social/google" }]);
    for page in ["/login", "/register"] {
        let (shown, after) = queries_of(&app, page, None).await;
        let providers = shown.assert_inertia().page().props["providers"].clone();
        assert_eq!(providers[0]["name"], google[0]["name"], "{page}");
        assert!(
            providers[0]["action"]
                .as_str()
                .is_some_and(|url| url.ends_with("/login/social/google"))
        );
        assert_eq!(after.len(), before.len(), "{page}: {after:#?}");
    }

    app.get("/register/social").await.assert_redirect_to("/login");
    let waiting = sign_in(&app).await;
    app.get("/register/social")
        .with_cookies_from(&waiting)
        .await
        .assert_inertia()
        .component("vendor/authentication/RegisterSocial")
        .equals("provider", "Google")
        .equals("email", "ada@example.com")
        .equals("suggested_name", "Ada at the provider")
        .equals("code_sent", false);
    offer(&app, "google", SocialLogin::Trusted).await?;
    app.get("/register/social")
        .with_cookies_from(&waiting)
        .await
        .assert_not_found();

    Ok(())
}

#[cfg(feature = "ui")]
#[laravel::test(app = create)]
async fn the_security_page_lists_the_linked_accounts_for_a_query_or_two(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    let ada = User::named("Ada").await?;
    let session = signed_in(&app, "ada@example.com").await;
    // Counted along with the second factors, whose query the page needs anyway.
    let of_their_own = |queries: &[String]| {
        queries
            .iter()
            .filter(|sql| sql.contains("authentication_identities") && !sql.contains("authentication_two_factor"))
            .count()
    };
    let (page, queries) = queries_of(&app, "/profile/security", Some(&session)).await;
    page.assert_inertia()
        .equals("identities", json!(null))
        .equals("confirmation.providers", json!(null));
    assert_eq!(of_their_own(&queries), 0, "{queries:#?}");

    // Those of a provider the settings no longer offer stay in the list, to be unlinked.
    let left_over = linked(&app, ada.id, "microsoft", "1").await?;
    let (page, _) = queries_of(&app, "/profile/security", Some(&session)).await;
    page.assert_inertia()
        .has_count("identities.identities", 1)
        .equals("identities.can_add", false);
    db::table(TABLE).filter(col("id").eq(left_over)).delete().await?;

    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    linked(&app, ada.id, "google", "1").await?;
    linked(&app, ada.id, "github", "1").await?;
    let (page, queries) = queries_of(&app, "/profile/security", Some(&session)).await;
    page.assert_inertia()
        .has_count("identities.identities", 2)
        .equals("identities.identities.0.provider_name", "Google")
        .equals("identities.identities.0.signs_in", true)
        .equals("identities.identities.1.signs_in", false)
        .equals(
            "identities.providers",
            json!([{ "provider": "google", "name": "Google" }]),
        )
        .equals("identities.can_add", true);
    assert_eq!(of_their_own(&queries), 1, "{queries:#?}");

    without_password(&ada).await?;
    let session = sign_in(&app).await;
    let (page, queries) = queries_of(&app, "/profile/security", Some(&session)).await;
    page.assert_inertia()
        .has_count("confirmation.providers", 1)
        .equals("confirmation.providers.0.name", "Google")
        .equals("confirmation.code", json!(null));
    assert_eq!(of_their_own(&queries), 2, "{queries:#?}");

    Ok(())
}

// An account that waits for its first password has none its owner knows, whatever the database notes: nothing to read.
#[laravel::test(app = create)]
async fn whether_an_account_that_waits_for_its_first_password_has_one_takes_no_query(
    app: Application,
) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "newcomer@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let newcomer = User::named("Newcomer").await?;
    linked(&app, newcomer.id, "google", "1").await?;
    let session = sign_in(&app).await;
    let queries = std::sync::Arc::new(std::sync::Mutex::new(0));
    let counted = std::sync::Arc::clone(&queries);
    db::listen(move |query| {
        if query.sql.contains("unknown_password_digest") && !query.sql.contains("authentication_two_factor") {
            *counted.lock().unwrap() += 1;
        }
    });

    confirm_with(&app, &session, "google").await;

    assert_eq!(*queries.lock().unwrap(), 0);
    Ok(())
}

/// Gives the account a password its owner knows, as a link from the console does.
async fn with_password(user: &User) -> laravel::Result<()> {
    db::table("authentication_accounts")
        .filter(col("user_id").eq(user.id))
        .update(values! { unknown_password_digest: None::<String> })
        .await?;

    Ok(())
}

// A password set in the meantime confirms from then on, not the way back from the provider.
#[laravel::test(app = create)]
async fn a_password_set_while_at_the_provider_confirms_from_then_on(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let (ada, session) = passwordless(&app).await?;

    let left = app
        .post("/profile/confirm-password/social/google")
        .with_cookies_from(&session)
        .from("/profile/security")
        .form(json!({}))
        .await;
    with_password(&ada).await?;
    let back = back_from(&app, "google", &left).await;
    back.assert_redirect_to("/profile/security");
    back.assert_invalid_messages(&[("social", HAS_PASSWORD)]);
    assert!(!has_sudo(&app, &back).await);

    Ok(())
}

// ...nor the code that was to follow it.
#[laravel::test(app = create)]
async fn a_password_set_before_the_code_confirms_from_then_on(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::Trusted).await?;
    let ada = User::named("Ada").await?;
    let codes = app_on(&app, "ada@example.com").await;
    linked(&app, ada.id, "google", "1").await?;
    without_password(&ada).await?;
    let waiting = confirm_with(&app, &sign_in(&app).await, "google").await;

    with_password(&ada).await?;
    app.post("/profile/confirm-password/code")
        .with_cookies_from(&waiting)
        .json(json!({ "code": codes[0] }))
        .await
        .assert_invalid_messages(&[("code", HAS_PASSWORD)]);

    Ok(())
}

// Whoever signs in meanwhile in the same browser didn't ask to be confirmed.
#[laravel::test(app = create)]
async fn a_confirmation_started_by_another_account_confirms_nobody(app: Application) -> laravel::Result<()> {
    let fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let (_, session) = passwordless(&app).await?;
    let grace = User::named("Grace").await?;
    linked(&app, grace.id, "google", "2").await?;
    let left = app
        .post("/profile/confirm-password/social/google")
        .with_cookies_from(&session)
        .json(json!({}))
        .await;
    left.assert_ok();
    let signed_in = app
        .post("/login")
        .with_cookies_from(&left)
        .json(json!({ "email": "grace@example.com", "password": PASSWORD }))
        .await;
    drop(fake);
    let _fake = social::fake().with("google", person("2", "grace@example.com"));

    let back = back_from(&app, "google", &signed_in).await;

    back.assert_redirect_to("/login");
    back.assert_invalid_messages(&[("social", EXPIRED)]);
    assert!(!has_sudo(&app, &back).await);

    Ok(())
}

// Else the account the browser remembers would be signed in, and logged, on the way to signing in to another one.
#[laravel::test(app = create)]
async fn a_remembered_browser_that_signs_in_with_a_provider_is_not_signed_in_twice(
    app: Application,
) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "grace@example.com"));
    registration_open(&app).await?;
    let ada = User::named("Ada").await?;
    let remembered = app
        .post("/login")
        .json(json!({ "email": "ada@example.com", "password": PASSWORD, "remember": true }))
        .await;
    let left = app.post("/login/social/google").form(json!({})).await;

    let waiting = app
        .get("/auth/google/callback")
        .with_cookies_from(&remembered)
        .with_cookies_from(&left)
        .await;
    waiting.assert_redirect_to("/register/social");
    app.post("/register/social")
        .with_cookies_from(&remembered)
        .with_cookies_from(&waiting)
        .json(json!({ "name": "Grace" }))
        .await
        .assert_no_content();

    assert_eq!(kinds(ada.id).await?, [Kind::SignedIn]);

    Ok(())
}

fn with_a_github_of_its_own() -> Application {
    common::configure()
        .with_envs([
            ("FEATURE_STORE", "database"),
            ("GITHUB_URL", "https://git.example.com/"),
            ("GITHUB_CLIENT_ID", "github-id"),
            ("GITHUB_CLIENT_SECRET", "github-secret"),
        ])
        .create()
}

// Every GitHub server counts its accounts from one: number 1 there is someone else than number 1 on github.com.
#[laravel::test(app = with_a_github_of_its_own)]
async fn a_number_at_another_github_server_signs_nobody_in(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("github", person("1", "ada@example.com"));
    offer(&app, "github", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    linked(&app, ada.id, "github", "1").await?;

    let left = app.post("/login/social/github").form(json!({})).await;
    back_from(&app, "github", &left).await.assert_redirect_to("/login");

    Ok(())
}

fn with_strict_cookies() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_SAME_SITE", "strict")])
        .with_envs(CREDENTIALS)
        .create()
}

// The browser would come back without the session it left with, and nobody would ever get in.
#[laravel::test(app = with_strict_cookies)]
async fn no_provider_is_offered_while_the_sessions_cookie_is_strict(app: Application) -> laravel::Result<()> {
    offer(&app, "google", SocialLogin::Trusted).await?;

    app.post("/login/social/google")
        .json(json!({}))
        .await
        .assert_not_found();

    Ok(())
}

fn with_sessions_in_the_database() -> Application {
    common::configure()
        .with_envs([("FEATURE_STORE", "database"), ("SESSION_DRIVER", "database")])
        .with_envs(CREDENTIALS)
        .create()
}

// Whoever signed in with the account that is unlinked is out, in every browser but this one.
#[laravel::test(app = with_sessions_in_the_database)]
async fn unlinking_ends_what_the_linked_account_opened(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", person("1", "ada@example.com"));
    offer(&app, "google", SocialLogin::WithSecondFactor).await?;
    let ada = User::named("Ada").await?;
    let id = linked(&app, ada.id, "google", "1").await?;
    let left = app.post("/login/social/google").form(json!({ "remember": true })).await;
    let elsewhere = back_from(&app, "google", &left).await;
    elsewhere.assert_redirect_to("/home");
    let here = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    let devices = async || {
        let listed = app.get("/profile/devices").with_cookies_from(&here).await;
        let count = |list: &str| listed.json()[list].as_array().map(Vec::len);
        (count("sessions"), count("remembered"))
    };
    assert_eq!(devices().await, (Some(2), Some(1)));

    app.delete(format!("/profile/identities/{id}"))
        .with_cookies_from(&here)
        .json(json!({}))
        .await
        .assert_no_content();

    assert_eq!(devices().await, (Some(1), Some(0)));
    app.get("/home")
        .with_cookies_from(&elsewhere)
        .await
        .assert_dont_see("signed in as Ada");

    Ok(())
}

/// Where a browser that posts to `path` is sent, without a provider's stand-in.
async fn way_to(app: &Application, path: &str, session: &TestResponse, input: serde_json::Value) -> String {
    let left = app.post(path).with_cookies_from(session).json(input).await;
    left.assert_ok();

    left.json()["redirect"].as_str().unwrap_or_default().to_owned()
}

// Nobody links whichever account the browser happens to be signed in to, and Microsoft asks for the sign-in again.
#[laravel::test(app = create)]
async fn the_providers_are_asked_for_the_account_or_a_new_sign_in(app: Application) -> laravel::Result<()> {
    let both = Methods::default()
        .with_social_login("google", SocialLogin::WithSecondFactor)
        .with_social_login("microsoft", SocialLogin::WithSecondFactor);
    store_methods(&app, both).await?;
    let ada = User::named("Ada").await?;
    linked(&app, ada.id, "google", "1").await?;
    linked(&app, ada.id, "microsoft", "1").await?;
    let session = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;

    let sign_in = way_to(&app, "/login/social/google", &session, json!({})).await;
    assert!(sign_in.starts_with("https://accounts.google.com/") && !sign_in.contains("prompt="));
    let link = way_to(
        &app,
        "/profile/identities",
        &session,
        json!({ "provider": "microsoft" }),
    )
    .await;
    assert!(link.contains("prompt=select_account"), "{link}");

    without_password(&ada).await?;
    let google = way_to(&app, "/profile/confirm-password/social/google", &session, json!({})).await;
    assert!(google.contains("prompt=select_account"), "{google}");
    let microsoft = way_to(&app, "/profile/confirm-password/social/microsoft", &session, json!({})).await;
    assert!(microsoft.contains("prompt=login"), "{microsoft}");

    Ok(())
}

// Ada trusts Google less than her page shows it, which Bob switched off meanwhile: her choice would let it in again.
// Microsoft, which she doesn't name, stays as it is.
#[laravel::test(app = create)]
async fn a_providers_choice_made_on_an_older_state_is_refused(app: Application) -> laravel::Result<()> {
    User::named("Ada").await?;
    let sudo = with_sudo(&app, &signed_in(&app, "ada@example.com").await).await;
    offer(&app, "microsoft", SocialLogin::Trusted).await?;
    let choose = async |seen: &str| {
        app.put("/super-admin/authentication")
            .with_cookies_from(&sudo)
            .json(json!({ "social": { "google": "with_second_factor" }, "social_seen": { "google": seen } }))
            .await
    };

    choose("trusted")
        .await
        .assert_invalid_messages(&[("social", CHANGED_MEANWHILE)]);
    let stored = app.scope(Methods::current).await?;
    assert_eq!(stored.social_login("google"), SocialLogin::Off);

    choose("off").await.assert_no_content();
    let stored = app.scope(Methods::current).await?;
    assert_eq!(stored.social_login("google"), SocialLogin::WithSecondFactor);
    assert_eq!(stored.social_login("microsoft"), SocialLogin::Trusted);

    Ok(())
}

// The first code starts the ten minutes; asking for another one doesn't start them again.
#[laravel::test(app = create)]
async fn a_new_code_works_no_longer_than_the_first(app: Application) -> laravel::Result<()> {
    let _fake = social::fake().with("google", with_a_foreign_address("1", "ada@example.com"));
    let mails = mail::fake();
    registration_open(&app).await?;
    let page = sign_in(&app).await;
    create_account(&app, &page, "Ada").await.assert_status(202);

    app.travel(9.minutes());
    create_account(&app, &page, "Ada").await.assert_status(202);
    let code = sign_up_code(&mails);
    app.travel(2.minutes());

    create_with_code(&app, &page, &code)
        .await
        .assert_invalid_messages(&[("name", EXPIRED)]);
    assert_eq!(User::query().count().await?, 0);

    Ok(())
}
