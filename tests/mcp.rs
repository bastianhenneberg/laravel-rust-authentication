//! Looking after another account through MCP: a manager's own token that may write proves who acts, an agent proves
//! nothing.
#![cfg(feature = "mcp")]

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;

use std::sync::Arc;

use common::User;
use laravel::db::{self, col, values};
use laravel::mail;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::{Abilities, Ability, ApiTokensServiceProvider, HasApiTokens, USER, text};
use laravel_rust_authentication::identities::{self, LAST_WAY_IN};
use laravel_rust_authentication::security_log::{Kind, SecurityEvent};
use laravel_rust_authentication::{IdentityNotice, ManageProof};
use laravel_rust_mcp_access::{
    Access, Agent, Called, Caller, Effect, McpAccessServiceProvider, McpArea, McpEntrance, McpHolder, McpRequest,
    NewToken, Reach, Tool, entrance_routes, issue,
};
use serde_json::{Map, Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Area {
    Accounts,
    Notes,
}

impl McpArea for Area {
    const ALL: &'static [Self] = &[Area::Accounts, Area::Notes];

    fn ability(self) -> Ability {
        match self {
            Area::Accounts => Ability::new("accounts", text!("Accounts")),
            Area::Notes => Ability::new("notes", text!("Notes")),
        }
    }
}

impl HasApiTokens for User {
    type Key = i64;

    async fn find_token_holder(kind: &str, id: i64) -> laravel::Result<Option<Self>> {
        if kind != USER {
            return Ok(None);
        }
        User::find(id).await
    }

    fn token_holder_id(&self) -> i64 {
        self.id
    }

    fn may_use_tokens(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(true))
    }

    fn may_grant(&self, _: &Ability) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(true))
    }
}

impl McpHolder for User {
    type Area = Area;

    fn holder_name(&self) -> String {
        self.name.clone()
    }

    fn may_use_mcp(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(true))
    }

    fn may_reach(&self, _: Area, _: Reach<'_>) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(true))
    }
}

/// Switches an account off, for whoever proves they may look after it. It stands in an area of its own choice, so that
/// the proof alone asks for the one of the accounts.
struct SwitchOff(Area);

#[laravel::input]
struct Target {
    #[validate(required)]
    account: Option<i64>,
}

impl Tool<User> for SwitchOff {
    fn name(&self) -> &'static str {
        match self.0 {
            Area::Accounts => "account_switch_off",
            Area::Notes => "account_switch_off_among_notes",
        }
    }

    fn area(&self) -> Area {
        self.0
    }

    fn effect(&self) -> Effect {
        Effect::Updates
    }

    fn description(&self, _: &User) -> String {
        "Switches an account off.".to_owned()
    }

    fn input_schema(&self) -> Map<String, Value> {
        Map::from_iter([("type".to_owned(), json!("object"))])
    }

    fn call<'a>(&'a self, user: &'a User, arguments: Value, request: &'a McpRequest) -> Called<'a> {
        Box::pin(async move {
            let target: Target = laravel_rust_mcp_access::arguments(arguments).await?;
            let mut target = User::find_or_fail(target.account.unwrap_or_default()).await?;
            let token = match ManageProof::by_token(request, Area::Accounts, user, &target).await? {
                Some(proof) => proof.token(),
                None => return Err(laravel::abort_with(403, "No proof.")),
            };
            update!(target { is_active: false }).await?;

            Ok(json!({ "token": token }))
        })
    }
}

/// Unlinks one of the caller's own accounts at a provider. It stands among the notes, so that the package alone asks for
/// the area of the accounts.
struct Unlink;

#[laravel::input]
struct Linked {
    #[validate(required)]
    identity: Option<i64>,
}

impl Tool<User> for Unlink {
    fn name(&self) -> &'static str {
        "identity_unlink"
    }

    fn area(&self) -> Area {
        Area::Notes
    }

    fn effect(&self) -> Effect {
        Effect::Updates
    }

    fn description(&self, _: &User) -> String {
        "Unlinks one of your accounts at a provider and signs you out everywhere.".to_owned()
    }

    fn input_schema(&self) -> Map<String, Value> {
        Map::from_iter([("type".to_owned(), json!("object"))])
    }

    fn call<'a>(&'a self, user: &'a User, arguments: Value, request: &'a McpRequest) -> Called<'a> {
        Box::pin(async move {
            let linked: Linked = laravel_rust_mcp_access::arguments(arguments).await?;
            let id = linked.identity.unwrap_or_default();
            identities::unlink_by_token(request, Area::Accounts, user, id).await?;

            Ok(json!({ "left": identities::of(user).await?.len() }))
        })
    }
}

fn tools() -> Vec<Arc<dyn Tool<User>>> {
    vec![
        Arc::new(SwitchOff(Area::Accounts)),
        Arc::new(SwitchOff(Area::Notes)),
        Arc::new(Unlink),
    ]
}

/// The agents of a server the application trusts, each acting as the account the `x-agent` header names.
struct Agents;

impl McpEntrance for Agents {
    type Holder = User;

    const NAME: &'static str = "agents";

    fn tools() -> Vec<Arc<dyn Tool<User>>> {
        tools()
    }

    async fn caller(request: &Request) -> laravel::Result<Option<Caller<User>>> {
        let name = request.header("x-agent").unwrap_or_default().to_owned();
        let user = User::query().filter(User::name.eq(name)).first().await?;

        Ok(user.map(|user| Caller::new(user, Agent::new("person"), Access::ReadWrite)))
    }
}

fn create() -> Application {
    common::configure()
        .with_providers(|providers| {
            providers.add(
                ApiTokensServiceProvider::new::<User>()
                    .prefix("auth")
                    .abilities(Abilities::new(laravel_rust_mcp_access::abilities::<Area>())),
            );
            providers.add(McpAccessServiceProvider::new(tools()).entrance::<Agents>());
        })
        .with_routing(|routing, _| {
            routing
                .api(|route| {
                    laravel_rust_mcp_access::routes::<User>(route);
                    entrance_routes::<Agents>(route, "/agents/mcp");
                })
                .api_prefix("");
        })
        .create()
}

async fn manager() -> laravel::Result<User> {
    let mut manager = User::named("Mona").await?;
    update!(manager { is_admin: true }).await?;

    Ok(manager)
}

/// The result of calling `tool` on `target` at `path`.
async fn switch_off(app: &Application, path: &str, who: (&str, &str), tool: &str, target: &User) -> Value {
    call(app, path, who, tool, json!({ "account": target.id })).await
}

/// The result of calling `tool` with `arguments` at `path`, with the header that says who calls.
async fn call(app: &Application, path: &str, (header, who): (&str, &str), tool: &str, arguments: Value) -> Value {
    let response = app
        .post(path)
        .header(header, who)
        .header("mcp-protocol-version", "2025-11-25")
        .json(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        }))
        .await;
    response.assert_ok();

    response.json()["result"].take()
}

/// The header of a token of `user` that may write in `areas`.
async fn token(user: &User, areas: Vec<Area>) -> laravel::Result<String> {
    let new = NewToken {
        name: "Laptop".to_owned(),
        access: Access::ReadWrite,
        areas,
        expires_in_days: None,
    };
    let token = issue(user, new).await?;

    Ok(format!("Bearer {}", token.plain_text_token.expose()))
}

async fn is_active(user: &User) -> laravel::Result<bool> {
    Ok(User::find_or_fail(user.id).await?.is_active)
}

#[laravel::test(app = create)]
async fn a_managers_own_token_for_the_accounts_proves_who_acts(app: Application) -> laravel::Result<()> {
    let manager = manager().await?;
    let bob = User::named("Bob").await?;

    let for_notes = token(&manager, vec![Area::Notes]).await?;
    let caller = ("authorization", for_notes.as_str());
    let refused = switch_off(&app, "/mcp", caller, "account_switch_off_among_notes", &bob).await;
    assert_eq!(refused["content"][0]["text"], json!("No proof."), "{refused}");
    assert!(is_active(&bob).await?);

    let for_accounts = token(&manager, vec![Area::Accounts]).await?;
    let caller = ("authorization", for_accounts.as_str());
    let done = switch_off(&app, "/mcp", caller, "account_switch_off", &bob).await;
    assert_eq!(done["isError"], json!(false), "{done}");
    assert!(done["structuredContent"]["token"].is_i64(), "{done}");
    assert!(!is_active(&bob).await?);

    Ok(())
}

// The agent acts as the same manager, at an entrance that lets it write in every area.
#[laravel::test(app = create)]
async fn an_agent_looks_after_no_account_whoever_it_acts_as(app: Application) -> laravel::Result<()> {
    manager().await?;
    let bob = User::named("Bob").await?;

    for tool in ["account_switch_off", "account_switch_off_among_notes"] {
        let refused = switch_off(&app, "/agents/mcp", ("x-agent", "Mona"), tool, &bob).await;
        assert_eq!(refused["isError"], json!(true), "{refused}");
        assert_eq!(refused["content"][0]["text"], json!("No proof."), "{tool}");
    }
    assert!(is_active(&bob).await?);

    Ok(())
}

async fn link(user: &User, subject: &str) -> laravel::Result<i64> {
    db::table("authentication_identities")
        .insert_get_id(
            values! {
                user_id: user.id, provider: "google", subject_hash: subject,
                created_at: laravel::time::Timestamp::from(laravel::now()),
            },
            "id",
        )
        .await
}

// The token is looked at first: without the right one, a link that isn't there answers as one that is.
#[laravel::test(app = create)]
async fn a_token_unlinks_only_its_owners_accounts_and_never_the_last_way_in(app: Application) -> laravel::Result<()> {
    let mails = mail::fake();
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let (own, others) = (link(&ada, "1").await?, link(&bob, "2").await?);
    let unlink = async |who: (&str, &str), path: &str, id: i64| {
        call(&app, path, who, "identity_unlink", json!({ "identity": id })).await
    };

    let for_notes = token(&ada, vec![Area::Notes]).await?;
    let refusal = unlink(("authorization", for_notes.as_str()), "/mcp", own).await;
    for id in [own, others, 0] {
        let refused = unlink(("authorization", for_notes.as_str()), "/mcp", id).await;
        let agent = unlink(("x-agent", "Ada"), "/agents/mcp", id).await;
        assert_eq!(refused["isError"], json!(true), "{refused}");
        assert_eq!(refused["content"], refusal["content"], "{id}");
        assert_eq!(agent["content"], refusal["content"], "{id}");
    }

    let both = token(&ada, vec![Area::Notes, Area::Accounts]).await?;
    let caller = ("authorization", both.as_str());
    let missing = unlink(caller, "/mcp", 0).await;
    assert_ne!(
        missing["content"], refusal["content"],
        "the right token gets past the check"
    );
    assert_eq!(unlink(caller, "/mcp", others).await["content"], missing["content"]);
    assert_eq!(identities::of(&bob).await?.len(), 1);

    let digest = laravel_rust_support::sha256_hex(ada.password.as_str());
    db::table("authentication_accounts")
        .insert(values! { user_id: ada.id, unknown_password_digest: digest })
        .await?;
    let last = unlink(caller, "/mcp", own).await;
    assert!(last["content"].to_string().contains(LAST_WAY_IN), "{last}");
    db::table("authentication_accounts")
        .filter(col("user_id").eq(ada.id))
        .delete()
        .await?;
    mails.assert_queued_times::<IdentityNotice>(0);

    let done = unlink(caller, "/mcp", own).await;
    assert_eq!(done["structuredContent"]["left"], json!(0), "{done}");
    mails.assert_queued_where::<IdentityNotice>(|notice| notice.has_to("ada@example.com"));
    let logged = SecurityEvent::query()
        .filter(SecurityEvent::user_id.eq(ada.id))
        .filter(SecurityEvent::kind.eq(Kind::IdentityUnlinked))
        .first()
        .await?
        .expect("it is logged");
    assert!(logged.by_token_id.is_some(), "with the token that did it");

    Ok(())
}
