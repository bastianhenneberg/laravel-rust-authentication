//! Looking after another account through MCP: a manager's own token that may write proves who acts, an agent proves
//! nothing.
#![cfg(feature = "mcp")]

#[expect(dead_code, reason = "the shared test application; this file takes only part of it")]
mod common;

use std::sync::Arc;

use common::User;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::{Abilities, Ability, ApiTokensServiceProvider, HasApiTokens, USER, text};
use laravel_rust_authentication::ManageProof;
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

fn tools() -> Vec<Arc<dyn Tool<User>>> {
    vec![Arc::new(SwitchOff(Area::Accounts)), Arc::new(SwitchOff(Area::Notes))]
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

/// The result of calling `tool` on `target` at `path`, with the header that says who calls.
async fn switch_off(app: &Application, path: &str, (header, who): (&str, &str), tool: &str, target: &User) -> Value {
    let response = app
        .post(path)
        .header(header, who)
        .header("mcp-protocol-version", "2025-11-25")
        .json(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": { "account": target.id } },
        }))
        .await;
    response.assert_ok();

    response.json()["result"].take()
}

async fn is_active(user: &User) -> laravel::Result<bool> {
    Ok(User::find_or_fail(user.id).await?.is_active)
}

#[laravel::test(app = create)]
async fn a_managers_own_token_for_the_accounts_proves_who_acts(app: Application) -> laravel::Result<()> {
    let manager = manager().await?;
    let bob = User::named("Bob").await?;
    let token = async |areas: Vec<Area>| {
        let new = NewToken {
            name: "Laptop".to_owned(),
            access: Access::ReadWrite,
            areas,
            expires_in_days: None,
        };
        issue(&manager, new)
            .await
            .map(|token| format!("Bearer {}", token.plain_text_token.expose()))
    };

    let for_notes = token(vec![Area::Notes]).await?;
    let caller = ("authorization", for_notes.as_str());
    let refused = switch_off(&app, "/mcp", caller, "account_switch_off_among_notes", &bob).await;
    assert_eq!(refused["content"][0]["text"], json!("No proof."), "{refused}");
    assert!(is_active(&bob).await?);

    let for_accounts = token(vec![Area::Accounts]).await?;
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
