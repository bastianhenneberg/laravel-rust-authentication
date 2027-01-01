//! The accounts at providers such as Google that people linked to their own here, to sign in with.
//!
//! A link is made only by the signed-in account after sudo (NIST SP 800-63C-4 §3.8.1), or with a new account by
//! whoever signs up. The package never links by an equal address: a provider may check addresses badly, and an address
//! may change hands (`OpenID` Connect Core §5.7). Linking and unlinking go into the security log and mail the owner
//! (NIST SP 800-63C-4 §3.8). Nobody removes the last way to sign in.

pub(crate) mod records;
mod ways_in;

use laravel::db;
use laravel::lang;
use laravel::mail;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use serde::Serialize;

pub(crate) use ways_in::{Leaving, offers, signs_in_without};

use crate::devices::AgentAccess;
use crate::events::{IdentityLinked, IdentityUnlinked};
use crate::mail::{IdentityNews, IdentityNotice, SecurityContact};
use crate::security_log::{self, Kind, Origin};
use crate::social::{self, Proven, Purpose, SocialProviders};
use crate::sudo::{self, Sudo};
use crate::throttle::{self, TooMany};
use crate::{AuthenticationUser, Methods, account_lock, remember, revoke, toast};

/// The message for linking an account at a provider that is linked to another account here.
pub const LINKED_ELSEWHERE: &str = "This :provider account is linked to another account here.";

/// The message for linking more accounts than one may.
pub const TOO_MANY: &str = "At most 10 accounts can be linked. Unlink one first.";

/// The message for removing the last way to sign in.
pub const LAST_WAY_IN: &str = "This is the last way to sign in to this account. Set a password first.";

/// How many links an account may have: enough for every provider, too few to hide a stranger's among them.
pub(crate) const MOST: usize = 10;

/// An account at a provider that is linked, as a list shows it.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "typescript", derive(ts_rs::TS), ts(rename = "AuthenticationIdentity"))]
pub struct IdentityEntry {
    id: i64,
    provider: String,
    provider_name: String,
    shown_as: Option<String>,
    #[cfg_attr(feature = "typescript", ts(as = "String"))]
    created_at: Timestamp,
    #[cfg_attr(feature = "typescript", ts(as = "Option<String>"))]
    last_used_at: Option<Timestamp>,
    signs_in: bool,
}

impl IdentityEntry {
    /// Its key.
    #[must_use]
    pub const fn id(&self) -> i64 {
        self.id
    }

    /// The provider, such as `google`.
    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// What people call the provider, such as "Google".
    #[must_use]
    pub fn provider_name(&self) -> &str {
        &self.provider_name
    }

    /// The address or name the account had there when it was last used, to recognize it by. It proves nothing.
    #[must_use]
    pub fn shown_as(&self) -> Option<&str> {
        self.shown_as.as_deref()
    }

    /// When it was linked.
    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// When it last signed in or confirmed, if ever.
    #[must_use]
    pub const fn last_used_at(&self) -> Option<Timestamp> {
        self.last_used_at
    }

    /// Whether it signs in now: the settings allow its provider, and it can work here.
    #[must_use]
    pub const fn signs_in(&self) -> bool {
        self.signs_in
    }
}

/// The routes for linked accounts, among [`account_routes`](crate::account_routes).
pub(crate) fn account_routes<U: AuthenticationUser>(route: &mut Router) {
    route.get("/identities", index::<U>);
    route.post("/identities", store::<U>);
    route.delete("/identities/{identity}", destroy::<U>);
}

/// The accounts linked to `user`, oldest first.
///
/// Also for a tool of the application that no browser uses, such as one for MCP. A new one is linked only in the
/// browser, on the account's security page, as its owner signs in to the provider there.
///
/// # Errors
///
/// Fails when they can't be read.
pub async fn of<U: AuthenticationUser>(user: &U) -> laravel::Result<Vec<IdentityEntry>> {
    let methods = Methods::in_effect().await?;
    let providers = laravel::resolve::<SocialProviders>().await?;

    Ok(records::of_account(user.auth_id())
        .await?
        .into_iter()
        .map(|link| IdentityEntry {
            id: link.id,
            provider_name: providers.label(&link.provider).to_owned(),
            signs_in: offers(&methods, &link.provider),
            provider: link.provider,
            shown_as: link.shown_as,
            created_at: link.created_at,
            last_used_at: link.last_used_at,
        })
        .collect())
}

/// Unlinks the linked account `id` of `user`, for a tool of the application that `user` calls with its own MCP token,
/// which may write in `area`.
///
/// It takes a way to sign in away and opens nothing, so the token takes sudo's place. Every session of the account
/// ends, and no browser stays signed in; the log notes the token, and the owner gets a mail. A tool says so in its
/// description.
///
/// # Errors
///
/// `403` for a request without such a token, before anything else is looked at; `404` when `user` has no such linked
/// account; [`LAST_WAY_IN`] on `identity` for the last way to sign in.
#[cfg(feature = "mcp")]
pub async fn unlink_by_token<U>(
    request: &laravel_rust_mcp_access::McpRequest,
    area: U::Area,
    user: &U,
    id: i64,
) -> laravel::Result<()>
where
    U: AuthenticationUser + laravel_rust_mcp_access::McpHolder,
{
    let token = crate::manage::writing_token(request, area, user).or_abort(403)?;

    unlink(user, id, By::Token(token), &Origin::default()).await
}

/// Whether the linked account `id` still is one of the account's, and the settings still offer its provider.
pub(crate) async fn still_signs_in(user_id: i64, id: i64) -> laravel::Result<bool> {
    let Some(provider) = records::provider_of(user_id, id).await? else {
        return Ok(false);
    };

    Ok(offers(&Methods::in_effect().await?, &provider))
}

/// How the owner unlinks an account.
enum By<'a> {
    /// In the browser of this session, which stays signed in.
    Session(&'a Session),
    /// With this MCP token.
    #[cfg(feature = "mcp")]
    Token(i64),
}

async fn unlink<U: AuthenticationUser>(user: &U, id: i64, by: By<'_>, origin: &Origin) -> laravel::Result<()> {
    let user_id = user.auth_id();
    let provider = account_lock::holding_the_account(user_id, async |_| {
        let provider = records::provider_of(user_id, id).await?.or_abort(404)?;
        if !signs_in_without(user, Leaving::Identity(id)).await? {
            invalid!(identity => lang::get!(LAST_WAY_IN));
        }
        records::delete(id).await?;
        // Whoever signed in with it goes, too (NIST SP 800-63C-4 §3.8.1): the account there may be a stranger's now.
        match &by {
            By::Session(session) => {
                revoke::end_other_sessions(user_id, session).await?;
                security_log::record(user_id, Kind::IdentityUnlinked, origin).await?;
            }
            #[cfg(feature = "mcp")]
            By::Token(token) => {
                revoke::end_sessions(user_id).await?;
                security_log::record_by_token(user_id, user_id, Some(*token), Kind::IdentityUnlinked, origin).await?;
            }
        }
        remember::forget_all(user_id).await?;
        IdentityUnlinked {
            user_id,
            identity_id: id,
            provider: provider.clone(),
        }
        .dispatch()
        .await?;

        Ok(provider)
    })
    .await?;

    notify(user, &provider, IdentityNews::Unlinked).await
}

/// How linking ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Linking {
    /// It is linked now.
    Linked,
    /// It was linked to this account already.
    Already,
    /// It is linked to another account.
    Elsewhere,
    /// The account has as many links as it may.
    TooMany,
}

/// Links the account someone just proved at a provider to `user`, who confirmed who they are before.
pub(crate) async fn link<U: AuthenticationUser>(
    user: &U,
    proven: &Proven,
    origin: &Origin,
) -> laravel::Result<Linking> {
    let user_id = user.auth_id();
    let linked = account_lock::holding_the_account(user_id, async |_| {
        if let Some(link) = records::find(proven).await? {
            return Ok(if link.user_id == user_id {
                Linking::Already
            } else {
                Linking::Elsewhere
            });
        }
        if records::providers_but(user_id, None).await?.len() >= MOST {
            return Ok(Linking::TooMany);
        }
        store_link(user_id, proven, origin).await?;

        Ok(Linking::Linked)
    })
    .await;
    let linking = match linked {
        // Another account linked it at the same moment: only one of the two gets it.
        Err(error) if db::is_unique_violation(&error) => Linking::Elsewhere,
        done => done?,
    };
    if linking == Linking::Linked {
        notify(user, &proven.provider, IdentityNews::Linked).await?;
    }

    Ok(linking)
}

/// Stores the link with its entry in the log and its event, in the caller's transaction.
pub(crate) async fn store_link(user_id: i64, proven: &Proven, origin: &Origin) -> laravel::Result<()> {
    let identity_id = records::insert(user_id, proven).await?;
    security_log::record(user_id, Kind::IdentityLinked, origin).await?;
    IdentityLinked {
        user_id,
        identity_id,
        provider: proven.provider.clone(),
    }
    .dispatch()
    .await
}

/// Mails the owner what happened to a linked account, after it is stored.
pub(crate) async fn notify<U: AuthenticationUser>(user: &U, provider: &str, news: IdentityNews) -> laravel::Result<()> {
    let contact = laravel::resolve::<SecurityContact>().await?;
    let providers = laravel::resolve::<SocialProviders>().await?;
    let agents = *laravel::resolve::<AgentAccess>().await?;

    mail::to(user.email())
        .queue(IdentityNotice::new(
            user.mail_locale(),
            news,
            providers.label(provider).to_owned(),
            (*contact).clone(),
            agents,
        ))
        .await
}

/// What people call the providers `user` has linked, each once, for the mail about a new password: a linked account
/// signs in without it.
pub(crate) async fn linked_providers<U: AuthenticationUser>(user: &U) -> laravel::Result<Vec<String>> {
    let providers = laravel::resolve::<SocialProviders>().await?;
    let mut names: Vec<String> = records::providers_but(user.auth_id(), None)
        .await?
        .iter()
        .map(|provider| providers.label(provider).to_owned())
        .collect();
    names.sort();
    names.dedup();

    Ok(names)
}

/// `GET /identities`, among the account's routes: the accounts linked to it, oldest first.
///
/// # Errors
///
/// Fails when they can't be read.
pub async fn index<U: AuthenticationUser>(user: Authenticated<U>) -> laravel::Result<Json<Vec<IdentityEntry>>> {
    Ok(Json(of(&*user).await?))
}

/// The provider to link an account of.
#[derive(Debug)]
#[laravel::input]
#[validate(anyone)]
pub struct NewLink {
    #[validate(required)]
    provider: String,
}

/// `POST /identities`: sends the browser to `provider` to sign in there, after sudo; on the way back
/// [`social::callback`] links that account to this one.
///
/// A JSON client gets `{"redirect": …}`, where the browser goes. The provider is asked to let the person pick the
/// account, so nobody links whichever one the browser happens to be signed in to.
///
/// # Errors
///
/// `404` for a provider the settings don't allow; `423` without sudo; [`TOO_MANY`] on `social` for an account with 10.
pub async fn store<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    new: ValidRequest<NewLink>,
) -> laravel::Result<Response> {
    let request = new.request();
    social::ensure_offered(&new.provider).await?;
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(request);
    };
    let user_id = user.auth_id();
    if let Some(throttled) = throttle::client(request, "social-link", &user_id.to_string()).await? {
        return throttle::refuse(request, "social", throttled, TooMany::Requests);
    }
    if records::providers_but(user_id, None).await?.len() >= MOST {
        invalid!(social => lang::get!(TOO_MANY));
    }

    social::leave(&new.provider, Purpose::Link { user: user_id }, &session, request)
}

/// `DELETE /identities/{identity}`: unlinks one of the linked accounts, after sudo.
///
/// Every other session of the account ends, and no browser stays signed in, so none that signed in with it outlasts it;
/// the owner gets a mail. A JSON client gets `204`, a browser goes back.
///
/// # Errors
///
/// `404` for a link of another account, as for one that doesn't exist; `423` without sudo; [`LAST_WAY_IN`] on
/// `identity` for the last way to sign in.
pub async fn destroy<U: AuthenticationUser>(
    user: Authenticated<U>,
    session: Session,
    Params(id): Params<i64>,
    request: Request,
) -> laravel::Result<Response> {
    laravel::abort_if(records::provider_of(user.auth_id(), id).await?.is_none(), 404)?;
    let Some(_sudo) = Sudo::current(&session, &*user) else {
        return sudo::required(&request);
    };
    unlink(&*user, id, By::Session(&session), &Origin::of(&request)).await?;

    if request.wants_json() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    toast::success(if laravel::resolve::<AgentAccess>().await?.ends_with_changes {
        "authentication.toasts.identity_unlinked_and_agents_ended"
    } else {
        "authentication.toasts.identity_unlinked"
    })?;
    Ok(Redirect::back().into_response())
}
