//! The providers the application has, what people call them, and whether one can work here.

use std::collections::BTreeMap;

use laravel::auth::social::{Provider, User};
use laravel::cookie::SameSite;
#[cfg(feature = "ui")]
use serde::Serialize;
use serde_json::Value;

use laravel_rust_support::sha256_hex;

#[cfg(feature = "ui")]
use crate::Methods;
#[cfg(feature = "ui")]
use crate::SocialLogin;

/// Where GitHub's accounts are unless `GITHUB_URL` names a server of the company's own.
const GITHUB: &str = "https://github.com";

/// The providers the application has, by name, with what people call them: those of the framework, and those the
/// application named with [`social_provider`](crate::AuthenticationServiceProvider::social_provider).
#[derive(Debug, Clone)]
pub(crate) struct SocialProviders(BTreeMap<String, String>);

impl Default for SocialProviders {
    fn default() -> Self {
        let known = [("google", "Google"), ("github", "GitHub"), ("microsoft", "Microsoft")];

        Self(known.map(|(name, label)| (name.to_owned(), label.to_owned())).into())
    }
}

/// Why nobody can sign in with a provider here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Obstacle {
    /// The application has no such provider.
    Unknown,
    /// Its client ID or secret isn't set.
    NotConfigured,
    /// The browser leaves a strict session cookie out on the way back from the provider, so the sign-in it started
    /// would never be found.
    StrictCookies,
}

impl SocialProviders {
    pub(crate) fn name(&mut self, provider: String, label: String) {
        self.0.insert(provider, label);
    }

    /// What people call `provider`; its name for one the application no longer has.
    pub(crate) fn label<'a>(&'a self, provider: &'a str) -> &'a str {
        self.0.get(provider).map_or(provider, String::as_str)
    }

    /// Why nobody can sign in with `provider` here, if so.
    pub(crate) fn obstacle(&self, provider: &str) -> Option<Obstacle> {
        let config = laravel::config();
        if !self.0.contains_key(provider) {
            Some(Obstacle::Unknown)
        } else if config.social.client(provider).is_none() {
            Some(Obstacle::NotConfigured)
        } else if config.session.same_site == SameSite::Strict {
            Some(Obstacle::StrictCookies)
        } else {
            None
        }
    }

    /// The providers people sign in with under `methods`, with what people call them, in the order of that.
    #[cfg(feature = "ui")]
    pub(crate) fn offered(&self, methods: &Methods) -> Vec<(&str, &str)> {
        let mut offered: Vec<(&str, &str)> = self
            .0
            .iter()
            .filter(|(provider, _)| crate::identities::offers(methods, provider))
            .map(|(provider, label)| (provider.as_str(), label.as_str()))
            .collect();
        offered.sort_by_key(|(_, label)| *label);

        offered
    }

    /// The providers the settings page offers: those with a client ID and secret, and those `methods` has on without.
    #[cfg(feature = "ui")]
    pub(crate) fn choices(&self, methods: &Methods) -> Vec<ProviderChoice> {
        let names = self.0.keys().map(String::as_str);
        let switched_on = methods.social_logins().map(|(name, _)| name);
        let mut choices: Vec<ProviderChoice> = names
            .chain(switched_on.filter(|name| !self.0.contains_key(*name)))
            .filter(|name| {
                methods.social_login(name) != SocialLogin::Off || laravel::config().social.client(name).is_some()
            })
            .map(|name| ProviderChoice {
                provider: name.to_owned(),
                name: self.label(name).to_owned(),
                available: self.obstacle(name).is_none(),
            })
            .collect();
        choices.sort_by(|one, other| one.name.cmp(&other.name));

        choices
    }
}

/// A provider on the settings page.
#[cfg(feature = "ui")]
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(rename = "AuthenticationProviderChoice")]
pub(crate) struct ProviderChoice {
    provider: String,
    name: String,
    /// Whether people can sign in with it here: its client ID and secret are set, and the session's cookie comes back
    /// from it.
    available: bool,
}

/// An account at a provider that its owner just signed in to, as the package keeps it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Proven {
    pub(crate) provider: String,
    /// See [`subject_hash`].
    pub(crate) subject_hash: String,
    /// Its address there, or its name, for the owner to recognize it by.
    pub(crate) shown_as: Option<String>,
}

impl Proven {
    pub(crate) fn of(user: &User) -> Self {
        let provider = user.provider.as_str();
        let shown_as = user
            .email
            .as_ref()
            .map(|email| email.address.as_str())
            .or(user.nickname.as_deref());

        Self {
            provider: provider.to_owned(),
            subject_hash: subject_hash(user),
            shown_as: shown_as.map(shown),
        }
    }
}

/// The key of a person at a provider, as SHA-256: only the provider and its key for the person tell them apart, never
/// an address (`OpenID` Connect Core §5.7, OWASP ASVS 6.8.1).
fn subject_hash(user: &User) -> String {
    sha256_hex(serde_json::json!([user.provider, issuer(user), user.id]).to_string())
}

/// Who gave out the person's key, where one provider stands for several that each give out their own.
///
/// GitHub counts the accounts of every server from one, so an account of a company's own server never stands for the
/// one with the same number on github.com. Each Microsoft tenant is an issuer of its own, and Microsoft names the
/// tenant and the object ID together as the key of a person.
fn issuer(user: &User) -> Option<String> {
    if user.provider == Provider::GITHUB {
        let config = laravel::config();
        let server = config.social.github_url.trim_end_matches('/');
        return (server != GITHUB).then(|| server.to_owned());
    }
    if user.provider == Provider::MICROSOFT {
        return user.raw.get("tid").and_then(Value::as_str).map(str::to_owned);
    }

    None
}

/// What a provider says about an account, fit to be stored and shown: without control characters, 255 at most.
fn shown(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(255).collect()
}
