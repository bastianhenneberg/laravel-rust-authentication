//! The ways an account signs in: its password, its passkeys and its linked accounts. A link by mail isn't one of them:
//! the settings may switch it off any time.

use super::records;
use crate::{AuthenticationUser, Methods, SocialLogin, own_password};

/// What is about to be taken from an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Leaving {
    /// The linked account with this key.
    Identity(i64),
    /// Its only passkey.
    #[cfg(feature = "passkeys")]
    LastPasskey,
}

/// Whether the settings let people sign in with `provider`; `methods` as they are in effect.
pub(crate) fn offers(methods: &Methods, provider: &str) -> bool {
    methods.social_login(provider) != SocialLogin::Off
}

/// Whether `user` can still sign in once what is `leaving` is gone.
///
/// Asked while the account is held, so two requests can't each take the way the other counts on. What isn't on in the
/// settings doesn't count.
pub(crate) async fn signs_in_without<U: AuthenticationUser>(user: &U, leaving: Leaving) -> laravel::Result<bool> {
    if own_password::is_set(user).await? {
        return Ok(true);
    }
    let user_id = user.auth_id();
    let methods = Methods::stored_now().await?.with_working_providers().await?;
    let left_out = match leaving {
        Leaving::Identity(id) => Some(id),
        #[cfg(feature = "passkeys")]
        Leaving::LastPasskey => None,
    };
    #[cfg(feature = "passkeys")]
    if leaving != Leaving::LastPasskey
        && methods.passkeys()
        && crate::methods::passkeys_available()
        && crate::passkeys::count(user_id).await? > 0
    {
        return Ok(true);
    }
    let links = records::providers_but(user_id, left_out).await?;

    Ok(links.iter().any(|provider| offers(&methods, provider)))
}
