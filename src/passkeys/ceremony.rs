//! A passkey ceremony between its two requests: the options went to the browser, its answer is still to come.
//!
//! The state, with the challenge, waits in the session, which the package keeps in the database on a server, never in
//! the browser: while sessions are kept in their cookie, as the framework does unless told otherwise, no ceremony
//! starts, since a browser keeps no cookie over 4 KB and the state of a few passkeys is more. The state says what the
//! ceremony is for and for which account, so the answer to one can't finish another, and it is taken out before the
//! answer is checked: each challenge counts once, for five minutes (WebAuthn Level 3 §13.4.3).

use laravel::config::session::Driver;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{DiscoverableAuthentication, PasskeyAuthentication, PasskeyRegistration};

const KEY: &str = "authentication.passkey";

/// The message for starting a passkey ceremony while sessions are kept in their cookie.
pub const NEED_SERVER_SESSIONS: &str =
    "Passkeys need sessions kept on the server, not in their cookie: set SESSION_DRIVER=database.";

/// As long as a browser waits for the passkey: WebAuthn's recommended timeout.
const LASTS_MINUTES: i64 = 5;

/// What a ceremony is for.
#[derive(Serialize, Deserialize)]
pub(super) enum Ceremony {
    /// Signing in without an address: the passkey names the account.
    SignIn(DiscoverableAuthentication),
    /// The second step of signing in for the account `user`, after its password or a link.
    SecondFactor { user: i64, state: PasskeyAuthentication },
    /// Confirming who the signed-in account `user` is, for sudo.
    Confirm { user: i64, state: PasskeyAuthentication },
    /// Adding a passkey to the signed-in account `user`.
    Register { user: i64, state: PasskeyRegistration },
}

#[derive(Serialize, Deserialize)]
struct Waiting {
    ceremony: Ceremony,
    until: Timestamp,
}

/// Whether a ceremony can wait in the session: not while sessions are kept in their cookie.
pub(crate) fn sessions_hold_ceremonies() -> bool {
    laravel::config().session.driver != Driver::Cookie
}

/// Refuses to start a ceremony while sessions are kept in their cookie: `409` with [`NEED_SERVER_SESSIONS`], before the
/// account's passkeys are looked at, so the answer is the same for every account.
pub(super) fn ensure_sessions_hold_ceremonies() -> laravel::Result<()> {
    if sessions_hold_ceremonies() {
        return Ok(());
    }

    Err(laravel::abort_with(
        409,
        crate::translated("authentication_passkeys_need_server_sessions", NEED_SERVER_SESSIONS),
    ))
}

impl Ceremony {
    /// Keeps the ceremony in `session` for five minutes, in place of any other.
    pub(super) fn begin(self, session: &Session) {
        session.put(
            KEY,
            Waiting {
                ceremony: self,
                until: Timestamp::from(laravel::now() + LASTS_MINUTES.minutes()),
            },
        );
    }

    /// Takes the ceremony out of `session`, so its challenge counts once; `None` when none waits or it took too long.
    pub(super) fn take(session: &Session) -> Option<Self> {
        let waiting = session.pull::<Waiting>(KEY)?;

        (waiting.until >= Timestamp::from(laravel::now())).then_some(waiting.ceremony)
    }
}
