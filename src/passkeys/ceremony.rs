//! A passkey ceremony between its two requests: the options went to the browser, its answer is still to come.
//!
//! The state, with the challenge, waits in the session, which the package keeps in the database on a server, never in
//! the browser. It says what the ceremony is for and for which account, so the answer to one can't finish another,
//! and it is taken out before the answer is checked: each challenge counts once, for five minutes (WebAuthn Level 3
//! §13.4.3).

use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{DiscoverableAuthentication, PasskeyAuthentication, PasskeyRegistration};

const KEY: &str = "authentication.passkey";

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
