//! Signing in with the code a link's mail carries besides it, typed in the browser that asked for the link.
//!
//! `POST /magic-link/code` is for a mail read on another device, a phone, than the one that signs in.
//!
//! The code is six digits from the system's random source, as NIST SP 800-63B §3.1.3.1 asks of a secret sent out of
//! band, and like the link it proves the mailbox, nothing more: an account with a second factor is asked for it next.
//! It works once, as long as its link, and only in the browser whose cookie the link was made with: the database keeps
//! SHA-256 of that cookie and the code together, which no one without the cookie can make, not even from a copy of
//! the database. Compared in constant time.
//!
//! Six digits can be guessed where 256 bits can't, so every try is counted before it is checked, and parallel guesses
//! can't slip past the count: five wrong ones spend the code (its link keeps working), and 100 in a row for an account
//! stop its codes from signing in from any browser, until the account signs in again, in any way (NIST SP 800-63B
//! §3.2.2). The stop never touches the links, the password or the passkeys: a guesser can hold up the codes only.
//!
//! A guesser who asks for links to someone's address in their own browser gets five mails an hour, so 25 guesses an
//! hour, and at most 100 between two sign-ins of the owner, each at one in a million. A browser's code is checked
//! against its newest link only, so links to many addresses don't make one try many.
//!
//! What the cookie can't stop is someone who asks for a link to another's address and gets them to read out the code;
//! the mail says to type it only where one just asked for it, and an account with a second factor still needs that.

use laravel::auth::Auth;
use laravel::db::{self, col, values};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{ValidRequest, invalid};
use laravel_rust_support::same_hash;

use super::{OpenLink, TABLE, browser_of, signed_in, switched_on};
use crate::device::hex_of;
use crate::security_log::{self, Kind, Origin};
use crate::throttle::TooMany;
use crate::{AuthenticationUser, Home, throttle};

/// How many digits a code has.
const DIGITS: usize = 6;

/// Wrong tries after which a link's code no longer works.
const TRIES_PER_CODE: i64 = 5;

/// Wrong codes in a row after which an account's codes no longer sign in (NIST SP 800-63B §3.2.2).
const MOST_FAILURES: i64 = 100;

const ACCOUNTS: &str = "authentication_accounts";

/// The key of no link and no account, for a try in a browser whose link went to no account.
const NONE: i64 = 0;

/// What a try in such a browser compares with: a hash no code has.
const STAND_IN: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The message for a code that doesn't sign in: wrong, spent, older than its link's minutes, or no longer allowed.
pub const INVALID_CODE: &str = "This code doesn't sign you in. Check it, or ask for a new link.";

/// The message for a code typed in a browser that asked for no link.
pub const OTHER_BROWSER: &str = "Type the code in the browser you asked for the link in.";

/// The code from the mail.
#[laravel::input]
#[validate(anyone)]
pub struct TypedCode {
    #[validate(required)]
    code: String,
}

impl std::fmt::Debug for TypedCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TypedCode(hidden)")
    }
}

/// `POST /magic-link/code`: signs in with the code from a link's mail, in the browser that asked for the link.
///
/// The code's link is spent as by `POST /magic-link/redeem`, and the answer is the same: signed in, or on to the
/// second factor. A code may be typed with spaces or a dash between its digits. Six tries a minute per client.
///
/// # Errors
///
/// [`INVALID_CODE`] on `code` for a code that doesn't sign in, [`OTHER_BROWSER`] in a browser that asked for no link;
/// `404` while the settings allow no link.
pub async fn update<U: AuthenticationUser>(
    auth: Auth<U>,
    session: Session,
    home: Inject<Home>,
    input: ValidRequest<TypedCode>,
) -> laravel::Result<Response> {
    switched_on().await?;
    let request = input.request();
    if let Some(throttled) = throttle::client(request, "magic-link-code", "").await? {
        return throttle::refuse(request, "code", throttled, TooMany::SignIns);
    }
    let Some(browser) = browser_of(request) else {
        invalid!(code => OTHER_BROWSER);
    };
    let Some(code) = MailCode::typed(&input.code) else {
        invalid!(code => INVALID_CODE);
    };

    let origin = Origin::of(request);
    let tried = TriedCode::of(&browser, &code).await?;
    if !tried.is_right() {
        match tried.account() {
            Some(user_id) if tried.stops_the_codes() => codes_stopped(user_id, &origin).await?,
            Some(user_id) => laravel::task::background(async move { code_failed(user_id, &origin).await })?,
            None => {}
        }
        invalid!(code => INVALID_CODE);
    }
    let Some(user) = tried.spend::<U>().await? else {
        invalid!(code => INVALID_CODE);
    };

    signed_in(user, Kind::MagicCodeUsed, &auth, &session, &home, request).await
}

/// A link's code, as mailed or as typed.
pub(crate) struct MailCode(String);

impl std::fmt::Debug for MailCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MailCode(hidden)")
    }
}

impl MailCode {
    /// A new code, every one of the million as likely.
    pub(super) fn new() -> laravel::Result<Self> {
        // The largest multiple of a million a u32 holds; a draw above it is drawn again, so no code comes up more
        // often (RFC 4226 §5.3 takes the remainder as it is, which favours the lower codes a little)...
        const FAIR_BELOW: u32 = u32::MAX - u32::MAX % 1_000_000;
        loop {
            let draw = getrandom::u32()?;
            if draw < FAIR_BELOW {
                return Ok(Self(format!("{:06}", draw % 1_000_000)));
            }
        }
    }

    /// `typed` without the spaces and dashes a reader puts in, if it is six digits.
    fn typed(typed: &str) -> Option<Self> {
        let digits: String = typed
            .chars()
            .filter(|character| !character.is_whitespace() && *character != '-')
            .collect();

        (digits.len() == DIGITS && digits.bytes().all(|byte| byte.is_ascii_digit())).then_some(Self(digits))
    }

    /// The code as the mail shows it.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// The code as stored for the browser whose cookie has the value `browser`.
    pub(super) fn hash_for(&self, browser: &str) -> String {
        hex_of(&format!("{browser}:{}", self.0))
    }
}

/// A try at the code of the browser's newest open link, counted before it was checked.
///
/// Only the newest link counts, so a browser that asked for links to many addresses still guesses at one account a
/// try. And every try runs the same statements, also when this browser asked for an address no account has, so the
/// time of the answer doesn't tell which addresses have accounts (OWASP Authentication Cheat Sheet).
#[derive(Debug)]
struct TriedCode {
    /// The link, if there is one and this try was counted for it and its account.
    link: Option<OpenLink>,
    /// Whether the typed code is the link's, and was checked.
    right: bool,
    /// The account's wrong codes in a row, this try counted.
    tries: i64,
}

impl TriedCode {
    async fn of(browser: &str, code: &MailCode) -> laravel::Result<Self> {
        let browser_hash = hex_of(browser);
        let newest = db::table(TABLE)
            .select(["id", "user_id", "email", "code_hash"])
            .filter(col("browser_hash").eq(browser_hash.as_str()))
            .filter(col("used_at").is_null())
            .filter(col("expires_at").gt(Timestamp::from(laravel::now())))
            .filter(col("code_hash").is_not_null())
            .order_by(col("id").desc())
            .first::<(i64, i64, String, String)>()
            .await?;
        let (id, user_id, email, stored) = newest.unwrap_or((NONE, NONE, String::new(), STAND_IN.to_owned()));

        let counted = db::table(TABLE)
            .filter(col("id").eq(id))
            .filter(col("code_failures").lt(TRIES_PER_CODE))
            .update(values! { code_failures: col("authentication_magic_links.code_failures") + 1 })
            .await?;
        let tries = count_a_try(if counted > 0 { user_id } else { NONE }).await?;
        let counted = tries.is_some_and(|tries| tries <= MOST_FAILURES);
        let right = same_hash(&stored, &code.hash_for(browser)) && counted;

        Ok(Self {
            link: counted.then_some(OpenLink {
                id,
                user_id,
                browser_hash,
                email,
            }),
            right,
            tries: tries.unwrap_or_default(),
        })
    }

    const fn is_right(&self) -> bool {
        self.right
    }

    /// Spends the link of the right code, as using the link would, and returns the account if it still signs in.
    async fn spend<U: AuthenticationUser>(self) -> laravel::Result<Option<U>> {
        match self.link {
            Some(link) if self.right => link.spend::<U>().await,
            _ => Ok(None),
        }
    }

    /// The account this try was counted for.
    fn account(&self) -> Option<i64> {
        self.link.as_ref().map(|link| link.user_id)
    }

    /// Whether this try was the one that stopped the account's codes: the database counts one at a time, so only one
    /// try sees the count reach the limit.
    fn stops_the_codes(&self) -> bool {
        self.link.is_some() && self.tries == MOST_FAILURES
    }
}

/// Logs a wrong code for the account it was tried at. Runs beside the answer, which doesn't wait for it, so the
/// answer takes as long for an address without an account; best effort, so an entry is lost if the server stops before
/// it is written. The count it notes was made before the answer and is never lost.
async fn code_failed(user_id: i64, origin: &Origin) -> laravel::Result<()> {
    security_log::record(user_id, Kind::MagicCodeFailed, origin).await
}

/// Logs the wrong code that stopped the account's codes, and the stop, before the answer: it comes once in 100 tries,
/// and the owner must find it in the log.
async fn codes_stopped(user_id: i64, origin: &Origin) -> laravel::Result<()> {
    security_log::record(user_id, Kind::MagicCodeFailed, origin).await?;
    db::table(ACCOUNTS)
        .filter(col("user_id").eq(user_id))
        .update(values! { codes_stopped_at: Timestamp::from(laravel::now()) })
        .await?;
    tracing::warn!(
        user = user_id,
        "100 wrong codes in a row stopped the account's codes from the mail."
    );

    security_log::record(user_id, Kind::MagicCodesStopped, origin).await
}

/// Counts a try at the codes of the account `user_id`, and gives the account's count: the database adds one at a time,
/// so each of parallel tries sees a count of its own or a higher one. For [`NONE`] the same statements find no row.
async fn count_a_try(user_id: i64) -> laravel::Result<Option<i64>> {
    db::table(ACCOUNTS)
        .filter(col("user_id").eq(user_id))
        .update(values! {
            code_failures: col("authentication_accounts.code_failures") + 1,
            updated_at: Timestamp::from(laravel::now()),
        })
        .await?;
    db::table(ACCOUNTS)
        .filter(col("user_id").eq(user_id))
        .value::<i64>("code_failures")
        .await
}

/// Makes sure the account has the row its wrong codes are counted in, before a code is mailed to it: the work beside
/// the answer to a link's request does it, so a try at the code runs the same statements for every address.
pub(super) async fn count_for(user_id: i64) -> laravel::Result<()> {
    let now = Timestamp::from(laravel::now());
    db::table(ACCOUNTS)
        .upsert(
            values! { user_id: user_id, created_at: now, updated_at: now },
            ["user_id"],
            values! { updated_at: now },
        )
        .await?;

    Ok(())
}

/// Starts the count of the account's codes anew, and lets them sign in again: the account just signed in, or proved its
/// mailbox with a link or a code.
pub(crate) async fn start_anew(user_id: i64) -> laravel::Result<()> {
    db::table(ACCOUNTS)
        .filter(col("user_id").eq(user_id))
        .filter(col("code_failures").gt(0))
        .update(values! {
            code_failures: 0,
            codes_stopped_at: None::<Timestamp>,
            updated_at: Timestamp::from(laravel::now()),
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::MailCode;

    #[test]
    fn a_code_is_six_digits() -> laravel::Result<()> {
        for _ in 0..1000 {
            let code = MailCode::new()?;
            assert_eq!(code.as_str().len(), 6);
            assert!(code.as_str().bytes().all(|byte| byte.is_ascii_digit()));
        }

        Ok(())
    }

    #[test]
    fn every_digit_comes_up_about_as_often() -> laravel::Result<()> {
        let mut counts = [0_u32; 10];
        for _ in 0..10_000 {
            for digit in MailCode::new()?.as_str().bytes() {
                counts[usize::from(digit - b'0')] += 1;
            }
        }

        // 6 000 each expected; more than five standard deviations either way...
        assert!(counts.iter().all(|count| (5_600..=6_400).contains(count)), "{counts:?}");
        Ok(())
    }

    #[test]
    fn a_typed_code_may_have_spaces_and_a_dash() {
        assert_eq!(
            MailCode::typed(" 123 456 ").map(|code| code.0),
            Some("123456".to_owned())
        );
        assert_eq!(MailCode::typed("123-456").map(|code| code.0), Some("123456".to_owned()));
        assert!(MailCode::typed("12345").is_none());
        assert!(MailCode::typed("1234567").is_none());
        assert!(MailCode::typed("12345a").is_none());
        assert!(MailCode::typed("١٢٣٤٥٦").is_none(), "only ASCII digits");
    }

    #[test]
    fn a_code_stays_out_of_debug_output() -> laravel::Result<()> {
        let code = MailCode::new()?;
        assert!(!format!("{code:?}").contains(code.as_str()));

        Ok(())
    }

    #[test]
    fn the_stored_code_depends_on_the_browser() -> laravel::Result<()> {
        let code = MailCode::new()?;
        assert_ne!(code.hash_for("one browser"), code.hash_for("another browser"));

        Ok(())
    }
}
