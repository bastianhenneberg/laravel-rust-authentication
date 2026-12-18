//! Recovery codes: eight per account, each `XXXXXX-XXXXXX-XXXXXX` in Crockford's base32, so `O` reads as `0` and `I`
//! or `L` as `1`, and case, spaces and dashes don't matter.
//!
//! The first four characters, the selector, find the code's row and are no secret; the other fourteen, 70 bits, are
//! kept as a bcrypt hash of the framework (NIST SP 800-63B-4 §3.1.2.2, §4.2.1.1). One hash is checked per try, and an
//! unknown selector costs a hash all the same, so the time tells nothing.

use laravel::db::{self, col, values};
use laravel::hash;
use laravel::task;
use laravel::time::Timestamp;
use serde::Serialize;

const TABLE: &str = "authentication_recovery_codes";

/// How many recovery codes an account gets at a time.
const PER_ACCOUNT: usize = 8;

/// Crockford's base32: digits and letters without I, L, O and U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const SELECTOR: usize = 4;

/// Hashed in place of a verifier the account doesn't have, so an unknown code takes as long as a known one.
const STAND_IN: &str = "00000000000000";
const LENGTH: usize = 18;

/// Recovery codes in plain text, which exist only in the answer that hands them out. Their debug output shows how many
/// there are, not what they are, so a `{:?}` can't write them into a log.
#[derive(PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RecoveryCodes(Vec<String>);

impl std::fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecoveryCodes({} hidden)", self.0.len())
    }
}

/// Eight new recovery codes with their hashes, made before anything is stored, so no transaction holds its
/// connection while bcrypt works.
pub(super) struct NewCodes {
    codes: Vec<String>,
    verifiers: Vec<hash::PasswordHash>,
}

impl NewCodes {
    /// Eight new codes, each hashed on a blocking thread of its own: side by side, as far as the cores allow.
    pub(super) async fn hashed() -> laravel::Result<Self> {
        let codes = eight_codes()?;
        let secrets: Vec<String> = codes.iter().map(|code| code[SELECTOR..].to_owned()).collect();
        let verifiers = task::map(secrets, PER_ACCOUNT, hash::make).await?;

        Ok(Self { codes, verifiers })
    }

    /// Puts the eight in place of the account's recovery codes, stored in one statement.
    pub(super) async fn store(&self, user_id: i64) -> laravel::Result<RecoveryCodes> {
        let now = Timestamp::from(laravel::now());
        let rows: Vec<_> = self
            .codes
            .iter()
            .zip(&self.verifiers)
            .map(|(code, verifier)| {
                values! {
                    user_id: user_id,
                    selector: &code[..SELECTOR],
                    verifier: verifier.as_str(),
                    created_at: now,
                    updated_at: now,
                }
            })
            .collect();
        forget(user_id).await?;
        db::table(TABLE).insert(rows).await?;

        Ok(RecoveryCodes(self.codes.iter().map(|code| readable(code)).collect()))
    }
}

/// Eight new codes, each with a selector of its own.
fn eight_codes() -> laravel::Result<Vec<String>> {
    let mut codes: Vec<String> = Vec::with_capacity(PER_ACCOUNT);
    while codes.len() < PER_ACCOUNT {
        let code = random_code()?;
        if codes.iter().all(|taken| taken[..SELECTOR] != code[..SELECTOR]) {
            codes.push(code);
        }
    }

    Ok(codes)
}

/// One new recovery code with its hash, made before the transaction that stores it, as [`NewCodes`] are.
pub(super) struct NewCode {
    code: String,
    verifier: hash::PasswordHash,
}

impl NewCode {
    pub(super) async fn hashed() -> laravel::Result<Self> {
        let code = random_code()?;
        let verifier = hash::make(&code[SELECTOR..]).await?;

        Ok(Self { code, verifier })
    }

    /// Stores the code for the account and returns it readable; `None` when the account has a code with its selector,
    /// so that another one has to be made.
    pub(super) async fn store(&self, user_id: i64) -> laravel::Result<Option<String>> {
        let selector = &self.code[..SELECTOR];
        let taken = db::table(TABLE)
            .filter(col("user_id").eq(user_id))
            .filter(col("selector").eq(selector))
            .exists()
            .await?;
        if taken {
            return Ok(None);
        }
        let now = Timestamp::from(laravel::now());
        db::table(TABLE)
            .insert(values! {
                user_id: user_id,
                selector: selector,
                verifier: self.verifier.as_str(),
                created_at: now,
                updated_at: now,
            })
            .await?;

        Ok(Some(readable(&self.code)))
    }
}

/// `code` as handed out: three groups of six, joined by dashes.
fn readable(code: &str) -> String {
    format!("{}-{}-{}", &code[..6], &code[6..12], &code[12..])
}

/// The row of the account's recovery code `typed`, if it is one of them; [`use_up`] then spends it.
pub(super) async fn matching(user_id: i64, typed: &str) -> laravel::Result<Option<i64>> {
    let Some(code) = normalized(typed) else {
        // Hashed all the same, so a mistyped code takes as long.
        hash::make(STAND_IN).await?;
        return Ok(None);
    };
    let (selector, verifier) = code.split_at(SELECTOR);
    let row = db::table(TABLE)
        .filter(col("user_id").eq(user_id))
        .filter(col("selector").eq(selector))
        .select(["id", "verifier"])
        .first::<(i64, String)>()
        .await?;
    let Some((id, stored)) = row else {
        hash::make(STAND_IN).await?;
        return Ok(None);
    };

    Ok(hash::check(verifier, &stored).await.then_some(id))
}

/// Spends the account's recovery code in row `id`; `false` when another request spent it first. Only one of two
/// requests at the same time does.
pub(super) async fn use_up(user_id: i64, id: i64) -> laravel::Result<bool> {
    let deleted = db::table(TABLE)
        .filter(col("id").eq(id))
        .filter(col("user_id").eq(user_id))
        .delete()
        .await?;

    Ok(deleted > 0)
}

/// How many recovery codes the account has left.
pub(super) async fn left(user_id: i64) -> laravel::Result<u64> {
    db::table(TABLE).filter(col("user_id").eq(user_id)).count().await
}

/// Deletes the account's recovery codes, in a transaction that holds the account, as every change that writes them
/// does.
///
/// It reads them first and deletes them by their keys, and nothing at all when there are none. A delete by the account
/// on MySQL and MariaDB also locks the gap in the index where its codes would be, and an account without any shares
/// that gap with its neighbors: two of them storing new codes at the same moment would each wait for the other's gap.
/// The read is current, as the account is held before it.
pub(super) async fn forget(user_id: i64) -> laravel::Result<()> {
    let ids: Vec<i64> = db::table(TABLE).filter(col("user_id").eq(user_id)).pluck("id").await?;
    if !ids.is_empty() {
        db::table(TABLE).filter(col("id").is_in(ids)).delete().await?;
    }

    Ok(())
}

fn random_code() -> laravel::Result<String> {
    let mut bytes = [0_u8; LENGTH];
    getrandom::fill(&mut bytes)?;

    // 256 is a multiple of 32, so every character is as likely.
    Ok(bytes
        .iter()
        .map(|byte| char::from(ALPHABET[usize::from(byte % 32)]))
        .collect())
}

/// `typed` as stored: Crockford's upper case without spaces and dashes, `O` as `0`, `I` and `L` as `1`; `None` when it
/// can't be a code.
fn normalized(typed: &str) -> Option<String> {
    let code: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect();

    (code.len() == LENGTH && code.bytes().all(|byte| ALPHABET.contains(&byte))).then_some(code)
}

#[cfg(test)]
mod tests {
    use super::{RecoveryCodes, normalized, random_code};

    #[test]
    fn o_and_zero_are_the_same() {
        assert_eq!(normalized("o1abcd-efghjk-mnpqrs"), normalized("01ABCD-EFGHJK-MNPQRS"));
        assert_eq!(normalized("I1ABCD EFGHJK MNPQRS"), normalized("11abcd-efghjk-mnpqrs"));
        assert_eq!(normalized("L1ABCDEFGHJKMNPQRS").as_deref(), Some("11ABCDEFGHJKMNPQRS"));
        assert_eq!(normalized("U1ABCD-EFGHJK-MNPQRS"), None);
        assert_eq!(normalized("01ABCD-EFGHJK-MNPQR"), None);
    }

    #[test]
    fn a_new_code_is_eighteen_characters_of_the_alphabet() {
        let code = random_code().unwrap_or_default();

        assert_eq!(normalized(&code).as_deref(), Some(code.as_str()));
    }

    #[test]
    fn recovery_codes_stay_out_of_debug_output() {
        let codes = RecoveryCodes(vec!["ABCDEF-GHJKMN-PQRSTV".to_owned()]);

        assert_eq!(format!("{codes:?}"), "RecoveryCodes(1 hidden)");
    }
}
