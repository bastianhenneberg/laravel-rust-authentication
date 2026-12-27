// database/migrations/2027_01_01_000000_move_two_factor_to_the_package.rs
use laravel::crypt;
use laravel::db::{self, Transaction, col, values};
use laravel::time::Timestamp;

/// The column of the framework's second factor, named as the field on the user type.
const COLUMN: &str = "two_factor";

/// What the framework keeps, encrypted, in that column; its recovery codes stay behind.
#[derive(serde::Deserialize)]
struct Enrolled {
    secret: [u8; 20],
    last_step: Option<i64>,
    enabled_at: Timestamp,
}

pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    let with_the_package = db::table("authentication_two_factor")
        .filter(col("confirmed_at").is_not_null())
        .select(["user_id"]);
    let enrolled = db::table("users")
        .filter(col(COLUMN).is_not_null())
        .filter(col("id").is_not_in(with_the_package))
        .select(["id", COLUMN])
        .get::<(i64, String)>()
        .await?;

    for (user_id, encrypted) in enrolled {
        let app = crypt::decrypt::<Enrolled>(&encrypted)?;
        let secret = crypt::encrypt_string(&base32(&app.secret))?;
        let now = Timestamp::from(laravel::now());
        db::table("authentication_two_factor")
            .upsert(
                values! {
                    user_id: user_id,
                    secret: &secret,
                    last_step: app.last_step,
                    confirmed_at: app.enabled_at,
                    created_at: now,
                    updated_at: now,
                },
                ["user_id"],
                values! { secret: &secret, last_step: app.last_step, confirmed_at: app.enabled_at, updated_at: now },
            )
            .await?;
    }

    Ok(())
}

/// The secret as the package keeps it (RFC 4648 §6): five bits a character, without padding for its 160 bits.
fn base32(secret: &[u8; 20]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits: Vec<u8> = secret
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |bit| (byte >> bit) & 1))
        .collect();

    bits.chunks(5)
        .map(|five| five.iter().fold(0, |value, bit| value << 1 | usize::from(*bit)))
        .map(|value| char::from(ALPHABET[value]))
        .collect()
}
