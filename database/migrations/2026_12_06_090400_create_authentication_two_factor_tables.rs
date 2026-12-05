use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_two_factor", |table| {
            table.id();
            table.foreign_id("user_id").unique().constrained().cascade_on_delete();
            // The secret of the authenticator app, encrypted with APP_KEY; and one waiting for its first code while it is
            // set up, so a confirmed secret stays until the new one works...
            table.text("secret").nullable();
            table.text("pending_secret").nullable();
            table.timestamp("confirmed_at").nullable();
            // The last time step a code was accepted for: each one counts once (RFC 6238 §5.2)...
            table.big_integer("last_step").nullable();
            // Wrong codes in a row, of the app and of the recovery codes apart; at 100 that one is spent (NIST SP
            // 800-63B §3.2.2), and only a code of the same kind that works starts the count anew...
            table.integer("totp_failures").default(0);
            table.integer("recovery_failures").default(0);
            table.timestamp("totp_spent_at").nullable();
            table.timestamp("recovery_spent_at").nullable();
            table.timestamp("warned_at").nullable();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("authentication_recovery_codes", |table| {
            // A recovery code: its first four characters find the row, the other fourteen are kept as a bcrypt hash...
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("selector").length(4);
            table.string("verifier");
            table.timestamps();
            table.unique(["user_id", "selector"]);
        })
        .await
}
