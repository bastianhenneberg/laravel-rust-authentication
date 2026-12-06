use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_remembered_devices", |table| {
            // A browser that stays signed in: its cookie holds the selector, which finds the row, and a verifier, kept
            // only as SHA-256 and renewed whenever the cookie signs in; the one before stays good for a minute, for
            // requests of the same browser that crossed, from the address and with the user agent that renewed it...
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("selector").length(40).unique();
            table.string("verifier_hash").length(64);
            table.string("previous_verifier_hash").length(64).nullable();
            table.timestamp("renewed_at").nullable();
            table.string("renewed_by_user_agent").nullable();
            table.string("renewed_by_ip").length(45).nullable();
            // The account's device key when it was remembered, which a new password changes...
            table.string("password_key");
            table.string("user_agent").nullable();
            table.string("ip").length(45).nullable();
            table.timestamp("expires_at");
            table.timestamp("last_used_at").nullable();
            table.timestamps();
            table.index(["user_id"]);
        })
        .await
}
