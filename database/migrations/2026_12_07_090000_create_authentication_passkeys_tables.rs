use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_passkey_handles", |table| {
            // The random user handle (UUID v4) the passkeys of an account carry instead of its key or address (WebAuthn
            // Level 3 §14.6.1): made with its first passkey, so an account without one gets no row...
            table.foreign_id("user_id").primary().constrained().cascade_on_delete();
            table.string("handle").length(36).unique();
        })
        .await?;

    tx.schema()
        .create("authentication_passkeys", |table| {
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            // SHA-256 of the credential ID, to find a passkey by it: an ID may be up to 1023 bytes, more than a unique
            // index takes everywhere...
            table.string("credential_hash").length(64).unique();
            // The passkey as webauthn-rs stores it: its ID and public key, never a secret...
            table.text("passkey");
            table.big_integer("counter").default(0);
            table.string("name").length(100);
            // What the browser said about it: whether it is kept on the authenticator, and whether it is synced to other
            // devices (the backup flags). Shown only, never a reason to let anyone in...
            table.boolean("discoverable").nullable();
            table.boolean("backup_eligible").default(false);
            table.boolean("backup_state").default(false);
            table.timestamp("created_at");
            table.timestamp("last_used_at").nullable();
            table.index(["user_id"]);
        })
        .await
}
