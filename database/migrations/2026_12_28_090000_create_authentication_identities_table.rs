use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_identities", |table| {
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("provider").length(64);
            // SHA-256 of the provider and the person's key there. The key tells upper from lower case (OpenID Connect
            // Core §2), which a unique index on MySQL and MariaDB doesn't unless its collation is changed...
            table.string("subject_hash").length(64).unique();
            // The address or name at the provider, so the owner recognizes the account: shown, never searched by...
            table.string("shown_as").nullable();
            table.timestamp("created_at");
            table.timestamp("last_used_at").nullable();
            table.index(["user_id"]);
        })
        .await?;

    tx.schema()
        .alter("authentication_accounts", |table| {
            // The digest of a password hash nobody knows the password of, which an account made with a provider gets.
            // Once the account has another hash it has a password...
            table.string("unknown_password_digest").length(64).nullable();
        })
        .await
}
