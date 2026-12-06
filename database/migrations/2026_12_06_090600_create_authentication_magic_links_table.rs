use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_magic_links", |table| {
            // A link to sign in by mail: its token and the cookie of the browser that asked for it, both kept only as
            // SHA-256, and the address it went to, which must still be the account's when it is used...
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("token_hash").length(64).unique();
            table.string("browser_hash").length(64);
            table.string("email");
            table.timestamp("expires_at");
            table.timestamp("used_at").nullable();
            table.timestamp("created_at");
            table.index(["user_id"]);
            table.index(["expires_at"]);
        })
        .await
}
