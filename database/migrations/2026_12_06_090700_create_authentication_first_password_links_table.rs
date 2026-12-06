use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_first_password_links", |table| {
            // A link to the first password made at the console: its token kept only as SHA-256, and the address it was
            // made for, which must still be the account's when it is used...
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("token_hash").length(64).unique();
            table.string("email");
            table.timestamp("expires_at");
            table.timestamp("created_at");
            table.index(["user_id"]);
            table.index(["expires_at"]);
        })
        .await
}
