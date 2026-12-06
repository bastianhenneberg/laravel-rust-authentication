use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_events", |table| {
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            // Someone else who acted on the account, such as an administrator; gone with their account...
            table.foreign_id("by_user_id").nullable().references("users").null_on_delete();
            // The MCP token they acted with; tokens are revoked rather than deleted with their holder, so no key...
            table.big_integer("by_token_id").nullable();
            table.string("kind").length(40);
            table.string("ip").length(45).nullable();
            table.string("user_agent").length(255).nullable();
            table.timestamp("created_at");
            // Listed per account, newest first, and pruned by age...
            table.index(["user_id", "created_at"]);
            table.index(["created_at"]);
        })
        .await
}
