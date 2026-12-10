use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    // The code each link's mail carries besides it, kept as SHA-256 of the asking browser's cookie and the code, which
    // only that browser can make; and its wrong tries, after five of which the code no longer works...
    tx.schema()
        .alter("authentication_magic_links", |table| {
            table.string("code_hash").length(64).nullable();
            table.integer("code_failures").default(0);
            table.index(["browser_hash"]);
        })
        .await?;
    // Wrong codes in a row for the account, from any browser; at 100 its codes no longer sign in until it signs in by a
    // link or a code again...
    tx.schema()
        .alter("authentication_accounts", |table| {
            table.integer("code_failures").default(0);
            table.timestamp("codes_stopped_at").nullable();
        })
        .await
}
