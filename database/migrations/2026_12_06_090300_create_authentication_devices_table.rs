use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_devices", |table| {
            // A known device that typed a wrong password, by the SHA-256 of the random name in its cookie: after ten
            // in a row it is forgotten and counts as new. A new password of the account empties it...
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("device").length(64).unique();
            table.integer("failures").default(0);
            table.timestamp("forgotten_at").nullable();
            table.timestamps();
            table.index(["user_id"]);
        })
        .await
}
