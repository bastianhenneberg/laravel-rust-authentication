use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_sign_ups", |table| {
            // A sign-up nobody confirmed yet: it becomes an account only with the confirmation, so an address someone
            // else typed never holds an account. Each one keeps its own link and password, so a later sign-up for the
            // same address can't spoil an earlier one...
            table.id();
            table.string("email").index();
            table.string("name");
            table.string("password");
            table.string("locale").length(2);
            // The SHA-256 of the token in the mailed link, which works until `link_expires_at`...
            table.string("token_hash").length(64).unique();
            table.timestamp("link_expires_at");
            table.timestamps();
            table.index(["updated_at"]);
        })
        .await
}
