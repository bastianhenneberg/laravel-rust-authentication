use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("authentication_accounts", |table| {
            table.id();
            table.foreign_id("user_id").unique().constrained().cascade_on_delete();
            // Wrong passwords in a row from devices the account never signed in from; at 100 those devices are locked
            // out until a new password is set from the account's mail...
            table.integer("password_failures").default(0);
            table.timestamp("password_locked_at").nullable();
            table.timestamps();
        })
        .await
}
