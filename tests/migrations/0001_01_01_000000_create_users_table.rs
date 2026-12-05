use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.string("password");
            table.boolean("is_active").default(true);
            table.boolean("is_admin").default(false);
            table.string("locale").length(2).default("en");
            table.remember_token();
        })
        .await
}
