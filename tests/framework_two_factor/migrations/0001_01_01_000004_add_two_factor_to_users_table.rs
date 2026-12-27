use laravel::db::Transaction;

/// The framework's column, as its guide has it.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.text("two_factor").nullable();
        })
        .await
}
