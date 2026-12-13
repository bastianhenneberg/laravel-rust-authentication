use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    // The session the remembered browser holds now, kept up to date at its requests: ending that session ends the
    // browser's staying signed in with it, so the cookie can't sign it straight back in...
    tx.schema()
        .alter("authentication_remembered_devices", |table| {
            table.string("session_id").nullable();
        })
        .await
}
