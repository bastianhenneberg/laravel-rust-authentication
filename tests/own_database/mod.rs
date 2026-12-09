use laravel::db::{self, sqlx::AssertSqlSafe};
use laravel::testing::prelude::*;

/// The test application without a copy of the database, whose connection makes and drops [`on_own_database`]'s.
pub fn database_server() -> Application {
    crate::common::application().create()
}

/// The test application on a database of its own, with `envs` besides, made and migrated now and dropped with the
/// returned guard.
///
/// A test's rows roll back on its one connection, where requests at the same moment take turns: these need rows that
/// are committed, so each request runs on a connection of its own.
pub async fn on_own_database(name: &str, envs: &[(&str, &str)]) -> laravel::Result<(Application, OwnDatabase)> {
    let server = db::default_connection()?.outside_transaction();
    server
        .query(AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")))
        .unprepared()
        .await?;
    server
        .query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .unprepared()
        .await?;
    let base = std::env::var("DATABASE_URL").unwrap_or_default();
    let url = format!(
        "{}/{name}",
        base.rsplit_once('/').map_or(base.as_str(), |(server, _)| server)
    );
    let app = crate::common::application()
        .with_envs([("FEATURE_STORE", "database"), ("DATABASE_URL", url.as_str())])
        .with_envs(envs.iter().copied())
        .create();
    app.command("migrate").await.assert_successful();

    Ok((app, OwnDatabase(name.to_owned())))
}

/// The database of [`on_own_database`], which the test drops when it ends.
pub struct OwnDatabase(String);

impl OwnDatabase {
    pub async fn drop_now(self) -> laravel::Result<()> {
        db::default_connection()?
            .outside_transaction()
            .query(AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.0
            )))
            .unprepared()
            .await?;
        Ok(())
    }
}
