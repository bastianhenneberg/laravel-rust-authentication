use std::path::PathBuf;

use laravel::db::{self, AssertSqlSafe, Driver};
use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;

/// The test application without a copy of the database, whose connection makes and drops [`on_own_database`]'s.
pub fn database_server() -> Application {
    crate::common::application().create()
}

/// The test application on a database of its own, with `envs` besides, made and migrated now and dropped with the
/// returned guard: on SQLite a file of its own beside the test database's.
///
/// A test's rows roll back on its one connection, where requests at the same moment take turns: these need rows that
/// are committed, so each request runs on a connection of its own.
pub async fn on_own_database(name: &str, envs: &[(&str, &str)]) -> laravel::Result<(Application, OwnDatabase)> {
    with_own_database(crate::common::application(), name, envs).await
}

/// `application` on a database of its own, as [`on_own_database`] makes one.
pub async fn with_own_database(
    application: ApplicationBuilder,
    name: &str,
    envs: &[(&str, &str)],
) -> laravel::Result<(Application, OwnDatabase)> {
    let base = std::env::var("DATABASE_URL").unwrap_or_default();
    let (database, url) = if driver()? == Driver::Sqlite {
        let (path, options) = base.split_once('?').unwrap_or((base.as_str(), ""));
        let file = PathBuf::from(path.trim_start_matches("sqlite://")).with_file_name(format!("{name}.sqlite"));
        let database = OwnDatabase::File(file);
        database.drop_now_ref().await?;
        let url = format!("sqlite://{}?{options}", database_path(&database));
        (database, url)
    } else {
        let database = OwnDatabase::Server(name.to_owned());
        database.drop_now_ref().await?;
        db::default_connection()?
            .outside_transaction()
            .query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .unprepared()
            .await?;
        let server = base.rsplit_once('/').map_or(base.as_str(), |(server, _)| server);
        (database, format!("{server}/{name}"))
    };
    let app = application
        .with_envs([("FEATURE_STORE", "database"), ("DATABASE_URL", url.as_str())])
        .with_envs(envs.iter().copied())
        .create();
    app.command("migrate").await.assert_successful();

    Ok((app, database))
}

fn database_path(database: &OwnDatabase) -> String {
    match database {
        OwnDatabase::File(file) => file.display().to_string(),
        OwnDatabase::Server(name) => name.clone(),
    }
}

/// The database of [`on_own_database`], which the test drops when it ends.
pub enum OwnDatabase {
    Server(String),
    File(PathBuf),
}

impl OwnDatabase {
    pub async fn drop_now(self) -> laravel::Result<()> {
        self.drop_now_ref().await
    }

    async fn drop_now_ref(&self) -> laravel::Result<()> {
        match self {
            Self::File(file) => match std::fs::remove_file(file) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(laravel::Error::from(error)),
                _ => Ok(()),
            },
            // On Postgres also while connections to it are still open.
            Self::Server(name) => {
                let force = if driver()? == Driver::Postgres {
                    " WITH (FORCE)"
                } else {
                    ""
                };
                db::default_connection()?
                    .outside_transaction()
                    .query(AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}{force}")))
                    .unprepared()
                    .await?;
                Ok(())
            }
        }
    }
}

fn driver() -> laravel::Result<Driver> {
    Ok(db::default_connection()?.driver())
}

/// Waits until at least `count` statements on this database wait for a lock, and fails when they don't within thirty
/// seconds, as long as a busy machine may take: a test that went on without them would prove nothing. SQLite holds no
/// rows and tells no one who waits: there it gives the requests a moment to read, the most that holding back a writer
/// can do.
///
/// Read outside the caller's transaction, so Postgres doesn't answer from the snapshot of its first read. On MySQL and
/// MariaDB a prepared statement that waits for a row lock is in no lock table, only in the processlist as a statement
/// that has run for a second.
pub async fn wait_for_lock_waits(count: i64) -> laravel::Result<()> {
    let watching = db::default_connection()?.outside_transaction();
    let waiting = match watching.driver() {
        Driver::Postgres => {
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
        }
        Driver::Sqlite => {
            laravel::task::sleep(100.milliseconds()).await;
            return Ok(());
        }
        _ => {
            "SELECT count(*) FROM information_schema.processlist \
             WHERE db = database() AND id <> connection_id() AND command IN ('Query', 'Execute') AND time >= 1"
        }
    };
    for _ in 0..1500 {
        if watching.query(waiting).scalar::<i64>().await? >= Some(count) {
            return Ok(());
        }
        laravel::task::sleep(20.milliseconds()).await;
    }

    Err(laravel::abort_with(
        500,
        format!("{count} statements never waited for a lock"),
    ))
}
