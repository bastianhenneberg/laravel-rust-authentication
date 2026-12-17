use laravel::db::{self, Driver};

/// Makes the security log refuse its entries from now on, as a database that fails the write would.
///
/// MySQL and MariaDB commit the test's open transaction at a `DROP TABLE`, after which the changes under test would
/// commit on their own; a temporary table without the log's columns, which commits nothing, stands in front of the
/// log there instead.
pub async fn break_the_security_log() -> laravel::Result<()> {
    match db::default_connection()?.driver() {
        Driver::MySql | Driver::MariaDb => {
            db::query!("CREATE TEMPORARY TABLE authentication_events (id BIGINT)")
                .statement()
                .await?;
        }
        _ => {
            db::query!("DROP TABLE authentication_events").statement().await?;
        }
    }

    Ok(())
}
