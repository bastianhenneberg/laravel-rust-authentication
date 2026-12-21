//! Tests that need one database or another: each says on stderr when it is skipped.

use std::io::Write;

use laravel::db::{self, Driver};

/// Whether the database holds rows for a transaction, which a test of two changes taking turns needs: SQLite has no row
/// locks, and starts each transaction only once the one before has ended. Elsewhere it says so on stderr, as
/// [`skipped_unless`] does.
pub fn with_row_locks() -> laravel::Result<bool> {
    skipped_unless(
        db::default_connection()?.driver() != Driver::Sqlite,
        "databases with row locks",
    )
}

/// `runs`, saying on stderr, past the test harness's capture, that the test was skipped when it doesn't: so a run on
/// another database doesn't pass the test without anyone seeing that it checked nothing.
pub fn skipped_unless(runs: bool, needs: &str) -> laravel::Result<bool> {
    if !runs {
        let test = std::thread::current().name().unwrap_or("a test").to_owned();
        writeln!(std::io::stderr(), "skipped {test}: it runs on {needs} only")?;
    }

    Ok(runs)
}
