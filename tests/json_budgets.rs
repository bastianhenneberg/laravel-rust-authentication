//! What the security log and the sign-in settings read as JSON, counted for more data too: a query per row would show.

mod common;

use std::sync::{Arc, Mutex};

use common::User;
use laravel::db::{self, values};
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_authentication::Methods;

/// Queries for everyone's log as JSON: the stored settings twice, the reader's second factors, and the page of entries
/// with its count.
const BUDGET_LOG: usize = 5;
/// Queries for the sign-in settings as JSON: the stored settings twice.
const BUDGET_SETTINGS: usize = 2;

/// The statements of the requests `visit` sends, without the cache's sweeps of expired entries, which run by lottery.
async fn statements_of<F: Future<Output = ()>>(visit: impl FnOnce() -> F) -> Vec<String> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    db::listen(move |query| {
        let swept = query.sql.contains("cache_locks") || query.sql.contains("\"expiration\" <=");
        if !swept {
            recorded.lock().unwrap().push(query.sql.clone());
        }
    });
    visit().await;
    let statements = std::mem::take(&mut *seen.lock().unwrap());
    db::listen(|_| {});
    statements
}

async fn failed_sign_in_of(name: &str) -> laravel::Result<()> {
    let user = User::named(name).await?;
    db::table("authentication_events")
        .insert(values! { user_id: user.id, kind: "sign_in_failed", created_at: Timestamp::from(laravel::now()) })
        .await?;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn everyones_log_as_json_reads_as_often_for_four_accounts_as_for_one(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    update!(ada { is_admin: true }).await?;
    db::table("authentication_two_factor")
        .insert(values! { user_id: ada.id, confirmed_at: Timestamp::from(laravel::now()) })
        .await?;
    failed_sign_in_of("Bob").await?;
    // Stored once, as the first request of an installation does; then the reads are counted.
    app.scope(Methods::current).await?;
    let read = async || {
        let log = app
            .get("/admin/security-log")
            .acting_as(&ada)
            .header("accept", "application/json")
            .await;
        log.assert_ok();
        log.json()["data"].as_array().map_or(0, Vec::len)
    };

    let mut entries = 0;
    let alone = statements_of(async || entries = read().await).await;
    assert_eq!(entries, 1);
    for name in ["Cleo", "Dan", "Eve"] {
        failed_sign_in_of(name).await?;
    }
    let with_more = statements_of(async || entries = read().await).await;

    assert_eq!(entries, 4);
    assert_eq!(alone.len(), BUDGET_LOG, "{alone:#?}");
    assert_eq!(with_more.len(), BUDGET_LOG, "{with_more:#?}");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_settings_as_json_read_as_often_changed_as_by_default(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    app.scope(Methods::current).await?;
    let read = async || {
        let settings = app
            .get("/super-admin/authentication")
            .acting_as(&ada)
            .header("accept", "application/json")
            .await;
        settings.assert_ok();
        settings.json()["registration"].as_bool()
    };

    let mut registration = None;
    let as_made = statements_of(async || registration = read().await).await;
    assert_eq!(registration, Some(Methods::default().registration()));
    app.scope(async || Methods::default().with_registration(false).save_without_sudo().await)
        .await?;
    let changed = statements_of(async || registration = read().await).await;

    assert_eq!(registration, Some(false));
    assert_eq!(as_made.len(), BUDGET_SETTINGS, "{as_made:#?}");
    assert_eq!(changed.len(), BUDGET_SETTINGS, "{changed:#?}");

    Ok(())
}
