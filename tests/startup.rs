//! The application doesn't start with a setup the package can't work in.

mod common;

use laravel::config::cache::StoreConfig;

#[laravel::test]
async fn boot_refuses_a_cache_store_of_one_process() -> laravel::Result<()> {
    let app = common::application()
        .with_envs([("APP_ENV", "production"), ("CACHE_STORE", "memory")])
        .create();

    let error = app
        .boot()
        .await
        .expect_err("a production app on a memory cache doesn't start");
    assert!(error.to_string().contains("lives in one process"), "{error}");
    // A setup that can't work is no answer to a request: the framework would show an abort's message to a visitor.
    assert!(!error.type_name().ends_with("HttpError"), "{error:?}");

    Ok(())
}

#[laravel::test]
async fn boot_refuses_a_cache_store_that_keeps_nothing() -> laravel::Result<()> {
    let app = common::application().with_envs([("CACHE_STORE", "discard")]).create();

    let error = app.boot().await.expect_err("a cache that keeps nothing doesn't start");
    assert!(error.to_string().contains("keeps nothing"), "{error}");

    Ok(())
}

#[laravel::test]
async fn boot_checks_the_first_store_of_a_failover() -> laravel::Result<()> {
    let app = common::application()
        .with_config(|config, _| {
            config
                .cache
                .add_store("first_memory", StoreConfig::failover(["memory", "database"]));
        })
        .with_envs([("APP_ENV", "production"), ("CACHE_STORE", "first_memory")])
        .create();
    assert!(
        app.boot().await.is_err(),
        "the failover keeps what it is given in memory"
    );

    let app = common::application()
        .with_envs([
            ("APP_ENV", "production"),
            ("CACHE_STORE", "failover"),
            ("SESSION_DRIVER", "database"),
        ])
        .create();
    app.boot().await?;

    Ok(())
}

#[laravel::test]
async fn a_memory_cache_is_fine_on_a_developers_machine_and_in_tests() -> laravel::Result<()> {
    for env in ["local", "testing"] {
        let app = common::application()
            .with_envs([("APP_ENV", env), ("CACHE_STORE", "memory")])
            .create();
        app.boot().await?;
    }

    let app = common::application()
        .with_envs([
            ("APP_ENV", "production"),
            ("CACHE_STORE", "database"),
            ("SESSION_DRIVER", "database"),
        ])
        .create();
    app.boot().await?;
    common::create().boot().await?;

    Ok(())
}

#[laravel::test]
async fn boot_refuses_sessions_outside_the_database_on_a_server() -> laravel::Result<()> {
    for driver in ["file", "cookie"] {
        let app = common::application()
            .with_envs([
                ("APP_ENV", "production"),
                ("CACHE_STORE", "database"),
                ("SESSION_DRIVER", driver),
            ])
            .create();

        let error = app.boot().await.expect_err("sessions outside the database don't start");
        assert!(
            error.to_string().contains("SESSION_DRIVER=database"),
            "{driver}: {error}"
        );
    }

    for env in ["local", "testing"] {
        let app = common::application()
            .with_envs([("APP_ENV", env), ("SESSION_DRIVER", "file")])
            .create();
        app.boot().await?;
    }

    Ok(())
}
