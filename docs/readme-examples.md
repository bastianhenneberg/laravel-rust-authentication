# The README's examples, compiled

The README shows each example as you would write it. Here each one, under the README's section it stands in, has
what it needs around it to compile, in lines starting with `#` that rustdoc hides: `cargo test --doc --features ui`
compiles them, and `tests/readme.rs` checks that both READMEs show the same code as these, the German one with its
comments translated.

## Example 0 – Quick start

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/account.rs"));
# use laravel::Application;
# mod dashboard {
#     pub async fn show() -> &'static str {
#         ""
#     }
# }
# fn main() {
use laravel_rust_authentication::AuthenticationServiceProvider;

Application::configure()
    .with_providers(|providers| {
        // Where a browser goes once signed in.
        providers.add(AuthenticationServiceProvider::<User>::new().home(dashboard::show));
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            // /login, /register, /forgot-password, /two-factor-challenge, /logout and the rest.
            laravel_rust_authentication::routes::<User>(route);
        });
    })
# ;
# }
```

## Example 1 – Register the provider: the provider and the routes

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/account.rs"));
# use laravel::Application;
# mod dashboard {
#     pub async fn show() -> &'static str {
#         ""
#     }
# }
# struct MailStatus;
# impl MailStatus {
#     async fn current() -> laravel::Result<Self> {
#         Ok(Self)
#     }
#     fn is_working(&self) -> bool {
#         true
#     }
# }
# fn main() {
use laravel_rust_authentication::AuthenticationServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(
            AuthenticationServiceProvider::<User>::new()
                .home(dashboard::show)
                .security_contact("it@example.com")
                // Whether mail goes out, such as after a test mail went through.
                // `MailStatus` is your application's own type.
                .mail_works(|| async { Ok(MailStatus::current().await?.is_working()) }),
        );
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            laravel_rust_authentication::routes::<User>(route);
            route.prefix("/profile").group(laravel_rust_authentication::account_routes::<User>);
            route.prefix("/administration").group(laravel_rust_authentication::admin_routes::<User>);
            route.prefix("/super-admin").group(laravel_rust_authentication::settings_routes::<User>);
        });
    })
# ;
# }
```

## Example 2 – Register the provider: the login page

```rust,no_run
# fn main() {
# laravel::Application::configure()
.with_auth(|auth, _| {
    auth.discover("laravel_rust_authentication");
})
# ;
# }
```

## Example 3 – Register the provider: the package's messages

```rust,no_run
# use laravel_rust_localization::LocalizationExt;
# fn main() {
# laravel::Application::configure()
.with_localization_config(|localization| {
    for (name, english) in laravel_rust_authentication::MESSAGES {
        localization.add_validation_template(*name, *english);
    }
})
# ;
# }
```

## Example 4 – Migrate: the features table

```rust,no_run
// database/migrations/2026_01_01_000000_create_features_table.rs
laravel::feature::table!();
# fn main() {}
```

## Example 5 – What only your application knows: a listener

```rust,no_run
# include!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/doctests/account.rs"));
# use laravel::event::{Event, listener};
# use laravel_rust_authentication::events::PasswordChanged;
# impl User {
#     async fn revoke_tokens(&self) -> laravel::Result<()> {
#         Ok(())
#     }
# }
#[listener(at_dispatch)]
pub async fn revoke_tokens_after_a_new_password(event: Event<PasswordChanged>) -> laravel::Result<()> {
    if let Some(user) = User::query().find(event.user_id).await? {
        user.revoke_tokens().await?;
    }

    Ok(())
}
# fn main() {}
```

## Example 6 – Switch it on

```rust,no_run
# async fn example() -> laravel::Result<()> {
laravel::feature::deactivate(laravel_rust_authentication::pages).await?;
# Ok(())
# }
# fn main() {}
```

## Example 7 – Pages: a test that they are current

```rust,no_run
#[test]
fn the_pages_of_the_packages_are_current() {
    laravel_rust_authentication::assert_ui_current("resources/js");
}
# fn main() {}
```
