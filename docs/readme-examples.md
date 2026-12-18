# The README's examples, compiled

The README shows its example as you would write it. Here it has what it needs around it to compile, in lines starting
with `#` that rustdoc hides: `cargo test --doc --features ui` compiles it, and `tests/readme.rs` checks that both
READMEs show the same code, the German one with its comments translated. The guide's examples, in `docs/guide.md`,
are compiled as part of the crate's documentation.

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
