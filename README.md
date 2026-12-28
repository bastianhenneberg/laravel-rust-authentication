# Laravel Rust Authentication

Sign-in for [Laravel for Rust](https://github.com/laravel/rust-framework) applications: passwords, a second factor,
passkeys, links by mail and providers such as Google, with pages or as JSON.

This is a community package. It is not made, maintained or endorsed by Laravel.

[![crates.io](https://img.shields.io/crates/v/laravel-rust-authentication.svg)](https://crates.io/crates/laravel-rust-authentication)
[![docs.rs](https://img.shields.io/docsrs/laravel-rust-authentication)](https://docs.rs/laravel-rust-authentication)
[![CI](https://github.com/bastianhenneberg/laravel-rust-authentication/actions/workflows/ci.yml/badge.svg)](https://github.com/bastianhenneberg/laravel-rust-authentication/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/crates/l/laravel-rust-authentication.svg)](LICENSE)

[Deutsch](README.de.md)

![An account's security page: a second factor, passkeys and the browsers it is signed in on](https://raw.githubusercontent.com/bastianhenneberg/laravel-rust-authentication/main/docs/images/security-page.png)

- **Login, registration, password reset and email verification**, in the spirit of Laravel Fortify. Registration
  confirms the address before an account exists.
- **A second factor**: an authenticator app with recovery codes, or passkeys (WebAuthn), which also sign in alone.
- **Sign-in links and codes by mail**, for accounts the installation allows.
- **Signing in with Google, GitHub, Microsoft** or a provider of your own, each switched on in the settings. An account
  is linked by its signed-in owner, never by an equal address, and its second factor is still asked for.
- **Sudo**: the sign-in asked again, the password and, where there is one, a code, before a change to what protects
  the account.
- **Remembered browsers**, one cookie per browser; a copied cookie signs the account out everywhere.
- **Limits a guesser can't turn against the owner**, and passwords checked against common ones and data breaches.
- **A security log** for each account and for administrators, and sign-in settings a super admin changes in the
  browser.
- **Pages** for Inertia and React with the `ui` feature; without it, the same routes answer JSON.

Tested on PostgreSQL, MySQL, MariaDB and SQLite.

## Quick start

Laravel for Rust 0.7 · Rust 1.99. You need a database driver, the framework's `features` table
(`laravel::feature::table!()`), which a new application doesn't have, a URL starting with `mariadb://` for MariaDB, and
a user model with an `i64` id (a new application's is `u64`) that implements `AuthenticationUser`, which tells the
package how to find an account and who may manage others. For the pages (`ui`) you need Inertia with React,
`laravel-rust-wayfinder` 0.6 with its provider, the shadcn/ui components `laravel authentication:ui` names, and a
`DataTable` component of your own, handed to the pages with `<AuthenticationUi DataTable={…}>`.

```toml
[dependencies]
laravel-rust-authentication = { version = "0.22", features = ["ui"] }
```

```rust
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
```

```sh
laravel authentication:ui    # writes the pages into resources/js
laravel wayfinder:generate   # writes the pages' prop types
laravel migrate
```

The [guide on docs.rs](https://docs.rs/laravel-rust-authentication) sets everything up step by step: the user, the
account and admin routes, translations, the pages, and what only your application can answer.

## Why this and not the framework's own sign-in

Laravel for Rust 0.7 signs users in, throttles, remembers them, resets passwords, and has a second factor by
authenticator app and a password confirmation. It has no passkeys, no rule for who has to have a second factor, no list
of devices and no security log, and this package adds them. It builds on the framework's session guard, password reset
and hashing, but replaces four parts on purpose:

- **Remembered browsers.** The framework keeps one remember token per account for all of its browsers, for 400 days by
  default. The package keeps one per browser, for 30 days from signing in, with a new secret on every use: a copied
  cookie is noticed, and a single browser can be signed out from the list of devices.
- **Limits on guessing.** The framework's `throttle` counts per address and IP. The package also counts per IP across
  addresses and per address across IPs, and gives a browser that signed in before budgets of its own, so a stranger
  who guesses at an address can't lock its owner out.
- **The second factor.** The package keeps an account's app, passkeys and recovery codes together, asks for them after a
  password and after a link from a mail alike, and spends a factor after 100 wrong codes. An application whose accounts
  use the framework's second factor moves them over first; the guide has the migration.
- **Sudo.** The framework's `RequirePassword` asks for the password. The package's sudo asks for the whole sign-in again,
  the password and, for an account with a second factor, a code or a passkey. An account without a password signs in at
  its provider again; Google and GitHub may let it through there without asking, which the guide names as a deviation.

For passkeys alone, without the rest, take the community package
[`laravel-rust-passkeys`](https://crates.io/crates/laravel-rust-passkeys). For a list of devices with a remember token
per browser on laravel-rust 0.1, there is
[`laravel-rust-device-sessions`](https://crates.io/crates/laravel-rust-device-sessions).

## Status

Early and moving with Laravel for Rust (0.x). A minor version can break your code; every break is listed in the
[CHANGELOG](CHANGELOG.md) with the steps to upgrade. Security fixes go to the latest minor version: report a
vulnerability privately as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). The `passkeys` feature, on by default, brings five crates under MPL-2.0; the
[guide](https://docs.rs/laravel-rust-authentication/latest/laravel_rust_authentication/#licenses-of-dependencies)
names them, and `default-features = false` leaves them out.
