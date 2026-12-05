# Laravel Rust Authentication

Sign-in for [Laravel for Rust](https://github.com/laravel/rust-framework) applications, as Laravel Fortify brings it to
Laravel: login, registration, password reset, email verification and two-factor authentication, with passkeys and
magic links besides. [Deutsch](README.de.md)

> **Not released yet.** The crate is being built in the open, step by step; nothing here is on crates.io, and its API
> may still change. This README describes what is there so far.

## What is there

- **A session check.** `Auth::login` is public framework API: application code, another package or the framework's
  remember cookie can sign a user in without the package. The service provider adds a check to the `web` group that
  ends such a session at its next request. A test request signed in with `acting_as` passes.
- **Settings that fail closed.** `Methods` holds what the installation's super admin chose: registration, email
  verification, password reset, a second factor (off, optional, required; required of those who manage others by
  default), magic links (off, only for accounts with a second factor, everyone) and how long they work (5–15 minutes,
  10 by default), passkeys, and a mail on sign-in from a new device. A setting that can't be read is taken in its safe
  direction. `Methods::loosens` names each change that opens something.
- **One address per account.** `EmailAddress` trims and lowercases what it is given and writes an international domain
  in ASCII, so one mailbox has one way of writing it. It takes only addresses the framework sends mail to, and
  refuses lists, quoted local parts and invisible characters such as zero-width spaces or direction marks.
- **A start that refuses a setup it can't work with.** The application doesn't start on a cache store that keeps
  nothing or, outside a developer's machine and tests, lives in one process: a password reset link sent by one process
  must be checked by another. Outside a developer's machine and tests it needs `SESSION_DRIVER=database` too: only a
  session in the database can be ended from elsewhere.

## Requirements

- laravel-rust 0.2, Rust 1.99, PostgreSQL (or another database the framework supports).

## Install

```rust
use laravel_rust_authentication::AuthenticationServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(AuthenticationServiceProvider::<User>::new());
    })
```

## Limitations

- The session check runs in the `web` group. An application that removes it there, or signs users in with a session
  on routes outside the group, isn't protected by it. laravel-rust 0.2 gives a service provider no way to read the
  final middleware at startup, so this can't be checked when the application starts.

## Developing

See `AGENTS.md` for the commands of this repository; CI runs the same steps.

## License

MIT
