# laravel-rust-authentication

An open-source Laravel for Rust package: sign-in for an application, as Laravel Fortify brings it to Laravel. It covers
login, registration, password reset, email verification and two-factor authentication, with links by mail besides. The crate is meant to be read and reused by others, so it is held to library standards, not application
standards. It follows the `laravel-rust-packages` pattern of all our packages: a headless core, the optional `ui`
feature with the pages, one switch, and the same layout, CI and README as the others.

## Layout

- The crate is the repository root: `src/`, tests of the public API in `tests/` (a test application in
  `tests/common/mod.rs`, its tables in `tests/migrations/`).
- `.agents/skills/` — agent skills (see Skills below).

## Commands

- Lint: `cargo clippy --all-targets --all-features --locked -- -D warnings`, the same without a feature flag for the
  default features, and the core alone with `--no-default-features`
- Test: `cargo test --all-features --locked`, `cargo test --locked` and `cargo test --no-default-features --locked`.
  The tests need PostgreSQL at `DATABASE_URL`, each test on its own copy of the database.
- Format: `cargo fmt --all`
- Docs: `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --features laravel-rust/database-postgres
  --locked` (the package picks no database driver; an application does)
- Package: `cargo package --locked --features ui,laravel-rust/database-postgres` (builds the crate on its own, as
  crates.io will)
- Dependencies: `cargo deny check`; `scripts/deny-like-ci.sh` runs it as CI does (needs Docker).
- Features: `scripts/check-features.sh` lints the library and the tests with every combination of them, as CI's job
  Features does.
- CI's Rust: `scripts/rust-like-ci.sh` runs the Rust, Default features, Core alone, Without passkeys, Features and
  Tests on … jobs with the Rust CI pins (`.github/rust-version`), in Docker, with a PostgreSQL, MySQL and MariaDB of
  its own and SQLite; a newer clippy finds more than an older one. Run it on a clean checkout: `cargo package` refuses
  uncommitted changes.
- US spelling and unused crates: `scripts/check-spelling.sh` and `cargo shear --deny-warnings`, steps of CI's job
  Dependencies, and the first steps of `scripts/rust-like-ci.sh`.
- Frontend (the `ui` pages): `npm ci`, then `npm run types:check`, `npm run check` and `npm test` (Vitest, both
  languages). The props types in `resources/js/wayfinder` come from `wayfinder:generate`; after changing a page's Rust
  type, write them anew with `AUTHENTICATION_BLESS=1 cargo test --all-features --test pages`.
- Oldest framework: CI's `laravel-rust minimum` job lints and tests with the oldest laravel-rust `Cargo.toml` allows.

## Skills

Load the relevant skill under `.agents/skills/` (Claude Code finds them through `.claude/skills`; `skills-lock.json`
pins the ones installed with `npx skills add`):

- `writing-laravel-rust-apps` — locating the version-matched framework docs (`scripts/docs-path.mjs`), structure and
  Rust style. Never guess a Laravel for Rust API from Laravel for PHP.
- `database-and-models`, `auth-and-authorization`, `validation-and-input`, `inertia-frontend`,
  `testing-laravel-rust-apps` — the framework parts this crate builds on.
- `ai-sdk` — agents, tools and embeddings with `laravel::ai`; this crate uses none of it so far.
- `rust-best-practices` — general Rust: borrowing, errors, clippy, docs.

When skills disagree, the Laravel for Rust skills win for anything the framework covers.

## Rules for the crate

- Follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html) and the
  [Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines/). The public API reads like Laravel's:
  names say the effect, no boolean arguments, every public item documented.
- Lints live in `Cargo.toml` (the Pragmatic Rust Guidelines' set, plus: no `unsafe`, no
  `unwrap`/`expect`/`panic!`/`todo!` outside tests, no `#[allow]`); `lib.rs` adds `missing_docs` and
  `missing_debug_implementations`. Fix a lint rather than silencing it; when silencing is right, use
  `#[expect(.., reason = "..")]`.
- Errors are `laravel::Result`; no panics in library code, also not on input at its edges (a date, an id).
- Security decisions follow NIST SP 800-63B-4 and OWASP ASVS 5.0 (target: level 2). Each one names its source next to
  it, and a deviation says so and why. A security fix comes with a test that fails without it.
- A sign-in path reaches `Auth::login` only through the package's proof that every factor of the account was asked
  for. `Auth::login` is public framework API, so the session check in the `web` group catches what signs in around
  the package; neither replaces the other.
- A setting that can't be read is taken in its safe direction, never in the one that opens something.
- Secrets (codes, tokens, keys, stored hashes) are types whose `Debug` doesn't show them, without `Serialize` or
  `Display`.
- The core knows nothing about the pages: it builds and is tested without `ui`, and everything the pages do is
  reachable as a Rust function, as JSON on the same routes and as a console command.
- The package knows nothing of an application's roles: who may do what, the application answers through the
  package's traits.
- Every new dependency is justified (license, maintenance, why the framework doesn't cover it) in a comment next to
  it; `cargo deny check` stays green.
- No dead code, leftovers or comments that narrate the code; comments only for a non-obvious *why*.
- Every text exists in English and German.
- Semver: anything public (types, functions, routes, page props, translation keys, flag names) changes only in a new
  minor version while the crate is 0.x, with a `CHANGELOG.md` entry that says what an application does about it.
