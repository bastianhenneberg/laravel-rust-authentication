# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/) (0.x: a new minor version may break).

## [Unreleased]

### Added

- `AuthenticationServiceProvider`, which ends every session the package didn't sign in at its next request, and
  refuses to start on a cache store that keeps nothing or, outside a developer's machine and tests, lives in one
  process, or with sessions outside the database.
- The switch `pages` (`authentication`) and the settings `Methods` (`authentication_methods`), read setting by setting
  and in the safe direction when a setting can't be read; `Methods::loosens` names the changes that open something.
  Its settings are read with functions and changed with `with_…`, which keep registration and email verification
  together.
- `EmailAddress`, an address trimmed, in lower case and with its domain in ASCII, taking only what the framework sends
  mail to and refusing invisible characters, so each mailbox has one account.
