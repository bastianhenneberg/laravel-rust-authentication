# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/) (0.x: a new minor version may break).

## 0.23.3 – 2027-01-02

The console can end everyone's sessions without getting in the way of a change to an account, and a sign-in, a new
password and a second factor still to be set up say more clearly what happened. With `ui`, run
`laravel authentication:ui`, then `laravel wayfinder:generate`.

### Added

- `AuthenticationUser::hold_everyone()`: an application that locks an account's row before it changes what belongs to it
  says here how to lock all of them. `authentication:end-sessions --all` calls it first in its transaction, so it waits
  for a change of one account instead of crossing it: before, the database could cancel either of the two with a
  deadlock. Without it the console ends the sessions as before.
- `AuthenticationServiceProvider::ends_agent_access()`, for an application whose listeners end the tokens and grants of
  an account's agents on `PasswordChanged` and `IdentityUnlinked`: the security page says so before the click, and the
  toast and the mail after it say so, too, in German and English. An application that said so in its own
  `authentication.identities.description` or `authentication.password.description` can drop that text. Without the call
  nothing changes.

### Changed

- Whoever proves to own an account that may not sign in, with its right password, a passkey or a linked account at a
  provider, now reads "This account is deactivated. Ask whoever looks after this application."
  (`sessions::MAY_NOT_SIGN_IN`) instead of the answer to a wrong password. A wrong password, an account locked for new
  devices and one of the most common passwords still get the one answer that tells a guesser nothing. In Rust,
  `login::attempt` answers `Attempted::MayNotSignIn` there, where it was `Attempted::Failed`.
- Signing in to stay signed in holds the account's row while it stores the browser, as every change of an account does.
  On MySQL and MariaDB such a sign-in can answer `409` while `authentication:end-sessions --all` runs, in an application
  whose listener of `SessionsEnded` writes to every account and that gives no `hold_everyone()`.

### Fixed

- An account deleted while it signs in, with its password, a link or code by mail, a passkey, a provider or its second
  factor, gets the answer to a sign-in that failed instead of "500 Internal Server Error" or "404 Not Found", and a
  browser that stayed signed in to it goes on as a guest's.
- A change held back because the account has to set up a second factor first says so in a toast on the package's
  security page; before, the page opened without a word on why the change wasn't made.
- A long title without a space wraps on a phone instead of running out of the page.

## 0.23.2 – 2026-12-30

Signing out everywhere else can end the agents' access too. With `ui`, run `laravel authentication:ui`, then
`laravel wayfinder:generate`.

### Added

- `AuthenticationServiceProvider::offer_ending_agent_access()`: the security page offers, beside "Sign out everywhere
  else", to end the agents' access too, checked unless the owner unchecks it, in German and English. Then
  `DELETE /devices?end_agent_access=1` dispatches `SessionsEnded` for the account in the same transaction as the
  browsers end, for the application's listener to end its tokens and grants, as after `authentication:end-sessions`;
  the toast says so. Whoever took over a session may have let an agent in that would outlive it. Without the call
  nothing changes: the page offers nothing more, and the parameter is ignored.

### Fixed

- An account that has to set up a second factor first and sends a change from a page, such as signing out everywhere
  else, now goes to the setup page instead of seeing "405 Method Not Allowed": the redirect there is `303 See Other`
  after anything but `GET` and `HEAD`, so Inertia's `fetch` follows it with a `GET` and not with the method it sent.

## 0.23.1 – 2026-12-29

The settings page no longer opens again what another super admin closed meanwhile, and a Google address that Google
doesn't host is confirmed by mail before it gets an account. With `ui`, run `laravel authentication:ui`.

### Security

- The settings page no longer opens again what another super admin closed after it was opened. It sent every setting as
  it first showed them, so changing one put the others back: with sudo, registration or a provider was open again.
  Now it sends only what someone changed, and `PUT /authentication` leaves the rest as stored. For a choice among more
  than two it also sends what the page showed (`two_factor_seen`, `magic_link_seen`, `magic_link_minutes_seen`,
  `social_seen`): when another choice is stored by now, the save is refused with
  `settings::CHANGED_MEANWHILE`, and the page shows what applies.
- What a provider says in the address about a sign-in that failed goes into the log as one line of at most 300
  characters: control characters in it could have looked like another entry.
- Signing up with a Google account whose address Google doesn't host (neither Gmail's nor, by its claim `hd`, a
  Workspace's) takes a code from a mail to that address first. Google checks such an address once and calls it verified
  from then on, also when it belongs to someone else by now. Accounts that exist and sign-ups with other providers are
  as before.

### Changed

- Every field of `PUT /authentication` may be left out. A client that sends all of them works as before; one that
  should not undo another's change sends only its own.
- The security page of an account with nothing linked takes a query less, and telling whether an account that waits for
  its first password has one takes none.

### Fixed

- The settings page shows the settings as they were stored after each save, such as the confirmation of addresses that
  comes on with registration.
- An office whose people share one address no longer runs into the limit for confirming a sign-up, opening a sign-in
  link or typing its code after six tries of all of them together: six a minute count for one link, or one browser with
  a code, and 30 for the network, as for the other guest forms.
- An old remember cookie that comes back in several requests at once ends everything once, with one mail, one entry in
  the log and one `RememberedDeviceStolen`, not one for each request.
- An account that got a password while it was at a provider to confirm who it is, is asked for that password, not
  confirmed by the provider (`social::confirm::HAS_PASSWORD`).
- The security page says before the click that unlinking an account at a provider and removing a passkey sign out every
  other browser, not only in the toast after it.
- Unlinking, removing a passkey and ending a browser can't be clicked twice: the second request found nothing left and
  showed a 404 page.

### Documentation

- The error for a user type that still has the framework's second factor names the steps in the guide's order: the
  migration and the user type without the field in one release, `laravel migrate` before its first request.
- The README no longer recommends another package for passkeys alone.

### Upgrading

- With `ui`, run `laravel authentication:ui`: until then the page sends every setting as before.
- A client of its own for `POST /register/social`: an answer of `202` with `{"code_needed": true}` asks for the same
  request with the `code` from the mail. A page of your own reads `code_sent` and shows a field for it.

## 0.23.0 – 2026-12-28

People sign in with a provider such as Google, GitHub or Microsoft, once the super admin switches it on and they linked
their account there. Nothing changes for an application that leaves the providers off.

### Added

- Signing in with a provider, on top of the framework's `laravel::auth::social`: `POST /login/social/{provider}` and
  `GET /auth/{provider}/callback`. Only a linked account signs in, never one with an equal address, and its second
  factor is asked for unless the settings trust the provider. The setting is `Methods::with_social_login` with
  `SocialLogin`, off for every provider until it is switched on.
- Linked accounts: `GET` and `POST /identities` and `DELETE /identities/{identity}` among `account_routes`,
  `identities::of`, and with the `mcp` feature `identities::unlink_by_token`. Linking and unlinking need sudo, are
  logged, mail the owner and dispatch `IdentityLinked` and `IdentityUnlinked`. The last way to sign in stays.
- Signing up with a provider while registration is open, after a page that asks: `GET` and `POST /register/social`.
- An account without a password confirms who it is at its provider, with `POST /confirm-password/social/{provider}` and
  `POST /confirm-password/code`. The guide names what this deviates from.
- `AuthenticationServiceProvider::social_provider` names a provider of the application's own.
- With `ui`, the page `RegisterSocial`, the buttons on the login and the sign-up, the linked accounts on the security
  page, and a choice for each provider in the settings.

### Changed

- **Breaking:** `Methods` is no longer `Copy`, as it holds a choice for each provider, and its `with_…` methods are no
  longer `const`.
- A link to a first password also goes to an account that signed up with a provider and has no password.
- The last passkey of an account that has no other way to sign in can't be removed.
- The mail about a new password names the providers whose accounts are still linked.
- The JSON of `Methods`, and of the event `SettingsChanged`, has a new key `social`.

### Upgrading

- Run `laravel migrate`: a table `authentication_identities` and a column on `authentication_accounts` are new.
- Where the application used a `Methods` after handing it on, write `methods.clone()`; the compiler shows each place.
- A `const` built with the `with_…` methods becomes a function.
- With `ui`, run `laravel authentication:ui` and `laravel wayfinder:generate`. A page of the application's own that
  renders `ConfirmAccess` gets the new fields from `Confirmation::of`.
- `vendor/authentication/RegisterSocial` is a page for someone not signed in yet: where the application lists the pages
  that go without its own layout, add it.
- Without `ui`, serve `/register/social` before switching a provider on while registration is open.
- An audit log that lists the settings should name the new key `social`.
- To offer a provider, set its client ID and secret, such as `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, enter
  `{APP_URL}/auth/google/callback` at the provider, and switch it on in the settings.

## 0.22.0 – 2026-12-27

The package runs on laravel-rust 0.7, checks the sessions an application lets into its `api` routes, and refuses to
start beside the framework's own second factor, which it never asked for.

### Security

- An application that lets its sessions into its `api` routes with the framework's `stateful_api` had them unchecked
  there: a session past its time, one signed in around the package, and one of an account that may no longer sign in
  went on working on those routes, and an account that has to have a second factor got in without one. Both checks run
  in the `api` group now. A request without a session, such as one with a token, passes them without a query.
- An account enrolled with the framework's own second factor (a field `two_factor` on the user type, since laravel-rust
  0.6) signed in through the package with its password alone: the package keeps its second factors itself and never
  asks for the framework's. The application no longer starts with that field, and where a user type implements
  `Authenticatable` by hand and holds such credentials without naming their field, neither a sign-in nor a remember
  cookie lets the account in.
- The mail about a stolen remember cookie and the one about a copied passkey go out also when a listener of
  `RememberedDeviceStolen` or `PasskeyCloneSuspected` fails or the security log can't be written, and a failing listener
  no longer takes the log entry of the stolen cookie back.
- A listener that panics on a wrong password no longer tells a guesser which accounts exist: the answer was `500` for
  those, and `422` for the others. The panic is reported, and the guess counts as before.

### Changed

- **Breaking:** laravel-rust 0.7, and with `ui` laravel-rust-wayfinder 0.6, with `mcp` laravel-rust-mcp-access 0.16.
- **Breaking:** the application doesn't start while its user type has the framework's field `two_factor`.
- `RememberedDeviceStolen` is no longer dispatched in the transaction of its log entry: a listener that fails is
  reported, the entry stays, and the browser with the old cookie is sent to sign in instead of getting a `500`.

### Documentation

- The guide says what of the framework doesn't go with the package: its own API tokens outlive `revoke_everything` and
  ask nothing for `may_sign_in`, `RequirePassword` never opens, and `Auth::logout_other_devices` counts as a new
  password.
- On PostgreSQL the column `ip_address` of the table `sessions` has to be text, not `inet`.

### Upgrading

- Raise laravel-rust to 0.7 and, where the application uses them, laravel-rust-wayfinder to 0.6, laravel-rust-api-tokens
  to 0.11 and laravel-rust-mcp-access to 0.16 in the same step.
- **If the user type has a field `two_factor`**, the application doesn't start any more. Move the enrolled
  accounts over as the guide shows under "Accounts enrolled with the framework", and take the field off: the
  authenticator apps go on working, and the first sign-in with one gives new recovery codes. Move the accounts before
  the new release takes a request: without the field, an account that wasn't moved signs in with its password alone.
- An application that signs a mobile app in as the framework's guide shows (`auth.validate`, then
  `PersonalAccessToken::create`) goes past the package's second factor, lock and log. Let a signed-in person make the
  token in the browser, after `Sudo`.
- **If the application calls `stateful_api`**, a session on an `api` route can end there now, with the answer `401`, and
  an account that has to set up a second factor gets `403` with `two_factor_setup` in the JSON. Let the single-page
  application send the person to sign in, or to set it up, as on the pages.
- A listener of `RememberedDeviceStolen` with `#[listener(at_dispatch)]` that fails no longer undoes the log entry.
- No table and no route parameter of the package changes its name with the framework's plural rules of 0.6, and there is
  no migration to run.
- With `ui`, run `laravel authentication:ui` again: the first line of every page names the version, and
  `assert_ui_current` compares it. The routes haven't changed, so `wayfinder:generate` writes nothing new for them.

## 0.21.0 – 2026-12-26

A passkey the application uses for something other than signing in is no longer reported as unknown, and the package
runs on laravel-rust-mcp-access 0.15.

### Added

- `AuthenticationUser::uses_passkey_elsewhere`: whether a credential ID belongs to a passkey the application uses for
  something else, such as approving payments. It says no unless the application implements it.
- `passkeys::NOT_FOR_SIGNING_IN`, what the person reads who picks such a passkey on the sign-in page, in English and
  German.

### Changed

- **Breaking:** with `mcp`, `ManageProof::by_token` takes the request of laravel-rust-mcp-access 0.15, whose areas are
  the abilities of laravel-rust-api-tokens 0.10.

### Fixed

- Picking a passkey on the sign-in page that the application had made for something else, under the same RP ID, told the
  browser's password manager that the site doesn't know it, and the password manager may delete it then. It took a
  user handle (`user.id`) of 16 bytes, as the package's own have; one of any other length was never reported. For the
  passkeys `uses_passkey_elsewhere` names, the answer comes without `unknown_credential` and the page tells the
  password manager nothing (WebAuthn Level 3 §5.1.10.2). Every other passkey gets the same answer as before.

### Upgrading

- If the application makes passkeys of its own for its RP ID, answer for them; without that nothing changes. The
  credential ID comes as raw bytes, which the browser gives in base64url:

  ```rust,ignore
  // Before: nothing to say, and the password manager could delete the passkey.

  // After
  impl AuthenticationUser for User {
      async fn uses_passkey_elsewhere(credential_id: &[u8]) -> laravel::Result<bool> {
          let credential_id = URL_SAFE_NO_PAD.encode(credential_id);
          db::table("payment_passkeys")
              .filter(col("credential_id").eq(credential_id))
              .exists()
              .await
      }
  }
  ```

  Give these passkeys a user handle (`user.id`) of their own: one made with the handle the package gives the account
  replaces the passkey the person signs in with (WebAuthn Level 3 §5.4).

- With `mcp`, raise laravel-rust-mcp-access to 0.15 and laravel-rust-api-tokens to 0.10 in the same step, and wrap the
  label of each area's ability in `text!`:

  ```rust,ignore
  // Before
  use laravel_rust_api_tokens::Ability;

  Ability::new("accounts", "Accounts")

  // After
  use laravel_rust_api_tokens::{Ability, text};

  Ability::new("accounts", text!("Accounts"))
  ```

- With `ui`, run `laravel authentication:ui` again: the first line of every page names the version, and
  `assert_ui_current` compares it. The routes haven't changed, so `wayfinder:generate` writes nothing new.

## 0.20.0 – 2026-12-25

The package runs on laravel-rust-mcp-access 0.14, and an agent that calls without a token looks after no account.

### Changed

- **Breaking:** with `mcp`, `ManageProof::by_token` takes the request of laravel-rust-mcp-access 0.14. A call through
  an entrance, which comes from an agent without a token, gets no proof, whoever the agent acts as.

### Upgrading

- With `mcp`, raise laravel-rust-mcp-access to 0.14 in the same step; its UPGRADING.md says what changes there. Without
  `mcp` nothing changes.
- With `ui`, run `laravel authentication:ui` again: the first line of every page names the version, and
  `assert_ui_current` compares it. The routes haven't changed, so `wayfinder:generate` writes nothing new.

## 0.19.0 – 2026-12-24

The package's messages are translated by the framework and bring their German, and a failed sign-in counts exactly
once, whatever the application's listeners do.

### Security

- A wrong password or code counts also when a listener of the application fails. Before, a failing listener of
  `SignInFailed` kept wrong passwords from counting, and one of `SecondFactorFailed` kept the second factor from being
  spent, so the lock after 100 wrong tries in a row never came; nor was a known device forgotten after ten.
  The limits by address and time held. The count, the lock and their log entries are now stored first, and each event
  and mail comes after them on its own: one that fails is reported.
- A failing listener no longer changes the answer to a sign-in. It answered `500` for an account that exists and `422`
  for an address without one, and, with a listener of `SignInRefused`, `500` only for the right password of a locked
  account.
- Signing out signs out also when a listener of `SignedOut` fails or the log can't be written. The browser stayed signed
  in before.

### Changed

- **Breaking:** `SignInFailed`, `LockedOut`, `DeviceForgotten`, `SecondFactorFailed`, `SecondFactorSpent`,
  `SignInRefused` and `SignedOut` are dispatched after what they tell of is stored, and an error of their listeners is
  reported instead of answered. `SignedOut` comes once the browser is signed out.
- **Breaking:** the package's messages go through `laravel::lang`, with their English text as the key, and come with a
  German translation. `MESSAGES` is gone, and with it the names such as `validation.authentication_failed`.
- **Breaking:** the mails of a sign-up and of a link to sign in, for an account that chose no language, speak the
  current language: the one the application set with `lang::set_locale`, else `APP_LOCALE`'s. The package no longer
  reads `Accept-Language` itself.
- **Breaking:** `Locale` no longer implements `PrefersLocale` of laravel-rust-localization, which the package no longer
  depends on.
- **Breaking:** with `mcp`, `ManageProof::by_token` takes the request of laravel-rust-mcp-access 0.13.
- The limits count a client by the framework's `ip_network()`. An IPv6 client counts by its /64 as before.
- The package builds on laravel-rust-support 0.2. None of its types are part of the package's API.

### Fixed

- Choosing a first password while an administrator deletes the account could end in a deadlock, and the owner got a
  `500`. The request now takes its turn, and the answer is that the link doesn't work any more. Where the database
  still cancels it for another request, it answers `409`. `authentication:first-password-link` had the same fault.
- `authentication:end-sessions --all` starts over when the database cancels it for a request that writes a session or a
  remembered browser at the same moment, up to three times in all. It stopped with the database's error before, and
  everyone stayed signed in. When the sessions stay busy, it says so.
- A wrong password or code counts once and stands in the security log once, also when the connection to the database
  drops before its reply arrives: laravel-rust 0.5 runs a statement outside a transaction once more then. The entry and
  the count of a wrong password, or of a wrong code of the second factor, are now stored together or not at all.
- The console commands for one account say that no account has the address when it is deleted while they wait for it.
  They ended in `Not Found` before.
- The pages take the application's own wording also from laravel-rust-localization 0.9, which shares every text by its
  whole key. They only found texts shared in groups, as earlier versions share them, and showed the package's wording.

### Upgrading

- Remove the block that registers `laravel_rust_authentication::MESSAGES` with `add_validation_template`, and the
  entries `authentication_…` in your `lang/<locale>/validation.json`. German comes with the package. To keep your own
  wording, or for another language, put the English text in `lang/<locale>.json`; your file wins over the package's.
  `lang/de.json` of the package lists every text.
- In a listener of `SignedOut`, take the account from the event's `user_id`: the request has nobody signed in any more.
- With laravel-rust-localization, raise it to 0.8.1 or later: 0.8.0 doesn't tell the framework the visitor's language,
  and the package's messages would stay in `APP_LOCALE`'s.
- Without it, call `lang::set_locale` in a middleware if your application speaks more than one language. An application
  that did neither sent the two mails above in the browser's language; now they speak `APP_LOCALE`'s.
- In place of `in_locale_of(&locale, …)` with this package's `Locale`, parse `locale.code()`.
- With `mcp`, raise laravel-rust-mcp-access to 0.13 in the same step; its UPGRADING.md says what changes there.
- With `ui`, run `laravel authentication:ui` again: the first line of every page names the version, and
  `assert_ui_current` compares it. The routes haven't changed, so `wayfinder:generate` writes nothing new.

## 0.18.1 – 2026-12-24

### Fixed

- The README's quick start and the guide name version `0.18` of this package. They still named `0.17`, which is built
  for laravel-rust 0.4, so Cargo found no versions that fit together for an application on laravel-rust 0.5.

### Upgrading

Nothing to change in the application's code. With `ui`, run `laravel authentication:ui` again: the first line of every
page names the version, and `assert_ui_current` compares it.

## 0.18.0 – 2026-12-23

The package runs on `laravel-rust` 0.5, with `laravel-rust-localization` 0.8, and with `laravel-rust-wayfinder` 0.5 and
`laravel-rust-mcp-access` 0.12 for the features that use them.

### Upgrading

This release requires laravel-rust 0.5. Upgrade the application to laravel-rust 0.5 first, as its `docs/upgrade.md`
describes, and raise this dependency to `0.18` in the same step, with `laravel-rust-localization` 0.8 and, if the
application uses `mcp`, `laravel-rust-mcp-access` 0.12: an application on laravel-rust 0.5 can't use a package built for
0.4. With `ui`, raise `laravel-rust-wayfinder` to 0.5 as well and run `laravel authentication:ui`. Nothing else changes
in the application.

### Changed

- `authentication:prune` deletes in the command itself again instead of in a task it started for that. laravel-rust
  0.5 keeps large futures off the stack in debug builds, so a scheduled run no longer overflows it.

## 0.17.5 – 2026-12-20

### Added

- `Methods::update` and `Methods::update_without_sudo` store what a closure makes of the sign-in settings as they are
  stored once held, and return what they stored. Two changes of different settings at the same moment, such as two MCP
  tools that each set one, both stay. With `save` and `save_without_sudo`, which store the settings as the request
  read them, the later of the two put back what the earlier changed: logged as opening it after sudo, refused with
  `403` without.

### Upgrading

Nothing to change. Code that reads `Methods::current`, changes some settings and saves them can move to
`Methods::update_without_sudo(|held| …)`, or `Methods::update(|held| …, &sudo, &request)`, so that it keeps what
another save changed meanwhile.

### Documentation

- The guide's link to the licenses of the dependencies leads to its section again.

## 0.17.4 – 2026-12-18

### Documentation

- The README is short: what the package does, a quick start, why to take it instead of the framework's own sign-in, its
  status and a screenshot, with a note at the top that this is a community package, not made by Laravel. The reference
  moved to the guide on docs.rs (`docs/guide.md`, the crate documentation), whose examples compile as doctests; the
  German messages are listed there.
- The crate metadata links the documentation and says it is a community package.
- The quick start first names what the package needs, with Laravel for Rust 0.4 and Rust 1.99, and its steps run in
  the order shown.

### Security

- Requires `laravel-rust-mcp-access` 0.11.2 or newer, with its fixes that keep secrets out of the MCP log. This
  package's own lock file doesn't change an application's: an application whose `Cargo.lock` holds an older version runs
  `cargo update -p laravel-rust-mcp-access`.

## 0.17.3 – 2026-12-18

### Upgrading

Nothing to change. `Methods::save` and `Methods::save_without_sudo` now hold the stored settings until their
transaction ends; a listener of `SettingsChanged` or `SettingLoosened` with `#[listener(at_dispatch)]` runs while they
are held.

### Security

- Saving the sign-in settings holds them, as stored by the `database` feature store, and compares with them as they
  are stored then, not as the request read them before. Two saves at the same moment, by two administrators or with an
  API token, take turns. Before, a save that read the settings before another made them stricter could undo that
  change without a log entry, and with `save_without_sudo` without sudo (OWASP ASVS 6.1.3). `PUT /authentication`
  decides whether a change needs sudo only once the settings are held, and lays the form onto them as stored then: a
  setting the form leaves out stays as the other save stored it.
- Switching two-factor sign-in off and removing the last passkey decide whether the account has to have a second
  factor by the settings as stored at that moment, also when the change starts over after a deadlock, and adding a
  passkey decides whether it is the account's first factor once the account is held.
- A recovery code is spent in the transaction that stores the new code in its place, logs it and dispatches
  `RecoveryCodeUsed`, which holds the account. Before, the code was deleted on its own first: when the log entry
  failed, the code was gone without a replacement, the sign-in that waited for it was forgotten, and every new try
  spent the next code. Now nothing of it stands, and the sign-in still waits.

### Fixed

- A change that holds the account answers `404` when the account was deleted while it waited, and changes nothing.
  Before, it went on, and saving the sign-in settings stored them in the name of an account that was gone.

### Known limitations

- A feature store outside the database, such as `memory` (meant for tests), has no row to hold: there two saves of
  the settings at the same moment aren't held apart, as before.

## 0.17.2 – 2026-12-17

### Upgrading

Nothing to change. Some of the fixes below move events into the transaction of their change. A listener of
`TwoFactorEnabled`, `TwoFactorDisabled`, `RecoveryCodesRegenerated`, `RecoveryCodeUsed`, `PasskeyAdded`,
`PasskeyRemoved` or `PasskeyRenamed` with `#[listener(at_dispatch)]` now runs in that transaction, and a failing one
undoes the change, as the events for an audit log always did. `RememberedDeviceStolen` comes in the transaction of its
log entry, after the sessions and remembered browsers have ended: a failing listener undoes the entry, never the
ending. When the database cancels such a transaction for another request at the same moment, the change starts over,
up to three times in all, and the listener runs again with it: it should only write to the database. The same goes
now for `SessionsEnded` from `authentication:end-sessions <address>`. Queued listeners still run once, after the
commit.

### Security

- `authentication:end-sessions` ends the account's browsers that stay signed in too, in the same transaction, and
  `--all` those of every account. Before, it deleted only the sessions, and a stolen device that stayed signed in came
  back with its remember cookie at its next request, for up to 30 days.
- A change to the second factor, a passkey or the account's devices is written with its security log entry in one
  transaction: switching two-factor sign-in on or off, new recovery codes, adding, removing and renaming a passkey,
  ending a device, every other device or a browser that stays signed in. Before, the entry was written after the
  commit, and when it failed the change stood unlogged, such as two-factor sign-in switched off. The other sessions and
  remembered browsers the change ends end in the same transaction. The mail to the owner goes after the commit: a mail
  that went out isn't taken back.
- When an old remember cookie comes back, the account's sessions and remembered browsers end in a transaction of their
  own, committed before the log entry and `RememberedDeviceStolen` are written in a second: the package answers an
  attack there, nobody tries again, and the thief is out even while the log can't be written. Before, the ending and
  its entry were written one after the other without a transaction.
- Switching two-factor sign-in off ends the account's browsers that stay signed in, as switching it on and removing a
  passkey do. It ended the other sessions before, but a browser that stayed signed in came straight back with its
  cookie.
- The `Debug` output of `LoggedIn`, `LinkToken`, `NewPassword`, `two_factor::Code`, `sudo::Confirm`,
  `registration::Confirmation` and the mails `ResetPasswordLink`, `MagicLinkMail`, `KnownPasswordLink` and
  `ConfirmSignUp` leaves out their cookies, tokens, codes, passwords and links, so a `{:?}` in a log line or an error
  report doesn't show them. Before, `LoggedIn` showed the value of the cookie that keeps a browser signed in for 30
  days.

### Fixed

- On MySQL and MariaDB, switching two-factor sign-in on or getting new recovery codes at the same moment as other
  accounts could end in a `500`. Deleting an account's codes before storing new ones locked the gap in the index where
  its codes would be, which accounts without codes share, and two of them then waited for each other. The codes are
  read and deleted by their keys now, and nothing is deleted for an account without any, in a transaction that holds
  the account's row first. Switching the app on, new recovery codes, the code that replaces a used one, ending devices
  and renaming a passkey also start over after a deadlock, as the other changes to the second factor did, and answer
  `409` after the third try.
- `authentication:end-sessions <address>` holds the account as every other change to it does: with another change of
  the same account at the same moment they take turns, and it starts over after a deadlock. When the account stays
  busy for three tries, `end-sessions` and `reset-two-factor` say so in their own words and change nothing.
- Saving the sign-in settings holds the saver's account first, as every change to it does: the log entry of an opened
  setting needs its row.
- The device key and the password key are compared in constant time, as every other key of the package. Neither was
  open to guessing byte by byte, but a second way to compare keys is one a later change could copy where it matters.

## 0.17.1 – 2026-12-17

### Fixed

- `authentication:prune` gets through when the scheduler runs it in a debug build of laravel-rust 0.4. The scheduler's
  own frames take most of the 2 MiB of a worker or test thread there, and with the pruning on top of them an application
  with more scheduled work could overflow it. The pruning now runs in a task of its own, which starts at the foot of the
  stack, with the command's context and tracing span, and the command waits for it. Release builds and the main thread
  were not affected.

## 0.17.0 – 2026-12-17

Built on laravel-rust 0.4, which closes several request and WebSocket memory amplification paths.

### Upgrading

Requires laravel-rust 0.4. Raise `laravel-rust` to `0.4`, `laravel-rust-localization` to `0.7`, with `ui`
`laravel-rust-wayfinder` to `0.4` and with `mcp` `laravel-rust-mcp-access` to `0.11` in the same step, and follow the
"Upgrading" parts of their changelogs. A new message to translate: `authentication_passkeys_need_server_sessions`.

Signing in and out through the package now also sends the framework's own `LoggedIn`, `UserAuthenticated` and
`LoggedOut` events, which laravel-rust 0.4 dispatches from `Auth::login` and `Auth::logout`; an application's listeners
for them run there too. The package's own events stay as they are. laravel-rust 0.4 checks the expiration date in its
"remember me" cookie; the package never sets that cookie, so nobody it keeps signed in is signed out by the upgrade.

### Changed

- While sessions are kept in their cookie, the framework's default, no passkey ceremony starts: the options for signing
  in, for the second step, for confirming and for adding a passkey answer `409` with the new
  `passkeys::NEED_SERVER_SESSIONS`, before the account's passkeys are looked at, and passkeys can't be switched on.
  The state of a ceremony with a few passkeys outgrows the 4 KB a browser keeps of a cookie; laravel-rust 0.4 answers
  that with an error where 0.3 lost the session silently. On a server the package already needs
  `SESSION_DRIVER=database`, so this concerns a developer's machine and tests. Passkeys already stored can still be
  listed and removed.
- Passkeys on webauthn-rs 0.6.3.

### Tests

- The framework's sign-in events come only once every factor is through: not after the password or a link from the
  mail while a code or a passkey is still asked for. A link without a second factor sends them at once, and confirming
  the password for sudo sends none.
- A sign-in that crosses a password change on SQLite: laravel-rust 0.4 starts each SQLite transaction with
  `BEGIN IMMEDIATE`, so the sign-in waits for the change before it checks the password, and is refused. The test
  expects that there, and checks what it is about on every database: the browser known before doesn't count with the
  new password.
- Staying signed in sets only the package's cookie, never the framework's `remember_web`, both when signing in and
  when the browser comes back.

## 0.16.0 – 2026-12-16

Built on laravel-rust-localization 0.6 and laravel-rust-mcp-access 0.10.

### Upgrading

Raise `laravel-rust-localization` to `0.6` and, with `mcp`, `laravel-rust-mcp-access` to `0.10` in the same step, and
follow the "Upgrading" parts of their changelogs. The package shows their types (`Locale` implements
`PrefersLocale`, `ManageProof::by_token` takes an `McpRequest` and an `McpHolder`), so an application with the older
versions would get two copies of each. Nothing else in the package's API changes.

laravel-rust-mcp-access 0.10 runs a writing tool again when the database ends it for a conflict with another call.
`send_first_password_link` called from such a tool sends its mail once, after the commit, and
`FirstPasswordLinkSent`'s listeners run then, except those with `at_dispatch`. With a cache outside the database a
call run again finds its own window taken and answers `FirstPasswordLink::Wait`.

### Tests

- A remembered browser whose session sudo renewed is noted with the new session: ending that session in the list of
  devices takes the browser's staying signed in along.

## 0.15.1 – 2026-12-15

The budget for new recovery codes counts as 0.15.0 promised, fewer queries on each request, and examples that compile.

### Upgrading

With `ui`, run `laravel authentication:ui` and `wayfinder:generate` again: the security log has a new kind of entry,
`address_confirmed`, which the pages name.

### Added

- `security_log::address_confirmed` and `Kind::AddressConfirmed`: an application logs a new address that its owner
  confirmed by opening the link sent to it, where no sudo is asked for (OWASP ASVS 6.3.7).

### Fixed

- Switching off the authenticator app or removing the last passkey cost the account no set of recovery codes when its
  transaction started over after a deadlock and the cache kept its counts in the database: the canceled transaction
  took the count back, and the next try didn't take it again. The budget is now taken outside the transaction, once,
  with every cache store.
- The startup check refuses a setup the package can't work in with a plain error instead of an HTTP abort.
- The examples of `AuthenticationUser`, `revoke_everything`, `first_password_link_at_console` and the README compile
  and are tested: `AuthenticationUser` showed no `emails_of` and `hidden_accounts`, and `with_auth` takes two
  arguments.

### Performance

- A page reads the account's second factors once: the check for a second factor a manager has to have and the
  confirmation on the page share one query, one query less on every page that shows a `Confirmation`.
- A browser that stays signed in notes which session it holds once for each session instead of on every request.

## 0.15.0 – 2026-12-13

Public API without positional flags, the tests on every database the framework supports, an hourly budget per client
for guessing, and an ended session that stays ended.

### Upgrading

1. Raise this dependency to `0.15`, `laravel-rust-localization` to `0.5`, and with the `mcp` feature
   `laravel-rust-mcp-access` to `0.9`.
2. Run `laravel migrate` before the new version serves requests: a new column,
   `authentication_remembered_devices.session_id`, notes which session a remembered browser holds. Until then every
   request of a remembered browser fails.
3. With `ui`, run `laravel authentication:ui` again: the pages changed.
4. Rename what your code calls:
   - `check_breached_passwords(false)` is `without_breached_password_check()`, and `refuse_unchecked_passwords(true)`
     is `refuse_unchecked_passwords()`.
   - `security_log::Reader::new(..)` is `Reader::account(id)` or `Reader::manager(Option<i64>)`, with `.hiding(..)`
     for the accounts hidden from a manager.
   - `Verified::stay_signed_in` and `SecondFactor::ask` take a `Stay`: `Stay::ThirtyDays` or `Stay::ForTheSession`,
     and `Stay::from_checkbox(bool)` for a form's checkbox.
   - `login::attempt` takes no `Auth` any more, and `Verified::is_known_device` is gone.
5. The translation key `authentication.passkeys.cancelled` is `authentication.passkeys.canceled`: an application that
   overrides it renames its key. (`PasskeyError.message` has said `'canceled'` since 0.14.1.)
6. Translate the new messages `authentication_account_busy` and `authentication_password_too_long`.

### Security

- Ending a session in the list of devices also ends its browser's staying signed in. Before, a browser that stayed
  signed in came straight back with its remember cookie, for up to 30 days (OWASP ASVS 7.5.2).
- Signing in, confirming a password and second-factor codes count 300 tries an hour per client over every address,
  besides the 30 a minute: a client that keeps to the minute gets about 7,200 tries a day instead of 43,200.
- Every stored hash is compared in constant time.
- A token is drawn with an error instead of a panic when the system has no randomness.

### Added

- A change to an account that meets another request's change at the same moment starts over up to three times, and
  then answers `409` with "This account was changed by another request at the same moment. Try again." (German too).
  PostgreSQL and MySQL make the later request wait; SQLite, without row locks, cancels it.
- CI tests on MySQL 8.4, MariaDB 11.8 and SQLite besides PostgreSQL, and checks US spelling and unused crates.
- docs.rs marks what a feature brings, and the examples in the docs compile.

### Changed

- The required second factor redirects only requests for a page; a script or an image gets `403`. In a debug build
  the developer tools under `/_devtools/` stay open.
- A password longer than 72 bytes once normalized gets a message at its field instead of a bare `422`.
- The security log folds the account, browser and address in below what happened on a narrow screen.
- The pages read a Laravel locale with an underscore, such as `pt_BR`, and replace each placeholder by its whole name,
  so `:count` leaves `:counter` alone.
- The READMEs set up in six numbered steps, with migrating, a quick start and updating.

### Fixed

- `laravel authentication:end-sessions` finds an account as signing in does, whatever the case of the address, as
  the other two commands that take an address did already.

## 0.14.2 – 2026-12-13

A security release: upgrade from any 0.13 or 0.14.

### Security

- A wrong password takes as long for an account as for an unknown address. An account without a bcrypt hash, such as
  one that awaits its first password, answered at once, and a password whose NFKC form differs from what was typed
  cost an account two hashes but an unknown address one, so the time told which addresses have an account (OWASP ASVS
  6.3.8). Now the hashing depends only on what was typed: a stand-in hash with the configured rounds takes the place
  of a missing one, and a hash with fewer rounds costs as much as one with the configured rounds. A hash with more
  rounds than configured still takes longer, until its account signs in and it is hashed anew.

### Fixed

- Over HTTPS the list of devices marks this browser among the remembered ones, and `DELETE /devices` keeps it: the
  remember cookie was looked for without its `__Host-` or `__Secure-` prefix, so this browser was never found and
  ended with the others.

## 0.14.1 – 2026-12-12

### Fixed

- The English texts are in US spelling: the hint for a passkey's name (“recognize”) and the message for a passkey that
  wasn't used (“canceled”).

## 0.14.0 – 2026-12-12

The feature `mcp` runs on laravel-rust-mcp-access 0.8. A minor release although nothing else changes:
`ManageProof::by_token` takes its `McpRequest` and `McpHolder`, so the package and the application have to share one
version of it.

### Upgrading from 0.13

1. Raise this dependency to `0.14`; with the feature `mcp`, raise laravel-rust-mcp-access to `0.8` in the same step,
   together with every other package of the application that runs on it (laravel-rust-audit 0.8 and
   laravel-rust-monitor 0.8): with two versions of laravel-rust-mcp-access the application doesn't compile. Its own
   notes say what changes for the endpoint: a client signs in to read and asks for writing when a tool needs it, and a
   refused host or origin gets a JSON-RPC error. The pages stay as they are.

### Changed

- Requires laravel-rust-mcp-access 0.8 with `mcp`.

### Documentation

- Every NIST citation names SP 800-63B-4, each section checked against its text.
- Upgrading from 0.12 points to what laravel-rust-mcp-access 0.7 changes for the endpoint.

## 0.13.0 – 2026-12-12

The code in the mail has eight digits, and the page that takes it has to be written anew: a minor release, as a page
written by 0.12 offers six fields, and the code from the mail no longer signs in there until it is.

### Upgrading from 0.12

1. Raise this dependency to `0.13`; with the feature `mcp`, raise laravel-rust-mcp-access to `0.7` in the same step,
   together with every other package of the application that runs on it (laravel-rust-monitor 0.7 and
   laravel-rust-audit 0.7): with two versions of laravel-rust-mcp-access the application doesn't compile. Its own
   notes say what changes for the endpoint: it answers only for the application's own hosts unless more are named
   with `trust_hosts`, and with `ui` its pages are written anew with `laravel mcp-access:ui`.
2. Run `laravel authentication:ui` again. Until you do, the page of the magic link takes six digits, and the code from
   the mail doesn't sign in there; the link in the same mail still does. The component for a code is `DigitCode` now,
   for the six of an authenticator app as for the eight of a mail; the command removes `SixDigitCode.tsx`, so code of
   the application's own that imports it has to import `DigitCode` with `digits={6}`.
3. A code of six digits mailed before the update no longer signs in. The link in the same mail still does, and every
   link runs out within 15 minutes anyway.

### Semver

A minor release, which 0.x allows to break: the written pages' contract changes (eight digits, `DigitCode` instead of
`SixDigitCode`), and the feature `mcp` requires laravel-rust-mcp-access 0.7, whose `McpRequest` and `McpHolder`
`ManageProof::by_token` takes. Besides, a new public type, `CodesFromMailStopped`. `cargo semver-checks` sees none of
this in the Rust API.

### Security

- The code in the mail with a sign-in link has eight digits instead of six: one guess in a hundred million instead of
  one in a million, at the same limits on tries (NIST SP 800-63B-4 §3.1.3.2 asks for six at least).
- Parallel wrong codes past the hundredth no longer lose the stop of the account's codes from the security log. Each
  of them counted past 100 before any saw exactly 100, so none logged the stop; now every try at or past the limit
  notes the stop in the database, and the one it lets through logs it.

### Added

- The owner gets a mail when 100 wrong codes in a row stop the account's codes from the mail
  (`CodesFromMailStopped`, queued, in German and English), as NIST SP 800-63B-4 §4.5 recommends for an
  authenticator that stops working.

### Changed

- The feature `mcp` requires laravel-rust-mcp-access 0.7.

## 0.12.1 – 2026-12-11

### Fixed

- The sign-in settings show why a change was refused, such as opening a setting without the confirmation, next to the
  save button. The message stood under the second factor, out of sight for whoever had opened the magic link or the
  passkeys further down.

## 0.12.0 – 2026-12-10

The feature `mcp` runs on laravel-rust-mcp-access 0.6. A minor release although nothing else changes:
`ManageProof::by_token` takes laravel-rust-mcp-access's `McpRequest` and `McpHolder`, so the package and the application
have to share one version of it, and with 0.5 here and 0.6 in the application they don't compile together.

### Upgrading

1. With the feature `mcp`, raise this dependency to `0.12` and laravel-rust-mcp-access to `0.6` in the same step.
2. Nothing else changes: the texts, the props and the API are the same.

### Changed

- The feature `mcp` requires laravel-rust-mcp-access 0.6; the README named 0.4 for it, one version behind already.
- The README's examples name version 0.12.

## 0.11.0 – 2026-12-10

The package runs on laravel-rust-localization 0.4, which keeps the texts of a part a build leaves out apart. A minor
release although nothing else changes: the package and the application have to share one laravel-rust-localization,
and with two versions in one build the package's texts silently stay English.

### Upgrading

1. Raise this dependency to `0.11` and laravel-rust-localization to `0.4` in the same step: with this package on one
   version of laravel-rust-localization and the application on another, there are two copies, and the package's
   messages, mails and pages stay English, as it doesn't see the language the application chose.
2. Nothing else changes: the texts, the props and the API are the same.

### Changed

- Requires laravel-rust-localization 0.4.
- The README's examples name version 0.11.

## 0.10.0 – 2026-12-10

A build without the `passkeys` feature no longer shows or saves passkeys as switched on, wherever the setting came from.
A minor release: the settings page's prop `methods` lacks `passkeys` in such a build, and its TypeScript type has it as
optional.

### Upgrading

1. Raise the version to `0.10` in `Cargo.toml`.
2. Run `laravel authentication:ui` for the settings page, which now reads `methods.passkeys` as optional, and
   `wayfinder:generate` for the new type.
3. Code of your own that reads `AuthenticationMethods.passkeys`, or the `passkeys` of `Methods` as JSON, takes a missing
   one as off. `Methods::passkeys` in Rust stays as it was.

### Changed

- Without the feature, `Methods` reads passkeys as off and leaves the field out when serialized, so neither the settings
  page, the JSON client nor an MCP tool shows it; switching them on is refused even where they were stored as on, by a
  build with them or by an application's migration. Saving settings in such a build drops the stored value, so a later
  build with the feature starts with passkeys off.
- In TypeScript, `AuthenticationMethods.passkeys` is optional, as a build without them sends none.
- The README's examples name version 0.10.

## 0.9.0 – 2026-12-10

A build without the `passkeys` feature shows no passkeys on the settings page either.

### Upgrading

Run `laravel authentication:ui` for the settings page: its props have the new `passkeys_built`. A page written by 0.8
keeps working until then; it ignores the prop and shows the passkeys section as before.

### Changed

- The settings page leaves out its passkeys section in a build without the `passkeys` feature, as the sign-in and
  security pages already do, instead of a switch that can't be switched on. Its new prop `passkeys_built` says whether
  the package was built with them; `passkeys_available` stays as it was.
- Its explanation of the second factor mentions passkeys only in a build with them.
- The README's examples name version 0.9.

## 0.8.1 – 2026-12-10

The settings page sets who signs in with a link by mail, and for how many minutes; and that link's mail speaks the
language of the request where the account never chose one.

### Upgrading

1. Run `laravel authentication:ui` for the pages: the settings page has a section for the link by mail.
2. Optionally implement `AuthenticationUser::chosen_mail_locale` and answer `None` for an account that never chose a
   language. Without it, every mail keeps speaking `mail_locale`, as before.

### Added

- The settings page has a section for the link by mail: nobody, accounts with a second factor, or every account, and
  the minutes a link works (5 to 15). It saves through `PUT /authentication` as the JSON client and an MCP tool do, so
  links for every account and more than 10 minutes ask for sudo and go into the security log there too.
- `AuthenticationUser::chosen_mail_locale`, with a default that answers `mail_locale`: `None` lets the mail with a link
  to sign in speak the language of the request that asked for it, since the link and its code work only in that
  browser. That is the language the application's localization chose for the request, or else the one its
  `Accept-Language` asks for first. The answer and its timing stay the same for every address; only the mail, which
  goes to a known account only, changes. Every other mail of the package keeps speaking `mail_locale`: the reset
  link, the notice that an address has an account and every notice about the account. A reset link works in any
  browser, so whoever asks for one doesn't choose its language. The README lists which mail speaks which language.

### Changed

- A sign-up takes the language the application's localization chose for its request, such as by a language switch,
  and the browser's `Accept-Language` only without one.
- `Accept-Language` is matched against the package's two languages as the framework matches it (RFC 4647, by quality,
  cut off at a sane length), instead of looking at the start of its first entry: `en;q=0.2, de` asks for German,
  `dexter` for neither, so English.

### Semver

A patch release: a trait method with a default, new texts of the pages and a new section on one page. `cargo
semver-checks` finds nothing to break.

## 0.8.0 – 2026-12-10

The mail with a sign-in link carries a code of six digits besides it, for a mail read on another device than the one
signing in.

### Upgrading

1. Run `laravel migrate`: a new migration adds the code's columns to `authentication_magic_links` and the count of
   wrong codes to `authentication_accounts`. Links mailed before it have no code and keep working as links.
2. Run `laravel authentication:ui` for the pages: the magic link page takes the code once the browser asked for a
   link, and the security log names the three new entries.
3. Translate the two new messages, `authentication_invalid_magic_code` and `authentication_magic_code_other_browser`
   (the guide on docs.rs has them in German).

### Added

- `POST /magic-link/code` signs in with the code from a link's mail, only in the browser that asked for the link,
  once and for the link's minutes, with the second factor after it as for the link. Five wrong tries spend a link's
  code, 100 in a row stop the account's codes until it signs in again, in any way (NIST SP 800-63B-4 §3.2.2), and a
  client gets six tries a minute. So a guesser gets at most 100 tries between two sign-ins of the owner. The stop
  never touches the link, the password or passkeys. A code is checked against the browser's newest link only, and a
  try runs the same statements whether the address has an account or not. A wrong code is logged beside the answer,
  best effort; the one that stops the account's codes, and the stop, are logged before it. The database keeps the
  code only as SHA-256 together with the asking browser's cookie.
- `magic_link::code::INVALID_CODE` and `magic_link::code::OTHER_BROWSER`, with their names in `MESSAGES`.
- `security_log::Kind::MagicCodeUsed`, `MagicCodeFailed` and `MagicCodesStopped`.
- The magic link page's prop `code`: where the code signs in, once this browser asked for a link.

### Changed

- `MagicLinkMail` carries the code and says to type it only on the application's host, in the browser that just
  asked, and to tell it to no one.
- Signing in, and using a link, start the account's count of wrong codes anew.
- `magic_link` is a folder now (`src/magic_link/mod.rs`), with `code` beside it; its public items stay where they
  were.
- `magic_link::show`, the page's handler with the `ui` feature, takes the request besides the links, to see whether
  the browser asked for a link. An application that mounts the pages through `routes` changes nothing.

### Semver

A minor release, which 0.x allows to break: `magic_link::show` takes one parameter more (`cargo semver-checks`
names it as the only break). Besides, a new route, new public items, new variants of the non-exhaustive `Kind`, a new
page prop and a migration.

## 0.7.0 – 2026-12-09

The package runs on laravel-rust 0.3, whose own database drivers replace sqlx.

### Upgrading

1. Upgrade the application to laravel-rust 0.3 first, as its `docs/upgrade.md` describes, and raise this dependency
   to `0.7` in the same step: the earlier releases of this package need laravel-rust 0.2.
2. Nothing changes in how you use the package. Its migrations take the framework's renamed `Transaction`
   and run unchanged, under the names they had, so `laravel migrate` runs none of them again. A login or form
   sent from another site is now refused with the framework's `403` and the header `X-CSRF-Error: token-mismatch`
   instead of `419`.

### Added

- `Locale` implements laravel-rust-localization's `PrefersLocale`, so `in_locale_of(&user.mail_locale(), …)` runs
  work of your own, such as a mail, in the language of an account.

### Changed

- Requires laravel-rust 0.3, laravel-rust-localization 0.3, and with their features laravel-rust-mcp-access 0.5 and
  laravel-rust-wayfinder 0.3.
- `unicode-normalization` and `unicode-properties` no longer come with the framework, which brought them through
  sqlx; they are two crates more in your tree.
- Whom the sign-in limits count, an IPv6 client by its /64, comes from `laravel-rust-support`, which all of this
  author's packages share. Its key writes the /64 the shortest way (`2001:db8::/64` instead of `2001:db8:0:0::/64`), so
  the limits of an IPv6 client running at the moment of the upgrade start again once.
- The SHA-256 in hex of a device cookie's password digest, of a registration link and of a passkey's credential ID
  comes from the same crate, with the same result: stored links, devices and passkeys keep working. `sha2` is no
  longer a dependency of the package, only of its tests.
- `laravel authentication:ui` and `assert_ui_current` come from the same crate, with the same messages in German and
  English. Where they differ: a file the command can't write, read or remove is an error line in the installation's
  language and exit code 1, as a missing component is, instead of failing the command; a file where the command needs
  a folder is named as in the way, instead of failing with "Not a directory"; a package folder that can't be read
  fails `assert_ui_current`, where it was passed over; a page reached through a symbolic link counts as outdated, as
  the command won't write through it.
- A message in the language of an account, such as the hold until a second factor is set up, is matched against the
  languages the application offers through laravel-rust-localization's `in_locale_of`, and falls back to the
  application's default where it doesn't offer the account's language. Outside a request it takes the translator
  from the application and so speaks the account's language there too, where it spoke the installation's before.

### Documentation

- What the application must do itself shows the listener that revokes the API tokens on `PasswordChanged`, which also
  ends the agents laravel-rust-oauth connected.

### Semver

A minor release: the framework's types are part of the public API, and they are those of laravel-rust 0.3. Every
function of the package and its signature stay.

## 0.6.4 – 2026-12-09

### Security

- A client gets 30 tries a minute over every address at `POST /login`, as it already did when asking for a reset link,
  a magic link or a sign-up, so one IP can no longer try leaked pairs on account after account (credential stuffing)
  while only each account's budget slowed it down. The same budget holds for the code of the second factor and for
  confirming the password, over every account. It counts by IP, an IPv6 client by its /64, behind the proxies the
  application trusts; only new devices spend it, so the owner's known browser behind the same IP signs in. A right
  password gives none of it back, since some leaked pairs are right. The answer is the one every limit of the sign-in
  gives: `429` with `Retry-After` for a JSON client, `THROTTLED` on `email` for a browser, the same for an address with
  an account and one without.

## 0.6.3 – 2026-12-09

### Fixed

- The name of a sign-up is refused with `INVISIBLE_CHARACTERS` (`authentication_invisible_characters`) when it holds
  a control character, such as a NUL, or a format character, such as a right-to-left override; the zero width joiner
  and non-joiner stay, as emoji and some scripts need them. Before, a NUL reached the database, which refuses it, and
  a guest's sign-up ended in an internal error, and other such characters became part of the account's name. Add the
  message to your `lang/*/validation.json`; the guide on docs.rs has it in German.

## 0.6.2 – 2026-12-09

### Added

- `AuthenticationServiceProvider::refuse_unchecked_passwords`: while Have I Been Pwned doesn't answer, a new password
  is refused with `UNCHECKED` (`authentication_unchecked_password`), a message to try again in a moment, instead of
  being let through. Off unless switched on, so nothing changes for an application that doesn't ask for it; an
  application that switches it on adds the message to its `lang/*/validation.json`.

### Fixed

- A password hashed anew as it signs in, because hashing got stronger since it was set, is written to `users.password`
  directly, without a model event. Before, it went through the guard's provider, which saves the model and dispatches
  `Updated`, so an audit log showed a guest changing the account's password at every first sign-in after a stronger
  hashing or a move from another system.
- A sign-in with the old password no longer undoes a password set while it signs in. Its stronger hash is written only
  over the hash it checked; before, it replaced whatever was stored, so the old password counted again and the devices
  stayed known.

### Documentation

- The README says that the switch holds `true` or `false`: the framework counts any other stored value as on.
- The README names the `users` table and its `id` and `password` columns among the requirements.

## 0.6.1 – 2026-12-08

### Fixed

- A passkey whose owner finishes adding it while a manager or the console resets the account's second factor no
  longer outlives the reset. Before, it stayed without the account's user handle, so signing in with it found no
  account, and made the account's second factor again; or the recovery codes it brings were stored after the reset
  had taken everything else. Now the passkey and its codes are stored together, either before the reset, which takes
  them along, or not at all: the owner gets `EXPIRED` and starts over.

## 0.6.0 – 2026-12-08

The administration's routes and the account's routes bring their guard with them. An application that mounted
`settings_routes` without a check of its own let everyone signed in change how the whole installation signs in; now
it can't mount them without saying who may.

### Upgrading

1. Raise the dependency to `0.6`. With MCP, rename the feature `mcp-access` to `mcp`, and raise
   laravel-rust-mcp-access to `0.4` and laravel-rust-api-tokens to `0.4` with it.
2. Write `manages_accounts`, if you left it out, and `may_change_sign_in_settings` in your `AuthenticationUser`:

   ```rust,ignore
   impl AuthenticationUser for User {
       // ...

       async fn manages_accounts(&self) -> laravel::Result<bool> {
           self.has_permission(&MANAGE_USERS).await
       }

       async fn may_change_sign_in_settings(&self) -> laravel::Result<bool> {
           Ok(self.is_super_admin)
       }
   }
   ```

3. Take your guards out from in front of the routes:

   ```rust,ignore
   // before
   route.prefix("/profile").middleware(Authenticate).group(laravel_rust_authentication::account_routes::<User>);
   route.prefix("/administration").middleware(Authenticate).group(laravel_rust_authentication::admin_routes::<User>);
   route.prefix("/super-admin").middleware((Authenticate, SuperAdmin)).group(laravel_rust_authentication::settings_routes::<User>);
   // now
   route.prefix("/profile").group(laravel_rust_authentication::account_routes::<User>);
   route.prefix("/administration").group(laravel_rust_authentication::admin_routes::<User>);
   route.prefix("/super-admin").group(laravel_rust_authentication::settings_routes::<User>);
   ```

4. Run `laravel authentication:ui` again with `ui`.

### Added

- `AuthenticationUser::may_change_sign_in_settings`, without a default: who may change how everyone signs in.
- The feature `typescript`: `ts_rs::TS` for the types the routes answer with, without the pages. `ui` brings it along.
- `prune_daily_at` on the provider: when `authentication:prune` runs, 03:05 UTC unless set.

### Changed

- `manages_accounts` has no default any more. It answered no, which was safe; as a required answer it reads in the
  application's code like every other right.
- `account_routes`, `admin_routes` and `settings_routes` mount the framework's `Authenticate`: a guest is sent to the
  login page. `admin_routes` checks `manages_accounts` and `settings_routes` checks `may_change_sign_in_settings`
  before a route reads its input, and both answer `404` to whom they turn away, where `admin_routes` answered `403`.
- The feature `mcp-access` is called `mcp`, as in the other packages of the family.
- The provider schedules `authentication:prune` itself, daily on one runner, so several servers don't prune at once.
  It ran at midnight on every runner before.
- Requires laravel-rust-mcp-access 0.4 with `mcp`.

## 0.5.6 – 2026-12-08

### Fixed

- A manager or the console resetting the second factor while its owner removes the last passkey or switches the app
  off no longer fails one of the two with a database deadlock (`500`). The reset now holds the account's passkeys
  first, as the owner's requests do, so one waits for the other and both answer.

## 0.5.5 – 2026-12-08

Updating from 0.5.4: run `authentication:ui` again, and translate the five new messages under their names (the
README has them in German); until then they show in the application's translation of `authentication_throttled`,
the message every limit had before.

### Security

- New sets of recovery codes and new passwords are rate-limited: one client gets six a minute for an account, and 30
  a minute in all, as the other routes of the account that ask for work. A set costs eight bcrypt hashes and a mail,
  a new password a hash, a question to the breach service and a mail, so a signed-in session could keep the server
  busy before (OWASP ASVS 2.4.1). Every way to a new set shares the budget of sets, which also allows ten an hour for
  the account over every address: `POST /two-factor/recovery-codes`, switching the app on with `PUT /two-factor` (off
  and on again made a set each time, and a right code cleared the budget of codes), and removing the last second
  factor with `DELETE /two-factor` or `DELETE /passkeys/{passkey}`, whose recovery codes go with it so that the next
  factor brings a set (removing the only passkey and adding one again made a set each time, also when both requests
  ran at once). `PUT /password` has six of its own. Too many get `429` with `Retry-After`, a browser the message
  `authentication_requests_throttled`.

### Added

- Messages for a client that has to wait, by what it did too often: `authentication_confirmations_throttled` for
  confirming (sudo, a passkey's confirmation, the first code of an app, a sign-up),
  `authentication_requests_throttled` for asking for work or a mail (a link, a sign-up, a password set with a link,
  a new password, new recovery codes), and `authentication_throttled_one_second`,
  `authentication_confirmations_throttled_one_second` and `authentication_requests_throttled_one_second` for the last
  second. `authentication_throttled` stays the message for signing in.

### Fixed

- Every limit named signing in, also after too many recovery codes, reset links or confirmations, and said "1
  seconds". The message now names what was done too often and says "1 second".
- The security page shows why new recovery codes were refused, such as too many in a minute. Before, the message of
  the button's request stayed hidden.
- Switching two-factor sign-in on and getting new recovery codes hash the codes before the transaction that stores
  them, so it holds its database connection and the account's row only as long as the statements take.

## 0.5.4 – 2026-12-08

Updating from 0.5.3 needs no change in the application.

### Fixed

- Switching two-factor sign-in on and getting new recovery codes answer in about the time of one bcrypt hash instead
  of eight: the eight codes are hashed side by side and stored in one statement. Before, the page showed the setup
  for seconds after the right code, and leaving it meanwhile brought it back still waiting for the first code.

## 0.5.3 – 2026-12-07

Updating from 0.5.2 needs no change in the application but running `authentication:ui` again.

### Fixed

- Asking for a magic link from a browser goes back to the magic link page itself. The page sends no `Referer`, so
  going back led to wherever the session last was, which could be a request that isn't a page.
- Leaving the page a reset link, a sign-up's confirmation link or a magic link opens, by one of its links, loads a
  new page. Before, an Inertia visit kept that page's `Referrer-Policy: no-referrer` for every later page, so a
  redirect back or a form with an error went to the page the session last loaded in full, also in the application.
- A magic link opened in the tab that already shows the magic link page is read at once, without reloading.
- Recovery codes keep each code on one line on narrow screens.
- The documentation of `POST /forgot-password` names the limit it has: one link in 15 minutes per account.

## 0.5.2 – 2026-12-07

Updating from 0.5.1 needs no change in the application.

### Fixed

- After choosing a password with a link, signing in with a magic link or confirming a sign-up, the page's own Inertia
  visit now loads the next page as a new document (`409` with `X-Inertia-Location`). Before, the browser stayed in
  the document of the link's page, whose `Referrer-Policy: no-referrer` then held for every later page, so a
  redirect back, such as after setting up a second factor, landed on the link's page again. A plain form and a JSON
  client get the same answer as before.

## 0.5.1 – 2026-12-07

Updating from 0.5.0 needs no change in the application.

### Added

- Events for an application's audit log, each dispatched in the transaction of its change and only when something
  changed; none of them carries a secret, code or link:
  - `SettingsChanged`, with the sign-in settings `before` and `after`, from the settings page and from
    `Methods::save_without_sudo`.
  - `TwoFactorReset`, when a manager or `authentication:reset-two-factor` resets an account's second factor, with
    whether its app was on, the names of the passkeys that went and how many sessions ended. `TwoFactorDisabled` and
    `PasskeyRemoved` still fire as before.
  - `SessionsEnded` from `authentication:end-sessions`, with `Sessions::Account` or `Sessions::Everyone`.
  - `FirstPasswordLinkSent` from `passwords::send_first_password_link`, `FirstPasswordLinkShown` from
    `passwords::first_password_link_at_console` and `authentication:first-password-link`.

### Changed

- `Methods::save` and `Methods::save_without_sudo` store, log and dispatch in one database transaction, so a failing
  listener of `SettingLoosened` or `SettingsChanged` leaves the settings as they were.
- Resetting a second factor is one transaction: the app's secret, the recovery codes, the passkeys, the sessions and
  the remembered browsers go together or not at all. The owner's mail goes out after it.
- `authentication:end-sessions` and `send_first_password_link` write in one transaction with their events.

### Fixed

- README: resetting a second factor ends the owner's sessions, as it has since 0.4.0; it said they stay.
- Documentation links to items of an optional feature no longer dangle when the feature is off.

## 0.5.0 – 2026-12-07

Updating from 0.4.0: with the feature `mcp-access`, raise laravel-rust-mcp-access to `0.3` and laravel-rust-api-tokens
to `0.3` along with it, and run `laravel migrate` for the column the API tokens gain. Without the feature nothing
changes.

### Changed

- The feature `mcp-access` takes laravel-rust-mcp-access 0.3. `ManageProof::by_token` takes its `McpRequest` and
  `McpHolder`, so this is a breaking release for applications with the feature, though the code doesn't change.

## 0.4.0 – 2026-12-07

Updating from 0.3.0, in the application:

1. `laravel migrate`: passkeys and the accounts' user handles have tables of their own, and until they exist every
   check for a second factor fails.
2. With `ui`, `laravel authentication:ui`: it writes the new `Passkeys.tsx` and `passkey.ts` and the changed `Login.tsx`,
   `TwoFactorChallenge.tsx`, `Security.tsx`, `admin/Settings.tsx`, `ConfirmAccess.tsx`, `EventTable.tsx`, `i18n.ts`
   and `toasts.ts`.
3. With `ui`, `laravel wayfinder:generate`: the pages gain their passkey props, the security log's kinds the four of
   passkeys.
4. Translate the six new messages in `lang/*/validation.json` (README lists them in German).
5. Passkeys are off until the sign-in settings switch them on; `APP_URL` has to be HTTPS with a domain name, or
   localhost while developing.
6. The new default feature `passkeys` brings `webauthn-rs` and with it five crates under MPL-2.0 (`webauthn-rs`,
   `webauthn-rs-core`, `webauthn-rs-proto`, `webauthn-attestation-ca`, `crypto-glue`): a `cargo deny` with a list of
   licenses needs an exception for each, which README's License shows. Or leave passkeys out with
   `default-features = false` (and the features you use), under `[dependencies]` and `[dev-dependencies]` both; the
   pages stay the same, without passkeys in them. The migration of step 1 is needed either way: its tables stay unused
   without the feature, so switching it off or on later needs no migration and loses nothing.

A client of `PUT` on the sign-in settings written for 0.3.0 sends no `passkeys`; the setting keeps its value then.

### Added

- Passkeys (WebAuthn Level 3, through `webauthn-rs`): adding them with a name after sudo, at most 20 an account,
  renaming and removing them (`passkeys::index`, `create`, `store`, `update`, `destroy` among the account's routes);
  signing in with one alone, without an address, from the address field's autofill or a button
  (`passkeys::sign_in::create`, `store`); one in place of the code after the password or a link
  (`passkeys::sign_in::challenge_options`, `challenge`); and sudo with one (`passkeys::confirm_options`, `confirm`).
  A passkey counts as both factors and fulfils `managers_need_second_factor`. A counter that goes back, or that
  another sign-in passed meanwhile, refuses the sign-in and mails the owner. Every new passkey is asked to be one
  the authenticator keeps (`residentKey: "required"`), so security keys sign in without an address too. Removing
  a passkey ends the account's other sessions and forgets its remembered browsers. Signing in with one is
  throttled per passkey and place, and per place. An answer from the page in another site's frame
  (`crossOrigin`) signs nobody in, and a credential ID longer than WebAuthn's 1023 bytes is refused. A passkey's
  name has no control or invisible characters, such as a right-to-left override; the zero width joiners that emoji
  need stay.
- The feature `passkeys`, on by default, for all of this; without it the package has no passkey routes and no
  MPL-2.0 crate, the pages show none, and a passkey left from a build with them counts for nothing; an administrator's
  reset removes it all the same, also of an account with nothing else.
- `Methods::passkeys` and `Methods::with_passkeys`, off by default; the settings page has its switch. `Methods::save`
  and `save_without_sudo` refuse to switch them on with `PASSKEYS_UNAVAILABLE` without the feature, or while `APP_URL`
  can't have passkeys.
- `Factor::Passkey`; the events `PasskeyAdded`, `PasskeyRenamed`, `PasskeyRemoved` and `PasskeyCloneSuspected`;
  `Kind::PasskeyAdded`, `PasskeyRenamed`, `PasskeyRemoved` and `PasskeyCloneSuspected` in the security log, with their
  texts in both languages; the owner's mails on a passkey added, removed and possibly copied.
- `two_factor::has_second_factor`, whether an account has the app or a passkey, and `two_factor::second_factor_since`,
  when each account got its first of them.
- The messages `authentication_passkey_failed`, `authentication_passkey_expired`, `authentication_too_many_passkeys`,
  `authentication_invalid_passkey_name`, `authentication_last_passkey` and `authentication_passkeys_unavailable`.

### Changed

- Everything that asked whether the app is on now asks whether the account has a second factor: the code step after
  the password and after a link, the code with sudo, the rule for managers, the sign-in links for accounts with a
  second factor, and new recovery codes.
- Switching the app off keeps the recovery codes while the account has a passkey, and is allowed while a second factor
  is required, as long as a passkey stays.
- An administrator's reset of the second factor, in the browser or with `authentication:reset-two-factor`, removes
  the account's passkeys too, ends its sessions and forgets its remembered browsers, so whoever signed in with what
  was lost is signed out; its mail says so.
- The code step's page has `app` and `passkey`, the login page and the confirmation `passkey`, the security page
  `passkeys`, the settings page `passkeys_available`.
- The security page's description names how one signs in in general, not the methods one by one.
- Switching the app off holds the account's passkeys while it decides, as removing and adding one do, so the two at
  the same moment never leave an account that must have a second factor without one, nor make 21 passkeys.

### Fixed

- `useTranslation` in `i18n.ts` gives the same functions from render to render, so an effect that depends on them no
  longer starts over with every keystroke.

## 0.3.0 – 2026-12-06

Updating from 0.2.0, in the application:

1. `laravel migrate`: the links to a first password made at the console have a table of their own, and until it
   exists, resetting or changing a password, `revoke_everything` and `authentication:prune` fail.
2. With `ui`, `laravel authentication:ui`: it writes the changed `ResetPassword.tsx`, `i18n.ts` and `EventTable.tsx`.
3. With `ui`, `laravel wayfinder:generate`: the security log's kinds gain `first_password_link_made`.
4. Translate `authentication_invalid_first_password_link` in `lang/*/validation.json` (README lists it in German).

The commands' messages read differently, so a script that reads them needs a look; their exit codes are what to rely
on.

### Added

- A link to an account's first password made at the console, for the first account of a new installation:
  `passwords::first_password_link_at_console`, which takes the command's `Console`, returns a `ConsoleLink`, and the
  command `authentication:first-password-link {email}`. It works once, for `CONSOLE_LINK_MINUTES` (60), on the page of
  a reset link, also while resetting is switched off; the database keeps its token only as SHA-256. A new password,
  `revoke_everything` and `authentication:prune` drop it.
- `Kind::FirstPasswordLinkMade` in the security log, with its text in both languages.
- The page of a link to a first password, mailed or made at the console, says "Set your password" with its own labels:
  the link carries `first=1` in its fragment, which changes only the page's words. The page sends `first` along, and a
  link that no longer works then reads `INVALID_FIRST_PASSWORD_LINK` ("… Ask for a new link."), also while resetting
  is switched off, where a plain reset link still gets `404`.

### Changed

- The commands `authentication:prune`, `authentication:end-sessions`, `authentication:reset-two-factor`,
  `authentication:first-password-link` and `authentication:ui` answer in German where the installation's `APP_LOCALE`
  is `de`, in English otherwise. `authentication:prune` and `authentication:end-sessions` name each count after a
  colon, so no count reads "1 sessions".
- The security log's pages show "—" in the browser column for an entry no browser made, such as at the console, in
  place of "?": its `browser` prop is `null` there.

### Fixed

- `authentication:end-sessions` and `authentication:reset-two-factor` end with exit code 1 when they refuse, without
  the panic message `` `1` isn't an HTTP status code `` after their own.

## 0.2.0 – 2026-12-06

Updating from 0.1.0, in the application:

1. `laravel migrate`: the sign-in links have a table of their own.
2. With `ui`, `laravel authentication:ui`: it writes the new page `MagicLink.tsx` and the changed `Login.tsx`,
   `i18n.ts`, `toasts.ts` and `EventTable.tsx`.
3. With `ui`, `laravel wayfinder:generate`: the new page's props and route functions.

Nothing of 0.1.0 changes: its routes, settings, stored data and public API work as before; links stay off until a
super admin switches them on.

### Added

- Signing in with a link by mail: `POST /magic-link` and `POST /magic-link/redeem`, with the `ui` feature the page
  `GET /magic-link` and a link to it on the login page. The link takes the password's place, never the second factor's;
  it works once, for the minutes the settings say, only in the browser that asked for it, and opening it spends nothing.
  Using one is logged. Its cookie is bound to this host as the others are, and an address gets at most one link a
  minute and five an hour.
- The settings `magic_link` (`MagicLink`: off, with a second factor, everyone) and `magic_link_minutes`
  (`LinkLifetime`, 5–15, default 10), with the loosenings `Loosening::MagicLinkForEveryone` and
  `Loosening::MagicLinkLongerThanRecommended`. While mail doesn't go out, `Methods::in_effect` switches links off.
  `PUT /authentication` takes both; a client that leaves them out, as one written for 0.1.0 does, keeps them as they
  are.
- The README says what the `testing` feature brings serves tests only and may change in any release, outside semantic
  versioning, and that MariaDB needs a `mariadb://` connection URL.
- `Factor::MagicLink`, `Kind::MagicLinkSent`, `Kind::MagicLinkUsed`, the mail `MagicLinkMail` and the messages
  `authentication_invalid_magic_link` and `authentication_magic_link_other_browser`.

## 0.1.0 – 2026-12-06

### Added

- Confirming the password, for sudo and with `passwords::check`, is counted as signing in: 5 tries a minute per
  client, 20 an hour for the account over every IP, or per known device. While new devices are locked out, a new
  device's right password is refused there too.
- Asking for a reset link, resetting and signing up count six a minute per address and client, and 30 a minute per
  client in all; an IPv6 client counts by its /64.
- Over HTTPS the remember and device cookies are named `__Host-…`, or `__Secure-…` with a `SESSION_DOMAIN`. Browsers
  remembered or known under the old names sign in again once.
- Switching resetting by mail back on counts as loosening (`Loosening::PasswordResetOn`). Switching email
  verification off stays open to a token, as it closes registration, the only thing it guards.
- `security_log::address_changed` and `Kind::AddressChanged`: an application logs each address it changes, after
  sudo, under whoever moved someone else's account.
- Resetting the second factor of an account hidden from the manager answers `404`, as for one that doesn't exist.
- The JSON answers without sudo (`423`), without a second factor (`403`) and to a loosening with a token (`403`) come
  in the request's language, as the validation messages do; the one without a second factor, which the package's
  middleware gives before the application sets the request's language, in the account's.
- The `ui` feature: the pages for signing in (login, code step, new recovery code, forgotten password and reset,
  registration and its confirmation), the account's security page and log, everyone's log and the sign-in settings,
  rendered with Inertia, their props typed in Rust for `wayfinder:generate`; `laravel authentication:ui` writes them
  into the application, `assert_ui_current` checks the copy. Wording and toasts in German and English. The reset and
  confirmation pages read their token from the fragment, take it out of the address bar and Inertia's history, and
  send it in the body. The account's pages are kept encrypted in the history and in no cache; signing out drops the
  history's key. The README lists the package's messages in German.
- `settings_routes` (`GET` and `PUT /authentication`), for the installation's super admin; opening a setting asks for
  sudo.
- `DELETE /two-factor-challenge` gives up a sign-in that waits for its code.
- `passwords::send_first_password_link` mails an account an administrator created the link to its first password,
  also while resetting is switched off (`AuthenticationUser::awaits_first_password`); `PasswordChanged::by_link` says
  a new password came by a link from the account's mail.
- `passwords::check`: the password alone, for a package whose interface asks just that, counted toward the lock.
- `sudo::required` and, with `ui`, `security::Confirmation`: the application's own changes ask for the same sudo.
- The login page drops the history's key, so a session ended elsewhere leaves none behind.
- `AuthenticationServiceProvider::mail_works` and `Methods::in_effect`: while the application says mail doesn't go out,
  resetting and registering are off, and the settings page says why.
- `two_factor::enabled_since` (who of a list has a second factor, in one query), `two_factor::status_of` and
  `devices::list` (for a tool without a browser, without secrets).
- Opening registration and switching the mail on a new device off count as loosening (`Loosening::RegistrationOpened`,
  `Loosening::NewDeviceMailOff`): they ask for sudo and are logged.
- 100 wrong codes of a kind from new devices spend it for new devices only: the owner's known devices still sign in
  with the app's codes and the recovery codes, which are no longer deleted.
- A stolen remember cookie ends every session of the account, the thief's too, and a session a remembered browser
  signed in ends with that browser, also when it is ended in the list of devices. Within the minute after a renewal
  the verifier before counts only from the address and with the user agent that renewed it.
- A browser gets a toast after each change, the new recovery codes on the page it goes back to, and the security log as
  a page.
- `AuthenticationServiceProvider`, which ends every session the package didn't sign in at its next request, and
  refuses to start on a cache store that keeps nothing or, outside a developer's machine and tests, lives in one
  process, or with sessions outside the database.
- The switch `pages` (`authentication`) and the settings `Methods` (`authentication_methods`), read setting by setting
  and in the safe direction when a setting can't be read; `Methods::loosens` names the changes that open something.
  Its settings are read with functions and changed with `with_…`, which keep registration and email verification
  together.
- `EmailAddress`, an address trimmed, in lower case and with its domain in ASCII, taking only what the framework sends
  mail to and refusing invisible characters, so each mailbox has one account.
- Signing in with a password: `routes` (`POST /login`, `POST /logout`), `login::attempt` and `Verified::login`, the
  `AuthenticationUser` trait, three budgets for guessing with known-device cookies, a lock on new devices after 100
  wrong passwords in a row, and sessions that end after 12 hours (`sessions_last`) or once `may_sign_in` says no.
- A forgotten password: `POST /forgot-password` and `PUT /reset-password`, with the link's token and address in its
  fragment and the link built from `APP_URL`, the mails `ResetPasswordLink` and `PasswordChangedNotice`, and the event
  `PasswordChanged`.
- A right password at sign-in that is one of the common ones signs nobody in, answers like a wrong one and mails the
  owner a link to choose a new one (`Attempted::KnownToAttackers`, `KnownPasswordLink`); with resetting switched off it
  signs in and is logged. Have I Been Pwned is asked after the response, in a task of the process, about a right
  password only: one it knows is logged, and while resetting is on its session ends on the next request, the browser
  is no longer remembered, the owner gets the same mail and the login page says why.
- `Loosening::SecondFactorOff`: switching the second factor off asks for sudo and is logged; it can't be off while the
  managers need one (`OFF_WHILE_MANAGERS_NEED_IT`).
- `AuthenticationUser::emails_of`: everyone's log names each account by its address, in one query.
- The sudo dialog says when it also asks for a code.
- `AuthenticationUser::hidden_accounts`: everyone's log leaves those accounts out, `?user=` answers `404` for them,
  and both logs leave whoever of them caused an entry unnamed; JSON entries say `by_someone_else`. `?user=` of a key
  without an account answers `404` alike.
- The `testing` feature: `AuthenticationServiceProvider::fake_breach_service` answers every test from a breach service
  that knows no password; `testing::breach_service` and `testing::breached` set a hit or an outage for one test.
- A new reset link replaces a waiting one at the earliest 15 minutes after it went out.
- New passwords refused when common, mostly context words (`AuthenticationUser::name`, `context_words`) or breached
  (Have I Been Pwned's range API, `check_breached_passwords`, fail-open within 1.5 seconds and logged).
- Passwords set in Unicode NFKC and compared as typed, then in NFKC; 15 characters in every mode, 72 bytes at most.
  The lists of common passwords and context words also see a password without spaces and punctuation.
- Registration (`POST /register`, `PUT /register/confirmation`, `AuthenticationUser::register`, `SignUp`, the event
  `Registered`), confirmed with the mailed link and the chosen password; `authentication:prune` also deletes sign-ups
  nobody confirmed for 7 days.
- `revoke_everything` for an account that is deactivated or deleted; a new password also drops a waiting reset link.
  Every security mail names the contact, the sign-up confirmation too.
- Sudo (`POST /confirm-password`, `Sudo`) and a new password chosen by the owner (`PUT /password`).
- The security log (`account_routes`, `admin_routes` for accounts whose `manages_accounts` says so,
  `authentication:prune` every day), written only by the package and read by an application with
  `security_log::visible`, by the same rule as the pages; the events `SignedIn`, `SignInFailed`, `LockedOut`,
  `SignInRefused`, `DeviceForgotten` and `SignedOut`, mails on a sign-in from a new device, on the lock and on a
  forgotten device (`security_contact`), and `authentication:end-sessions`.
- A known device that types ten wrong passwords in a row is forgotten and counts as new.
- Each sign-up waits with its own link, at most three per address, and an address gets at most five mails an hour.
- `POST /forgot-password` looks up the account and queues the mail after the answer.
- Two-factor sign-in with an authenticator app (`account_routes`: `GET`, `POST`, `PUT` and `DELETE /two-factor`,
  `POST /two-factor/recovery-codes`; `routes`: `POST /two-factor-challenge`, `Attempted::SecondFactor`): an encrypted
  160-bit secret, a QR code in SVG, each time step once, wrong codes counted per account and in a row per kind, with a
  warning from five and the kind spent at 100. Recovery codes in Crockford's base32, stored as bcrypt hashes, each
  replaced by a new one shown once when used. Sudo asks an account with a second factor for a code. The mail
  `TwoFactorNotice`, the events `TwoFactorEnabled`, `TwoFactorDisabled`, `RecoveryCodesRegenerated`,
  `RecoveryCodeUsed`, `SecondFactorFailed` and `SecondFactorSpent`.
- `RequireSecondFactor` in the `web` group: an account that has to have a second factor (the setting `Required`, or
  `manages_accounts` while `managers_need_second_factor` is on) reaches only the setup until it has one;
  `two_factor_setup` names the page a browser goes to.
- Resetting another account's second factor: `DELETE /users/{user}/two-factor` among `admin_routes`, after the
  manager's sudo and with a `ManageProof` (`AuthenticationUser::may_manage`), and `authentication:reset-two-factor`.
  `AuthenticationUser::find_by_id` is new and required.
- Codes of the second factor are counted like passwords, per known device or, for new devices, per IP and over all of
  them; only new devices count toward spending a kind, a known device's wrong codes count toward forgetting it. A right
  password no longer starts a device's wrong tries anew while its account still asks for a code.
  `SecondFactorFailed::consecutive` is an `Option`.
- `GET /two-factor` shows a waiting secret only to a session with sudo; the recovery code a browser sees on its next
  page is kept encrypted.
- `Methods::save`, after sudo, logs each change that opens something (`SettingLoosened`); `Methods::save_without_sudo`
  refuses one with `403` (`LOOSENING_NEEDS_SUDO`).
- Staying signed in, per browser (`"remember"` at `POST /login`, `Verified::stay_signed_in`, `LoggedIn::remember`,
  `Factor::RememberedDevice`): 30 days from signing in, a verifier renewed at each use, every remembered browser ended
  when an old one comes back (`StolenRememberCookie`, `RememberedDeviceStolen`), and ended by a new password, a new
  second factor, signing out there or signing in anew there. `SecondFactor::ask` takes whether to stay signed in.
- The account's devices (`account_routes`: `GET /devices`, `DELETE /devices`, `DELETE /devices/{key}`, `DELETE
  /remembered-devices/{id}`): sessions and remembered browsers, ended one by one or all but this one after sudo.
