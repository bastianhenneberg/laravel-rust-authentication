# Requirements

- laravel-rust 0.7, laravel-rust-localization 0.8.1 or later if the application uses it (0.8.0 doesn't tell the
  framework the visitor's language, and the package's texts would stay in `APP_LOCALE`'s), Rust 1.99, PostgreSQL (or
  another database the framework supports). The tests run on PostgreSQL 18, MySQL 8.4, MariaDB 11.8 and SQLite. For
  MariaDB the connection URL starts with `mariadb://`: with `mysql://` the framework writes MySQL 8's syntax, which
  MariaDB refuses as soon as a setting is saved.
- The accounts in a table `users`, with their ID in `id` and their password hash in `password`: the package's tables
  refer to it, and a password hashed anew as it signs in is written there directly, so nothing that follows the
  account's changes, such as an audit log, takes it for a new one.
- Outside a developer's machine and tests, the framework's table `sessions`, as its guide creates it. On PostgreSQL its
  `ip_address` has to be text, `table.string("ip_address").length(45)`: the list of devices can't read an `inet`.
- With `ui`: `laravel-rust-wayfinder` 0.6 in the application, for the pages' types, and `react` 19 and
  `@inertiajs/react` 3.

| Feature | Default | What it does |
| --- | --- | --- |
| `passkeys` | yes | Passkeys, through `webauthn-rs`, which brings five crates under MPL-2.0 (see [Licenses of dependencies](#licenses-of-dependencies)). Without it the package has no passkey routes, the pages show none, the settings can't switch them on, and a passkey left from a build with them counts for nothing. Its tables stay, so switching the feature off or on needs no migration and loses nothing. |
| `ui` | no | The pages for signing in, the account's security and the settings, rendered with Inertia, and `laravel authentication:ui`. Without it the same routes answer JSON. |
| `typescript` | no | `ts_rs::TS` for the types the routes answer with, prefixed `Authentication`, for an application that writes its own pages against the JSON. `ui` brings it along. |
| `mcp` | no | `ManageProof::by_token`, for an application that offers MCP with `laravel-rust-mcp-access` 0.16: a manager's token that may write sends a link to a first password, as their sudo does in the browser. Loosening a sign-in setting stays in the browser. And `identities::unlink_by_token`: such a token unlinks one of its owner's own accounts at a provider. |
| `testing` | no | For the application's tests, in its `[dev-dependencies]`: `AuthenticationServiceProvider::fake_breach_service`, a Have I Been Pwned that knows no password, `testing::breach_service` and `testing::breached` for a test that needs a hit or an outage, and the security log's stored entries as `security_log::SecurityEvent`, which the application itself only reads through `security_log::visible`. What it brings serves tests only and may change in any release, outside semantic versioning. |

# 1. Install

Add the crate, with the pages if you want them, and its helpers for your tests:

```toml
[dependencies]
laravel-rust-authentication = { version = "0.23", features = ["ui"] }

[dev-dependencies]
laravel-rust-authentication = { version = "0.23", features = ["testing"] }
```

Without passkeys, and so without any MPL-2.0 crate in the tree, in both places, as Cargo would otherwise bring them
back for the tests:

```toml
[dependencies]
laravel-rust-authentication = { version = "0.23", default-features = false, features = ["ui"] }

[dev-dependencies]
laravel-rust-authentication = { version = "0.23", default-features = false, features = ["testing"] }
```

With `ui`, `laravel authentication:ui` writes the pages into `resources/js` once the provider is registered (see
[Migrate](#4-migrate) and [Pages](#pages)).

# 2. Register the provider

Register the provider and mount the routes:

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

With `ui`, also let the framework find the package's login page, so a guest is sent there:

```rust,no_run
# fn main() {
# laravel::Application::configure()
.with_auth(|auth, _| {
    auth.discover("laravel_rust_authentication");
})
# ;
# }
```

The package's messages are English sentences and come with a German translation, which the framework uses while the
current language is German: `APP_LOCALE=de`, or `lang::set_locale("de")` for a request, as a middleware of your
application or laravel-rust-localization calls it. For another language, or your own wording, add the English text to
your application's `lang/<locale>.json`; your file wins over the package's:

```json
{
    "The code is invalid.": "Dieser Code passt nicht."
}
```

[`lang/de.json`](https://github.com/bastianhenneberg/laravel-rust-authentication/blob/main/lang/de.json) lists every
text there is to translate. A message with a number of seconds has a form for each plural category of the language, such
as `one` and `other`.

The pages show these messages as the server sends them, so a language without them shows English. A JSON client
that has to wait gets `429` with the message of what it did too often: signing in, confirming, or asking for work or a
mail.

# 3. Connect users

Implement `AuthenticationUser` for your user type: its address, its name, whether it may sign in, the language of its
mails, how to find it by address and by key, the addresses of a list of accounts in one query (`emails_of`), how to
make an account of a confirmed sign-up, whether it looks after other accounts, which of them it may weaken, and which
accounts are hidden from it (`hidden_accounts`). Which language a mail speaks:

- **The link to sign in** speaks `chosen_mail_locale`. For an account that never chose a language (`None`) it speaks
  the language of the request that asked for it: the one the application chose with `lang::set_locale`, else
  `APP_LOCALE`'s; German for every German, English for any other. The link and its code work
  only in that browser, so the mail speaks to whoever asked. The answer is the same for every address, and as fast.
- **Every other mail of the package** speaks `mail_locale`: the link to reset a password, the notice that an address
  already has an account, and every notice about the account. (The link to a first password goes out in the
  application's own mail, in the language it chooses.) A reset link works in any browser, so whoever asks for one
  doesn't choose its language; what an account without a language gets, such as the installation's language, the
  application says in `mail_locale`.
- **The confirmation of a sign-up** speaks the language of the sign-up's request, which becomes the account's.

`chosen_mail_locale` answers `mail_locale` unless the application implements it, so every mail speaks `mail_locale`
until it does.

# 4. Migrate

With `ui`, write the pages now that the provider is registered, and their props' types:

```sh
laravel authentication:ui
laravel wayfinder:generate
```

The package brings its own migrations, which its provider registers. The pages' switch (see
[6. Switch it on](#6-switch-it-on)) is a feature flag, kept in the framework's `features` table, which a new
application doesn't have. Add a migration for it, unless your application has one already:

```rust,no_run
// database/migrations/2026_01_01_000000_create_features_table.rs
laravel::feature::table!();
# fn main() {}
```

Then migrate, after installing and after every update:

```sh
laravel migrate
```

## Accounts enrolled with the framework

laravel-rust has a second factor of its own since 0.6: a field on the user type, `two_factor` by default, which
`Auth::attempt` asks for. The package keeps its second factors in tables of its own and never asks for the framework's,
so an account enrolled there would sign in with its password alone. An application whose user type has that field
therefore doesn't start with the package.

**Move the accounts before the release without the field takes a request.** Without the field the application starts,
and an account that wasn't moved over signs in with its password alone. In this order nobody gets in that way:

1. Add the migration below, dated after the package's own, and in the same release take the field off the user
   type, with the handlers and pages around the framework's `TwoFactor`. Leave the column in the table.
2. Stop the running release, so nobody enrolls with the framework any more, and run the new release's
   `laravel migrate`.
3. Only then let the new release take requests. Its first sign-in with the app gives an account its recovery codes: the
   framework's have another form and stay behind. The authenticator apps go on working as they are, and an account that
   set one up with the package keeps that one.
4. Drop the column in a later release.

The migration reads what laravel-rust 0.7.0 stores, a form the framework doesn't promise to keep; the package's tests
run it against that version. Try it on a copy of the data first.

The field can have another name, where the user type marks it with `#[auth(two_factor)]`. The error that keeps the
application from starting names it. The column in `users` has the field's name, or the one its `#[column("…")]` gives:
write that into `COLUMN`.

A user type that implements `Authenticatable` by hand can hold the framework's credentials without naming their field
in `TWO_FACTOR_FIELD`. The application starts then, but the package signs none of these accounts in: `POST /login`
answers `500`, a remembered browser stays a guest, and the log says why.

```rust,no_run
// database/migrations/2027_01_01_000000_move_two_factor_to_the_package.rs
use laravel::crypt;
use laravel::db::{self, Transaction, col, values};
use laravel::time::Timestamp;

/// The column of the framework's second factor, named as the field on the user type.
const COLUMN: &str = "two_factor";

/// What the framework keeps, encrypted, in that column; its recovery codes stay behind.
#[derive(serde::Deserialize)]
struct Enrolled {
    secret: [u8; 20],
    last_step: Option<i64>,
    enabled_at: Timestamp,
}

pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    let with_the_package = db::table("authentication_two_factor")
        .filter(col("confirmed_at").is_not_null())
        .select(["user_id"]);
    let enrolled = db::table("users")
        .filter(col(COLUMN).is_not_null())
        .filter(col("id").is_not_in(with_the_package))
        .select(["id", COLUMN])
        .get::<(i64, String)>()
        .await?;

    for (user_id, encrypted) in enrolled {
        let app = crypt::decrypt::<Enrolled>(&encrypted)?;
        let secret = crypt::encrypt_string(&base32(&app.secret))?;
        let now = Timestamp::from(laravel::now());
        db::table("authentication_two_factor")
            .upsert(
                values! {
                    user_id: user_id,
                    secret: &secret,
                    last_step: app.last_step,
                    confirmed_at: app.enabled_at,
                    created_at: now,
                    updated_at: now,
                },
                ["user_id"],
                values! { secret: &secret, last_step: app.last_step, confirmed_at: app.enabled_at, updated_at: now },
            )
            .await?;
    }

    Ok(())
}

/// The secret as the package keeps it (RFC 4648 §6): five bits a character, without padding for its 160 bits.
fn base32(secret: &[u8; 20]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits: Vec<u8> = secret
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |bit| (byte >> bit) & 1))
        .collect();

    bits.chunks(5)
        .map(|five| five.iter().fold(0, |value, bit| value << 1 | usize::from(*bit)))
        .map(|value| char::from(ALPHABET[value]))
        .collect()
}
# fn main() {}
```

# 5. What only your application knows

The package relies on your application for these:

- Never call `Auth::login` itself: the session check ends such a session, but only on its next request.
- Don't sign a mobile app in as the framework's guide shows, with `auth.validate` and `PersonalAccessToken::create`: the
  password alone gives a token there, without the package's second factor, its lock on new devices or an entry in the
  security log, and the token never expires. Let a signed-in person make the token in the browser, after
  [`Sudo`](crate::Sudo).
- Answer `may_sign_in` honestly, for deactivated accounts and accounts no person signs in to.
- Store addresses in lower case, as `EmailAddress` gives them, with an international domain in ASCII: an account
  stored as `ada@exämple.com` isn't found under `ada@xn--exmple-cua.com`. Convert such addresses when moving to the
  package.
- Answer `manages_accounts` and `may_change_sign_in_settings` from the application's own permissions, such as
  `may_change_sign_in_settings` for the super admin alone. Both have no default: the compiler asks for them, and
  `admin_routes` and `settings_routes` answer `404` to whom they turn away.
- Answer `may_manage` by permission and rank, so a manager of users can't reset a super admin; without it, no
  manager resets anyone's second factor. Before a reset, make sure who asks: call them back on a number you know, or
  see them in person. Whoever resets for a stranger hands the account to anyone who knows its password.
- Name the page that sets up a second factor with `two_factor_setup`, or a browser that has to set one up gets `403`.
  With the `ui` feature, where the package's security page (`security::show`) is that page, it says in a toast of the
  type `error` that a change sent before wasn't made.
- Without `ui`: serve `GET /two-factor-challenge`, a page that asks for the code and posts it to
  `POST /two-factor-challenge`, and show the recovery code from `two_factor::challenge::new_recovery_code`, or the
  first set from `two_factor::new_recovery_codes`, on the page after signing in. The `ui` feature brings both pages.
- Tell the package with `mail_works` whether mail goes out, if it can fail: while it says no, resetting and registering
  are off, as their links would never arrive, and the settings page says why. Without it, mail counts as working. It
  is asked on every visit to the sign-in, forgot-password and sign-up pages and their requests, so answer from
  something stored, such as the last test mail, never by sending one.
- Answer `awaits_first_password` with no once the account has a password of its own: listen for `PasswordChanged`
  and clear the application's marker there. Otherwise the first-password link keeps working while resetting is
  switched off.
- Answer `uses_passkey_elsewhere` if the application makes passkeys of its own for its RP ID, such as one that approves
  payments: whether the credential ID, the raw bytes of what the browser gives in base64url, is one of them. The
  browser offers those on the sign-in page too, and without the answer the page tells the password manager that the
  site doesn't know the passkey, if its user handle (`user.id`) has 16 bytes as the package's have; the password
  manager may delete it then (WebAuthn Level 3 §5.1.10.2). The answer tells whoever already has a credential ID that
  the site uses it for something, before anything is signed; it never says whose it is, and nobody guesses an ID, which
  has at least 100 random bits or is encrypted (WebAuthn Level 3 §4). While the application says no, the answer is the
  one for any unknown passkey.
- Give such passkeys a user handle of their own, never the one the package gives the account: a new passkey replaces
  the one with the same user handle on the same device or in the same password manager (WebAuthn Level 3 §5.4), so the
  person loses the passkey they sign in with. The security page also names the passkeys that count under the account's
  handle, and a password manager may delete any other.
- Let no test ask Have I Been Pwned over the network: with the `testing` feature, build the test application's
  provider with `fake_breach_service()`. Switching the check off instead would leave the way through it untested.
- Answer `emails_of` with the addresses of the accounts asked for, in one query: everyone's log names each account by
  it.
- Answer `hidden_accounts` with the accounts a reader may not see, such as the super admins for the administrators
  of a customer: everyone's log leaves them out, `?user=` answers `404` for them as for a key without an account, and
  an entry they caused for someone else no longer names them (`by_user_id`, `by_token_id`), in the browser as in JSON.
  `None` shows every account.
- Load nothing from other hosts on the pages links from a mail open (`/magic-link`, `/reset-password`,
  `/register/confirmation`): no fonts, analytics or scripts from elsewhere. Their token is in the fragment, which the
  page takes out of the address bar at once and no `Referer` carries, but a script from elsewhere could read it first.
- Hold API and MCP tokens to the same second factor: a token whose owner must have one
  (`two_factor::required_for`) and has none (`two_factor::enabled_since`) works no more. The package only guards
  sessions.
- End the application's own tokens where the package ends sessions: listen for `PasswordChanged` with
  `#[listener(at_dispatch)]`, so it runs in the same transaction, and revoke them there. The package knows no
  tokens, and `revoke_everything` doesn't end them either. With `laravel-rust-api-tokens` that is one call, and it
  also ends the agents `laravel-rust-oauth` connected, whose grants live only as long as their token:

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

  Then call `ends_agent_access()` on the service provider, so the security page, the toasts and the mails say so.

  `PasswordChanged` comes for a password changed in the profile and for one chosen through a link, not when
  signing in hashes the same password anew.

  Unlinking an account at a provider (`IdentityUnlinked`) and removing a passkey (`PasskeyRemoved`) end the other
  browsers, and leave the tokens to the application, too: both events come in the same transaction, so the listener
  above fits them as well. Revoke them for an account that is unlinked: whoever took it over at the provider signed in
  with it, and may have made a token. A passkey is mostly removed with a device its owner replaced, and nobody else
  gets hold of its key without that device or the account that syncs it; ending every agent then comes as a surprise.
  Whoever fears theft changes the password as well, which ends the tokens. An account without a password has no such
  way: where the application has those, revoke the tokens for a removed passkey, too, and say so before the click.
- The framework's own API tokens (`auth.tokens()`) are such tokens, too: they outlive `revoke_everything` and a new
  password, and work on for an account whose `may_sign_in` says no, which nothing asks for them. Where the application
  uses them, call `PersonalAccessToken::revoke_all(&user)` in the listener above and beside each `revoke_everything`.
- Two helpers of the framework's guard don't fit with the package. A route behind the framework's `RequirePassword`
  stays shut (`423`, or its confirmation page): the package never notes a password as confirmed there, and
  `Auth::confirm_password`, which would open it, asks for no second factor and counts no guesses. Ask for
  [`Sudo::current`](crate::Sudo::current) instead. And `Auth::logout_other_devices` hashes the password anew, which the package takes for
  a new password: every device is new again and no browser stays signed in, this one included, and the security log has
  no entry. Send `DELETE /devices` of the account's routes instead.
- Change an address only after sudo, confirm the new one with a link sent to it, and tell the old one: the package
  signs in by address but doesn't change it. Log each change with `security_log::address_changed`, which names
  whoever moved someone else's account, and a new address confirmed when its link is opened, without sudo then, with
  `security_log::address_confirmed`. Where an administrator sets an address without a link, the sudo and the mail to
  the old address are all that stand between a stolen session and the account.
- Call `revoke_everything` in the transaction that deactivates or deletes an account.
- Give `hold_everyone` where a listener of `SessionsEnded` writes to every account, such as to end everyone's tokens:
  it locks the rows of all accounts, and `authentication:end-sessions --all` calls it before it ends the sessions. A
  change of one account holds the account first and its sessions after it. In the other order the console and such a
  change wait for each other on a busy installation, and the database cancels one: the console gives up after three
  tries, or the change fails, on MySQL and MariaDB also a sign-in that stays signed in, with `409`.
- A list of accounts reads who has a second factor with `two_factor::enabled_since`, in one query. A tool no browser
  uses, such as one for MCP, reads `two_factor::status_of` and `devices::list`: the status without the secret of a
  waiting setup, the devices without one of them being this browser. Changing them stays in the browser, after sudo.
- Change some of the sign-in settings, such as those a tool for MCP was given, with
  `Methods::update_without_sudo`, or with `Methods::update` after sudo. Its closure gets the settings as they are
  stored once held, so that two changes of different settings at the same moment both stay. `save` and
  `save_without_sudo` store every setting as the request read it, and so put back what another saved since:

  ```rust,no_run
  # async fn example() -> laravel::Result<()> {
  use laravel_rust_authentication::{Methods, TwoFactor};

  let stored = Methods::update_without_sudo(|held| held.with_two_factor(TwoFactor::Required)).await?;
  # let _ = stored;
  # Ok(())
  # }
  # fn main() {}
  ```

# 6. Switch it on

The package's pages answer while the feature flag `authentication` is on, which it is by default. Switch it off,
for an application that signs its users in some other way only, and the routes of `routes::<User>` but
`POST /logout` answer `404`. What protects a session keeps working either way: a session the package didn't sign in
still ends, and the settings stay as they are.

```rust,no_run
# async fn example() -> laravel::Result<()> {
laravel::feature::deactivate(laravel_rust_authentication::pages).await?;
# Ok(())
# }
# fn main() {}
```

# Pages

With the `ui` feature the pages come with the crate: the login, the code step, the new recovery code after signing in
with one, the forgotten password and its reset, registration and its confirmation, the account's security page and
log, everyone's log and the sign-in settings. Run `laravel authentication:ui` after installing and after every update:
it writes them to `resources/js/pages/vendor/authentication` and `resources/js/vendor/authentication`, replacing what
an earlier version wrote, and Vite builds them with your own pages. Check the files in.

The command replaces and removes only files that start with its line `// Generated by laravel-rust-authentication …`.
A file of your own where a page goes, or a symbolic link on the way, stops it before it writes anything, with a
message naming the path; a file of your own in those folders stays where it is.

So that no update goes unnoticed, add a test:

```rust,no_run
#[test]
fn the_pages_of_the_packages_are_current() {
    laravel_rust_authentication::assert_ui_current("resources/js");
}
# fn main() {}
```

The pages read their props from `@/wayfinder/pages`, which `laravel wayfinder:generate` writes from the package's Rust
types; their names begin with `Authentication`. They import shadcn/ui's components `alert`, `badge`, `button`,
`checkbox`, `field`, `input`, `input-otp`, `label`, `radio-group` and `switch` from `@/components/ui`. While one is
missing, the command writes nothing and names the ones to add.

The lists are drawn by your application's table, so they look like all of your lists: render the package's pages
inside `AuthenticationUi` and hand it your table, and your logo for the pages a guest sees.

```tsx
import { AuthenticationUi } from '@/vendor/authentication/ui';

<AuthenticationUi DataTable={DataTable} Logo={AppLogo}>{page}</AuthenticationUi>
```

`DataTable` takes `AuthenticationTableProps` from the same file: columns, rows, a label, the text for no rows and the
links to the pages before and after.

The reset and confirmation links carry their token in the URL's fragment, which no server and no `Referer` sees. Their
pages read it in the browser, take it out of the address bar and Inertia's history entry and send it in the request's
body; the server answers those pages with `Referrer-Policy: no-referrer` besides.

The account's pages, which can hold recovery codes or the secret of an authenticator app, are kept encrypted in the
browser's history and in no cache (`Cache-Control: no-store`), and signing out drops the history's key, so the back
button after signing out shows none of them. Inertia encrypts with the browser's Web Crypto API, which works only over
HTTPS and on `localhost`.

After a change the package flashes a toast, `flash.toast`, whose `message` is a key of its wording, such as
`authentication.toasts.password_changed`. The wording of the toasts alone is in `@/vendor/authentication/toasts`
(`toasts`, by language), small enough to load with every page. The package brings its wording in German and English
(`vendor/authentication/i18n`); any text can be overridden under the same key in the translations your pages share. An
application whose listeners end the tokens and grants of the account's agents on `PasswordChanged` and on
`IdentityUnlinked` calls `ends_agent_access()` on the service provider: the security page then says so before the click,
and the toast and the mail after it do, too. One that ends them for a removed passkey as well says so in its own
`authentication.passkeys.description`.

# What it does

- **Signing in with a password.** `POST /login` and `POST /logout` (`routes::<User>`). A browser goes back to the page
  it was sent to the login from, if it is one of the application's own, or else home; a JSON client gets `204`. Every
  failure gets one answer, so it tells a guesser nothing: an unknown address, a wrong password and a locked account
  alike. Only whoever types the right password of an account that may not sign in, or proves to be its owner with a
  passkey or at a provider, learns that it is deactivated (`MAY_NOT_SIGN_IN`). A failure also takes as long: an unknown
  address, an account without a password hash and one hashed with fewer rounds cost the same hashing as a wrong password
  (OWASP ASVS 6.3.8). Only a hash with more rounds than configured, left from before the rounds were lowered, takes
  longer until its account signs in again and is hashed anew. In Rust: `login::attempt` gives a `Verified` only after
  every factor of the account, and only `Verified::login` signs in.
- **Four budgets for guessing**, counted before the password is hashed: 5 a minute per address and IP, 30 a minute and
  300 an hour per IP over every address (an IPv6 client by its /64), so one client can't try leaked pairs on account
  after account, 20 an hour per address over every IP, and 20 an hour per known device. A right password gives back only
  the first: some leaked pairs are right. A browser that signed in to the account keeps an encrypted device cookie,
  bound to the account and its current password, and has budgets of its own, so a stranger can't hold up the owner's
  browser (OWASP device cookies). A known device that types a wrong password ten times in a row is forgotten and counts
  as new from then on, toward the 100 below: a stolen cookie can't guess without end. The owner gets a mail, and the log
  an entry.
- **At most 100 wrong passwords in a row** for an account from new devices (NIST SP 800-63B-4 §3.2.2). Then the password
  signs in only on devices the account knows, until a new password is set from its mail; the owner gets a mail. The
  count is atomic, so parallel guesses each count. A right password refused because new devices are locked out gets the
  same answer as a wrong one. The log records it, as it does the right password of an account that may not sign in, and
  the event `SignInRefused` fires, because someone knows the password.
- **Sessions that end.** 12 hours after signing in, however busy (`sessions_last`), and on the next request once
  `may_sign_in` says no, such as for a deactivated account; then the login page tells the browser why, once. Where the
  application ended the session itself, with `revoke_everything`, the next try to sign in says so instead. A session
  idle longer than `SESSION_LIFETIME` ends before.
- **Staying signed in, per browser.** With `"remember": true` at `POST /login` (also through the code step), the
  browser stays signed in for 30 days from then, never longer (OWASP ASVS 7.3.2). Its cookie holds a selector and a
  verifier the database keeps only as SHA-256; each use renews the verifier. An old verifier that comes back means the
  cookie was copied: every remembered browser and every session of the account ends, the thief's too, the owner gets a
  mail (`StolenRememberCookie`) and the event `RememberedDeviceStolen` fires (OWASP Session Management). Within a
  minute after the renewal the one before still counts, for requests that crossed, but only from the address and with
  the user agent that renewed it. A remembered browser signs in only while `may_sign_in` says yes and the password is
  the one it was remembered with; a new password, switching on a second factor and a sign-in as anyone in that browser
  end it. A session the remembered browser signed in ends with it, also when it is ended in the list of devices.
  Signing out ends only this browser. The framework's remember cookie, one token for all browsers of an account, is
  never used.
- **Cookies bound to this host.** Over HTTPS the remember, device and sign-in link cookies are named `__Host-…` (RFC
  6265bis): a browser takes them only over HTTPS, for this host and every path, so a page on a sibling subdomain or
  plain HTTP can't plant or overwrite one. With a `SESSION_DOMAIN` they are named `__Secure-…`, as a domain rules out
  `__Host-`. Over plain HTTP, in development, they keep their plain names.
- **The account's devices.** Among `account_routes`, `GET /devices` lists the browsers signed in now (browser, IP,
  last activity, under a key that isn't the session ID) and the remembered ones. `DELETE /devices/{key}`, `DELETE
  /remembered-devices/{id}` and `DELETE /devices` (every other one) end them, only after sudo, so whoever took over a
  session can't throw the owner out (OWASP ASVS 7.5.2). Ending a session also ends its browser's staying signed in, so
  its remember cookie doesn't sign it straight back in. With `offer_ending_agent_access()` on the provider, the security
  page offers beside "Sign out everywhere else" to end the agents' access too, checked unless the owner unchecks it:
  `DELETE /devices?end_agent_access=1` then dispatches `SessionsEnded` for the account in the same transaction, for the
  application's listener to end its tokens and grants, such as by marking its credentials as changed. Whoever took over
  a session may have let an agent in that outlives it.
- **A session check.** `Auth::login` is public framework API: application code, another package or the framework's
  remember cookie can sign a user in without the package. The service provider adds a check to the `web` group that
  ends such a session at its next request. A test request signed in with `acting_as` passes.
- **Settings that fail closed.** `Methods` holds what the installation's super admin chose: registration, email
  verification, password reset, a second factor (off, optional, required; required of those who manage others by
  default), sign-in links (off, only for accounts with a second factor, everyone) and how long they work (5–15 minutes,
  10 by default), and a mail on sign-in from a new device. A setting that can't be read is taken in its safe direction.
  `Methods::loosens` names each change that opens something: a second factor no longer required of everyone or of the
  managers, the second factor switched off, sign-in links for everyone or longer than 10 minutes, registration opened,
  resetting by mail switched back on, and the mail on a new device switched off, the owner's warning before an attack.
  `Methods::save` stores them after the saver's sudo and logs each change that opens something (`SettingLoosened`);
  `Methods::save_without_sudo`, for an API token, stores only what opens nothing and refuses the rest with `403` (OWASP
  ASVS 6.1.3). `Methods::update` and `Methods::update_without_sudo` do the same with a change of the settings as they
  are stored once held, so that a change of one setting keeps what another saved meanwhile. `PUT /authentication` works
  the same way: it changes the settings it names, and refuses a choice made on a state that is no longer stored when the
  form says which it showed (`two_factor_seen` and the like). The second factor can't be
  off while the managers need one: that would leave them nowhere to set it up, so `store` refuses it with `422`, and a
  stored setting like that is taken as optional.
- **A forgotten password.** `POST /forgot-password` mails a link, the same answer for every address and as fast: the
  account is looked up and the mail queued after the answer went out; `PUT /reset-password` sets the new password with
  it. The link carries its token and the address in the fragment (`/reset-password#token=…&email=…`), which no browser
  sends to a server, so no log sees them; it is built from `APP_URL`, never from the request's host. It works once, for
  60 minutes; a new one replaces it at the earliest 15 minutes after it went out, so whoever asks for links for someone
  else's address can't spoil theirs right away, and a mailbox gets at most four an hour. A reset ends every session,
  makes every other device new, lifts the lock on new devices and mails the owner; it signs nobody in, so it never skips
  a second factor. The event `PasswordChanged` lets the application end what the old password let in, such as API
  tokens; its `by_link` says the password came by a link from the account's mail, which proves the address.
- **Guest forms that one client can't jam.** Asking for a reset link or a sign-in link, resetting and signing up take
  six requests a minute per address and client, and 30 a minute per client in all, so one person behind an office's
  IP holds up nobody else. Opening a link from a mail is counted the same way by the link, and typing the code from
  one by the browser. An IPv6 client counts by its /64, the network a connection gets whole (RFC 6177).
- **Signing in with a link by mail.** While the settings allow it and mail goes out, `POST /magic-link` mails a link
  that takes the password's place, the same answer for every address and as fast; an address gets one a minute and
  five an hour. The link proves the mailbox, nothing more: an account with a second factor is asked for its code after
  it, as after the password, and an account without one gets a link only while the settings let everyone sign in this
  way (NIST SP 800-63B-4 doesn't count mail as a factor). The token is in the fragment (`/magic-link#token=…`), and
  opening the link changes nothing, so mail scanners and previews that fetch it spend nothing; the page's button sends
  it with `POST /magic-link/redeem`. It works once, for the minutes the settings say (OWASP ASVS 6.5.5), only in the
  browser that asked for it, whose cookie it was made with (login CSRF), and only while the account still has the
  address it went to and may sign in. Signing in with one spends the account's other open links; a new password and
  `revoke_everything` drop them. The database keeps the token and the browser's cookie only as SHA-256. Using one is
  logged, and the session gets a new ID, also when the code still follows. It passes the lock on new devices, as a
  reset does: it proves the mailbox, not the password.
- **Signing in with the code from the mail**, for a mail read on another device than the one signing in. The mail with
  the link also carries a code of eight digits from the system's random source (NIST SP 800-63B-4 §3.1.3.2 asks for
  six), every code as likely; the page that asked for the link takes it, and `POST /magic-link/code` signs in with it as
  the link would: once, for the link's minutes, with the same second factor after it, and only in the browser that
  asked. The database keeps SHA-256 of that browser's cookie and the code together, which nobody without the cookie can
  make, not even from a copy of the database; compared in constant time. A code is checked against the browser's newest
  link only, so a browser that asked for links to many addresses still guesses at one account a try. Each try is counted
  before it is checked, so parallel guesses can't slip past: five wrong ones spend a link's code (the link keeps
  working), and 100 in a row stop the account's codes from any browser until it signs in again, in any way (NIST SP
  800-63B-4 §3.2.2), on top of six tries a minute per browser and 30 per client; the owner gets a mail about the stop
  (§4.5). The stop holds up the codes only, never the link, the password or passkeys, so a guesser can't lock the owner
  out. The real bound: with five mails an hour per address a guesser gets 25 tries an hour, and at most 100 between two
  sign-ins of the owner, at one in a hundred million each. An owner who signs in every day thus allows up to 100 a day,
  about 0.04 % a year for an account the code signs in without a second factor. A try runs the same statements for an
  address without an account, and the log of a wrong code is written beside the answer, which doesn't wait for it. What
  is left is about 1.5 ms: for an account the database writes the counts to disk at the commit, for no account it
  changes nothing. That takes many probes on a fast network, and each probe needs a link, so a mail to the real account
  (five an hour). The entry for a wrong code is best effort: if the server stops before it is written, it is lost, while
  the count, made before the answer, never is. The wrong code that stops the account's codes, and the stop, are logged
  before the answer, so that entry can't be lost. What no binding stops is someone who asks for a link to another's
  address and gets them to read out the code: the mail says to type it only on the application's host, where one just
  asked, and to tell it to no one, and a second factor still follows. Wrong codes, the stop and signing in with a code
  are logged.
- **Signing in with a provider**, such as Google, GitHub or Microsoft, on top of the framework's
  `laravel::auth::social`, which keeps the way there and back safe (`state` and PKCE). Every provider is off
  until the super admin switches it on, and only one with a client ID and secret can be: `GOOGLE_CLIENT_ID` and
  `GOOGLE_CLIENT_SECRET`, and so on, with `{APP_URL}/auth/google/callback` as the address to come back to. It needs
  `SESSION_SAME_SITE=lax`, the default: a strict cookie stays out on the way back. Name a provider of your own with
  `social_provider("acme", "Acme")` on the service provider, besides registering it with the framework.
  - `POST /login/social/{provider}` sends the browser there, and `GET /auth/{provider}/callback` takes it back. It
    signs in only the account that linked the one there, found by the provider's own key for the person, which is
    stored as a hash. An equal address opens nothing: a provider may check addresses badly, and an address may change
    hands (`OpenID` Connect Core §5.7, OWASP ASVS 6.8.1). Whoever has no linked account gets the same answer whether the
    address has an account here or not. Only while registration is open does the way back tell: someone whose address
    the provider checked comes to the page to sign up when it is free here, and hears `NOT_LINKED` on the login page
    when it has an account. They learn it about an address of their own.
  - The provider takes the password's place. With `SocialLogin::WithSecondFactor` the account's second factor is asked
    for after it; with `SocialLogin::Trusted` it isn't, unless the provider says in `amr` how the person signed in and
    names no second factor (OWASP ASVS 6.8.4, RFC 8176). Switching a provider on and trusting it need sudo and are
    logged.
  - Among `account_routes`, `GET /identities` lists the linked accounts, `POST /identities` links one after sudo (NIST
    SP 800-63C-4 §3.8.1), at most 10, and `DELETE /identities/{identity}` unlinks one after sudo, which signs out
    every other browser. The last way to sign in stays: the only linked account of someone without a password, and
    their only passkey. Both are logged, dispatch `IdentityLinked` and `IdentityUnlinked`, and mail the owner. A new
    password leaves the linked accounts, and its mail names them. With the `mcp` feature,
    `identities::unlink_by_token` lets a tool unlink the caller's own; linking stays in the browser.
  - While registration is open, someone new whose address the provider checked, and no account has, comes to
    `/register/social`, which asks whether they want an account; `POST /register/social` makes it. Google checks an
    address of another host only once, when its account is made, so one that is neither Gmail's nor a Workspace's gets
    a code by mail first ([when Google is authoritative](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)):
    the first request answers `202` with `{"code_needed": true}`, and the account comes with the one that brings the
    `code`. Five tries spend a code; without one a request mails a new one, one a minute and five an hour. The account
    has no password until it chooses one: `users.password` holds the hash of a random one nobody knows. Without the
    `ui` feature, serve the page yourself with what `GET /register/social/waiting` gives.
  - An account without a password confirms who it is at a provider it is linked at, with `POST
    /confirm-password/social/{provider}`, and types its code at `POST /confirm-password/code` when it has a second
    factor. Microsoft is asked for a new sign-in and the time it names is checked. It names one only once the
    application's registration there has the optional claim `auth_time` for ID tokens: add it, or whoever sits at the
    browser can take the request for a new sign-in out of the address unnoticed; see [Standards and
    deviations](#standards-and-deviations) for the others.
- **Passkeys** (WebAuthn Level 3), with the `passkeys` feature (on by default), while the settings switch them on and
  `APP_URL` is HTTPS with a domain name, or localhost while developing. An account adds one in its security page after
  sudo, with a name of its choosing, at most 20; renames it any time and removes it after sudo, which signs out its
  other browsers. A passkey proves both factors (NIST SP 800-63B-4 §3.1.7): it signs in alone, without an address,
  offered in the address field's autofill or at a button (`POST /login/passkey/options`, `POST /login/passkey`); it
  takes the code's place after the password or a link; it confirms sudo in place of the password and the code; and it
  fulfils the rule that those who manage accounts need a second factor. Every passkey answers only this site's origin
  and RP ID, with user verification, to a challenge that works once and for five minutes; the passkey must belong to the
  account its user handle names, a random UUID that tells nothing about the account. A counter that goes back, or that
  another sign-in passed meanwhile, refuses the sign-in and mails the owner that the passkey may have been copied;
  synced passkeys, which count nothing, are welcome. Every passkey is one the authenticator keeps (`residentKey:
  "required"`), so a security key or Windows Hello signs in without an address too. Only the public key is stored. The
  first passkey of an account without the app brings eight recovery codes and signs out its other browsers, as switching
  on the app does; the last one can't go while the account has to keep a second factor. Signing in with a passkey passes
  the lock on new devices: the lock holds off guessing the password, and a passkey can't be guessed. Switching passkeys
  off keeps those added as a second factor; an administrator's reset of the second factor removes them and signs the
  account out everywhere. The security page tells the browser's password manager which passkeys still count (WebAuthn
  Signal API), and the sign-in page tells it of one the site forgot. A passkey the application uses for something
  else, as `uses_passkey_elsewhere` says, isn't forgotten: the page says it isn't for signing in, and the password
  manager hears nothing.
- **A first password.** For an account an administrator created, `passwords::send_first_password_link` mails a link in
  the application's own mail. It takes a `ManageProof`: the administrator may look after this account, as for
  resetting a second factor, and confirmed who they are, with `ManageProof::confirmed` from their `Sudo`, or, with the
  `mcp` feature, with `ManageProof::by_token` from an MCP call whose token is their own and may write in the area. An
  agent that calls through an entrance has no token and gets no proof, whoever it acts as. The log notes who sent it
  and the token. It is a reset link to the same page, and it works while resetting is switched off, for an account
  whose `awaits_first_password` says yes, or that signed up with a provider and has no password. It shares the window
  of reset links: one per account in 15 minutes, and the answer says how long to wait.
- **A first password from the console**, for the first account of a new installation, when there is no administrator
  yet to send a link, or when mail doesn't go out. `passwords::first_password_link_at_console` makes the link for an
  application's own command, such as one that creates the account; it takes the command's `Console`, so no request can
  make one. `authentication:first-password-link {email}` prints one for an account that already exists. The framework
  makes reset tokens only in a request, so this link holds a token of the package's own, kept only as SHA-256. It goes
  to the same page, works once, for 60 minutes, only while the account has the address, may sign in and awaits its
  first password; a new one replaces the last. Spending it sets the password through the framework's reset, as every
  reset link does. The log notes that it was made.
- **Passwords as NIST asks.** At least 15 characters whatever the second factor's setting, no composition rules, at most
  72 bytes (bcrypt's limit, refused with a message at the password field rather than cut). That is 72 letters of plain
  ASCII, but fewer with umlauts or other scripts, which take two to four bytes each: a long passphrase full of them can
  hit it before NIST's 64 characters. The framework hashes with bcrypt only; a hash without that limit, such as
  Argon2id, would lift it. Every password the package sets is stored in Unicode NFKC and compared as typed, then in
  NFKC, so an umlaut or a letter in full width signs in from any keyboard; a hash set without normalization before still
  matches as typed.
- **No password attackers try first.** A new password, on every path that sets one, is refused when it is one of
  the most common (10,898 of 15 characters or more, embedded), when it is mostly the name of the application, the
  person or their address (`AuthenticationUser::name`, `context_words`), or when it appeared in a data breach. Both
  lists also see it without spaces and punctuation, so `password password` or `p.e.p.p.e.r` don't slip through. The
  message says which, and suggests a sentence of several words. A right password at sign-in that is one of the
  common ones signs nobody in and gets the same answer as a wrong one, so it confirms nothing to whoever tries leaked
  pairs; it also costs a try like one. The owner gets a mail that says why, with a link to choose a new one, so whoever
  else knows it can neither sign in nor take the account over. Signing in and asking for a new password right away
  would let in whoever typed it, the owner or not, and let them choose the new one; the mailbox tells the owner apart.
  Have I Been Pwned is asked after the response, so an outage never slows a sign-in down: a password it knows is
  logged, its session ends on the next request with a notice on the sign-in page, the browser is no longer remembered,
  and the owner gets the same mail. With password reset switched off there is no such way, so the password signs in,
  and the log records it.
- **Registration that proves the address first.** While registration is open, `POST /register` keeps a sign-up in a
  table of its own and mails a link (token in the fragment, from `APP_URL`, for 60 minutes); only with that link and
  the chosen password does `PUT /register/confirmation` call `AuthenticationUser::register`. An address someone else
  typed never holds an account, every address gets the same answer, one with an account gets a reminder instead,
  and an address gets at most one mail a minute and five an hour. Each sign-up that got a mail waits with its own link
  and password, at most three per address, so a stranger signing up with someone's address can't spoil their link;
  confirming one drops the others. Unconfirmed sign-ups go after 7 days.
- **Sessions on `api` routes.** For a single-page application that lets its sessions into the `api` routes with the
  framework's `stateful_api`, they are checked there as on the pages: one that lasted too long, was signed in around
  the package or belongs to an account that may no longer sign in ends, and an account that has to have a second factor
  and has none gets `403` as JSON with `two_factor_setup`. A request with a token has no session and passes unchecked.
- **Shutting an account.** Call `revoke_everything(&user)` when you deactivate or delete an account, in the same
  transaction: it ends every session, makes every device new (a lock stays) and drops a waiting reset link. A new
  password drops that link too; a password only hashed anew at sign-in changes nothing.
- **Sudo and a new password.** Among `account_routes`, `POST /confirm-password` asks for the password again before a
  change to what protects the account, and for an account with a second factor a code too; it lasts 15 minutes, gives
  the session a new ID, and counts the password as signing in does: 5 tries a minute per client, 30 a minute and 300 an
  hour per client over every account and 20 an hour for the account over every IP, or per known device, so whoever took
  the session guesses no faster by changing addresses. While new devices are locked out, a new device's right password
  is refused as at the sign-in. `Sudo` is bound to the account it was confirmed for. `PUT /password` sets a new password
  after it, signs out every other session and keeps this browser signed in and known (`423` without sudo, as in
  Laravel), six times a minute per account and client (`429` after). The 15 minutes are the price of not asking for the
  current password in every form: whoever takes over the session within them can change the password without knowing it.
  They count from the confirmation and don't grow with use. The application's own changes that a stranger at an open
  screen must not make ask for the same `Sudo`: `Sudo::current` before the change, `sudo::required` as the answer
  without it, and with the `ui` feature the prop `security::Confirmation` for the `ConfirmAccess` component on its page.
- **The password for a single change.** `passwords::check` asks the password alone, for one change of the application
  that a stranger at an open screen must not make, such as creating an API token. It counts and refuses as confirming
  does, and shares its budgets. A change to what protects the account asks for a
  `Sudo` instead.
- **Two-factor sign-in with an authenticator app.** Among `account_routes`, `POST /two-factor` starts a setup after
  sudo: a secret of 160 random bits, kept encrypted with `APP_KEY`, shown by `GET /two-factor` to a session with sudo as
  a QR code in SVG, an `otpauth://` link and in groups of four, until a code confirms it with `PUT /two-factor`. That
  switches it on, ends every other session and every browser that stays signed in, and answers with eight recovery
  codes, in plain text only there. After the right password, `POST /login` signs nobody in: a JSON client gets `{
  "two_factor": true }`, a browser goes to `GET /two-factor-challenge`, and `POST /two-factor-challenge` signs in with a
  code within five minutes. A code counts for its 30-second step and the ones before and after, and each step only once,
  also when two requests race (RFC 6238). Codes are counted like passwords: 5 a minute and 20 an hour per known device
  of the account, and from new devices 5 a minute per IP, 30 a minute and 300 an hour per IP over every account and 20
  an hour over all IPs, so someone who knows the password never holds the owner back on their own browser. Wrong codes
  in a row from new devices: from five the owner gets a mail (at most one an hour), and at 100 the app's secret or the
  recovery codes take no code from a new device any more (NIST SP 800-63B-4 §3.2.2), each counted apart; as with 100
  wrong passwords, the owner's known devices go on using them, and a new setup or new recovery codes bring them back for
  new devices. Only a code of the same kind that works starts its count anew; a new password doesn't. Wrong codes from a
  known device spend nothing: they count with its wrong passwords, and ten in a row make it a new device, with a mail to
  the owner.
- **Recovery codes** as `XXXXXX-XXXXXX-XXXXXX` in Crockford's base32: case, spaces and dashes don't matter, and `O`
  reads as `0`, `I` and `L` as `1`. The first four characters find the code, the other fourteen are kept as a bcrypt
  hash, and an unknown code costs a hash all the same. A recovery code works once; a new one takes its place, shown
  once: in the answer to a JSON client, and to a browser on the next page through
  `two_factor::challenge::new_recovery_code`, kept for it encrypted with `APP_KEY`. The owner gets a mail without it. An
  account whose second factor is on without any recovery codes, such as one whose secret came over from an earlier
  sign-in and whose codes couldn't, gets eight on its next sign-in with the app, shown once the same way
  (`recovery_codes` for a JSON client, `two_factor::new_recovery_codes` for a browser), logged and mailed about.
  `POST /two-factor/recovery-codes` gives eight new ones, six sets a minute per account and client and ten an hour for
  the account over every address (each costs eight bcrypt hashes and a mail; switching the app on and removing the last
  second factor, whose codes go with it so that the next one brings a set, count toward the same budget, so going round
  between them gains nothing however the requests overtake one another), `DELETE /two-factor` switches it off and ends
  every other session and every browser that stays signed in, both after sudo; an account that has to have a second
  factor (the setting `Required`, or `manages_accounts` while `managers_need_second_factor` is on) can't switch it off.
  Every change mails the owner (`TwoFactorNotice`) and fires an event.
- **A second factor that has to be there.** While the setting is `Required`, every account has to set one up; while
  `managers_need_second_factor` is on (the default), every account whose `manages_accounts` says so, also when a second
  factor is only optional for the rest (AAL2, NIST SP 800-63B-4 §2.2.1). Until it has one, a signed-in account reaches
  only the package's routes to set one up, confirm the password and sign out, its security page and the page named with
  `two_factor_setup`: a JSON client gets `403`, a browser goes to that page. An account that becomes a manager has to
  set one up from its next request on. Leave a route of the application open with
  `without_middleware::<RequireSecondFactor<User>>()`.
- **Resetting someone else's second factor**, for an owner who lost their phone and their recovery codes. Among
  `admin_routes`, `DELETE /users/{user}/two-factor` needs the manager's own sudo and a `ManageProof`: never the own
  account, only while `manages_accounts` says so and the application's `may_manage` lets this manager weaken this
  account, by permission and rank. The app's secret, the recovery codes and every passkey go, and with them every
  session and remembered browser of the owner, who may have signed in with what was lost: all in one transaction. The
  log names who did it, the owner gets a mail. `authentication:reset-two-factor {email}` does the same from the
  console, also for the last manager.
- **A security log** of sign-ins, failures, locks and sign-outs with IP and browser, kept 90 days and pruned every day
  (`authentication:prune`, which the package schedules itself on one runner, at 03:05 UTC unless `prune_daily_at` says
  otherwise). `account_routes` lists the owner's own entries, `admin_routes` everyone's, only to an account whose
  `manages_accounts` says so (`404` for any other). Only the package writes the log: an application reads it with
  `security_log::visible`, which lists the entries a `Reader` may see by the same rule as the pages, such as for an API.
  The entry of a change to the account's second factor, passkeys, password or devices is written in the transaction of
  the change: an entry that can't be written leaves the change undone. The mail to the owner goes after it.
  `Reader::of(user)` reads as the account does; `Reader::account(id)` only an account's own entries and
  `Reader::manager(account)`, with `hiding(..)`, everyone's, as the application narrows it, such as through a token or
  as a service account. The events `SignedIn`, `SignInFailed`, `LockedOut`, `SignInRefused`, `DeviceForgotten`,
  `SecondFactorFailed`, `SecondFactorSpent`, `RememberedDeviceStolen`, `PasskeyCloneSuspected` and `SignedOut` are
  there for the application's listeners. All but `SignedIn` come after what they tell of is stored: a listener that
  fails or panics is reported, and the guess still counts, the lock still closes, the owner still gets the mail and the
  browser is still signed out.
- **Events for an audit log** of what changes other accounts or the whole installation, each dispatched in the
  transaction of the change and only when something changed: `SettingsChanged` with the sign-in settings before and
  after, from the page and from `Methods::save_without_sudo`; `TwoFactorReset` with what went (the app, the passkeys'
  names, how many sessions ended); `SessionsEnded` from `authentication:end-sessions`, and from signing out everywhere
  else with the agents' access (with `--all` the change holds the accounts only where the application gives
  `hold_everyone`: without it, lock the rows before you read the clock);
  `FirstPasswordLinkSent` and `FirstPasswordLinkShown`. They name the account, never a secret, code or link; who acted,
  the application knows from its own context. A listener with `#[listener(at_dispatch)]` writes its entry in the same
  transaction, so a failing one undoes the change.
- **A mail on a sign-in from a new device**, in the account's language, with time, browser, IP and what to do if it
  wasn't them; at most one in ten minutes, switched off with the setting `new_device_mail`. Security mails name the
  contact the application gives with `security_contact`.
- **`authentication:end-sessions {email}` and `--all`**, to sign an account or everyone out everywhere, the browsers
  that stay signed in included: none signs in again with its cookie.
- **`authentication:first-password-link {email}`**, to show a link to an account's first password (see above). Its
  page says "Set your password" rather than "Choose a new password", also for a link mailed to a first password.
- **Commands in the installation's language.** The package's commands answer in German where `APP_LOCALE` is `de`
  and in English otherwise.
- **One address per account.** `EmailAddress` trims and lowercases what it is given and writes an international domain
  in ASCII, so one mailbox has one way of writing it. It takes only addresses the framework sends mail to, and
  refuses lists, quoted local parts and invisible characters such as zero-width spaces or direction marks.
- **A start that refuses a setup it can't work with.** The application doesn't start on a cache store that keeps
  nothing or, outside a developer's machine and tests, lives in one process: a password reset link sent by one process
  must be checked by another. Outside a developer's machine and tests it needs `SESSION_DRIVER=database` too: only a
  session in the database can be ended from elsewhere. On a developer's machine, sessions kept in their cookie, the
  framework's default, can't hold a passkey's request, which outgrows the 4 KB a browser keeps of a cookie with a few
  passkeys: passkeys can't be switched on then, and asking for one answers `409` with
  `authentication_passkeys_need_server_sessions`. Passkeys already stored can still be listed and removed.

# Limitations

- The session check and the one for a required second factor run in the `web` and the `api` group. An application that
  removes them there, or signs users in with a session on routes outside both groups, isn't protected by them.
  laravel-rust 0.7 gives a service provider no way to read the final middleware at startup, so this can't be checked
  when the application starts.
- A session ended from elsewhere, by `revoke_everything` or a stolen remember cookie, leaves the key of its history in
  that browser until the tab is closed: no answer goes to that browser to drop it. Its next request signs it out.
- An account unlinked, or a provider switched off, in the instant between the last look at the link and the new session
  still signs that one browser in; the list of devices shows it. Any sign-in after that is refused.
- Whoever takes over someone's account at a provider signs in here with it, as with their mailbox. A second factor that
  is asked for after the provider keeps them out.
- A passkey's challenge waits in the session and is taken out with its answer, so it works once among requests one
  after another. Two answers to it at the same moment can both find it; the stored counter, which only goes up in one
  update, still lets only one of them through for a passkey that counts. One that counts nothing, as synced passkeys
  do, relies on the challenge alone.
- The switch holds `true` or `false`. The framework counts any other value stored for `authentication` in the `features`
  table as on, and replaces one that isn't JSON with the default, on. Change the switch only through the package or
  `laravel::feature`, never by hand in the table.

# Standards and deviations

The package aims at OWASP ASVS 5.0 level 2 for everything it does. An application meets ASVS 6.3.3 (level 2:
multi-factor authentication) only with `TwoFactor::Required`, or for those who manage accounts with
`managers_need_second_factor`, which is on by default. Where it goes another way, it says so:

| Requirement | The package | Why |
| --- | --- | --- |
| NIST SP 800-63B-4 §2.2.3 (AAL2): idle time at most 1 hour (should) | 2 hours, the framework's default for `SESSION_LIFETIME`, which the package leaves to the application | Applications with long forms; a should, not a shall |
| NIST SP 800-63B-4 §2.2.3 (AAL2): at most 24 hours in all (should) | A remembered browser for 30 days | Each browser can be ended on its own, a stolen cookie ends them all, and sudo guards everything critical |
| ASVS 6.2.9 (level 2): passwords of 64 characters or more | At most 72 bytes | The framework hashes with bcrypt; longer passwords are refused with a message, never cut off |
| ASVS 6.2.8 (level 1): the password checked as typed | Unicode NFKC, after a try as typed | NIST recommends normalizing; without it, passwords that look the same fail on another keyboard |
| ASVS 7.1.2: a limit of sessions | No limit; every session is listed and can be ended | A choice of the installation instead of a limit |
| ASVS 6.3.3 (level 2): multi-factor authentication | Required of everyone only with `TwoFactor::Required`; required of managers by default | Each installation chooses, with the safe default |
| NIST SP 800-63B-4 §3.1.3.1, ASVS 6.3.6 (level 3): mail is no factor | Only while the super admin lets sign-in links sign in everyone (default: only accounts with a second factor) | As strong as a reset link; choosing it needs sudo and is logged |
| WebAuthn Level 3 §7.1 step 21: attestation checked | `none`, no vendor list | Synced passkeys of the big password managers carry none; NIST SP 800-63B-4 §3.2.4 asks for it only in federal enterprise systems, and Appendix B lets syncable ones do without |
| ASVS 6.5.5: out-of-band codes at most 10 minutes | Only while more than 10 minutes are chosen for sign-in links (default 10, at most 15) | Mail can be slow; choosing it needs sudo and is logged |
| ASVS 6.8.2 (level 2): the signature of an assertion always checked | The framework reads the ID token of Google and Microsoft from their token endpoint, over TLS, without checking its signature | `OpenID` Connect Core §3.1.3.7 allows it for a token that comes straight from the issuer |
| ASVS 7.5.1 (level 2): full authentication again before changing what protects the account | An account without a password confirms at its provider, which may let it through without asking again: Google and GitHub have no request for a new sign-in, only for choosing the account. A code follows when the account has a second factor. Microsoft is asked for a new sign-in, and an `auth_time` from before is refused; one that names none is taken at its word | Without it, such an account could change nothing, not even set a password |

# Data sent elsewhere

Signing in with a provider sends the browser there, with the application's client ID and address; the provider learns
that the person uses the application, and gives back their key there, name, address and picture. The package keeps a
hash of the key and the address, to show the owner which account is linked. Nothing goes out while no provider is on.

To check a new password against data breaches, the server asks Have I Been Pwned's range API
(`api.pwnedpasswords.com`) for the first five hex characters of the password's SHA-1, with `Add-Padding: true` and a
`User-Agent` naming the package. The password, its full hash and the person stay on the server. When the service
doesn't answer within 1.5 seconds, the password is let through and the security log says so; with
`refuse_unchecked_passwords()` a new password is refused instead, with a message to try again in a moment. Switch
the check off with `without_breached_password_check()` for an application without internet access; the local list
applies either way.

Setting a password waits for the answer. Signing in doesn't: a task of the running process asks after the response,
with the hash kept in memory, never in a queue, the cache or the database, since the SHA-1 of a password gives it away
to anyone who tries the common ones. Only a right password is asked about. What the task keeps is a mark in the cache
for 24 hours, holding a fingerprint of the stored password hash, so a new password sets it aside. Should the process go
down while it waits for the answer, that sign-in goes unchecked, as during an outage; the next one asks again.

# Licenses of dependencies


The `passkeys` feature, on by default, brings `webauthn-rs`, `webauthn-rs-core`, `webauthn-rs-proto`,
`webauthn-attestation-ca` and `crypto-glue`, which are MPL-2.0: a copyleft per file, which binds only changes to their
own files, so an application that uses them as they are keeps its own license. A `cargo deny` that allows a list of
licenses needs them named, one by one so no other MPL crate slips in unseen:

```toml
[[licenses.exceptions]]
crate = "webauthn-rs"
allow = ["MPL-2.0"]

[[licenses.exceptions]]
crate = "webauthn-rs-core"
allow = ["MPL-2.0"]

[[licenses.exceptions]]
crate = "webauthn-rs-proto"
allow = ["MPL-2.0"]

[[licenses.exceptions]]
crate = "webauthn-attestation-ca"
allow = ["MPL-2.0"]

[[licenses.exceptions]]
crate = "crypto-glue"
allow = ["MPL-2.0"]
```

`default-features = false` leaves them out (see [1. Install](#1-install)).

