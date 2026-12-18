# Laravel Rust Authentication

Das ist ein Community-Paket. Laravel stellt es nicht her, pflegt es nicht und empfiehlt es nicht.

Anmeldung für Anwendungen mit [Laravel for Rust](https://github.com/laravel/rust-framework), wie Laravel Fortify sie für
Laravel bringt: Anmelden, Registrieren, Passwort zurücksetzen, E-Mail bestätigen und Zwei-Faktor, dazu Anmelden mit
einem Link per Mail und Passkeys. [English](README.md)

**Frühe Version.** Dieses Paket ist jung, seine API kann sich bis 1.0 noch ändern. Die Versionen folgen semver: Eine
Änderung, die bestehenden Code bricht, kommt mit einer neuen Minor-Version (0.x) und einem Eintrag in CHANGELOG.md. Es
ist bereits in einer echten Anwendung im Einsatz. Sicherheitslücken bitte vertraulich melden, wie in
[SECURITY.md](https://github.com/bastianhenneberg/laravel-rust-authentication/blob/main/SECURITY.md) beschrieben.

## Schnellstart

```toml
[dependencies]
laravel-rust-authentication = { version = "0.17", features = ["ui"] }
```

```rust
use laravel_rust_authentication::AuthenticationServiceProvider;

Application::configure()
    .with_providers(|providers| {
        // Wohin ein Browser nach dem Anmelden geht.
        providers.add(AuthenticationServiceProvider::<User>::new().home(dashboard::show));
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            // /login, /register, /forgot-password, /two-factor-challenge, /logout und der Rest.
            laravel_rust_authentication::routes::<User>(route);
        });
    })
```

```sh
laravel authentication:ui   # schreibt die Seiten nach resources/js
laravel migrate
```

`User` ist dein Benutzertyp, der `AuthenticationUser` umsetzt ([4. Benutzer anbinden](#4-benutzer-anbinden)). Die sechs
Schritte unten sagen jeden genau, von [1. Installieren](#1-installieren) bis [6. Einschalten](#6-einschalten), mit der
Tabelle `features`, die die Migration braucht, und den Routen von Profil, Administration und Einstellungen; was das
Paket dann tut, steht unter [Was es kann](#was-es-kann).

## Voraussetzungen

- laravel-rust 0.4, laravel-rust-localization 0.7, wenn die Anwendung es nutzt (mit 0.6 gäbe es zwei Kopien, und die
  Texte des Pakets blieben englisch), Rust 1.99, PostgreSQL (oder eine andere Datenbank, die das Framework kann). Die
  Tests laufen auf PostgreSQL 18, MySQL 8.4, MariaDB 11.8 und SQLite. Für
  MariaDB beginnt die Verbindungs-URL mit `mariadb://`: mit `mysql://` schreibt das Framework die Syntax von MySQL 8,
  die MariaDB ablehnt, sobald eine Einstellung gespeichert wird.
- Die Konten in einer Tabelle `users`, mit ihrer ID in `id` und ihrem Passwort-Hash in `password`: Die Tabellen des
  Pakets verweisen darauf, und ein beim Anmelden neu gehashtes Passwort wird direkt dorthin geschrieben, so hält nichts,
  was den Änderungen des Kontos folgt, etwa ein Audit-Log, es für ein neues.
- Mit `ui`: `laravel-rust-wayfinder` 0.4 in der Anwendung, für die Typen der Seiten, sowie `react` 19 und
  `@inertiajs/react` 3.

| Feature | Vorgabe | Was es tut |
| --- | --- | --- |
| `passkeys` | ja | Passkeys, über `webauthn-rs`, das fünf Crates unter MPL-2.0 mitbringt (siehe [Lizenz](#lizenz)). Ohne es hat das Paket keine Passkey-Routen, die Seiten zeigen keine, die Einstellungen können sie nicht einschalten, und ein Passkey aus einem Build mit ihnen zählt nichts. Seine Tabellen bleiben, sodass das Feature ab- oder anzuschalten keine Migration braucht und nichts verliert. |
| `ui` | nein | Die Seiten zum Anmelden, für die Sicherheit des Kontos und die Einstellungen, mit Inertia gerendert, und `laravel authentication:ui`. Ohne es antworten dieselben Routen mit JSON. |
| `typescript` | nein | `ts_rs::TS` für die Typen, mit denen die Routen antworten, mit dem Präfix `Authentication`, für eine Anwendung, die ihre Seiten selbst gegen das JSON schreibt. `ui` bringt es mit. |
| `mcp` | nein | `ManageProof::by_token`, für eine Anwendung, die MCP mit `laravel-rust-mcp-access` 0.10 anbietet: Das Token eines Verwalters, das schreiben darf, schickt einen Link zu einem ersten Passwort, wie sein Sudo im Browser. Eine Anmelde-Einstellung zu öffnen bleibt im Browser. |
| `testing` | nein | Für die Tests der Anwendung, in ihren `[dev-dependencies]`: `AuthenticationServiceProvider::fake_breach_service`, ein Have I Been Pwned, das kein Passwort kennt, `testing::breach_service` und `testing::breached` für einen Test, der einen Treffer oder einen Ausfall braucht, und die gespeicherten Einträge des Sicherheitsprotokolls als `security_log::SecurityEvent`, die die Anwendung selbst nur über `security_log::visible` liest. Was es bringt, dient nur Tests und kann sich mit jeder Version ändern, außerhalb der semantischen Versionierung. |

## 1. Installieren

Das Crate hinzufügen, mit den Seiten, wenn man sie will, und seinen Hilfen für die Tests:

```toml
[dependencies]
laravel-rust-authentication = { version = "0.17", features = ["ui"] }

[dev-dependencies]
laravel-rust-authentication = { version = "0.17", features = ["testing"] }
```

Ohne Passkeys, und damit ohne MPL-2.0-Crate im Baum, an beiden Stellen, weil Cargo sie sonst für die Tests wieder
hereinholt:

```toml
[dependencies]
laravel-rust-authentication = { version = "0.17", default-features = false, features = ["ui"] }

[dev-dependencies]
laravel-rust-authentication = { version = "0.17", default-features = false, features = ["testing"] }
```

Mit `ui` führst du danach `laravel authentication:ui` aus: Es schreibt die Seiten nach `resources/js` (siehe
[Seiten](#seiten)).

## 2. Den Provider registrieren

Den Provider registrieren und die Routen einhängen:

```rust
use laravel_rust_authentication::AuthenticationServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(
            AuthenticationServiceProvider::<User>::new()
                .home(dashboard::show)
                .security_contact("it@example.com")
                // Ob Mail hinausgeht, etwa nachdem eine Testmail durchging.
                // `MailStatus` ist ein Typ deiner Anwendung.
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
```

Mit `ui` das Framework außerdem die Anmeldeseite des Pakets finden lassen, damit ein Gast dorthin geschickt wird:

```rust
.with_auth(|auth, _| {
    auth.discover("laravel_rust_authentication");
})
```

Die Meldungen des Pakets unter den Namen in `MESSAGES` übersetzen, etwa `validation.authentication_failed`: jede beim
Framework registrieren und die Übersetzungen unter diesen Namen in die eigenen Sprachdateien legen.

```rust
.with_localization_config(|localization| {
    for (name, english) in laravel_rust_authentication::MESSAGES {
        localization.add_validation_template(*name, *english);
    }
})
```

Auf Deutsch, für `lang/de/validation.json`:

```json
{
    "authentication_failed": "Diese Zugangsdaten passen zu keinem Konto.",
    "authentication_throttled": "Zu viele Anmeldeversuche. Versuche es in :seconds Sekunden noch einmal.",
    "authentication_throttled_one_second": "Zu viele Anmeldeversuche. Versuche es in 1 Sekunde noch einmal.",
    "authentication_confirmations_throttled": "Zu viele Bestätigungsversuche. Versuche es in :seconds Sekunden noch einmal.",
    "authentication_confirmations_throttled_one_second": "Zu viele Bestätigungsversuche. Versuche es in 1 Sekunde noch einmal.",
    "authentication_requests_throttled": "Zu viele Anfragen. Versuche es in :seconds Sekunden noch einmal.",
    "authentication_requests_throttled_one_second": "Zu viele Anfragen. Versuche es in 1 Sekunde noch einmal.",
    "authentication_invalid_link": "Dieser Link zum Wählen eines neuen Passworts gilt nicht mehr. Fordere einen neuen an.",
    "authentication_invalid_first_password_link": "Dieser Link zum ersten Passwort gilt nicht mehr. Bitte um einen neuen Link.",
    "authentication_invalid_magic_link": "Dieser Link zum Anmelden gilt nicht mehr. Fordere einen neuen an.",
    "authentication_magic_link_other_browser": "Öffne diesen Link in dem Browser, in dem du ihn angefordert hast.",
    "authentication_invalid_magic_code": "Mit diesem Code meldest du dich nicht an. Prüfe ihn oder fordere einen neuen Link an.",
    "authentication_magic_code_other_browser": "Gib den Code in dem Browser ein, in dem du den Link angefordert hast.",
    "authentication_wrong_password": "Das Passwort ist falsch.",
    "authentication_confirm_first": "Bestätige zuerst dein Passwort.",
    "authentication_not_confirmed": "Diese Registrierung lässt sich mit diesem Passwort nicht bestätigen.",
    "authentication_invisible_characters": "Das Feld :attribute darf keine Steuerzeichen oder unsichtbaren Zeichen enthalten.",
    "authentication_password_too_long": "Dieses Passwort ist länger als 72 Bytes, mehr nimmt der Passwort-Hash nicht. Buchstaben jenseits von einfachem ASCII zählen je zwei bis vier Bytes: Nimm weniger Wörter.",
    "authentication_common_password": "Dieses Passwort gehört zu den häufigsten. Nimm stattdessen einen Satz aus mehreren Wörtern.",
    "authentication_context_password": "Ohne den Namen dieser Anwendung, deinen Namen und deine Adresse ist dieses Passwort zu kurz. Nimm stattdessen einen Satz aus mehreren Wörtern.",
    "authentication_breached_password": "Dieses Passwort stand in einem Datenleck, deshalb probieren Angreifer es zuerst. Nimm stattdessen einen Satz aus mehreren Wörtern.",
    "authentication_unchecked_password": "Dieses Passwort lässt sich gerade nicht gegen Datenlecks prüfen. Versuch es gleich noch einmal.",
    "authentication_account_busy": "Eine andere Anfrage hat dieses Konto im selben Moment geändert. Versuch es noch einmal.",
    "authentication_wrong_code": "Der Code stimmt nicht.",
    "authentication_code_required": "Gib einen Code aus deiner Authenticator-App oder einen Ersatzcode ein.",
    "authentication_two_factor_on": "Die Zwei-Faktor-Anmeldung ist schon an.",
    "authentication_two_factor_not_pending": "Beginne zuerst mit der Einrichtung der Zwei-Faktor-Anmeldung.",
    "authentication_two_factor_off": "Die Zwei-Faktor-Anmeldung ist aus.",
    "authentication_two_factor_required": "Dieses Konto muss sich mit einem zweiten Faktor anmelden, deshalb lässt er sich nicht abschalten.",
    "authentication_sign_in_again": "Melde dich noch einmal an.",
    "authentication_set_up_two_factor": "Richte zuerst die Zwei-Faktor-Anmeldung ein.",
    "authentication_this_device": "Melde dich ab, um die Sitzung dieses Browsers zu beenden.",
    "authentication_loosening_needs_sudo": "Eine Anmelde-Einstellung zu öffnen verlangt das im Browser bestätigte Passwort.",
    "authentication_off_while_managers_need_it": "Die Zwei-Faktor-Anmeldung kann nicht aus sein, solange Verwalter sie brauchen. Schalte das zuerst ab.",
    "authentication_passkey_failed": "Der Passkey hat nicht funktioniert. Versuch es noch einmal oder melde dich anders an.",
    "authentication_passkey_expired": "Das hat zu lange gedauert. Versuch es noch einmal.",
    "authentication_too_many_passkeys": "Ein Konto hat höchstens 20 Passkeys. Entferne zuerst einen.",
    "authentication_invalid_passkey_name": "Gib dem Passkey einen Namen mit höchstens 100 Zeichen, ohne Steuer- oder unsichtbare Zeichen.",
    "authentication_last_passkey": "Dieses Konto muss sich mit einem zweiten Faktor anmelden, und dies ist sein letzter Passkey.",
    "authentication_passkeys_unavailable": "Passkeys brauchen das Feature passkeys und APP_URL mit HTTPS und Domainnamen, oder localhost während der Entwicklung.",
    "authentication_passkeys_need_server_sessions": "Passkeys brauchen Sitzungen, die auf dem Server liegen, nicht im Cookie: Setze SESSION_DRIVER=database."
}
```

Die Seiten zeigen diese Meldungen so, wie der Server sie schickt, eine Sprache ohne sie zeigt also Englisch. Ein
JSON-Client, der warten muss, bekommt `429` mit der Meldung zu dem, was er zu oft getan hat, ebenfalls in der Sprache
der Anfrage: anmelden (`authentication_throttled`), bestätigen (`authentication_confirmations_throttled`) oder Arbeit
bzw. eine Mail anfordern (`authentication_requests_throttled`), jeweils mit einer Form `_one_second` für die letzte
Sekunde. Übersetzt die Anwendung nur `authentication_throttled`, wie vor 0.5.5, nimmt jede Drossel diese Übersetzung.

## 3. Migrieren

Das Paket bringt eigene Migrationen mit, die sein Provider registriert. Der Schalter der Seiten (siehe
[6. Einschalten](#6-einschalten)) ist ein Feature-Flag in der Tabelle `features` des Frameworks, die eine neue
Anwendung nicht hat. Leg dafür eine Migration an, wenn deine Anwendung noch keine hat:

```rust
// database/migrations/2026_01_01_000000_create_features_table.rs
laravel::feature::table!();
```

Dann migrieren, nach dem Installieren und nach jedem Update:

```sh
laravel migrate
```

## 4. Benutzer anbinden

`AuthenticationUser` für den Benutzertyp umsetzen: seine Adresse, sein Name, ob er sich anmelden darf, die Sprache
seiner Mails, wie man ihn per Adresse und per Schlüssel findet, die Adressen einer Liste von Konten in einer Abfrage
(`emails_of`), wie aus einer bestätigten Anmeldung ein Konto wird, ob er andere Konten betreut, welche davon er
schwächen darf und welche Konten vor ihm verborgen sind (`hidden_accounts`). Welche Mail welche Sprache spricht:

- **Der Link zum Anmelden** spricht `chosen_mail_locale`. Für ein Konto, das nie eine Sprache gewählt hat (`None`),
  spricht er die Sprache der Anfrage, die ihn angefordert hat: die, die die Lokalisierung der Anwendung für diese
  Anfrage gewählt hat, sonst die, die `Accept-Language` des Browsers bevorzugt, abgeglichen nur gegen Deutsch und
  Englisch. Link und Code gelten nur in diesem Browser, die Mail spricht also die Person an, die gefragt hat. Die
  Antwort ist für jede Adresse gleich, und gleich schnell.
- **Jede andere Mail des Pakets** spricht `mail_locale`: der Link zum Zurücksetzen des Passworts, der Hinweis, dass eine
  Adresse schon ein Konto hat, und jeder Hinweis zum Konto. (Der Link zum ersten Passwort geht in der eigenen Mail der
  Anwendung hinaus, in der Sprache, die sie wählt.) Ein Link zum Zurücksetzen gilt in jedem Browser, wer ihn anfordert,
  wählt also nicht seine Sprache; was ein Konto ohne Sprache bekommt, etwa die Sprache der Installation, sagt die
  Anwendung in `mail_locale`.
- **Die Bestätigung einer Registrierung** spricht die Sprache der Anfrage, die das Konto dann übernimmt.

`chosen_mail_locale` antwortet mit `mail_locale`, solange die Anwendung es nicht umsetzt; bis dahin spricht jede Mail
`mail_locale`.

## 5. Was nur deine Anwendung weiß

Hierfür verlässt sich das Paket auf deine Anwendung:

- Nie selbst `Auth::login` aufrufen: Die Sitzungsprüfung beendet eine solche Sitzung, aber erst bei der nächsten
  Anfrage.
- `may_sign_in` ehrlich beantworten, für deaktivierte Konten und Konten, bei denen sich kein Mensch anmeldet.
- Adressen klein geschrieben speichern, wie `EmailAddress` sie liefert, mit einer internationalen Domain in ASCII:
  Ein als `ada@exämple.com` gespeichertes Konto findet sich unter `ada@xn--exmple-cua.com` nicht. Solche Adressen beim
  Umstieg auf das Paket umschreiben.
- `manages_accounts` und `may_change_sign_in_settings` aus den eigenen Rechten der Anwendung beantworten, etwa
  `may_change_sign_in_settings` nur für den Super-Admin. Beide haben keinen Standard: Der Compiler verlangt sie, und
  `admin_routes` und `settings_routes` antworten jedem mit `404`, den sie abweisen.
- `may_manage` nach Recht und Rang beantworten, damit ein Benutzerverwalter keinen Super-Admin zurücksetzt; ohne das
  setzt kein Verwalter den zweiten Faktor eines anderen zurück. Vor dem Zurücksetzen sicherstellen, wer fragt: über
  eine bekannte Nummer zurückrufen oder persönlich. Wer für einen Fremden zurücksetzt, gibt das Konto jedem, der sein
  Passwort kennt.
- Die Seite zum Einrichten eines zweiten Faktors mit `two_factor_setup` nennen, sonst bekommt ein Browser, der einen
  einrichten muss, `403`.
- Ohne `ui`: `GET /two-factor-challenge` bereitstellen, eine Seite, die nach dem Code fragt und ihn an
  `POST /two-factor-challenge` schickt, und den Ersatzcode aus `two_factor::challenge::new_recovery_code` oder den
  ersten Satz aus `two_factor::new_recovery_codes` auf der Seite nach dem Anmelden zeigen. Das Feature `ui` bringt
  beide Seiten mit.
- Dem Paket mit `mail_works` sagen, ob Mail hinausgeht, wenn das scheitern kann: Solange es nein sagt, sind
  Zurücksetzen und Registrieren aus, weil ihre Links nie ankämen, und die Einstellungsseite sagt, warum. Ohne es gilt
  Mail als funktionierend. Gefragt wird bei jedem Besuch der Anmelde-, Passwort-vergessen- und Registrierungsseite und
  ihren Anfragen, also aus etwas Gespeichertem antworten, etwa der letzten Testmail, nie durch Verschicken einer.
- `awaits_first_password` mit nein beantworten, sobald das Konto ein eigenes Passwort hat: auf `PasswordChanged`
  hören und dort die Markierung der Anwendung löschen. Sonst gilt der Link zum ersten Passwort weiter, während das
  Zurücksetzen abgeschaltet ist.
- Keinen Test Have I Been Pwned übers Netz fragen lassen: mit dem Feature `testing` den Provider der Test-Anwendung
  mit `fake_breach_service()` bauen. Den Abgleich stattdessen abzuschalten ließe den Weg durch ihn ungetestet.
- `emails_of` mit den Adressen der erfragten Konten beantworten, in einer Abfrage: Das Protokoll aller nennt jedes
  Konto damit.
- `hidden_accounts` mit den Konten beantworten, die ein Leser nicht sehen darf, etwa die Super-Admins für die
  Administratoren eines Kunden: Das Protokoll aller lässt sie aus, `?user=` antwortet für sie mit `404` wie für einen
  Schlüssel ohne Konto, und ein Eintrag, den sie bei jemand anderem verursacht haben, nennt sie nicht mehr
  (`by_user_id`, `by_token_id`), im Browser wie in JSON. `None` zeigt jedes Konto.
- Auf den Seiten, die Links aus einer Mail öffnen (`/magic-link`, `/reset-password`, `/register/confirmation`),
  nichts von anderen Hosts laden: keine Schriften, Statistik oder Skripte von anderswo. Ihr Token steht im Fragment,
  das die Seite sofort aus der Adresszeile nimmt und das kein `Referer` trägt, aber ein Skript von anderswo könnte es
  vorher lesen.
- API- und MCP-Tokens an denselben zweiten Faktor halten: Ein Token, dessen Besitzer einen haben muss
  (`two_factor::required_for`) und keinen hat (`two_factor::enabled_since`), wirkt nicht mehr. Das Paket schützt nur
  Sitzungen.
- Die eigenen Tokens der Anwendung beenden, wo das Paket Sitzungen beendet: mit `#[listener(at_dispatch)]` auf
  `PasswordChanged` hören, damit es in derselben Transaktion läuft, und sie dort widerrufen. Das Paket kennt keine
  Tokens, und `revoke_everything` beendet sie auch nicht. Mit `laravel-rust-api-tokens` ist das ein Aufruf, und er
  beendet auch die Agenten, die `laravel-rust-oauth` verbunden hat, denn deren Freigaben leben nur so lange wie ihr
  Token:

  ```rust
  #[listener(at_dispatch)]
  pub async fn revoke_tokens_after_a_new_password(event: Event<PasswordChanged>) -> laravel::Result<()> {
      if let Some(user) = User::query().find(event.user_id).await? {
          user.revoke_tokens().await?;
      }

      Ok(())
  }
  ```

  `PasswordChanged` kommt für ein im Profil geändertes Passwort und für eines, das über einen Link gewählt wurde,
  nicht, wenn die Anmeldung dasselbe Passwort neu hasht.
- Eine Adresse nur nach Sudo ändern, die neue mit einem an sie geschickten Link bestätigen und es der alten sagen: Das
  Paket meldet per Adresse an, ändert sie aber nicht. Jede Änderung mit `security_log::address_changed`
  protokollieren, das nennt, wer das Konto eines anderen umgezogen hat, und eine neue Adresse, die beim Öffnen ihres
  Links bestätigt wird, dann ohne Sudo, mit `security_log::address_confirmed`. Wo ein Administrator eine Adresse ohne
  Link setzt, stehen nur das Sudo und die Mail an die alte Adresse zwischen einer gestohlenen Sitzung und dem Konto.
- `revoke_everything` in der Transaktion aufrufen, die ein Konto deaktiviert oder löscht.
- Eine Liste von Konten liest mit `two_factor::enabled_since` in einer Abfrage, wer einen zweiten Faktor hat. Ein
  Werkzeug, das kein Browser benutzt, etwa eines für MCP, liest `two_factor::status_of` und `devices::list`: den Status
  ohne das Geheimnis einer wartenden Einrichtung, die Geräte, ohne dass eines davon dieser Browser ist. Sie zu ändern
  bleibt im Browser, nach Sudo.

## 6. Einschalten

Die Seiten des Pakets antworten, solange das Feature-Flag `authentication` an ist, und das ist es standardmäßig.
Schaltest du es ab, für eine Anwendung, die ihre Benutzer nur auf anderem Weg anmeldet, antworten die Routen von
`routes::<User>` außer `POST /logout` mit `404`. Was eine Sitzung schützt, wirkt so oder so weiter: Eine Sitzung, die
das Paket nicht angemeldet hat, endet trotzdem, und die Einstellungen bleiben, wie sie sind.

```rust
laravel::feature::deactivate(laravel_rust_authentication::pages).await?;
```

## Seiten

Mit dem Feature `ui` kommen die Seiten mit dem Crate: die Anmeldung, der Code-Schritt, der neue Ersatzcode nach einer
Anmeldung mit einem, das vergessene Passwort und sein Zurücksetzen, die Registrierung und ihre Bestätigung, die
Sicherheitsseite und das Protokoll des Kontos, das Protokoll aller und die Anmelde-Einstellungen.
`laravel authentication:ui` nach dem Installieren und nach jedem Update ausführen: Es schreibt sie nach
`resources/js/pages/vendor/authentication` und `resources/js/vendor/authentication`, ersetzt, was eine frühere Version
geschrieben hat, und Vite baut sie mit den eigenen Seiten. Die Dateien einchecken.

Der Befehl ersetzt und entfernt nur Dateien, die mit seiner Zeile `// Generated by laravel-rust-authentication …`
beginnen. Eine eigene Datei, wo eine Seite hingehört, oder ein symbolischer Link auf dem Weg hält ihn an, bevor er
etwas schreibt, mit einer Meldung, die den Pfad nennt; eine eigene Datei in diesen Ordnern bleibt, wo sie ist.

Damit kein Update unbemerkt bleibt, einen Test hinzufügen:

```rust
#[test]
fn the_pages_of_the_packages_are_current() {
    laravel_rust_authentication::assert_ui_current("resources/js");
}
```

Die Seiten lesen ihre Props aus `@/wayfinder/pages`, das `laravel wayfinder:generate` aus den Rust-Typen des Pakets
schreibt; ihre Namen beginnen mit `Authentication`. Sie importieren die shadcn/ui-Komponenten `alert`, `badge`,
`button`, `checkbox`, `field`, `input`, `input-otp`, `label`, `radio-group` und `switch` aus `@/components/ui`. Solange
eine fehlt, schreibt der Befehl nichts und nennt die, die hinzuzufügen sind.

Die Listen zeichnet die Tabelle der Anwendung, so sehen sie aus wie alle ihre Listen: die Seiten des Pakets in
`AuthenticationUi` rendern und ihm die eigene Tabelle übergeben, dazu das eigene Logo für die Seiten, die ein Gast
sieht.

```tsx
import { AuthenticationUi } from '@/vendor/authentication/ui';

<AuthenticationUi DataTable={DataTable} Logo={AppLogo}>{page}</AuthenticationUi>
```

`DataTable` nimmt `AuthenticationTableProps` aus derselben Datei: Spalten, Zeilen, eine Beschriftung, den Text für
keine Zeilen und die Links zu den Seiten davor und danach.

Die Links zum Zurücksetzen und Bestätigen tragen ihr Token im Fragment der URL, das kein Server und kein `Referer`
sieht. Ihre Seiten lesen es im Browser, nehmen es aus der Adresszeile und dem Verlaufseintrag von Inertia und
schicken es im Rumpf der Anfrage; der Server antwortet auf diese Seiten außerdem mit `Referrer-Policy: no-referrer`.

Die Seiten des Kontos, die Ersatzcodes oder das Geheimnis einer Authenticator-App enthalten können, liegen im Verlauf
des Browsers verschlüsselt und in keinem Cache (`Cache-Control: no-store`), und Abmelden verwirft den Schlüssel des
Verlaufs, so zeigt der Zurück-Knopf nach dem Abmelden keine von ihnen. Inertia verschlüsselt mit der Web Crypto API des
Browsers, die nur über HTTPS und auf `localhost` funktioniert.

Nach einer Änderung zeigt das Paket einen Toast, `flash.toast`, dessen `message` ein Schlüssel seiner Texte ist, etwa
`authentication.toasts.password_changed`. Nur die Texte der Toasts liegen in `@/vendor/authentication/toasts`
(`toasts`, nach Sprache), klein genug, um mit jeder Seite geladen zu werden. Das Paket bringt seine Texte auf Deutsch
und Englisch mit (`vendor/authentication/i18n`); jeder Text lässt sich unter demselben Schlüssel in den Übersetzungen
überschreiben, die die eigenen Seiten teilen.

## Was es kann

- **Anmelden mit Passwort.** `POST /login` und `POST /logout` (`routes::<User>`). Ein Browser kehrt zu der Seite zurück,
  von der er zur Anmeldung geschickt wurde, wenn sie zur Anwendung gehört, sonst zur Startseite; ein JSON-Client bekommt
  `204`. Jeder Fehlschlag bekommt dieselbe Antwort und verrät einem Ratenden nichts: unbekannte Adresse, falsches
  Passwort, ein Konto, das sich nicht anmelden darf, und ein gesperrtes Konto gleich. Er dauert auch gleich lang: Eine
  unbekannte Adresse, ein Konto ohne Passwort-Hash und eines mit weniger Runden kosten dasselbe Hashen wie ein falsches
  Passwort (OWASP ASVS 6.3.8). Nur ein Hash mit mehr Runden als eingestellt, übrig von vor dem Senken der Runden, dauert
  länger, bis sich sein Konto wieder anmeldet und neu gehasht wird. In Rust: `login::attempt` gibt erst nach jedem
  Faktor des Kontos ein `Verified`, und nur `Verified::login` meldet an.
- **Vier Budgets fürs Raten**, gezählt vor dem Hashen: 5 pro Minute je Adresse und IP, 30 pro Minute und 300 pro Stunde
  je IP über alle Adressen (ein IPv6-Client nach seinem /64), damit ein Client nicht Konto für Konto geleakte Paare
  durchprobiert, 20 pro Stunde je Adresse über alle IPs und 20 pro Stunde je bekanntem Gerät. Ein richtiges Passwort
  gibt nur das erste zurück: Unter geleakten Paaren sind auch richtige. Ein Browser, der sich beim Konto angemeldet hat,
  behält ein verschlüsseltes Geräte-Cookie, gebunden an Konto und aktuelles Passwort, mit eigenen Budgets; so kann ein
  Fremder den Browser des Besitzers nicht aufhalten (OWASP Device Cookies). Ein bekanntes Gerät, das zehnmal in Folge
  ein falsches Passwort tippt, wird vergessen und zählt ab dann als neu, auf die 100 unten: Ein gestohlenes Cookie kann
  nicht ohne Ende raten. Der Besitzer bekommt eine Mail, das Protokoll einen Eintrag.
- **Höchstens 100 falsche Passwörter in Folge** je Konto von neuen Geräten (NIST SP 800-63B-4 §3.2.2). Danach meldet
  das Passwort nur noch auf bekannten Geräten an, bis über die Mail ein neues gesetzt ist; der Besitzer bekommt eine
  Mail. Der Zähler ist atomar, parallele Versuche zählen jeder. Ein richtiges Passwort, das abgewiesen wird, weil neue
  Geräte gesperrt sind oder das Konto sich nicht anmelden darf, bekommt dieselbe Antwort wie ein falsches; das
  Protokoll hält es aber fest und das Ereignis `SignInRefused` kommt, denn jemand kennt das Passwort.
- **Sitzungen, die enden.** 12 Stunden nach der Anmeldung, egal wie aktiv (`sessions_last`), und bei der nächsten
  Anfrage, sobald `may_sign_in` nein sagt, etwa bei einem deaktivierten Konto; dann sagt die Anmeldeseite dem Browser
  einmal, warum. Länger als `SESSION_LIFETIME` untätig endet sie schon vorher.
- **Angemeldet bleiben, je Browser.** Mit `"remember": true` bei `POST /login` (auch über den Code-Schritt) bleibt der
  Browser 30 Tage ab dann angemeldet, nie länger (OWASP ASVS 7.3.2). Sein Cookie enthält einen Selektor und einen
  Prüfteil, den die Datenbank nur als SHA-256 kennt; jede Benutzung erneuert den Prüfteil. Kommt ein alter Prüfteil
  zurück, wurde das Cookie kopiert: Jeder gemerkte Browser und jede Sitzung des Kontos endet, auch die des Diebs, der
  Besitzer bekommt eine Mail (`StolenRememberCookie`), und das Ereignis `RememberedDeviceStolen` wird ausgelöst (OWASP
  Session Management). Innerhalb einer Minute nach dem Erneuern gilt der vorige noch, für Anfragen, die sich gekreuzt
  haben, aber nur von der Adresse und mit dem User-Agent, die ihn erneuert haben. Ein gemerkter Browser meldet nur an,
  solange `may_sign_in` ja sagt und das Passwort dasselbe ist wie beim Merken; ein neues Passwort, das Einschalten
  eines zweiten Faktors und eine Anmeldung als irgendwer in diesem Browser beenden ihn. Eine Sitzung, die der gemerkte
  Browser angemeldet hat, endet mit ihm, auch wenn er in der Geräteliste beendet wird. Abmelden beendet nur diesen
  Browser. Das Remember-Cookie des Frameworks, ein Token für alle Browser eines Kontos, wird nie benutzt.
- **Cookies, die an diesen Host gebunden sind.** Über HTTPS heißen das Remember-, das Geräte- und das Cookie der
  Anmelde-Links `__Host-…` (RFC 6265bis): Ein Browser nimmt sie nur über HTTPS an, für diesen Host und jeden Pfad, so
  kann eine Seite auf einer Nachbar-Subdomain oder über einfaches HTTP keines setzen oder überschreiben. Mit einer
  `SESSION_DOMAIN` heißen sie `__Secure-…`, weil eine Domain `__Host-` ausschließt. Über einfaches HTTP, in der
  Entwicklung, behalten sie ihre schlichten Namen.
- **Die Geräte des Kontos.** Unter `account_routes` listet `GET /devices` die gerade angemeldeten Browser (Browser,
  IP, letzte Aktivität, unter einem Schlüssel, der nicht die Sitzungs-ID ist) und die gemerkten.
  `DELETE /devices/{key}`, `DELETE /remembered-devices/{id}` und `DELETE /devices` (alle anderen) beenden sie, nur
  nach Sudo, damit wer eine Sitzung übernommen hat, den Besitzer nicht hinauswirft (OWASP ASVS 7.5.2). Das Beenden
  einer Sitzung beendet auch das „Angemeldet bleiben“ ihres Browsers, damit sein Cookie ihn nicht gleich wieder
  anmeldet.
- **Eine Prüfung der Sitzung.** `Auth::login` ist öffentliche Framework-API: Code der Anwendung, ein anderes Paket
  oder das Remember-Cookie des Frameworks können jemanden ohne das Paket anmelden. Der Service Provider hängt an die
  `web`-Gruppe eine Prüfung, die eine solche Sitzung bei der nächsten Anfrage beendet. Eine Test-Anfrage mit
  `acting_as` kommt durch.
- **Einstellungen, die sicher ausfallen.** `Methods` hält, was der Super-Admin der Installation gewählt hat:
  Registrierung, E-Mail-Bestätigung, Passwort zurücksetzen, zweiter Faktor (aus, freiwillig, Pflicht; für Verwalter
  anderer Konten standardmäßig Pflicht), Anmelde-Links (aus, nur für Konten mit zweitem Faktor, alle) und wie lange sie
  gelten (5–15 Minuten, standardmäßig 10) und eine Mail bei Anmeldung von einem neuen Gerät. Eine Einstellung, die sich
  nicht lesen lässt, gilt in ihrer sicheren Richtung. `Methods::loosens` nennt jede Änderung, die etwas öffnet: ein
  zweiter Faktor, der nicht mehr für alle oder für die Verwalter Pflicht ist, der abgeschaltete zweite Faktor,
  Anmelde-Links für alle oder länger als 10 Minuten, die geöffnete Registrierung, das wieder eingeschaltete Zurücksetzen
  per Mail und die abgeschaltete Mail bei einem neuen Gerät, die Warnung an den Besitzer vor einem Angriff.
  `Methods::save` speichert sie nach dem Sudo dessen, der speichert, und protokolliert jede Änderung, die etwas öffnet
  (`SettingLoosened`); `Methods::save_without_sudo`, für ein API-Token, speichert nur, was nichts öffnet, und lehnt den
  Rest mit `403` ab (OWASP ASVS 6.1.3). Der zweite Faktor kann nicht aus sein, solange die Verwalter einen brauchen: Sie
  hätten dann keinen Ort, ihn einzurichten, darum lehnt `store` das mit `422` ab, und eine so gespeicherte Einstellung
  gilt als freiwillig.
- **Ein vergessenes Passwort.** `POST /forgot-password` schickt einen Link, mit derselben Antwort für jede Adresse und
  ebenso schnell: Das Konto wird erst nach der Antwort gesucht und die Mail dann eingereiht; `PUT /reset-password` setzt
  damit das neue Passwort. Der Link trägt Token und Adresse im Fragment (`/reset-password#token=…&email=…`), das kein
  Browser an einen Server schickt, also sieht sie kein Log; gebaut wird er aus `APP_URL`, nie aus dem Host der Anfrage.
  Er gilt einmal, 60 Minuten lang; ein neuer ersetzt ihn frühestens 15 Minuten nach dem Versand, so kann wer Links für
  eine fremde Adresse anfordert den des Besitzers nicht sofort verderben, und ein Postfach bekommt höchstens vier je
  Stunde. Ein Zurücksetzen beendet jede Sitzung, macht jedes andere Gerät neu, hebt die Sperre für neue Geräte auf und
  schreibt dem Besitzer; es meldet niemanden an, umgeht also nie einen zweiten Faktor. Mit dem Ereignis
  `PasswordChanged` beendet die Anwendung, was das alte Passwort öffnete, etwa API-Tokens; sein `by_link` sagt, dass
  das Passwort über einen Link aus der Mail des Kontos kam, was die Adresse beweist.
- **Gast-Formulare, die ein einzelner Client nicht blockiert.** Einen Link zum Zurücksetzen oder Anmelden anfordern,
  Zurücksetzen und Registrieren nehmen sechs Anfragen je Minute je Adresse und Client und 30 je Minute je Client
  insgesamt; so hält eine Person hinter der IP eines Büros niemand anderen auf. Ein IPv6-Client zählt nach seinem /64,
  dem Netz, das eine Verbindung ganz bekommt (RFC 6177).
- **Anmelden mit einem Link per Mail.** Solange die Einstellungen es erlauben und Mail hinausgeht, schickt
  `POST /magic-link` einen Link, der an die Stelle des Passworts tritt, mit derselben Antwort für jede Adresse und
  ebenso schnell; eine Adresse bekommt einen je Minute und fünf je Stunde. Der Link beweist das Postfach, mehr nicht:
  Ein Konto mit zweitem Faktor wird danach nach seinem Code gefragt, wie nach dem Passwort, und ein Konto ohne bekommt
  einen Link nur, solange die Einstellungen alle so anmelden lassen (NIST SP 800-63B-4 zählt Mail nicht als Faktor).
  Das Token steht im Fragment (`/magic-link#token=…`), und das Öffnen des Links ändert nichts, so verbrauchen
  Mail-Scanner und Vorschauen, die ihn abrufen, nichts; der Knopf der Seite schickt es mit `POST /magic-link/redeem`.
  Er gilt einmal, so viele Minuten, wie die Einstellungen sagen (OWASP ASVS 6.5.5), nur in dem Browser, der ihn
  angefordert hat und mit dessen Cookie er gemacht wurde (Login-CSRF), und nur solange das Konto noch die Adresse hat,
  an die er ging, und sich anmelden darf. Die Anmeldung mit einem verbraucht die anderen offenen Links des Kontos; ein
  neues Passwort und `revoke_everything` verwerfen sie. Die Datenbank kennt das Token und das Cookie des Browsers nur
  als SHA-256. Die Benutzung wird protokolliert, und die Sitzung bekommt eine neue ID, auch wenn der Code noch folgt.
  Er kommt an der Sperre für neue Geräte vorbei, wie ein Zurücksetzen: Er beweist das Postfach, nicht das Passwort.
- **Anmelden mit dem Code aus der Mail**, für eine Mail, die auf einem anderen Gerät gelesen wird als dem, das sich
  anmeldet. Die Mail mit dem Link trägt auch einen Code aus acht Ziffern aus der Zufallsquelle des Systems (NIST SP
  800-63B-4 §3.1.3.2 verlangt sechs), jeder Code gleich wahrscheinlich; die Seite, die den Link angefordert hat, nimmt
  ihn an, und `POST /magic-link/code` meldet damit an wie der Link: einmal, so lange wie der Link, mit demselben zweiten
  Faktor danach und nur in dem Browser, der angefragt hat. Die Datenbank kennt SHA-256 aus dem Cookie dieses Browsers
  und dem Code zusammen, das niemand ohne das Cookie bilden kann, auch nicht aus einer Kopie der Datenbank; verglichen
  in konstanter Zeit. Ein Code wird nur gegen den neuesten Link des Browsers geprüft, so rät ein Browser, der Links für
  viele Adressen angefordert hat, je Versuch trotzdem nur bei einem Konto. Jeder Versuch wird gezählt, bevor er geprüft
  wird, so kommen parallele Rateversuche nicht vorbei: fünf falsche verbrauchen den Code eines Links (der Link gilt
  weiter), und 100 in Folge sperren die Codes des Kontos aus jedem Browser, bis es sich wieder anmeldet, gleich wie
  (NIST SP 800-63B-4 §3.2.2), dazu sechs Versuche je Minute und Client; der Inhaber bekommt über die Sperre eine Mail
  (§4.5). Die Sperre hält nur die Codes auf, nie den Link, das Passwort oder Passkeys, so sperrt ein Ratender den
  Inhaber nicht aus. Die echte Grenze: Bei fünf Mails je Stunde und Adresse bleiben einem Ratenden 25 Versuche je Stunde
  und höchstens 100 zwischen zwei Anmeldungen des Inhabers, mit je eins zu hundert Millionen. Meldet sich der Inhaber
  täglich an, sind das bis zu 100 am Tag, rund 0,04 % im Jahr bei einem Konto, das der Code ohne zweiten Faktor
  anmeldet. Ein Versuch führt für eine Adresse ohne Konto dieselben Abfragen aus, und das Protokoll eines falschen Codes
  entsteht neben der Antwort, die nicht darauf wartet. Übrig bleiben etwa 1,5 ms: Bei einem Konto schreibt die Datenbank
  die Zähler beim Commit auf die Platte, ohne Konto ändert sich nichts. Das braucht viele Proben in einem schnellen
  Netz, und jede Probe braucht einen Link, also eine Mail an das echte Konto (fünf je Stunde). Der Eintrag eines
  falschen Codes geht nach bestem Bemühen ins Protokoll: Hält der Server an, bevor er geschrieben ist, fehlt er, die vor
  der Antwort gezählten Versuche fehlen nie. Den falschen Code, der die Codes des Kontos sperrt, und die Sperre
  protokolliert der Server vor der Antwort, dieser Eintrag geht nicht verloren. Was keine Bindung verhindert: Jemand
  fordert einen Link an die Adresse eines anderen an und bringt ihn dazu, den Code vorzulesen. Die Mail sagt darum, ihn
  nur auf dem Host der Anwendung einzugeben, wo man gerade angefragt hat, und ihn niemandem zu nennen, und ein zweiter
  Faktor folgt trotzdem. Falsche Codes, die Sperre und die Anmeldung mit einem Code werden protokolliert.
- **Passkeys** (WebAuthn Level 3), mit dem Feature `passkeys` (standardmäßig an), solange die Einstellungen sie
  einschalten und `APP_URL` HTTPS mit Domainnamen ist, oder localhost während der Entwicklung. Ein Konto fügt auf seiner
  Sicherheitsseite nach Sudo einen hinzu, mit einem Namen seiner Wahl, höchstens 20; benennt ihn jederzeit um und
  entfernt ihn nach Sudo, was seine anderen Browser abmeldet. Ein Passkey beweist beide Faktoren (NIST SP 800-63B-4
  §3.1.7): Er meldet allein an, ohne Adresse, angeboten im Autofill des Adressfelds oder an einem Knopf (`POST
  /login/passkey/options`, `POST /login/passkey`); er tritt nach dem Passwort oder einem Link an die Stelle des Codes;
  er bestätigt Sudo statt Passwort und Code; und er erfüllt die Regel, dass Verwalter einen zweiten Faktor brauchen.
  Jeder Passkey antwortet nur dem Origin und der RP-ID dieser Seite, mit Nutzerverifikation, auf eine Challenge, die
  einmal und fünf Minuten gilt; der Passkey muss zu dem Konto gehören, das sein User-Handle nennt, eine zufällige UUID,
  die nichts über das Konto verrät. Ein Zähler, der zurückgeht oder den eine andere Anmeldung inzwischen überholt hat,
  lehnt die Anmeldung ab und schreibt dem Besitzer, dass der Passkey kopiert sein könnte; synchronisierte Passkeys, die
  nichts zählen, sind willkommen. Jeder Passkey ist einer, den der Authenticator behält (`residentKey: "required"`),
  sodass auch ein Sicherheitsschlüssel oder Windows Hello ohne Adresse anmeldet. Gespeichert wird nur der öffentliche
  Schlüssel. Der erste Passkey eines Kontos ohne App bringt acht Ersatzcodes und meldet seine anderen Browser ab, wie
  das Einschalten der App; der letzte kann nicht gehen, solange das Konto einen zweiten Faktor behalten muss. Die
  Anmeldung mit Passkey kommt an der Sperre für neue Geräte vorbei: Die Sperre hält vom Raten des Passworts ab, und
  einen Passkey kann man nicht raten. Passkeys abzuschalten lässt die hinzugefügten als zweiten Faktor gelten; das
  Zurücksetzen des zweiten Faktors durch einen Administrator entfernt sie und meldet das Konto überall ab. Die
  Sicherheitsseite sagt dem Passwortmanager des Browsers, welche Passkeys noch gelten (WebAuthn Signal API), und die
  Anmeldeseite sagt ihm, wenn die Seite einen vergessen hat.
- **Ein erstes Passwort.** Für ein Konto, das ein Administrator angelegt hat, schickt
  `passwords::send_first_password_link` einen Link in der eigenen Mail der Anwendung. Es nimmt einen `ManageProof`:
  Der Administrator darf dieses Konto betreuen, wie beim Zurücksetzen eines zweiten Faktors, und hat bestätigt, wer er
  ist, mit `ManageProof::confirmed` aus seinem `Sudo` oder, mit dem Feature `mcp`, mit `ManageProof::by_token`
  aus einem MCP-Aufruf, dessen Token sein eigenes ist und im Bereich schreiben darf. Das Protokoll hält fest, wer ihn
  geschickt hat, und das Token. Es ist ein Link zum Zurücksetzen auf dieselbe Seite und gilt auch bei abgeschaltetem
  Zurücksetzen, für ein Konto, dessen `awaits_first_password` ja sagt. Er teilt sich das Fenster der Links zum
  Zurücksetzen: einer je Konto in 15 Minuten, und die Antwort sagt, wie lange zu warten ist.
- **Ein erstes Passwort von der Konsole**, für das erste Konto einer neuen Installation, wenn es noch keinen
  Administrator gibt, der einen Link schickt, oder wenn keine Mail hinausgeht.
  `passwords::first_password_link_at_console` macht den Link für einen eigenen Befehl der Anwendung, etwa einen, der das
  Konto anlegt; es nimmt die `Console` des Befehls, also kann keine Anfrage einen machen.
  `authentication:first-password-link {email}` gibt einen für ein Konto aus, das es schon gibt. Das Framework macht
  Tokens zum Zurücksetzen nur in einer Anfrage, darum trägt dieser Link ein eigenes Token des Pakets, gespeichert nur
  als SHA-256. Er führt auf dieselbe Seite, gilt einmal, 60 Minuten lang, nur solange das Konto die Adresse hat, sich
  anmelden darf und auf sein erstes Passwort wartet; ein neuer ersetzt den letzten. Wer ihn einlöst, setzt das Passwort
  über das Zurücksetzen des Frameworks, wie jeder Link zum Zurücksetzen. Das Protokoll hält fest, dass er gemacht wurde.
- **Passwörter, wie NIST es verlangt.** Mindestens 15 Zeichen, gleich wie der zweite Faktor eingestellt ist, keine
  Zusammensetzungsregeln, höchstens 72 Byte (Grenze von bcrypt, abgelehnt statt gekürzt). Das sind 72 Zeichen in
  einfachem ASCII, aber weniger mit Umlauten oder anderen Schriften, die zwei bis vier Byte je Zeichen brauchen: Eine
  lange Passphrase voller Umlaute stößt früher an als an die 64 Zeichen von NIST. Das Framework hasht nur mit bcrypt;
  ein Hash ohne diese Grenze, etwa Argon2id, höbe sie auf. Jedes Passwort, das das Paket setzt, wird in Unicode-NFKC
  gespeichert und erst wie getippt, dann in NFKC verglichen, so meldet ein Umlaut oder ein Buchstabe in voller Breite
  von jeder Tastatur an; ein früher ohne Normalisierung gesetzter Hash passt wie getippt weiter.
- **Kein Passwort, das Angreifer zuerst probieren.** Ein neues Passwort wird auf jedem Weg, der eines setzt,
  abgelehnt, wenn es zu den häufigsten gehört (10 898 mit 15 Zeichen oder mehr, eingebettet), wenn es vor allem aus dem
  Namen der Anwendung, der Person oder ihrer Adresse besteht (`AuthenticationUser::name`, `context_words`) oder wenn
  es in einem Datenleck vorkam. Beide Listen sehen es auch ohne Leer- und Satzzeichen, so rutschen `password password`
  oder `p.e.p.p.e.r` nicht durch. Die Meldung nennt den Grund und schlägt einen Satz aus mehreren Wörtern vor. Ein
  richtiges Passwort, das zu den häufigen gehört, meldet beim Anmelden niemanden an und bekommt dieselbe Antwort wie
  ein falsches, bestätigt also niemandem, der geleakte Paare durchprobiert, etwas; es kostet auch einen Versuch wie
  eines. Der Besitzer bekommt eine Mail, die den Grund nennt, mit einem Link für ein neues, so kann sich wer es sonst
  kennt weder anmelden noch das Konto übernehmen. Anmelden und sofort ein neues Passwort verlangen ließe jeden herein,
  der es getippt hat, ob Besitzer oder nicht, und ihn das neue wählen; erst das Postfach unterscheidet den Besitzer.
  Have I Been Pwned wird nach der Antwort gefragt, so verlangsamt ein Ausfall nie eine Anmeldung: Ein Passwort, das es
  kennt, wird protokolliert, seine Sitzung endet bei der nächsten Anfrage mit einem Hinweis auf der Anmeldeseite, der
  Browser ist nicht mehr gemerkt, und der Besitzer bekommt dieselbe Mail. Ist das Zurücksetzen abgeschaltet, gibt es
  diesen Weg nicht, dann meldet das Passwort an, und das Protokoll hält es fest.
- **Registrierung, die erst die Adresse beweist.** Ist die Registrierung offen, legt `POST /register` die Anmeldung in
  eine eigene Tabelle und schickt einen Link (Token im Fragment, aus `APP_URL`, 60 Minuten); erst mit diesem Link und
  dem gewählten Passwort ruft `PUT /register/confirmation` `AuthenticationUser::register` auf. Eine Adresse, die
  jemand anderes eingetippt hat, bekommt nie ein Konto, jede Adresse bekommt dieselbe Antwort, eine mit Konto statt
  des Links eine Erinnerung, und an eine Adresse geht höchstens eine Mail je Minute und fünf je Stunde. Jede
  Anmeldung, die eine Mail bekam, wartet mit eigenem Link und Passwort, höchstens drei je Adresse; so verdirbt ein
  Fremder, der sich mit einer fremden Adresse anmeldet, deren Link nicht. Die Bestätigung einer Anmeldung verwirft
  die anderen. Unbestätigte Anmeldungen gehen nach 7 Tagen.
- **Ein Konto schließen.** `revoke_everything(&user)` beim Deaktivieren oder Löschen eines Kontos aufrufen, in
  derselben Transaktion: beendet jede Sitzung, macht jedes Gerät neu (eine Sperre bleibt) und verwirft einen
  wartenden Link zum Zurücksetzen. Ein neues Passwort verwirft diesen Link auch; ein beim Anmelden nur neu gehashtes
  Passwort ändert nichts.
- **Sudo und ein neues Passwort.** Unter `account_routes` fragt `POST /confirm-password` vor einer Änderung an dem, was
  das Konto schützt, das Passwort noch einmal ab, bei einem Konto mit zweitem Faktor auch einen Code; das gilt 15
  Minuten, gibt der Sitzung eine neue ID und zählt das Passwort wie die Anmeldung: 5 Versuche je Minute je Client, 30 je
  Minute und 300 je Stunde je Client über alle Konten und 20 je Stunde für das Konto über alle IPs oder je bekanntem
  Gerät, so rät wer die Sitzung übernommen hat durch Wechseln der Adresse nicht schneller. Solange neue Geräte gesperrt
  sind, wird das richtige Passwort eines neuen Geräts abgelehnt wie bei der Anmeldung. `Sudo` gilt nur für das Konto,
  für das es bestätigt wurde. `PUT /password` setzt danach ein neues Passwort, meldet jede andere Sitzung ab und lässt
  diesen Browser angemeldet und bekannt (`423` ohne Sudo, wie in Laravel), sechsmal pro Minute je Konto und Client
  (danach `429`). Die 15 Minuten sind der Preis dafür, nicht in jedem Formular das aktuelle Passwort zu verlangen: Wer
  die Sitzung in dieser Spanne übernimmt, ändert das Passwort, ohne es zu kennen. Sie zählen ab der Bestätigung und
  wachsen nicht mit der Nutzung. Die eigenen Änderungen der Anwendung, die ein Fremder an einem offenen Bildschirm nicht
  machen darf, verlangen dasselbe `Sudo`: `Sudo::current` vor der Änderung, `sudo::required` als Antwort ohne es und mit
  dem Feature `ui` die Prop `security::Confirmation` für die Komponente `ConfirmAccess` auf ihrer Seite.
- **Das Passwort für eine einzelne Änderung.** `passwords::check` fragt nur das Passwort ab, für eine Änderung der
  Anwendung, die ein Fremder an einem offenen Bildschirm nicht machen darf, etwa ein API-Token anlegen. Es zählt und
  lehnt ab wie das Bestätigen und teilt dessen Budgets. Eine Änderung an dem, was das Konto schützt, verlangt
  stattdessen ein `Sudo`.
- **Zwei-Faktor-Anmeldung mit einer Authenticator-App.** Unter `account_routes` beginnt `POST /two-factor` nach Sudo
  eine Einrichtung: ein Geheimnis aus 160 Zufallsbits, mit `APP_KEY` verschlüsselt gespeichert, das `GET /two-factor`
  einer Sitzung mit Sudo als QR-Code in SVG, als `otpauth://`-Link und in Vierergruppen zeigt, bis ein Code es mit `PUT
  /two-factor` bestätigt. Das schaltet sie an, beendet jede andere Sitzung und jeden Browser, der angemeldet bleibt, und
  antwortet mit acht Ersatzcodes, nur dort im Klartext. Nach dem richtigen Passwort meldet `POST /login` niemanden an:
  Ein JSON-Client bekommt `{ "two_factor": true }`, ein Browser geht zu `GET /two-factor-challenge`, und `POST
  /two-factor-challenge` meldet innerhalb von fünf Minuten mit einem Code an. Ein Code gilt für seinen
  30-Sekunden-Schritt und den davor und danach, jeder Schritt nur einmal, auch wenn zwei Anfragen gleichzeitig kommen
  (RFC 6238). Codes zählen wie Passwörter: 5 je Minute und 20 je Stunde je bekanntem Gerät des Kontos, von neuen Geräten
  5 je Minute je IP, 30 je Minute und 300 je Stunde je IP über alle Konten und 20 je Stunde über alle IPs; wer das
  Passwort kennt, hält den Besitzer auf dessen eigenem Browser also nie auf. Falsche Codes in Folge von neuen Geräten:
  ab fünf bekommt der Besitzer eine Mail (höchstens eine je Stunde), und bei 100 nehmen das Geheimnis der App oder die
  Ersatzcodes von einem neuen Gerät keinen Code mehr (NIST SP 800-63B-4 §3.2.2), beide getrennt gezählt; wie bei 100
  falschen Passwörtern benutzen die bekannten Geräte des Besitzers sie weiter, und eine neue Einrichtung oder neue
  Ersatzcodes geben sie neuen Geräten zurück. Nur ein Code derselben Art, der passt, setzt seine Zählung zurück; ein
  neues Passwort nicht. Falsche Codes von einem bekannten Gerät verbrauchen nichts: Sie zählen mit seinen falschen
  Passwörtern, und zehn in Folge machen es zu einem neuen Gerät, mit Mail an den Besitzer.
- **Ersatzcodes** als `XXXXXX-XXXXXX-XXXXXX` in Crockfords Base32: Groß- und Kleinschreibung, Leerzeichen und Striche
  sind egal, `O` gilt als `0`, `I` und `L` als `1`. Die ersten vier Zeichen finden den Code, die übrigen vierzehn liegen
  als bcrypt-Hash, und ein unbekannter Code kostet trotzdem einen Hash. Ein Ersatzcode gilt einmal; an seine Stelle
  tritt ein neuer, einmal gezeigt: einem JSON-Client in der Antwort, einem Browser auf der nächsten Seite über
  `two_factor::challenge::new_recovery_code`, bis dahin mit `APP_KEY` verschlüsselt aufbewahrt. Der Besitzer bekommt
  eine Mail ohne ihn. Ein Konto mit eingeschaltetem zweitem Faktor ohne jeden Ersatzcode, etwa eines, dessen Geheimnis
  aus einer früheren Anmeldung übernommen wurde und dessen Codes nicht, bekommt bei seiner nächsten Anmeldung mit der
  App acht, auf dieselbe Weise einmal gezeigt (`recovery_codes` für einen JSON-Client, `two_factor::new_recovery_codes`
  für einen Browser), protokolliert und per Mail gemeldet. `POST /two-factor/recovery-codes` gibt acht neue, sechs Sätze
  pro Minute je Konto und Client und zehn pro Stunde für das Konto über alle Adressen (jeder kostet acht bcrypt-Hashes
  und eine Mail; die App einschalten und den letzten zweiten Faktor entfernen, dessen Codes mitgehen, sodass der nächste
  einen Satz mitbringt, zählen zum selben Budget, ein Kreislauf zwischen ihnen bringt also nichts, wie auch immer sich
  die Anfragen überholen), `DELETE /two-factor` schaltet ab und beendet jede andere Sitzung und jeden Browser, der
  angemeldet bleibt, beides nach Sudo; ein Konto, das einen zweiten Faktor haben muss (die Einstellung `Required`, oder
  `manages_accounts`, solange `managers_need_second_factor` an ist), kann ihn nicht abschalten. Jede Änderung schickt
  dem Besitzer eine Mail (`TwoFactorNotice`) und löst ein Ereignis aus.
- **Ein zweiter Faktor, der da sein muss.** Steht die Einstellung auf `Required`, muss jedes Konto einen einrichten; ist
  `managers_need_second_factor` an (die Vorgabe), jedes Konto, dessen `manages_accounts` es sagt, auch wenn ein zweiter
  Faktor für die übrigen nur freiwillig ist (AAL2, NIST SP 800-63B-4 §2.2.1). Bis es einen hat, erreicht ein
  angemeldetes Konto nur die Routen des Pakets zum Einrichten, zum Bestätigen des Passworts und zum Abmelden, seine
  Sicherheitsseite und die Seite, die `two_factor_setup` nennt: Ein JSON-Client bekommt `403`, ein Browser geht zu
  dieser Seite. Ein Konto, das Verwalter wird, muss ab seiner nächsten Anfrage einen einrichten. Eine Route der
  Anwendung bleibt mit `without_middleware::<RequireSecondFactor<User>>()` offen.
- **Den zweiten Faktor eines anderen zurücksetzen**, für einen Besitzer, der Telefon und Ersatzcodes verloren hat.
  Unter `admin_routes` braucht `DELETE /users/{user}/two-factor` das eigene Sudo des Verwalters und einen
  `ManageProof`: nie das eigene Konto, nur solange `manages_accounts` es sagt und `may_manage` der Anwendung diesem
  Verwalter erlaubt, dieses Konto zu schwächen, nach Recht und Rang. Das Geheimnis der App, die Ersatzcodes und jeder
  Passkey gehen, mit ihnen jede Sitzung und jeder gemerkte Browser des Besitzers, der sich mit dem Verlorenen angemeldet
  haben kann: alles in einer Transaktion. Das Protokoll nennt, wer es tat, der Besitzer bekommt eine Mail.
  `authentication:reset-two-factor {email}` tut dasselbe in der Konsole, auch für den letzten Verwalter.
- **Ein Sicherheitsprotokoll** mit Anmeldungen, Fehlversuchen, Sperren und Abmeldungen samt IP und Browser, 90 Tage
  aufbewahrt und täglich bereinigt (`authentication:prune`, das das Paket selbst auf einem Runner einplant, um 03:05
  UTC, wenn `prune_daily_at` nichts anderes sagt). `account_routes` zeigt dem Besitzer seine Einträge, `admin_routes`
  alle, nur einem Konto, dessen `manages_accounts` es sagt (`404` für jedes andere). Nur das Paket schreibt das
  Protokoll: Eine Anwendung liest es mit `security_log::visible`, das die Einträge, die ein `Reader` sehen darf, nach
  derselben Regel wie die Seiten auflistet, etwa für eine API. Der Eintrag einer Änderung an zweitem Faktor, Passkeys,
  Passwort oder Geräten des Kontos entsteht in der Transaktion der Änderung: Lässt er sich nicht schreiben, bleibt die
  Änderung aus. Die Mail an den Besitzer geht danach. `Reader::of(user)` liest, wie das Konto es darf;
  `Reader::account(id)` nur die eigenen Einträge eines Kontos und `Reader::manager(account)`, mit `hiding(..)`, die
  aller, wie die Anwendung es einschränkt, etwa über ein Token oder als Dienstkonto. Die Ereignisse `SignedIn`,
  `SignInFailed`, `LockedOut`, `SignInRefused`, `DeviceForgotten` und `SignedOut` sind für Listener der Anwendung da.
- **Ereignisse für ein Änderungsprotokoll** dessen, was andere Konten oder die ganze Installation ändert, jedes in der
  Transaktion der Änderung und nur, wenn sich etwas geändert hat: `SettingsChanged` mit den Anmelde-Einstellungen
  vorher und nachher, von der Seite und aus `Methods::save_without_sudo`; `TwoFactorReset` mit dem, was ging (die App,
  die Namen der Passkeys, wie viele Sitzungen endeten); `SessionsEnded` aus `authentication:end-sessions`;
  `FirstPasswordLinkSent` und `FirstPasswordLinkShown`. Sie nennen das Konto, nie ein Geheimnis, einen Code oder Link;
  wer gehandelt hat, weiß die Anwendung aus ihrem eigenen Kontext. Ein Listener mit `#[listener(at_dispatch)]`
  schreibt seinen Eintrag in derselben Transaktion, ein scheiternder macht die Änderung also rückgängig.
- **Eine Mail bei Anmeldung von einem neuen Gerät**, in der Sprache des Kontos, mit Zeit, Browser, IP und was zu tun
  ist, wenn man es nicht war; höchstens eine in zehn Minuten, abschaltbar mit der Einstellung `new_device_mail`.
  Sicherheits-Mails nennen den Kontakt, den die Anwendung mit `security_contact` angibt.
- **`authentication:end-sessions {email}` und `--all`**, um ein Konto oder alle überall abzumelden, auch die Browser,
  die angemeldet bleiben: Keiner meldet sich mit seinem Cookie wieder an.
- **`authentication:first-password-link {email}`**, um einen Link zum ersten Passwort eines Kontos auszugeben (siehe
  oben). Seine Seite sagt „Passwort festlegen“ statt „Neues Passwort wählen“, auch für einen gemailten Link zum ersten
  Passwort.
- **Befehle in der Sprache der Installation.** Die Befehle des Pakets antworten auf Deutsch, wo `APP_LOCALE` `de`
  ist, sonst auf Englisch, über die Lokalisierung des Frameworks.
- **Eine Adresse je Konto.** `EmailAddress` entfernt Leerzeichen am Rand, schreibt klein und eine internationale
  Domain in ASCII, damit ein Postfach nur eine Schreibweise hat. Es nimmt nur Adressen, an die das Framework Mail
  schickt, und lehnt Listen, lokale Teile in Anführungszeichen und unsichtbare Zeichen wie Nullbreite oder
  Richtungszeichen ab.
- **Ein Start, der eine ungeeignete Einrichtung ablehnt.** Die Anwendung startet nicht mit einem Cache, der nichts
  behält, oder, außer auf dem Rechner eines Entwicklers und in Tests, mit einem, der nur in einem Prozess lebt: Einen
  Link zum Zurücksetzen, den ein Prozess verschickt, muss auch ein anderer prüfen können. Außer auf dem Rechner eines
  Entwicklers und in Tests braucht sie auch `SESSION_DRIVER=database`: Nur eine Sitzung in der Datenbank lässt sich
  von anderswo beenden. Auf dem Rechner eines Entwicklers können Sitzungen im Cookie, die Vorgabe des Frameworks, die
  Anfrage eines Passkeys nicht halten, die mit ein paar Passkeys über die 4 KB wächst, die ein Browser von einem Cookie
  behält: Passkeys lassen sich dann nicht einschalten, und wer nach einem fragt, bekommt `409` mit
  `authentication_passkeys_need_server_sessions`. Schon gespeicherte Passkeys lassen sich weiter ansehen und entfernen.

## Aktualisieren

Lies für jede Version, die du überspringst, den Teil „Upgrading“ in CHANGELOG.md. Führ dann `laravel migrate` aus,
weil eine neue Version Migrationen mitbringen kann, und mit `ui` noch einmal `laravel authentication:ui`, damit die
Seiten zur neuen Version passen; `assert_ui_current` schlägt fehl, bis du es getan hast.

### Von 0.16 auf 0.17

- `laravel-rust` auf `0.4`, `laravel-rust-localization` auf `0.7`, mit `ui` `laravel-rust-wayfinder` auf `0.4` und mit
  `mcp` `laravel-rust-mcp-access` auf `0.11` im selben Schritt anheben, nach dem Teil „Upgrading“ ihrer Changelogs. Die
  API des Pakets bleibt gleich.
- Die neue Meldung `authentication_passkeys_need_server_sessions` übersetzen.

### Von 0.15 auf 0.16

- `laravel-rust-localization` auf `0.6` und mit `mcp` `laravel-rust-mcp-access` auf `0.10` im selben Schritt anheben,
  nach dem Teil „Upgrading“ ihrer Changelogs. Die API des Pakets bleibt gleich; nur die Versionen dieser beiden
  Crates, deren Typen sie zeigt, ändern sich.

### Von 0.14 auf 0.15

- `laravel-rust-localization` auf `0.5` und mit `mcp` `laravel-rust-mcp-access` auf `0.9` im selben Schritt anheben.
- `laravel migrate` ausführen: Eine neue Spalte `authentication_remembered_devices.session_id` hält fest, welche
  Sitzung ein gemerkter Browser hält; das Beenden dieser Sitzung in der Geräteliste beendet auch das „Angemeldet
  bleiben“ des Browsers. Bis dahin schlägt jede Anfrage eines gemerkten Browsers fehl, also vor dem ersten Request
  der neuen Version migrieren.
- Umbenannt: `check_breached_passwords(false)` heißt `without_breached_password_check()`,
  `refuse_unchecked_passwords(true)` heißt `refuse_unchecked_passwords()`, und `Reader::new(..)` heißt
  `Reader::account(id)` oder `Reader::manager(Option<i64>)`, mit `.hiding(..)`. `Verified::stay_signed_in(bool)` und
  `SecondFactor::ask(session, bool)` nehmen `Stay::ThirtyDays` oder `Stay::ForTheSession`
  (`Stay::from_checkbox(bool)` für die Checkbox eines Formulars). `login::attempt` hat sein Argument `auth` verloren,
  und `Verified::is_known_device` gibt es nicht mehr.
- Der Übersetzungsschlüssel `authentication.passkeys.cancelled` heißt jetzt `authentication.passkeys.canceled`: Eine
  Anwendung, die ihn überschreibt, benennt ihren Schlüssel um. `PasskeyError.message` ist `'canceled'`.
- Neue Meldungen zum Übersetzen: `authentication_account_busy` und `authentication_password_too_long`.

## Grenzen

- Die Prüfung der Sitzung läuft in der `web`-Gruppe. Eine Anwendung, die sie dort entfernt oder Benutzer mit Sitzung
  auf Routen außerhalb der Gruppe anmeldet, ist durch sie nicht geschützt. laravel-rust 0.4 lässt einen Service
  Provider die endgültige Middleware beim Start nicht lesen, darum lässt sich das beim Start nicht prüfen.
- Eine von anderswo beendete Sitzung, durch `revoke_everything` oder ein gestohlenes Remember-Cookie, lässt den
  Schlüssel ihres Verlaufs in diesem Browser, bis der Tab geschlossen wird: Keine Antwort geht an diesen Browser, die
  ihn verwerfen könnte. Seine nächste Anfrage meldet ihn ab.
- Die Challenge eines Passkeys wartet in der Sitzung und wird mit ihrer Antwort herausgenommen, sie gilt also einmal
  unter Anfragen nacheinander. Zwei Antworten im selben Moment können sie beide finden; der gespeicherte Zähler, der
  nur in einem Update steigt, lässt bei einem zählenden Passkey trotzdem nur eine durch. Einer, der nichts zählt, wie
  synchronisierte Passkeys, verlässt sich allein auf die Challenge.
- Der Schalter hält `true` oder `false`. Jeden anderen Wert, der für `authentication` in der Tabelle `features` steht,
  zählt das Framework als an, und einen, der kein JSON ist, ersetzt es durch die Vorgabe, an. Ändere den Schalter nur
  über das Paket oder `laravel::feature`, nie von Hand in der Tabelle.

## Entwickeln

Die Befehle dieses Repositorys stehen in `AGENTS.md`; CI führt dieselben Schritte aus.

## Standards und Abweichungen

Das Paket zielt bei allem, was es tut, auf OWASP ASVS 5.0 Stufe 2. Eine Anwendung erfüllt ASVS 6.3.3 (Stufe 2:
Mehr-Faktor-Anmeldung) nur mit `TwoFactor::Required`, oder für die Verwalter von Konten mit
`managers_need_second_factor`, das standardmäßig an ist. Wo es einen anderen Weg geht, sagt es das:

| Anforderung | Das Paket | Warum |
| --- | --- | --- |
| NIST SP 800-63B-4 §2.2.3 (AAL2): höchstens 1 Stunde untätig (should) | 2 Stunden | Ein Werkzeug mit langen Formularen; ein Should, kein Shall |
| NIST SP 800-63B-4 §2.2.3 (AAL2): höchstens 24 Stunden insgesamt (should) | Ein gemerkter Browser 30 Tage | Jeder Browser lässt sich einzeln beenden, ein gestohlenes Cookie beendet alle, und Sudo schützt alles Kritische |
| ASVS 6.2.9 (Stufe 2): Passwörter mit 64 Zeichen oder mehr | Höchstens 72 Byte | Das Framework hasht mit bcrypt; längere Passwörter werden mit einer Meldung abgelehnt, nie gekürzt |
| ASVS 6.2.8 (Stufe 1): das Passwort wie getippt geprüft | Unicode-NFKC, nach einem Versuch wie getippt | NIST empfiehlt das Normalisieren; ohne es scheitern gleich aussehende Passwörter auf einer anderen Tastatur |
| ASVS 7.1.2: eine Grenze für Sitzungen | Keine Grenze; jede Sitzung ist gelistet und lässt sich beenden | Eine Wahl der Installation statt einer Grenze |
| ASVS 6.3.3 (Stufe 2): Mehr-Faktor-Anmeldung | Für alle nur mit `TwoFactor::Required` Pflicht; für Verwalter standardmäßig | Jede Installation wählt, mit der sicheren Vorgabe |
| NIST SP 800-63B-4 §3.1.3.1, ASVS 6.3.6 (Stufe 3): Mail ist kein Faktor | Nur solange der Super-Admin Anmelde-Links für alle erlaubt (Vorgabe: nur Konten mit zweitem Faktor) | So stark wie ein Link zum Zurücksetzen; die Wahl verlangt Sudo und wird protokolliert |
| WebAuthn Level 3 §7.1 Schritt 21: Attestierung geprüft | `none`, keine Herstellerliste | Synchronisierte Passkeys der großen Passwortmanager tragen keine; NIST SP 800-63B-4 §3.2.4 verlangt sie nur in Systemen der US-Bundesbehörden, und Anhang B lässt synchronisierte ohne auskommen |
| ASVS 6.5.5: Out-of-band-Codes höchstens 10 Minuten | Nur solange für Anmelde-Links mehr als 10 Minuten gewählt sind (Vorgabe 10, höchstens 15) | Mail kann langsam sein; die Wahl verlangt Sudo und wird protokolliert |

## Was nach außen geht

Für den Abgleich mit Datenlecks fragt der Server die Range-API von Have I Been Pwned (`api.pwnedpasswords.com`) nach
den ersten fünf Hex-Zeichen des SHA-1 des Passworts, mit `Add-Padding: true` und einem `User-Agent`, der das Paket
nennt. Passwort, vollständiger Hash und Person bleiben auf dem Server. Antwortet der Dienst nicht binnen 1,5 Sekunden,
geht das Passwort durch und das Sicherheitsprotokoll vermerkt es; mit `refuse_unchecked_passwords()` wird ein
neues Passwort stattdessen abgelehnt, mit der Bitte, es gleich noch einmal zu versuchen. Für eine Anwendung ohne
Internet schaltet `without_breached_password_check()` den Abgleich ab; die lokale Liste gilt immer.

Das Setzen eines Passworts wartet auf die Antwort. Das Anmelden nicht: Eine Aufgabe des laufenden Prozesses fragt nach
der Antwort, mit dem Hash im Speicher, nie in einer Queue, im Cache oder in der Datenbank, denn der SHA-1 eines
Passworts verrät es jedem, der die häufigen durchprobiert. Gefragt wird nur nach einem richtigen Passwort. Was die
Aufgabe behält, ist eine Markierung im Cache für 24 Stunden mit einem Fingerabdruck des gespeicherten Passwort-Hashes,
so legt ein neues Passwort sie beiseite. Geht der Prozess unter, während er auf die Antwort wartet, bleibt diese
Anmeldung ungeprüft, wie bei einem Ausfall; die nächste fragt wieder.

## Starter-Kit

[laravel-rust-react-starter-kit](https://github.com/bastianhenneberg/laravel-rust-react-starter-kit) ist eine
Laravel-for-Rust-Anwendung mit React und Inertia, in der dieses Paket schon eingebaut ist: Anmeldung,
E-Mail-Bestätigung, Passwort zurücksetzen, zweiter Faktor, Geräte und das Sicherheitsprotokoll. Leg damit eine neue App
an (Use this template auf GitHub), um das Paket in Aktion zu sehen oder gleich damit anzufangen.

## Lizenz

MIT. Die Liste häufiger Passwörter stammt aus SecLists (MIT); siehe `LICENSE`.

Das Feature `passkeys`, standardmäßig an, bringt `webauthn-rs`, `webauthn-rs-core`, `webauthn-rs-proto`,
`webauthn-attestation-ca` und `crypto-glue` mit, die unter MPL-2.0 stehen: ein Copyleft je Datei, das nur Änderungen an
ihren eigenen Dateien bindet, sodass eine Anwendung, die sie unverändert nutzt, ihre eigene Lizenz behält. Ein
`cargo deny`, das eine Liste von Lizenzen erlaubt, braucht sie benannt, einzeln, damit kein anderes MPL-Crate
unbemerkt hineinrutscht:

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

`default-features = false` lässt sie weg (siehe [1. Installieren](#1-installieren)).
