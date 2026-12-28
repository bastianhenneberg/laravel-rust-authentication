# Laravel Rust Authentication

Anmeldung für Anwendungen mit [Laravel for Rust](https://github.com/laravel/rust-framework): Passwörter, ein zweiter
Faktor, Passkeys, Links per Mail und Anbieter wie Google, mit Seiten oder als JSON.

Das ist ein Community-Paket. Laravel stellt es nicht her, pflegt es nicht und befürwortet es nicht.

[![crates.io](https://img.shields.io/crates/v/laravel-rust-authentication.svg)](https://crates.io/crates/laravel-rust-authentication)
[![docs.rs](https://img.shields.io/docsrs/laravel-rust-authentication)](https://docs.rs/laravel-rust-authentication)
[![CI](https://github.com/bastianhenneberg/laravel-rust-authentication/actions/workflows/ci.yml/badge.svg)](https://github.com/bastianhenneberg/laravel-rust-authentication/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/crates/l/laravel-rust-authentication.svg)](LICENSE)

[English](README.md)

![Die Sicherheitsseite eines Kontos: zweiter Faktor, Passkeys und die Browser, in denen es angemeldet ist](https://raw.githubusercontent.com/bastianhenneberg/laravel-rust-authentication/main/docs/images/security-page.png)

- **Anmelden, Registrieren, Passwort zurücksetzen und E-Mail bestätigen**, nach dem Vorbild von Laravel Fortify. Die
  Registrierung bestätigt die Adresse, bevor ein Konto entsteht.
- **Ein zweiter Faktor**: eine Authenticator-App mit Ersatzcodes oder Passkeys (WebAuthn), die auch allein anmelden.
- **Anmelde-Links und Codes per Mail**, für die Konten, die die Installation zulässt.
- **Anmelden mit Google, GitHub, Microsoft** oder einem eigenen Anbieter, jeder in den Einstellungen einzuschalten. Ein
  Konto verknüpft sein angemeldeter Inhaber, nie eine gleiche Adresse, und sein zweiter Faktor wird weiter abgefragt.
- **Sudo**: die Anmeldung noch einmal, das Passwort und, wo es einen gibt, ein Code, bevor sich ändert, was das Konto
  schützt.
- **Gemerkte Browser**, ein Cookie je Browser; ein kopiertes Cookie meldet das Konto überall ab.
- **Grenzen, die ein Rater nicht gegen den Inhaber wenden kann**, und Passwörter, geprüft gegen die häufigsten und
  gegen Datenlecks.
- **Ein Sicherheitsprotokoll** für jedes Konto und für Verwalter, und Anmelde-Einstellungen, die ein Super-Admin im
  Browser ändert.
- **Seiten** für Inertia und React mit dem Feature `ui`; ohne das Feature antworten dieselben Routen mit JSON.

Getestet auf PostgreSQL, MySQL, MariaDB und SQLite.

## Schnellstart

Laravel for Rust 0.7 · Rust 1.99. Du brauchst einen Datenbanktreiber, die Tabelle `features` des Frameworks
(`laravel::feature::table!()`), die eine neue Anwendung nicht hat, für MariaDB eine URL mit `mariadb://` und ein
User-Model mit einer `i64`-ID (die einer neuen Anwendung ist `u64`), das `AuthenticationUser` implementiert und dem
Paket damit sagt, wie es ein Konto findet und wer andere verwalten darf. Für die Seiten (`ui`) brauchst du Inertia mit
React, `laravel-rust-wayfinder` 0.6 mit seinem Provider, die shadcn/ui-Komponenten, die `laravel authentication:ui`
nennt, und eine eigene `DataTable`-Komponente, die die Seiten über `<AuthenticationUi DataTable={…}>` bekommen.

```toml
[dependencies]
laravel-rust-authentication = { version = "0.22", features = ["ui"] }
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
laravel authentication:ui    # schreibt die Seiten nach resources/js
laravel wayfinder:generate   # schreibt die Prop-Typen der Seiten
laravel migrate
```

Die [Anleitung auf docs.rs](https://docs.rs/laravel-rust-authentication) richtet alles Schritt für Schritt ein (auf
Englisch): den Benutzer, die Routen für Konto und Verwaltung, Übersetzungen, die Seiten und was nur die Anwendung
beantworten kann.

## Warum dieses Paket und nicht die Anmeldung des Frameworks

Laravel for Rust 0.7 meldet an, drosselt, merkt sich Benutzer, setzt Passwörter zurück und kennt einen zweiten Faktor
per Authenticator-App und eine Passwort-Bestätigung. Passkeys, eine Regel, wer einen zweiten Faktor haben muss, eine
Geräteliste und ein Sicherheitsprotokoll hat es nicht, die bringt dieses Paket. Es baut auf dem Session-Guard, dem
Passwort-Reset und dem Hashing des Frameworks auf, ersetzt aber vier Teile mit Absicht:

- **Gemerkte Browser.** Das Framework hält ein Remember-Token je Konto für alle seine Browser, ab Werk 400 Tage lang.
  Das Paket hält eines je Browser, 30 Tage ab der Anmeldung, und tauscht sein Geheimnis bei jeder Nutzung aus: Ein
  kopiertes Cookie fällt auf, und ein einzelner Browser lässt sich in der Geräteliste abmelden.
- **Grenzen beim Raten.** `throttle` des Frameworks zählt je Adresse und IP. Das Paket zählt außerdem je IP über alle
  Adressen und je Adresse über alle IPs und gibt einem Browser, der schon angemeldet war, eigene Budgets. So sperrt
  ein Fremder, der bei einer Adresse rät, den Inhaber nicht aus.
- **Der zweite Faktor.** Das Paket führt App, Passkeys und Wiederherstellungscodes eines Kontos zusammen, fragt sie nach
  dem Passwort ebenso ab wie nach einem Link aus einer Mail und sperrt einen Faktor nach 100 falschen Codes. Eine
  Anwendung, deren Konten den zweiten Faktor des Frameworks nutzen, zieht sie zuerst um; die Migration steht in der
  Anleitung.
- **Sudo.** `RequirePassword` des Frameworks fragt das Passwort ab. Sudo in diesem Paket fragt die ganze Anmeldung noch
  einmal ab, das Passwort und bei einem Konto mit zweitem Faktor einen Code oder einen Passkey. Ein Konto ohne Passwort
  meldet sich noch einmal bei seinem Anbieter an; Google und GitHub lassen es dort womöglich ohne Nachfrage durch. Die
  Anleitung nennt das als Abweichung.

Nur für Passkeys, ohne den Rest, nimm das Community-Paket
[`laravel-rust-passkeys`](https://crates.io/crates/laravel-rust-passkeys). Für eine Liste der Geräte mit einem
Remember-Token je Browser auf laravel-rust 0.1 gibt es
[`laravel-rust-device-sessions`](https://crates.io/crates/laravel-rust-device-sessions).

## Stand

Früh und in Bewegung mit Laravel for Rust (0.x). Eine Minor-Version kann bestehenden Code brechen; jeder Bruch steht im
[CHANGELOG](CHANGELOG.md), mit den Schritten zum Umstieg. Sicherheitskorrekturen gibt es für die neueste Minor-Version:
Sicherheitslücken bitte vertraulich melden, wie in [SECURITY.md](SECURITY.md) beschrieben.

## Lizenz

MIT, siehe [LICENSE](LICENSE). Das Feature `passkeys`, ab Werk an, bringt fünf Crates unter MPL-2.0; die
[Anleitung](https://docs.rs/laravel-rust-authentication/latest/laravel_rust_authentication/#licenses-of-dependencies)
nennt sie, und `default-features = false` lässt sie weg.
