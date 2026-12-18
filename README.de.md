# Laravel Rust Authentication

Anmeldung für Anwendungen mit [Laravel for Rust](https://github.com/laravel/rust-framework): Passwörter, ein zweiter
Faktor, Passkeys und Links per Mail, mit Seiten oder als JSON.

Das ist ein Community-Paket. Laravel stellt es nicht her, pflegt es nicht und empfiehlt es nicht.

[![crates.io](https://img.shields.io/crates/v/laravel-rust-authentication.svg)](https://crates.io/crates/laravel-rust-authentication)
[![docs.rs](https://img.shields.io/docsrs/laravel-rust-authentication)](https://docs.rs/laravel-rust-authentication)
[![CI](https://github.com/bastianhenneberg/laravel-rust-authentication/actions/workflows/ci.yml/badge.svg)](https://github.com/bastianhenneberg/laravel-rust-authentication/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/crates/l/laravel-rust-authentication.svg)](LICENSE)

[English](README.md)

- **Anmelden, Registrieren, Passwort zurücksetzen und E-Mail bestätigen**, nach dem Vorbild von Laravel Fortify. Die
  Registrierung bestätigt die Adresse, bevor ein Konto entsteht.
- **Ein zweiter Faktor**: eine Authenticator-App mit Ersatzcodes oder Passkeys (WebAuthn), die auch allein anmelden.
- **Anmelde-Links und Codes per Mail**, für die Konten, die die Installation zulässt.
- **Sudo**: das Passwort noch einmal, bevor sich ändert, was das Konto schützt.
- **Gemerkte Browser**, ein Cookie je Browser; ein kopiertes Cookie meldet das Konto überall ab.
- **Grenzen, die ein Rater nicht gegen den Inhaber wenden kann**, und Passwörter, geprüft gegen die häufigsten und
  gegen Datenlecks.
- **Ein Sicherheitsprotokoll** für jedes Konto und für Verwalter, und Anmelde-Einstellungen, die ein Super-Admin im
  Browser ändert.
- **Seiten** für Inertia und React mit dem Feature `ui`; ohne antworten dieselben Routen mit JSON.

Getestet auf PostgreSQL, MySQL, MariaDB und SQLite.

## Schnellstart

Laravel for Rust 0.4 · Rust 1.99. Du brauchst einen Datenbanktreiber und die Tabelle `features` des Frameworks
(`laravel::feature::table!()`), die eine neue Anwendung nicht hat, für MariaDB eine URL mit `mariadb://` und ein
User-Model mit einer `i64`-ID (die einer neuen Anwendung ist `u64`); für die Seiten (`ui`) Inertia mit React,
`laravel-rust-wayfinder` 0.4 mit seinem Provider und die shadcn/ui-Komponenten, die `laravel authentication:ui` nennt.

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

`User` ist das Benutzermodell der Anwendung. Es implementiert `AuthenticationUser` und sagt dem Paket, wie es ein
Konto findet und wer andere verwalten darf. Die [Anleitung auf docs.rs](https://docs.rs/laravel-rust-authentication)
richtet alles Schritt für Schritt ein (auf Englisch): den Benutzer, die Routen für Konto und Verwaltung, Übersetzungen,
die Seiten und was nur die Anwendung beantworten kann.

## Warum dieses Paket und nicht die Anmeldung des Frameworks

Laravel for Rust 0.4 meldet an, drosselt, merkt sich Benutzer und setzt Passwörter zurück. Einen zweiten Faktor,
Passkeys, Sudo und ein Sicherheitsprotokoll hat es noch nicht, die bringt dieses Paket. Es baut auf dem Session-Guard,
dem Passwort-Reset und dem Hashing des Frameworks auf, ersetzt aber zwei Teile mit Absicht:

- **Gemerkte Browser.** Das Framework hält ein Remember-Token je Konto für alle seine Browser, ab Werk 400 Tage lang.
  Das Paket hält eines je Browser, 30 Tage lang, und erneuert es bei jeder Nutzung: Ein kopiertes Cookie fällt auf, und
  ein einzelner Browser lässt sich in der Geräteliste abmelden.
- **Grenzen beim Raten.** `throttle` des Frameworks zählt je Adresse und IP. Das Paket zählt außerdem je IP über alle
  Adressen und je Adresse über alle IPs und gibt einem Browser, der schon angemeldet war, eigene Budgets. So sperrt
  ein Fremder, der bei einer Adresse rät, den Inhaber nicht aus.

Nur für Passkeys, ohne den Rest, nimm das Community-Paket
[`laravel-rust-passkeys`](https://crates.io/crates/laravel-rust-passkeys). Für eine Liste der Geräte mit einem
Remember-Token je Browser auf laravel-rust 0.1 gibt es
[`laravel-rust-device-sessions`](https://crates.io/crates/laravel-rust-device-sessions). Das Passwort vor einer heiklen
Aktion noch einmal abzufragen, schlägt
[laravel/rust-framework#1214](https://github.com/laravel/rust-framework/pull/1214) für das Framework vor, offen am 18.
Dezember 2026; Sudo in diesem Paket fragt die ganze Anmeldung noch einmal ab, das Passwort und bei einem Konto mit
zweitem Faktor einen Code.

## Stand

Früh und in Bewegung mit Laravel for Rust (0.x). Eine Minor-Version kann bestehenden Code brechen; jeder Bruch steht im
[CHANGELOG](CHANGELOG.md), mit den Schritten zum Umstieg. Sicherheitskorrekturen gibt es für die neueste Minor-Version:
Sicherheitslücken bitte vertraulich melden, wie in [SECURITY.md](SECURITY.md) beschrieben.

## Lizenz

MIT, siehe [LICENSE](LICENSE). Das Feature `passkeys`, ab Werk an, bringt fünf Crates unter MPL-2.0; die
[Anleitung](https://docs.rs/laravel-rust-authentication/latest/laravel_rust_authentication/#licenses-of-dependencies)
nennt sie, und `default-features = false` lässt sie weg.
