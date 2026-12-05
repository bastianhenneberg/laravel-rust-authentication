# Laravel Rust Authentication

Anmeldung für Anwendungen mit [Laravel for Rust](https://github.com/laravel/rust-framework), wie Laravel Fortify sie für
Laravel bringt: Anmelden, Registrieren, Passwort zurücksetzen, E-Mail bestätigen und Zwei-Faktor, dazu Passkeys und
Anmelde-Links per Mail. [English](README.md)

> **Noch nicht veröffentlicht.** Das Crate entsteht öffentlich, Schritt für Schritt; nichts davon ist auf crates.io,
> und die API kann sich noch ändern. Diese Seite beschreibt, was es bisher gibt.

## Was es gibt

- **Eine Prüfung der Sitzung.** `Auth::login` ist öffentliche Framework-API: Code der Anwendung, ein anderes Paket
  oder das Remember-Cookie des Frameworks können jemanden ohne das Paket anmelden. Der Service Provider hängt an die
  `web`-Gruppe eine Prüfung, die eine solche Sitzung bei der nächsten Anfrage beendet. Eine Test-Anfrage mit
  `acting_as` kommt durch.
- **Einstellungen, die sicher ausfallen.** `Methods` hält, was der Super-Admin der Installation gewählt hat:
  Registrierung, E-Mail-Bestätigung, Passwort zurücksetzen, zweiter Faktor (aus, freiwillig, Pflicht; für Verwalter
  anderer Konten standardmäßig Pflicht), Anmelde-Links (aus, nur für Konten mit zweitem Faktor, alle) und wie lange
  sie gelten (5–15 Minuten, standardmäßig 10), Passkeys und eine Mail bei Anmeldung von einem neuen Gerät. Eine
  Einstellung, die sich nicht lesen lässt, gilt in ihrer sicheren Richtung. `Methods::loosens` nennt jede Änderung,
  die etwas öffnet.
- **Eine Adresse je Konto.** `EmailAddress` entfernt Leerzeichen am Rand, schreibt klein und eine internationale
  Domain in ASCII, damit ein Postfach nur eine Schreibweise hat. Es nimmt nur Adressen, an die das Framework Mail
  schickt, und lehnt Listen, lokale Teile in Anführungszeichen und unsichtbare Zeichen wie Nullbreite oder
  Richtungszeichen ab.
- **Ein Start, der eine ungeeignete Einrichtung ablehnt.** Die Anwendung startet nicht mit einem Cache, der nichts
  behält, oder, außer auf dem Rechner eines Entwicklers und in Tests, mit einem, der nur in einem Prozess lebt: Einen
  Link zum Zurücksetzen, den ein Prozess verschickt, muss auch ein anderer prüfen können. Außer auf dem Rechner eines
  Entwicklers und in Tests braucht sie auch `SESSION_DRIVER=database`: Nur eine Sitzung in der Datenbank lässt sich
  von anderswo beenden.

## Voraussetzungen

- laravel-rust 0.2, Rust 1.99, PostgreSQL (oder eine andere Datenbank, die das Framework kann).

## Installieren

```rust
use laravel_rust_authentication::AuthenticationServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(AuthenticationServiceProvider::<User>::new());
    })
```

## Grenzen

- Die Prüfung der Sitzung läuft in der `web`-Gruppe. Eine Anwendung, die sie dort entfernt oder Benutzer mit Sitzung
  auf Routen außerhalb der Gruppe anmeldet, ist durch sie nicht geschützt. laravel-rust 0.2 lässt einen Service
  Provider die endgültige Middleware beim Start nicht lesen, darum lässt sich das beim Start nicht prüfen.

## Entwickeln

Die Befehle dieses Repositorys stehen in `AGENTS.md`; CI führt dieselben Schritte aus.

## Lizenz

MIT
