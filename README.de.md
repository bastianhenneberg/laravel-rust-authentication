# Laravel Rust Authentication

Anmeldung für Anwendungen mit [Laravel for Rust](https://github.com/laravel/rust-framework), wie Laravel Fortify sie für
Laravel bringt: Anmelden, Registrieren, Passwort zurücksetzen, E-Mail bestätigen und Zwei-Faktor, dazu Passkeys und
Anmelde-Links per Mail. [English](README.md)

> **Noch nicht veröffentlicht.** Das Crate entsteht öffentlich, Schritt für Schritt; nichts davon ist auf crates.io,
> und die API kann sich noch ändern. Diese Seite beschreibt, was es bisher gibt.

## Was es gibt

- **Anmelden mit Passwort.** `POST /login` und `POST /logout` (`routes::<User>`). Ein Browser kehrt zu der Seite
  zurück, von der er zur Anmeldung geschickt wurde, wenn sie zur Anwendung gehört, sonst zur Startseite; ein
  JSON-Client bekommt `204`. Jeder Fehlschlag bekommt dieselbe Antwort und verrät einem Ratenden nichts: unbekannte
  Adresse, falsches Passwort, ein Konto, das sich nicht anmelden darf, und ein gesperrtes Konto gleich, mit gleicher
  Arbeit auch bei unbekannter Adresse. In Rust: `login::attempt` gibt erst nach jedem Faktor des Kontos ein
  `Verified`, und nur `Verified::login` meldet an.
- **Drei Budgets fürs Raten**, gezählt vor dem Hashen: 5 pro Minute je Adresse und IP, 20 pro Stunde je Adresse über
  alle IPs und 20 pro Stunde je bekanntem Gerät. Ein Browser, der sich beim Konto angemeldet hat, behält ein
  verschlüsseltes Geräte-Cookie, gebunden an Konto und aktuelles Passwort, mit eigenen Budgets; so kann ein Fremder
  den Browser des Besitzers nicht aufhalten (OWASP Device Cookies). Ein bekanntes Gerät, das zehnmal in Folge ein
  falsches Passwort tippt, wird vergessen und zählt ab dann als neu, auf die 100 unten: Ein gestohlenes Cookie kann
  nicht ohne Ende raten. Der Besitzer bekommt eine Mail, das Protokoll einen Eintrag.
- **Höchstens 100 falsche Passwörter in Folge** je Konto von neuen Geräten (NIST SP 800-63B §3.2.2). Danach meldet
  das Passwort nur noch auf bekannten Geräten an, bis über die Mail ein neues gesetzt ist; der Besitzer bekommt eine
  Mail. Der Zähler ist atomar, parallele Versuche zählen jeder. Ein richtiges Passwort, das abgewiesen wird, weil neue
  Geräte gesperrt sind oder das Konto sich nicht anmelden darf, bekommt dieselbe Antwort wie ein falsches; das
  Protokoll hält es aber fest und das Ereignis `SignInRefused` kommt, denn jemand kennt das Passwort.
- **Sitzungen, die enden.** 12 Stunden nach der Anmeldung, egal wie aktiv (`sessions_last`), und bei der nächsten
  Anfrage, sobald `may_sign_in` nein sagt, etwa bei einem deaktivierten Konto. Länger als `SESSION_LIFETIME` untätig
  endet sie schon vorher.
- **Angemeldet bleiben, je Browser.** Mit `"remember": true` bei `POST /login` (auch über den Code-Schritt) bleibt der
  Browser 30 Tage ab dann angemeldet, nie länger (OWASP ASVS 7.3.2). Sein Cookie enthält einen Selektor und einen
  Prüfteil, den die Datenbank nur als SHA-256 kennt; jede Benutzung erneuert den Prüfteil. Kommt ein alter Prüfteil
  zurück, wurde das Cookie kopiert: Jeder gemerkte Browser des Kontos endet, der Besitzer bekommt eine Mail
  (`StolenRememberCookie`), und das Ereignis `RememberedDeviceStolen` wird ausgelöst; einer, der innerhalb einer Minute
  nach dem Erneuern kommt, gilt noch, für Anfragen, die sich gekreuzt haben. Ein gemerkter Browser meldet nur an,
  solange `may_sign_in` ja sagt und das Passwort dasselbe ist wie beim Merken; ein neues Passwort, das Einschalten
  eines zweiten Faktors und eine Anmeldung als irgendwer in diesem Browser beenden ihn. Abmelden beendet nur diesen
  Browser. Das Remember-Cookie des Frameworks, ein Token für alle Browser eines Kontos, wird nie benutzt.
- **Die Geräte des Kontos.** Unter `account_routes` listet `GET /devices` die gerade angemeldeten Browser (Browser,
  IP, letzte Aktivität, unter einem Schlüssel, der nicht die Sitzungs-ID ist) und die gemerkten. `DELETE
  /devices/{key}`, `DELETE /remembered-devices/{id}` und `DELETE /devices` (alle anderen) beenden sie, nur nach Sudo,
  damit wer eine Sitzung übernommen hat, den Besitzer nicht hinauswirft (OWASP ASVS 7.5.2).
- **Eine Prüfung der Sitzung.** `Auth::login` ist öffentliche Framework-API: Code der Anwendung, ein anderes Paket
  oder das Remember-Cookie des Frameworks können jemanden ohne das Paket anmelden. Der Service Provider hängt an die
  `web`-Gruppe eine Prüfung, die eine solche Sitzung bei der nächsten Anfrage beendet. Eine Test-Anfrage mit
  `acting_as` kommt durch.
- **Einstellungen, die sicher ausfallen.** `Methods` hält, was der Super-Admin der Installation gewählt hat:
  Registrierung, E-Mail-Bestätigung, Passwort zurücksetzen, zweiter Faktor (aus, freiwillig, Pflicht; für Verwalter
  anderer Konten standardmäßig Pflicht), Anmelde-Links (aus, nur für Konten mit zweitem Faktor, alle) und wie lange
  sie gelten (5–15 Minuten, standardmäßig 10), Passkeys und eine Mail bei Anmeldung von einem neuen Gerät. Eine
  Einstellung, die sich nicht lesen lässt, gilt in ihrer sicheren Richtung. `Methods::loosens` nennt jede Änderung,
  die etwas öffnet. `Methods::save` speichert sie nach dem Sudo dessen, der speichert, und protokolliert jede Änderung,
  die etwas öffnet (`SettingLoosened`); `Methods::save_without_sudo`, für ein API-Token, speichert nur, was nichts
  öffnet, und lehnt den Rest mit `403` ab (OWASP ASVS 6.1.3).
- **Ein vergessenes Passwort.** `POST /forgot-password` schickt einen Link, mit derselben Antwort für jede Adresse und
  ebenso schnell: Das Konto wird erst nach der Antwort gesucht und die Mail dann eingereiht; `PUT /reset-password` setzt
  damit das neue Passwort. Der Link trägt Token und Adresse im Fragment (`/reset-password#token=…&email=…`), das kein
  Browser an einen Server schickt, also sieht sie kein Log; gebaut wird er aus `APP_URL`, nie aus dem Host der Anfrage.
  Er gilt einmal, 60 Minuten lang; ein neuer ersetzt ihn frühestens 15 Minuten nach dem Versand, so kann wer Links für
  eine fremde Adresse anfordert den des Besitzers nicht sofort verderben, und ein Postfach bekommt höchstens vier je
  Stunde. Ein Zurücksetzen beendet jede Sitzung, macht jedes andere Gerät neu, hebt die Sperre für neue Geräte auf und
  schreibt dem Besitzer; es meldet niemanden an, umgeht also nie einen zweiten Faktor. Mit dem Ereignis
  `PasswordChanged` beendet die Anwendung, was das alte Passwort öffnete, etwa API-Tokens.
- **Passwörter, wie NIST es verlangt.** Mindestens 15 Zeichen, gleich wie der zweite Faktor eingestellt ist, keine
  Zusammensetzungsregeln, höchstens 72 Byte (Grenze von bcrypt, abgelehnt statt gekürzt). Das sind 72 Zeichen in
  einfachem ASCII, aber weniger mit Umlauten oder anderen Schriften, die zwei bis vier Byte je Zeichen brauchen: Eine
  lange Passphrase voller Umlaute stößt früher an als an die 64 Zeichen von NIST. Das Framework hasht nur mit bcrypt;
  ein Hash ohne diese Grenze, etwa Argon2id, höbe sie auf. Jedes Passwort, das das
  Paket setzt, wird in Unicode-NFKC gespeichert und erst wie getippt, dann in NFKC verglichen, so meldet ein Umlaut
  oder ein Buchstabe in voller Breite von jeder Tastatur an; ein früher ohne Normalisierung gesetzter Hash passt wie
  getippt weiter.
- **Kein Passwort, das Angreifer zuerst probieren.** Ein neues Passwort wird auf jedem Weg abgelehnt, wenn es zu den
  häufigsten gehört (10 898 mit 15 Zeichen oder mehr, eingebettet), wenn es vor allem aus dem Namen der Anwendung,
  der Person oder ihrer Adresse besteht (`AuthenticationUser::name`, `context_words`) oder wenn es in einem Datenleck
  vorkam. Beide Listen sehen es auch ohne Leer- und Satzzeichen, so rutschen `password password` oder `p.e.p.p.e.r`
  nicht durch. Die Meldung nennt den Grund und schlägt einen Satz aus mehreren Wörtern vor. Ein richtiges Passwort, das
  Angreifer kennen (häufig oder aus einem Leck), meldet beim Anmelden niemanden an und bekommt dieselbe Antwort wie ein
  falsches, bestätigt also niemandem, der geleakte Paare durchprobiert, etwas; es kostet auch einen Versuch wie eines.
  Der Besitzer bekommt eine Mail, die den Grund nennt, mit einem Link für ein neues, so kann sich wer es sonst kennt
  weder anmelden noch das Konto übernehmen. Anmelden und sofort
  ein neues Passwort verlangen ließe jeden herein, der es getippt hat, ob Besitzer oder nicht, und ihn das neue
  wählen; erst das Postfach unterscheidet den Besitzer. Ist das Zurücksetzen abgeschaltet, gibt es diesen Weg nicht,
  dann meldet das Passwort an, und das Protokoll hält es fest.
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
  Minuten, gibt der Sitzung eine neue ID und zählt ein falsches Passwort zur Sperre. `Sudo` gilt nur für das Konto, für
  das es bestätigt wurde. `PUT /password` setzt danach ein neues Passwort, meldet jede andere Sitzung ab und lässt
  diesen Browser angemeldet und bekannt (`423` ohne Sudo, wie in Laravel). Die 15 Minuten sind der Preis dafür, nicht in
  jedem Formular das aktuelle Passwort zu verlangen: Wer die Sitzung in dieser Spanne übernimmt, ändert das Passwort,
  ohne es zu kennen. Sie zählen ab der Bestätigung und wachsen nicht mit der Nutzung.
- **Zwei-Faktor-Anmeldung mit einer Authenticator-App.** Unter `account_routes` beginnt `POST /two-factor` nach Sudo
  eine Einrichtung: ein Geheimnis aus 160 Zufallsbits, mit `APP_KEY` verschlüsselt gespeichert, das `GET /two-factor`
  einer Sitzung mit Sudo als QR-Code in SVG, als `otpauth://`-Link und in Vierergruppen zeigt, bis ein Code es mit
  `PUT /two-factor` bestätigt. Das schaltet sie an, beendet jede andere Sitzung und antwortet mit acht Ersatzcodes,
  nur dort im Klartext. Nach dem richtigen Passwort meldet `POST /login` niemanden an: Ein JSON-Client bekommt `{
  "two_factor": true }`, ein Browser geht zu `GET /two-factor-challenge`, und `POST /two-factor-challenge` meldet
  innerhalb von fünf Minuten mit einem Code an. Ein Code gilt für seinen 30-Sekunden-Schritt und den davor und danach,
  jeder Schritt nur einmal, auch wenn zwei Anfragen gleichzeitig kommen (RFC 6238). Codes zählen wie Passwörter: 5 je
  Minute und 20 je Stunde je bekanntem Gerät des Kontos, von neuen Geräten 5 je Minute je IP und 20 je Stunde über
  alle; wer das Passwort kennt, hält den Besitzer auf dessen eigenem Browser also nie auf. Falsche Codes in Folge von
  neuen Geräten: ab fünf bekommt der Besitzer eine Mail (höchstens eine je Stunde), und bei 100 nimmt das Geheimnis
  der App keinen Code mehr oder die Ersatzcodes sind gelöscht (NIST SP 800-63B §3.2.2), beide getrennt gezählt. Nur
  ein Code derselben Art, der passt, setzt seine Zählung zurück; ein neues Passwort nicht. Falsche Codes von einem
  bekannten Gerät verbrauchen nichts: Sie zählen mit seinen falschen Passwörtern, und zehn in Folge machen es zu einem
  neuen Gerät, mit Mail an den Besitzer.
- **Ersatzcodes** als `XXXXXX-XXXXXX-XXXXXX` in Crockfords Base32: Groß- und Kleinschreibung, Leerzeichen und Striche
  sind egal, `O` gilt als `0`, `I` und `L` als `1`. Die ersten vier Zeichen finden den Code, die übrigen vierzehn
  liegen als bcrypt-Hash, und ein unbekannter Code kostet trotzdem einen Hash. Ein Ersatzcode gilt einmal; an seine
  Stelle tritt ein neuer, einmal gezeigt: einem JSON-Client in der Antwort, einem Browser auf der nächsten Seite über
  `two_factor::challenge::new_recovery_code`, bis dahin mit `APP_KEY` verschlüsselt aufbewahrt. Der Besitzer bekommt
  eine Mail ohne ihn. `POST /two-factor/recovery-codes` gibt acht neue, `DELETE /two-factor` schaltet ab und beendet
  jede andere Sitzung, beides nach Sudo; ein Konto, das einen zweiten Faktor haben muss (die Einstellung `Required`,
  oder `manages_accounts`, solange `managers_need_second_factor` an ist), kann ihn nicht abschalten. Jede Änderung
  schickt dem Besitzer eine Mail (`TwoFactorNotice`) und löst ein Ereignis aus.
- **Ein zweiter Faktor, der da sein muss.** Steht die Einstellung auf `Required`, muss jedes Konto einen einrichten; ist
  `managers_need_second_factor` an (die Vorgabe), jedes Konto, dessen `manages_accounts` es sagt, auch wenn ein zweiter
  Faktor für die übrigen nur möglich ist (NIST SP 800-63B §3.1.7). Bis es einen hat, erreicht ein angemeldetes Konto nur
  die Routen des Pakets zum Einrichten, zum Bestätigen des Passworts und zum Abmelden: Ein JSON-Client bekommt `403`,
  ein Browser geht zur Seite, die `two_factor_setup` nennt. Ein Konto, das Verwalter wird, muss ab seiner nächsten
  Anfrage einrichten. Eine Route der Anwendung bleibt mit `without_middleware::<RequireSecondFactor<User>>()` offen.
- **Den zweiten Faktor eines anderen zurücksetzen**, für einen Besitzer, der Telefon und Ersatzcodes verloren hat.
  Unter `admin_routes` braucht `DELETE /users/{user}/two-factor` das eigene Sudo des Verwalters und einen
  `ManageProof`: nie das eigene Konto, nur solange `manages_accounts` es sagt und `may_manage` der Anwendung diesem
  Verwalter erlaubt, dieses Konto zu schwächen, nach Recht und Rang. Das Protokoll nennt, wer es tat, der Besitzer
  bekommt eine Mail. Seine Sitzungen bleiben: Er hat ein Telefon verloren, nicht seine Sitzungen; bei einem
  Zurücksetzen aus Verdacht zusätzlich `revoke_everything` aufrufen. `authentication:reset-two-factor {email}` tut
  dasselbe in der Konsole, auch für den letzten Verwalter.
- **Ein Sicherheitsprotokoll** mit Anmeldungen, Fehlversuchen, Sperren und Abmeldungen samt IP und Browser, 90 Tage
  aufbewahrt und täglich bereinigt (`authentication:prune`). `account_routes` zeigt dem Besitzer seine Einträge,
  `admin_routes` alle, nur einem Konto, dessen `manages_accounts` es sagt (`403` für jedes andere); die Ereignisse
  `SignedIn`, `SignInFailed`, `LockedOut`, `SignInRefused`, `DeviceForgotten` und `SignedOut` sind für Listener der
  Anwendung da.
- **Eine Mail bei Anmeldung von einem neuen Gerät**, in der Sprache des Kontos, mit Zeit, Browser, IP und was zu tun
  ist, wenn man es nicht war; höchstens eine in zehn Minuten, abschaltbar mit der Einstellung `new_device_mail`.
  Sicherheits-Mails nennen den Kontakt, den die Anwendung mit `security_contact` angibt.
- **`authentication:end-sessions {email}` und `--all`**, um ein Konto oder alle überall abzumelden.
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

`AuthenticationUser` für den Benutzertyp umsetzen (Adresse, Name, ob er sich anmelden darf, Sprache seiner Mails, wie
man ihn per Adresse und per Schlüssel findet, wie aus einer bestätigten Anmeldung ein Konto wird, ob er andere Konten
betreut und welche er schwächen darf), dann den Provider registrieren und die Routen einhängen:

```rust
use laravel_rust_authentication::AuthenticationServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(
            AuthenticationServiceProvider::<User>::new()
                .home(dashboard::show)
                .security_contact("it@example.com"),
        );
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            laravel_rust_authentication::routes::<User>(route);
            route
                .prefix("/profile")
                .middleware(Authenticate)
                .group(laravel_rust_authentication::account_routes::<User>);
            route
                .prefix("/administration")
                .middleware(Authenticate)
                .group(laravel_rust_authentication::admin_routes::<User>);
        });
    })
```

Die Meldungen des Pakets unter den Namen in `MESSAGES` übersetzen, etwa `validation.authentication_failed`.

## Was die Anwendung selbst richtig machen muss

- Nie selbst `Auth::login` aufrufen: Die Sitzungsprüfung beendet eine solche Sitzung, aber erst bei der nächsten
  Anfrage.
- `may_sign_in` ehrlich beantworten, für deaktivierte Konten und Konten, bei denen sich kein Mensch anmeldet.
- Adressen klein geschrieben speichern, wie `EmailAddress` sie liefert, mit einer internationalen Domain in ASCII:
  Ein als `ada@exämple.com` gespeichertes Konto findet sich unter `ada@xn--exmple-cua.com` nicht. Solche Adressen beim
  Umstieg auf das Paket umschreiben.
- `manages_accounts` aus den eigenen Rechten der Anwendung beantworten; ohne das liest kein Konto das Protokoll aller.
- `may_manage` nach Recht und Rang beantworten, damit ein Benutzerverwalter keinen Super-Admin zurücksetzt; ohne das
  setzt kein Verwalter den zweiten Faktor eines anderen zurück. Vor dem Zurücksetzen sicherstellen, wer fragt: über
  eine bekannte Nummer zurückrufen oder persönlich. Wer für einen Fremden zurücksetzt, gibt das Konto jedem, der sein
  Passwort kennt.
- Die Seite zum Einrichten eines zweiten Faktors mit `two_factor_setup` nennen, sonst bekommt ein Browser, der einen
  einrichten muss, `403`.
- `GET /two-factor-challenge` bereitstellen, eine Seite, die nach dem Code fragt und ihn an `POST /two-factor-challenge`
  schickt, und den Ersatzcode aus `two_factor::challenge::new_recovery_code` auf der Seite nach dem Anmelden zeigen.

## Grenzen

- Die Prüfung der Sitzung läuft in der `web`-Gruppe. Eine Anwendung, die sie dort entfernt oder Benutzer mit Sitzung
  auf Routen außerhalb der Gruppe anmeldet, ist durch sie nicht geschützt. laravel-rust 0.2 lässt einen Service
  Provider die endgültige Middleware beim Start nicht lesen, darum lässt sich das beim Start nicht prüfen.

## Entwickeln

Die Befehle dieses Repositorys stehen in `AGENTS.md`; CI führt dieselben Schritte aus.

## Was nach außen geht

Für den Abgleich mit Datenlecks fragt der Server die Range-API von Have I Been Pwned (`api.pwnedpasswords.com`) nach
den ersten fünf Hex-Zeichen des SHA-1 des Passworts, mit `Add-Padding: true` und einem `User-Agent`, der das Paket
nennt. Passwort, vollständiger Hash und Person bleiben auf dem Server. Antwortet der Dienst nicht binnen 1,5 Sekunden,
geht das Passwort durch und das Sicherheitsprotokoll vermerkt es. Für eine Anwendung ohne Internet schaltet
`check_breached_passwords(false)` den Abgleich ab; die lokale Liste gilt immer.

## Lizenz

MIT. Die Liste häufiger Passwörter stammt aus SecLists (MIT); siehe `LICENSE`.
