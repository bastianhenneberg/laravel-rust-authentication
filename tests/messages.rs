//! Every message the package reports as text comes with its German translation.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_authentication::sessions::{FAILED, THROTTLED};
use serde_json::{Map, Value, json};

/// The name and text of every `pub const …: &str` in `source`, also those rustfmt moved below their name.
fn texts(source: &str) -> Vec<(String, String)> {
    source
        .split("pub const ")
        .skip(1)
        .filter_map(|declaration| {
            let (head, rest) = declaration.split_once('=')?;
            let name = head.trim().strip_suffix(": &str")?;
            let (text, _) = rest.trim_start().strip_prefix('"')?.split_once("\";")?;
            Some((name.to_owned(), text.to_owned()))
        })
        .collect()
}

fn sources(folder: &Path) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            found.extend(sources(&path)?);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(fs::read_to_string(&path)?);
        }
    }
    Ok(found)
}

fn german() -> serde_json::Result<Map<String, Value>> {
    serde_json::from_str(include_str!("../lang/de.json"))
}

/// The placeholders in `text`, such as `seconds` for `:seconds`.
fn placeholders(text: &str) -> BTreeSet<&str> {
    text.split(':')
        .skip(1)
        .filter_map(|after| after.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next())
        .filter(|word| !word.is_empty())
        .collect()
}

/// A new message without a translation fails here, and so does the translation of one that is gone.
#[test]
fn every_message_is_translated_into_german() -> std::io::Result<()> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let messages: BTreeSet<String> = sources(&src)?
        .iter()
        .flat_map(|source| texts(source))
        // A translation is found by the plural and has the singular beside it.
        .filter(|(name, _)| !name.ends_with("_ONE_SECOND"))
        .map(|(_, text)| text)
        .collect();

    assert!(messages.contains(FAILED), "the messages were found");
    assert_eq!(german()?.keys().cloned().collect::<BTreeSet<_>>(), messages);

    Ok(())
}

#[test]
fn a_translation_keeps_the_placeholders() -> serde_json::Result<()> {
    for (english, german) in &german()? {
        let german = german.as_str().or_else(|| german["other"].as_str()).unwrap_or_default();

        assert_eq!(placeholders(german), placeholders(english), "{english}");
    }

    Ok(())
}

#[test]
fn the_scan_finds_short_and_wrapped_constants() {
    let source =
        "pub const A: &str = \"short\";\npub const B: &str =\n    \"wrapped below its name\";\npub const N: u8 = 3;";

    assert_eq!(
        texts(source),
        [("A", "short"), ("B", "wrapped below its name")].map(|(name, text)| (name.to_owned(), text.to_owned()))
    );
}

#[laravel::test(app = common::create)]
async fn a_client_is_refused_in_its_language(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let sign_in = |language: &'static str| {
        app.post("/login")
            .header("accept-language", language)
            .json(json!({ "email": "nobody@example.com", "password": "not the password" }))
    };

    for (language, failed) in [("en", FAILED), ("de", "Diese Zugangsdaten passen zu keinem Konto.")] {
        sign_in(language).await.assert_invalid_messages(&[("email", failed)]);
    }
    for _ in 2..5 {
        sign_in("en").await.assert_unprocessable();
    }

    // Both forms of the number: the wait shrinks to its last second.
    let english = |response: &TestResponse| {
        let seconds = response.header("retry-after").unwrap_or_default().to_owned();
        THROTTLED.replace(":seconds", &seconds)
    };
    let refused = sign_in("en").await;
    refused.assert_status(429);
    assert_eq!(refused.json()["message"], english(&refused));
    let refused = sign_in("de").await;
    let seconds: i64 = refused
        .header("retry-after")
        .unwrap_or_default()
        .parse()
        .unwrap_or_default();
    assert_eq!(
        refused.json()["message"],
        format!("Zu viele Anmeldeversuche. Versuche es in {seconds} Sekunden noch einmal.")
    );
    app.travel((seconds - 1).seconds());
    for (language, message) in [
        ("en", "Too many login attempts. Please try again in 1 second."),
        ("de", "Zu viele Anmeldeversuche. Versuche es in 1 Sekunde noch einmal."),
    ] {
        assert_eq!(sign_in(language).await.json()["message"], message);
    }

    Ok(())
}
