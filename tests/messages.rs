//! Every message the package reports as text has a name to translate it under, and the README has it in German.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use laravel_rust_authentication::MESSAGES;

/// The texts of every `pub const …: &str` in `source`, also those rustfmt moved below their name.
fn texts(source: &str) -> Vec<String> {
    source
        .split("pub const ")
        .skip(1)
        .filter_map(|declaration| {
            let (head, rest) = declaration.split_once('=')?;
            if !head.contains(": &str") {
                return None;
            }
            let (text, _) = rest.trim_start().strip_prefix('"')?.split_once("\";")?;
            Some(text.to_owned())
        })
        .collect()
}

fn sources(folder: &Path) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        // Without the feature its messages aren't the package's...
        if cfg!(not(feature = "passkeys")) && path.ends_with("passkeys") {
            continue;
        }
        if path.is_dir() {
            found.extend(sources(&path)?);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(fs::read_to_string(&path)?);
        }
    }
    Ok(found)
}

#[test]
fn every_message_is_listed() -> std::io::Result<()> {
    let listed: Vec<&str> = MESSAGES.iter().map(|(_, text)| *text).collect();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    for text in sources(&src)?.iter().flat_map(|source| texts(source)) {
        assert!(listed.contains(&text.as_str()), "`{text}` is missing from MESSAGES");
    }

    Ok(())
}

#[test]
fn the_scan_finds_short_and_wrapped_constants() {
    let source =
        "pub const A: &str = \"short\";\npub const B: &str =\n    \"wrapped below its name\";\npub const N: u8 = 3;";

    assert_eq!(texts(source), ["short", "wrapped below its name"]);
}

#[test]
fn names_are_unique_and_prefixed() {
    let mut names: Vec<&str> = MESSAGES.iter().map(|(name, _)| *name).collect();
    assert!(names.iter().all(|name| name.starts_with("authentication_")));
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), MESSAGES.len());
}

/// The German list in the README, after its marker, if it is there and JSON.
fn german() -> Option<BTreeMap<String, String>> {
    let readme = include_str!("../README.md");
    let list = readme
        .split_once("<!-- messages:de -->\n```json\n")
        .and_then(|(_, rest)| rest.split_once("\n```"))
        .map(|(json, _)| json)?;

    serde_json::from_str(list).ok()
}

#[test]
fn the_readme_has_every_message_in_german() {
    let german = german().expect("the README has the German list as JSON after its marker");

    let names: Vec<&str> = MESSAGES.iter().map(|(name, _)| *name).collect();
    // The README lists every message there is; without the feature, the passkeys' aren't the package's...
    let listed: Vec<&str> = german
        .keys()
        .map(String::as_str)
        .filter(|name| {
            cfg!(feature = "passkeys") || !name.contains("passkey") || *name == "authentication_passkeys_unavailable"
        })
        .collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(listed, sorted, "the same names as MESSAGES");

    for (name, english) in MESSAGES {
        let placeholders = |text: &str| -> Vec<String> {
            text.split(':')
                .skip(1)
                .filter_map(|after| after.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next())
                .filter(|word| !word.is_empty())
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(
            placeholders(&german[*name]),
            placeholders(english),
            "{name} keeps its placeholders"
        );
    }
}
