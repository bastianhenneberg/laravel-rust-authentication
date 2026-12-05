//! Every message the package reports as text has a name to translate it under.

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
