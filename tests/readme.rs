//! The German README says as much as the English one: the same sections, points and table rows, and every name.

use std::collections::BTreeSet;

const ENGLISH: &str = include_str!("../README.md");
const GERMAN: &str = include_str!("../README.de.md");

/// The text outside code blocks.
fn prose(readme: &str) -> String {
    let mut in_code = false;
    readme
        .lines()
        .filter(|line| {
            if line.starts_with("```") {
                in_code = !in_code;
                return false;
            }
            !in_code
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What stands in backticks outside code blocks, with a line break inside one read as a space.
fn names(readme: &str) -> BTreeSet<String> {
    prose(readme)
        .split('`')
        .skip(1)
        .step_by(2)
        .map(|name| name.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|name| name.chars().any(char::is_alphanumeric))
        .collect()
}

/// How many lines start with `prefix`: sections, points of a list, rows of a table, code blocks.
fn count(readme: &str, prefix: &str) -> usize {
    readme.lines().filter(|line| line.starts_with(prefix)).count()
}

#[test]
fn the_german_readme_has_every_section_point_and_row() {
    for prefix in ["## ", "- ", "| ", "```"] {
        assert_eq!(
            count(GERMAN, prefix),
            count(ENGLISH, prefix),
            "lines starting with {prefix:?}"
        );
    }
}

#[test]
fn the_german_readme_names_everything_the_english_one_does() {
    let missing: Vec<_> = names(ENGLISH).difference(&names(GERMAN)).cloned().collect();

    assert!(missing.is_empty(), "missing in README.de.md: {missing:?}");
}
