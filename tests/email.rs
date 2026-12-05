//! One account has one address, however it is typed.

use laravel_rust_authentication::{EmailAddress, InvalidEmail};

#[test]
fn email_address_is_lowercased_and_trimmed() {
    let address = EmailAddress::parse("  Ada@Example.COM\t").expect("an address");

    assert_eq!(address.as_str(), "ada@example.com");
    assert_eq!(address, EmailAddress::parse("ada@example.com").expect("an address"));
    assert_eq!(address.to_string(), "ada@example.com");
}

#[test]
fn text_without_an_address_is_refused() {
    for text in [
        "",
        "   ",
        "ada",
        "@example.com",
        "ada@",
        "ada lovelace@example.com",
        "ada@example.com\nBcc: eve@example.com",
        "ada\0@example.com",
        "ada\u{1b}@example.com",
        "ada\u{7f}@example.com",
        "ada\u{80}@example.com",
        "ada\u{9b}@example.com",
    ] {
        assert_eq!(EmailAddress::parse(text), Err(InvalidEmail), "{text:?}");
    }
}

#[test]
fn an_address_read_from_json_is_lowercased_and_trimmed() {
    let address: EmailAddress = serde_json::from_str(r#"" Ada@Example.com ""#).expect("an address");
    assert_eq!(address.as_str(), "ada@example.com");

    let error = serde_json::from_str::<EmailAddress>(r#""ada""#).expect_err("no address");
    assert!(error.to_string().contains("not an email address"), "{error}");
}

#[test]
fn addresses_that_are_more_than_one_or_hide_what_they_are_are_refused() {
    for text in [
        "ada@example.com,eve@evil.example",
        "ada@example.com;eve@evil.example",
        "<eve@evil.example>",
        "ada@example.com>,<eve@evil.example",
        "a@b@evil.example",
        "\"ada\"@example.com",
        "ada\u{200B}@example.com",
        "ada\u{202E}moc.elpmaxe@example.com",
        "ada@example.com.",
        "ada@exa_mple.com",
        &format!("{}@example.com", "a".repeat(65)),
    ] {
        assert_eq!(EmailAddress::parse(text), Err(InvalidEmail), "{text:?}");
    }
}

#[test]
fn one_mailbox_has_one_way_of_writing_it() {
    let plain = EmailAddress::parse("ada@example.com").expect("an address");
    for text in ["ada@exam\u{AD}ple.com", "ada@ex\u{200D}ample.com", "ada@EXAMPLE.com."] {
        assert_eq!(EmailAddress::parse(text), Err(InvalidEmail), "{text:?}");
    }
    assert_eq!(EmailAddress::parse("ADA@EXAMPLE.COM"), Ok(plain));

    let unicode = EmailAddress::parse("ada@exämple.com").expect("an address");
    assert_eq!(unicode.as_str(), "ada@xn--exmple-cua.com");
    assert_eq!(EmailAddress::parse("ada@xn--exmple-cua.com"), Ok(unicode));
    assert_eq!(
        EmailAddress::parse("\u{212A}elvin@example.com").map(|address| address.to_string()),
        Ok("kelvin@example.com".to_owned())
    );
}

#[test]
fn letters_beyond_ascii_are_an_address_of_their_own() {
    let address = EmailAddress::parse("Jürgen@Example.com").expect("an address");

    assert_eq!(address.as_str(), "jürgen@example.com");
}
