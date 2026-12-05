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
