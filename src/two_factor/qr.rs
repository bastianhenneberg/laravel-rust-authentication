//! The setup's QR code as SVG: one path of black squares, which a strict Content Security Policy lets through where a
//! `data:` image would not.

use std::fmt::Write;

use qrcodegen::{QrCode, QrCodeEcc};

/// Light squares around the code, as the standard asks.
const QUIET_ZONE: i32 = 4;

/// `text` as a QR code in SVG.
pub(super) fn svg(text: &str) -> laravel::Result<String> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium)?;
    let size = code.size() + 2 * QUIET_ZONE;

    let mut path = String::new();
    for y in 0..code.size() {
        for x in 0..code.size() {
            if code.get_module(x, y) {
                let _ = write!(path, "M{},{}h1v1h-1z", x + QUIET_ZONE, y + QUIET_ZONE);
            }
        }
    }

    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" shape-rendering=\"crispEdges\">\
         <rect width=\"100%\" height=\"100%\" fill=\"#fff\"/><path d=\"{path}\" fill=\"#000\"/></svg>"
    ))
}
