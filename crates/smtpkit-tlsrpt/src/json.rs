//! Writing I-JSON (RFC 7493): UTF-8, no noncharacter, no member twice. The strings are what servers said, so every
//! one is escaped (RFC 8259 §7).

use alloc::string::String;
use core::fmt::Write;

fn is_noncharacter(c: char) -> bool {
    let code = u32::from(c);
    (0xfdd0..=0xfdef).contains(&code) || code & 0xfffe == 0xfffe
}

/// Text in quotes. A noncharacter becomes U+FFFD.
pub(crate) fn string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Writing to a `String` does not fail.
            c if c < ' ' || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c if is_noncharacter(c) => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `"name":"value"`.
pub(crate) fn member(out: &mut String, name: &str, value: &str) {
    string(out, name);
    out.push(':');
    string(out, value);
}

/// `"name":number`, the number no larger than a binary64 keeps exactly (RFC 7493 §2.2).
pub(crate) fn number(out: &mut String, name: &str, value: u64) {
    string(out, name);
    // Writing to a `String` does not fail.
    let _ = write!(out, ":{}", value.min((1 << 53) - 1));
}

/// `["a","b"]`.
pub(crate) fn strings<S: AsRef<str>>(out: &mut String, items: &[S]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        string(out, item.as_ref());
    }
    out.push(']');
}
