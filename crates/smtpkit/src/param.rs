//! ESMTP parameters of `MAIL` and `RCPT` (RFC 5321 section 4.1.2) and xtext (RFC 3461 section 4).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// One `keyword[=value]` parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    /// The keyword as written; compare it without regard to case.
    pub keyword: String,
    /// The value after `=`, if any.
    pub value: Option<String>,
}

impl Param {
    /// A parameter without a value.
    #[must_use]
    pub fn flag(keyword: &str) -> Self {
        Self {
            keyword: keyword.into(),
            value: None,
        }
    }

    /// A parameter with a value.
    #[must_use]
    pub fn new(keyword: &str, value: &str) -> Self {
        Self {
            keyword: keyword.into(),
            value: Some(value.into()),
        }
    }

    pub(crate) fn parse(text: &str, utf8: bool) -> Option<Self> {
        let (keyword, value) = match text.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (text, None),
        };
        let keyword_ok = keyword.starts_with(|c: char| c.is_ascii_alphanumeric())
            && keyword
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let value_ok = value.is_none_or(|v| {
            !v.is_empty()
                && v.chars()
                    .all(|c| matches!(c, '!'..='<' | '>'..='~') || (utf8 && !c.is_ascii()))
        });
        (keyword_ok && value_ok).then(|| Self {
            keyword: keyword.into(),
            value: value.map(Into::into),
        })
    }
}

/// The text is not xtext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XtextError;

impl fmt::Display for XtextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid xtext")
    }
}

impl core::error::Error for XtextError {}

/// Encode octets as xtext: `+`, `=` and everything outside `!` to `~` become `+HH`.
#[must_use]
pub fn xtext_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(data.len());
    for &b in data {
        if matches!(b, 33..=126) && b != b'+' && b != b'=' {
            out.push(char::from(b));
        } else {
            out.push('+');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    out
}

/// Decode xtext. The result may hold any octet; check it before writing it anywhere.
///
/// # Errors
///
/// [`XtextError`] for an octet that must have been encoded, or a `+` not followed by two upper case hex digits.
pub fn xtext_decode(text: &str) -> Result<Vec<u8>, XtextError> {
    let digit = |b: Option<u8>| match b {
        Some(b @ b'0'..=b'9') => Ok(b - b'0'),
        Some(b @ b'A'..=b'F') => Ok(b - b'A' + 10),
        _ => Err(XtextError),
    };
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'+' => out.push(digit(bytes.next())? << 4 | digit(bytes.next())?),
            b'=' => return Err(XtextError),
            33..=126 => out.push(b),
            _ => return Err(XtextError),
        }
    }
    Ok(out)
}
