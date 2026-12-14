//! The requests for delivery status notifications that ride on `MAIL` and `RCPT` (RFC 3461 section 4).
//!
//! What is relayed has to be what was received (RFC 3461 section 5.2.1), so `ENVID` and `ORCPT` are kept as they
//! were written and decoded only when asked. A value is checked when it is made: nothing held here can add to a
//! command line or a report field.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Write;

use crate::param::{xtext_decode, xtext_encode};

/// Longest `ENVID` value, as written (RFC 3461 section 4.4).
pub const MAX_ENVID: usize = 100;
/// Longest `ORCPT` value, as written (RFC 3461 section 4.2).
pub const MAX_ORCPT: usize = 500;

/// Whether `text` is xtext that decodes to printable US-ASCII.
fn printable_xtext(text: &str) -> Option<String> {
    let octets: Vec<u8> = xtext_decode(text).ok()?;
    if !octets.iter().all(|b| matches!(b, b' '..=b'~')) {
        return None;
    }
    String::from_utf8(octets).ok()
}

/// The address type of internationalised addresses (RFC 6533 section 3).
const UTF8_TYPE: &str = "utf-8";

/// Whether `c` may stand as itself in the address of a `utf-8` `ORCPT`: `QUCHAR` of RFC 6533 section 3, and `\`,
/// which starts an encoded character. Controls and the separators some readers take for a line break are refused.
fn utf8_address_char(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_graphic() && c != '+' && c != '='
    } else {
        !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}')
    }
}

/// The address with its `\x{HEXPOINT}` characters taken out of that encoding. `None` when one is malformed or
/// stands for a control character: such an address is kept as it was written (RFC 6533 section 3).
fn unembed(address: &str) -> Option<String> {
    let mut out = String::with_capacity(address.len());
    let mut rest = address;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let (point, after) = rest[at..].strip_prefix("\\x{")?.split_once('}')?;
        if !(2..=6).contains(&point.len()) || !point.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let c = char::from_u32(u32::from_str_radix(point, 16).ok()?)?;
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            return None;
        }
        out.push(c);
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

/// `RET`: what a report of failure is to return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Return {
    /// The whole message.
    Full,
    /// The header section only.
    Headers,
}

impl Return {
    /// `FULL` or `HDRS`, in any case.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.eq_ignore_ascii_case("FULL") {
            Some(Self::Full)
        } else {
            text.eq_ignore_ascii_case("HDRS").then_some(Self::Headers)
        }
    }

    /// The value as written.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::Headers => "HDRS",
        }
    }
}

/// `NOTIFY`: when a recipient's sender wants a report. With all three off it is `NEVER`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Notify {
    /// On successful delivery.
    pub success: bool,
    /// On failure.
    pub failure: bool,
    /// On delay.
    pub delay: bool,
}

impl Notify {
    /// Read `NEVER`, or a comma separated list of `SUCCESS`, `FAILURE` and `DELAY`, in any case. `NEVER` stands
    /// alone and nothing is repeated.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut notify = Self::default();
        if text.eq_ignore_ascii_case("NEVER") {
            return Some(notify);
        }
        for word in text.split(',') {
            let flag = if word.eq_ignore_ascii_case("SUCCESS") {
                &mut notify.success
            } else if word.eq_ignore_ascii_case("FAILURE") {
                &mut notify.failure
            } else if word.eq_ignore_ascii_case("DELAY") {
                &mut notify.delay
            } else {
                return None;
            };
            if core::mem::replace(flag, true) {
                return None;
            }
        }
        Some(notify)
    }
}

impl fmt::Display for Notify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let words = [
            (self.success, "SUCCESS"),
            (self.failure, "FAILURE"),
            (self.delay, "DELAY"),
        ];
        let mut separator = "";
        for (_, word) in words.iter().filter(|(on, _)| *on) {
            write!(f, "{separator}{word}")?;
            separator = ",";
        }
        if separator.is_empty() {
            f.write_str("NEVER")?;
        }
        Ok(())
    }
}

/// `ENVID`: the sender's name for the transaction, returned in its reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeId(String);

impl EnvelopeId {
    /// A value as written after `ENVID=`: xtext of printable US-ASCII, at most [`MAX_ENVID`] long.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let fits = (1..=MAX_ENVID).contains(&value.len()) && printable_xtext(value).is_some();
        fits.then(|| Self(value.into()))
    }

    /// The identifier `id`, encoded.
    #[must_use]
    pub fn encode(id: &str) -> Option<Self> {
        Self::parse(&xtext_encode(id.as_bytes()))
    }

    /// The value as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The identifier itself.
    #[must_use]
    pub fn decoded(&self) -> String {
        printable_xtext(&self.0).unwrap_or_default()
    }
}

/// `ORCPT`: the recipient as the sender first gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginalRecipient(String);

impl OriginalRecipient {
    /// A value as written after `ORCPT=`: an address type, `;`, and the address as xtext of printable US-ASCII, at
    /// most [`MAX_ORCPT`] octets long. The address of the type `utf-8` is instead written as RFC 6533 section 3 has
    /// it, UTF-8 or with `\x{HEXPOINT}` for a character; the caller says whether non-ASCII may arrive at all.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        if value.len() > MAX_ORCPT {
            return None;
        }
        let (kind, address) = value.split_once(';')?;
        // `atom` of RFC 822.
        let atom = !kind.is_empty()
            && kind
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\".[]".contains(&b));
        let ok = if kind.eq_ignore_ascii_case(UTF8_TYPE) {
            !address.is_empty() && address.chars().all(utf8_address_char)
        } else {
            printable_xtext(address).is_some_and(|a| !a.is_empty())
        };
        (atom && ok).then(|| Self(value.into()))
    }

    /// The `rfc822` address `address`, encoded.
    #[must_use]
    pub fn rfc822(address: &str) -> Option<Self> {
        let mut value = String::from("rfc822;");
        value.push_str(&xtext_encode(address.as_bytes()));
        Self::parse(&value)
    }

    /// The value as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The address type, such as `rfc822`.
    #[must_use]
    pub fn address_type(&self) -> &str {
        self.0.split_once(';').map_or("", |(kind, _)| kind)
    }

    /// The address itself. It holds no control character. One of the type `utf-8` can hold any other character;
    /// when its encoding is malformed it is given as it was written.
    #[must_use]
    pub fn address(&self) -> String {
        let Some((kind, address)) = self.0.split_once(';') else {
            return String::new();
        };
        if kind.eq_ignore_ascii_case(UTF8_TYPE) {
            unembed(address).unwrap_or_else(|| address.into())
        } else {
            printable_xtext(address).unwrap_or_default()
        }
    }

    /// The value in US-ASCII, for a command or a report field that takes nothing else: every other character of a
    /// `utf-8` address is written `\x{HEXPOINT}` (RFC 6533 section 3). This can be longer than [`MAX_ORCPT`].
    #[must_use]
    pub fn ascii(&self) -> String {
        let mut out = String::with_capacity(self.0.len());
        for c in self.0.chars() {
            if c.is_ascii() {
                out.push(c);
            } else {
                // Writing to a string does not fail.
                let _ = write!(out, "\\x{{{:X}}}", u32::from(c));
            }
        }
        out
    }
}

/// What `MAIL` asked of reports.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MailDsn {
    /// `RET`.
    pub ret: Option<Return>,
    /// `ENVID`.
    pub envid: Option<EnvelopeId>,
}

/// What one `RCPT` asked of reports.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RcptDsn {
    /// `NOTIFY`; absent, failure is reported and delay may be (RFC 3461 section 4.1).
    pub notify: Option<Notify>,
    /// `ORCPT`.
    pub orcpt: Option<OriginalRecipient>,
}

impl RcptDsn {
    /// Whether a report of success was asked for.
    #[must_use]
    pub fn on_success(&self) -> bool {
        self.notify.is_some_and(|n| n.success)
    }

    /// Whether a failure is to be reported.
    #[must_use]
    pub fn on_failure(&self) -> bool {
        self.notify.is_none_or(|n| n.failure)
    }

    /// Whether a delay may be reported.
    #[must_use]
    pub fn on_delay(&self) -> bool {
        self.notify.is_none_or(|n| n.delay)
    }
}
