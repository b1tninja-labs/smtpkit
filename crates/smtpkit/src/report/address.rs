//! Mail addresses that are safe to write into a header field or an envelope, and the address of a `mailto` URI
//! (RFC 6068 §2).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// The longest address: the 256 octets of a path (RFC 5321 §4.5.3.1.3) without its brackets.
const MAX_ADDRESS: usize = 254;
const MAX_LOCAL: usize = 64;
/// The longest `mailto` URI looked at.
const MAX_URI: usize = 2048;

/// Whether `name` is a host name in A-label form: labels of letters, digits, `-` and `_`, no trailing dot.
#[must_use]
pub fn is_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Whether `text` is a `dot-atom-text` of RFC 5322 §3.2.3.
#[must_use]
pub fn is_dot_atom(text: &str) -> bool {
    text.split('.').all(|atom| {
        !atom.is_empty()
            && atom
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
    })
}

/// A US-ASCII `local@domain` with a dot-atom local part and a host name: nothing in it can end a header field, add a
/// recipient or add an SMTP argument. Quoted local parts, address literals and internationalized addresses are not
/// taken.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address {
    text: String,
    at: usize,
}

impl Address {
    /// The address, or `None` if it is not one this type takes.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        if text.len() > MAX_ADDRESS {
            return None;
        }
        let at = text.find('@')?;
        let (local, domain) = (&text[..at], &text[at + 1..]);
        (local.len() <= MAX_LOCAL && is_dot_atom(local) && is_host_name(domain)).then(|| Self {
            text: text.into(),
            at,
        })
    }

    /// The one address a `mailto` URI names before any `?`, percent-decoded once. Header fields the URI asks for are
    /// ignored.
    #[must_use]
    pub fn from_mailto(uri: &str) -> Option<Self> {
        if uri.len() > MAX_URI || !uri.get(..7)?.eq_ignore_ascii_case("mailto:") {
            return None;
        }
        let to = uri[7..].split(['?', '#']).next()?;
        let mut out = Vec::with_capacity(to.len());
        let mut bytes = to.bytes();
        while let Some(b) = bytes.next() {
            out.push(match b {
                b'%' => {
                    let high = char::from(bytes.next()?).to_digit(16)?;
                    let low = char::from(bytes.next()?).to_digit(16)?;
                    u8::try_from(high * 16 + low).ok()?
                }
                // An unencoded comma separates two addresses.
                b',' => return None,
                _ => b,
            });
        }
        Self::new(core::str::from_utf8(&out).ok()?)
    }

    /// The whole address.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// What follows the `@`.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.text[self.at + 1..]
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Debug for Address {
    /// The domain only: the local part may name a person.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address(..@{})", self.domain())
    }
}
