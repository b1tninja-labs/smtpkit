//! `tag=value` lists (RFC 6376 section 3.2, with erratum 5070: a value may be empty).

use alloc::vec::Vec;
use core::ops::Range;

/// More tags than any signature or key record needs.
const MAX_TAGS: usize = 64;

pub(crate) struct Tag<'a> {
    pub(crate) name: &'a [u8],
    /// The value without the white space around it.
    pub(crate) value: &'a [u8],
    /// Everything between `=` and the next `;`, as an index into the input.
    pub(crate) span: Range<usize>,
}

fn is_fws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

pub(crate) fn trim(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if !is_fws(*first) {
            break;
        }
        s = rest;
    }
    while let [rest @ .., last] = s {
        if !is_fws(*last) {
            break;
        }
        s = rest;
    }
    s
}

/// The value with all folding white space removed, for base64 and quoted-printable.
pub(crate) fn without_fws(s: &[u8]) -> Vec<u8> {
    s.iter().copied().filter(|&b| !is_fws(b)).collect()
}

/// The items of a colon-separated value.
pub(crate) fn list(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&b| b == b':').map(trim)
}

/// `None` if the list is malformed or names a tag twice.
pub(crate) fn parse(input: &[u8]) -> Option<Vec<Tag<'_>>> {
    let allowed = |b: u8| is_fws(b) || b.is_ascii_graphic() || b >= 0x80;
    if !input.iter().all(|&b| allowed(b)) {
        return None;
    }
    let mut tags: Vec<Tag<'_>> = Vec::new();
    let mut start = 0;
    let mut parts = input.split(|&b| b == b';').peekable();
    while let Some(part) = parts.next() {
        let end = start + part.len();
        // Only the part after a final `;` may be blank.
        if parts.peek().is_none() && !tags.is_empty() && trim(part).is_empty() {
            break;
        }
        let equals = part.iter().position(|&b| b == b'=')?;
        let name = trim(&part[..equals]);
        let valid = name.first().is_some_and(u8::is_ascii_alphabetic)
            && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid || tags.len() >= MAX_TAGS || tags.iter().any(|t| t.name == name) {
            return None;
        }
        tags.push(Tag {
            name,
            value: trim(&part[equals + 1..]),
            span: start + equals + 1..end,
        });
        start = end + 1;
    }
    Some(tags)
}

pub(crate) fn find<'a, 'b>(tags: &'b [Tag<'a>], name: &str) -> Option<&'b Tag<'a>> {
    tags.iter().find(|t| t.name == name.as_bytes())
}
