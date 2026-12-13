//! The DMARC Policy Record, RFC 9989 §4.7 and §4.8, in the tag-list syntax of RFC 6376 §3.2.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The longest record read, in octets.
pub const MAX_RECORD: usize = 4096;

/// A Domain Owner Assessment Policy, weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Policy {
    /// No preference; mail handling is not to change (§5.4).
    None,
    /// Failing mail is suspicious.
    Quarantine,
    /// Failing mail is not valid use of the domain.
    Reject,
}

impl Policy {
    /// The word used in records and results.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }

    /// The policy a `t=y` record asks for in place of this one: one level below (§4.7).
    pub(crate) fn lowered(self) -> Self {
        match self {
            Self::Reject => Self::Quarantine,
            Self::Quarantine | Self::None => Self::None,
        }
    }

    fn parse(value: &[u8]) -> Option<Self> {
        [Self::None, Self::Quarantine, Self::Reject]
            .into_iter()
            .find(|p| value.eq_ignore_ascii_case(p.as_str().as_bytes()))
    }
}

/// How an Authenticated Identifier has to match the Author Domain (§3.2.10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Alignment {
    /// The same Organizational Domain.
    #[default]
    Relaxed,
    /// The same domain.
    Strict,
}

/// The `psd` tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Psd {
    /// `y`: the domain is a Public Suffix Domain.
    Yes,
    /// `n`: the domain is an Organizational Domain.
    No,
    /// `u`, the default: the Tree Walk decides.
    #[default]
    Unknown,
}

/// A parsed record. A tag that is absent or has a value this crate does not know has its default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    /// The `p` tag, if present and valid.
    pub p: Option<Policy>,
    /// The `sp` tag, if present and valid.
    pub sp: Option<Policy>,
    /// The `np` tag, if present and valid.
    pub np: Option<Policy>,
    /// The `psd` tag.
    pub psd: Psd,
    /// The `adkim` tag.
    pub adkim: Alignment,
    /// The `aspf` tag.
    pub aspf: Alignment,
    /// Whether `t=y` is set.
    pub testing: bool,
    /// The syntactically valid URIs of `rua`, without the obsolete size suffix.
    pub rua: Vec<String>,
    /// The syntactically valid URIs of `ruf`, without the obsolete size suffix.
    pub ruf: Vec<String>,
    /// Whether `sp` or `np` is present with a value that is not a policy.
    pub invalid_subdomain_policy: bool,
}

fn trim(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

/// What follows the version tag, if the text starts as a DMARC record must: `v` first, its value exactly `DMARC1`.
pub(crate) fn after_version(text: &[u8]) -> Option<&[u8]> {
    let rest = text
        .strip_prefix(b"v")
        .or_else(|| text.strip_prefix(b"V"))?;
    let rest = trim(rest).strip_prefix(b"=")?;
    let rest = trim(rest).strip_prefix(b"DMARC1")?;
    let rest = trim(rest);
    if rest.is_empty() {
        Some(rest)
    } else {
        rest.strip_prefix(b";")
    }
}

/// Whether `uri` has the shape of a URI: a scheme, a colon, and something made of the characters of RFC 3986, with
/// the comma and exclamation point encoded as §4.8 requires.
fn is_uri(uri: &[u8]) -> bool {
    let Some(colon) = uri.iter().position(|&b| b == b':') else {
        return false;
    };
    let (scheme, rest) = (&uri[..colon], &uri[colon + 1..]);
    scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        && !rest.is_empty()
        && rest
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@$&'()*+;=%".contains(&b))
}

fn uris(value: &[u8]) -> Vec<String> {
    value
        .split(|&b| b == b',')
        .filter_map(|item| {
            let mut uri = trim(item);
            if let Some(bang) = uri.iter().position(|&b| b == b'!') {
                let size = &uri[bang + 1..];
                let digits = size
                    .strip_suffix(b"k")
                    .or_else(|| size.strip_suffix(b"m"))
                    .or_else(|| size.strip_suffix(b"g"))
                    .or_else(|| size.strip_suffix(b"t"))
                    .unwrap_or(size);
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                uri = &uri[..bang];
            }
            is_uri(uri)
                .then(|| core::str::from_utf8(uri).ok())
                .flatten()
                .map(ToString::to_string)
        })
        .collect()
}

impl Record {
    /// Parse the text of a `TXT` record. `None` if it is not a DMARC Policy Record: it does not start with
    /// `v=DMARC1`, it repeats a tag (RFC 6376 §3.2), or it is longer than [`MAX_RECORD`].
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        if text.len() > MAX_RECORD {
            return None;
        }
        let tags = after_version(text)?;
        let mut record = Self::default();
        let mut seen: BTreeSet<&[u8]> = BTreeSet::from([&b"v"[..]]);
        for tag in tags.split(|&b| b == b';') {
            let Some(equals) = tag.iter().position(|&b| b == b'=') else {
                continue;
            };
            let (name, value) = (trim(&tag[..equals]), trim(&tag[equals + 1..]));
            if !seen.insert(name) {
                return None;
            }
            let is = |word: &[u8]| value.eq_ignore_ascii_case(word);
            let alignment = if is(b"s") {
                Alignment::Strict
            } else {
                Alignment::Relaxed
            };
            match name {
                b"p" => record.p = Policy::parse(value),
                b"sp" => {
                    record.sp = Policy::parse(value);
                    record.invalid_subdomain_policy |= record.sp.is_none();
                }
                b"np" => {
                    record.np = Policy::parse(value);
                    record.invalid_subdomain_policy |= record.np.is_none();
                }
                b"psd" if is(b"y") => record.psd = Psd::Yes,
                b"psd" if is(b"n") => record.psd = Psd::No,
                b"adkim" => record.adkim = alignment,
                b"aspf" => record.aspf = alignment,
                b"t" => record.testing = is(b"y"),
                b"rua" => record.rua = uris(value),
                b"ruf" => record.ruf = uris(value),
                _ => {}
            }
        }
        Some(record)
    }
}
