//! Macro strings (RFC 7208 §7).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;

/// What is kept of an expansion used as a domain name; more than a name can hold, so that truncation can drop whole
/// labels from the left.
const KEEP: usize = 1024;

/// The longest explanation returned.
pub(crate) const MAX_EXPLANATION: usize = 512;

enum Token<'a> {
    Literal(&'a str),
    /// `%%`, `%_` or `%-`.
    Escape(&'static str),
    Macro(Macro<'a>),
}

struct Macro<'a> {
    /// In lower case.
    letter: u8,
    /// Written in upper case: URL escape the value.
    escape: bool,
    /// How many right-hand parts to keep.
    keep: Option<usize>,
    reverse: bool,
    delimiters: &'a str,
}

/// Split the first token from a macro string. `None` is a syntax error. A space is a literal, which only an
/// explain-string may hold; the callers for other strings refuse it.
fn next(text: &str) -> Option<(Token<'_>, &str)> {
    let bytes = text.as_bytes();
    match *bytes.first()? {
        b'%' => match *bytes.get(1)? {
            b'%' => Some((Token::Escape("%"), &text[2..])),
            b'_' => Some((Token::Escape(" "), &text[2..])),
            b'-' => Some((Token::Escape("%20"), &text[2..])),
            b'{' => {
                let (inside, rest) = text[2..].split_once('}')?;
                Some((Token::Macro(braced(inside)?), rest))
            }
            _ => None,
        },
        0x20..=0x7e => Some((Token::Literal(&text[..1]), &text[1..])),
        _ => None,
    }
}

/// `macro-letter transformers *delimiter`.
fn braced(inside: &str) -> Option<Macro<'_>> {
    let first = *inside.as_bytes().first()?;
    let letter = first.to_ascii_lowercase();
    if !b"slodiphcrtv".contains(&letter) {
        return None;
    }
    let mut rest = &inside[1..];
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let keep = if digits == 0 {
        None
    } else {
        // More parts than any value has is the same as all of them, so overflow can saturate.
        let count = rest[..digits].bytes().fold(0usize, |n, digit| {
            n.saturating_mul(10)
                .saturating_add(usize::from(digit - b'0'))
        });
        if count == 0 {
            return None;
        }
        Some(count)
    };
    rest = &rest[digits..];
    let reverse = rest.starts_with(['r', 'R']);
    if reverse {
        rest = &rest[1..];
    }
    rest.bytes()
        .all(|b| b".-+,/_=".contains(&b))
        .then_some(Macro {
            letter,
            escape: first.is_ascii_uppercase(),
            keep,
            reverse,
            delimiters: rest,
        })
}

/// A `macro-string`, as the value of an unknown modifier.
pub(crate) fn valid_macro_string(mut text: &str) -> bool {
    while !text.is_empty() {
        match next(text) {
            Some((token, rest)) if !matches!(token, Token::Literal(" ")) => text = rest,
            _ => return false,
        }
    }
    true
}

/// A `domain-spec`: a macro string that ends in a top label or a macro, without the letters kept for `exp`.
pub(crate) fn valid_domain_spec(spec: &str) -> bool {
    if spec.is_empty() {
        return false;
    }
    let mut rest = spec;
    // Where the run of literal characters after the last macro begins.
    let mut tail = 0;
    while !rest.is_empty() {
        let Some((token, after)) = next(rest) else {
            return false;
        };
        match token {
            Token::Literal(" ") => return false,
            Token::Literal(_) => {}
            Token::Escape(_) => tail = spec.len() - after.len(),
            Token::Macro(m) => {
                if b"crt".contains(&m.letter) {
                    return false;
                }
                tail = spec.len() - after.len();
            }
        }
        rest = after;
    }
    let tail_text = &spec[tail..];
    if tail_text.is_empty() {
        return true;
    }
    let name = tail_text.strip_suffix('.').unwrap_or(tail_text);
    name.rsplit_once('.')
        .is_some_and(|(_, label)| is_toplabel(label))
}

fn is_toplabel(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && label.bytes().any(|b| !b.is_ascii_digit())
}

/// Whether a well formed macro string holds the macro of this letter.
pub(crate) fn uses(mut text: &str, letter: u8) -> bool {
    while let Some((token, rest)) = next(text) {
        if matches!(token, Token::Macro(ref m) if m.letter == letter) {
            return true;
        }
        text = rest;
    }
    false
}

/// The values the letters stand for.
pub(crate) struct Values<'a> {
    pub(crate) local: &'a str,
    pub(crate) sender_domain: &'a str,
    pub(crate) domain: &'a str,
    pub(crate) ip: IpAddr,
    pub(crate) helo: &'a str,
    pub(crate) validated: &'a str,
    pub(crate) receiver: &'a str,
    pub(crate) timestamp: u64,
}

impl Values<'_> {
    /// `None` when the macro cannot be expanded: a local-part that is not ASCII (RFC 8616 §4).
    fn of(&self, letter: u8) -> Option<String> {
        if matches!(letter, b's' | b'l') && !self.local.is_ascii() {
            return None;
        }
        let mut out = String::new();
        match letter {
            b's' => {
                out.push_str(self.local);
                out.push('@');
                out.push_str(self.sender_domain);
            }
            b'l' => out.push_str(self.local),
            b'o' => out.push_str(self.sender_domain),
            b'd' => out.push_str(self.domain),
            b'i' => match self.ip {
                IpAddr::V4(address) => {
                    let _ = write!(out, "{address}");
                }
                IpAddr::V6(address) => {
                    for (index, octet) in address.octets().iter().enumerate() {
                        let dot = if index == 0 { "" } else { "." };
                        let _ = write!(out, "{dot}{:x}.{:x}", octet >> 4, octet & 15);
                    }
                }
            },
            b'p' => out.push_str(self.validated),
            b'h' => out.push_str(self.helo),
            b'c' => {
                let _ = write!(out, "{}", self.ip);
            }
            b'r' => out.push_str(self.receiver),
            b't' => {
                let _ = write!(out, "{}", self.timestamp);
            }
            _ => out.push_str(if self.ip.is_ipv4() { "in-addr" } else { "ip6" }),
        }
        Some(out)
    }
}

fn apply(m: &Macro<'_>, value: &str) -> String {
    let delimiters = if m.delimiters.is_empty() {
        "."
    } else {
        m.delimiters
    };
    let mut parts: Vec<&str> = value.split(|c| delimiters.contains(c)).collect();
    if m.reverse {
        parts.reverse();
    }
    let skip = m.keep.map_or(0, |keep| parts.len().saturating_sub(keep));
    let joined = parts[skip..].join(".");
    if !m.escape {
        return joined;
    }
    let mut out = String::new();
    for byte in joined.bytes() {
        // The unreserved set of RFC 3986 §2.3.
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The next piece of an expansion.
fn piece<'a>(text: &'a str, values: &Values<'_>) -> Option<(String, &'a str)> {
    let (token, rest) = next(text)?;
    let piece = match token {
        Token::Literal(literal) => String::from(literal),
        Token::Escape(escape) => String::from(escape),
        Token::Macro(m) => apply(&m, &values.of(m.letter)?),
    };
    Some((piece, rest))
}

/// Expand a well formed `domain-spec` to the name to ask about (§4.8 and §7.3), without a trailing dot. `None` when the
/// term cannot match anything.
pub(crate) fn expand_domain(mut spec: &str, values: &Values<'_>) -> Option<String> {
    let mut out = String::new();
    while !spec.is_empty() {
        let (next, rest) = piece(spec, values)?;
        out.push_str(&next);
        spec = rest;
        if out.len() > 2 * KEEP {
            let mut cut = out.len() - KEEP;
            while !out.is_char_boundary(cut) {
                cut += 1;
            }
            out.drain(..cut);
        }
    }
    if out.ends_with('.') {
        out.pop();
    }
    let mut name = out.as_str();
    while name.len() > 253 {
        match name.split_once('.') {
            Some((_, rest)) => name = rest,
            None => break,
        }
    }
    Some(String::from(name))
}

/// Expand an `explain-string` (§6.2). `None` when it is malformed or what comes out is not printable US-ASCII, which
/// keeps line breaks out of an SMTP reply.
pub(crate) fn expand_explanation(mut text: &str, values: &Values<'_>) -> Option<String> {
    // The whole string has to be well formed, including what is beyond the length limit.
    let mut check = text;
    while !check.is_empty() {
        check = next(check)?.1;
    }
    let mut out = String::new();
    while !text.is_empty() && out.len() < MAX_EXPLANATION {
        let (next, rest) = piece(text, values)?;
        if !next.bytes().all(|b| matches!(b, 0x20..=0x7e)) {
            return None;
        }
        out.push_str(&next);
        text = rest;
    }
    out.truncate(MAX_EXPLANATION);
    Some(out)
}
