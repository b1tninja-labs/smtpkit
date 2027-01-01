//! The record syntax (RFC 7208 §4.6 and §12). A whole record is parsed before any of it is evaluated, so that a
//! syntax error anywhere is an error.

use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::spf::SpfResult;
use crate::spf::macros::{valid_domain_spec, valid_macro_string};

/// The longest record that is parsed: what the data of one DNS record can hold.
const MAX_RECORD: usize = 65_535;

const VERSION: &[u8] = b"v=spf1";

pub(crate) enum Mechanism<'a> {
    All,
    Include(&'a str),
    A(Hosts<'a>),
    Mx(Hosts<'a>),
    Ptr(Option<&'a str>),
    Ip4(Ipv4Addr, u8),
    Ip6(Ipv6Addr, u8),
    Exists(&'a str),
}

/// What `a` and `mx` take: a name, if not the current domain, and a prefix length for each family.
pub(crate) struct Hosts<'a> {
    pub(crate) domain: Option<&'a str>,
    pub(crate) v4: u8,
    pub(crate) v6: u8,
}

pub(crate) struct Directive<'a> {
    /// What a match of the mechanism gives.
    pub(crate) qualifier: SpfResult,
    pub(crate) mechanism: Mechanism<'a>,
    /// The term as written.
    pub(crate) text: &'a str,
}

#[derive(Default)]
pub(crate) struct Record<'a> {
    pub(crate) directives: Vec<Directive<'a>>,
    pub(crate) redirect: Option<&'a str>,
    pub(crate) exp: Option<&'a str>,
}

/// Whether a `TXT` record is an SPF record (§4.5): the version, then a space or the end.
pub(crate) fn is_spf(record: &[u8]) -> bool {
    record
        .get(..VERSION.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(VERSION))
        && matches!(record.get(VERSION.len()), None | Some(b' '))
}

/// Parse a record that [`is_spf`] accepted. `None` is a syntax error.
pub(crate) fn parse(record: &[u8]) -> Option<Record<'_>> {
    if record.len() > MAX_RECORD || !record.iter().all(|b| matches!(b, 0x20..=0x7e)) {
        return None;
    }
    let text = core::str::from_utf8(record).ok()?;
    let mut parsed = Record::default();
    for term in text.get(VERSION.len()..)?.split(' ') {
        if !term.is_empty() {
            parse_term(term, &mut parsed)?;
        }
    }
    Some(parsed)
}

fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_term<'a>(term: &'a str, record: &mut Record<'a>) -> Option<()> {
    // A modifier has '=' right after its name, before any ':' or '/' (§4.6.1).
    if let Some(at) = term.find(['=', ':', '/']) {
        let (name, rest) = term.split_at(at);
        if let Some(value) = rest.strip_prefix('=') {
            if is_name(name) {
                return parse_modifier(name, value, record);
            }
        }
    }
    let (qualifier, body) = match term.as_bytes().first()? {
        b'+' => (SpfResult::Pass, &term[1..]),
        b'-' => (SpfResult::Fail, &term[1..]),
        b'~' => (SpfResult::Softfail, &term[1..]),
        b'?' => (SpfResult::Neutral, &term[1..]),
        _ => (SpfResult::Pass, term),
    };
    let mechanism = parse_mechanism(body)?;
    record.directives.push(Directive {
        qualifier,
        mechanism,
        text: term,
    });
    Some(())
}

fn parse_modifier<'a>(name: &str, value: &'a str, record: &mut Record<'a>) -> Option<()> {
    let slot = if name.eq_ignore_ascii_case("redirect") {
        &mut record.redirect
    } else if name.eq_ignore_ascii_case("exp") {
        &mut record.exp
    } else {
        // An unknown modifier is ignored, but has to be well formed.
        return valid_macro_string(value).then_some(());
    };
    // Neither of the two may appear twice (§6).
    if slot.is_some() || !valid_domain_spec(value) {
        return None;
    }
    *slot = Some(value);
    Some(())
}

fn parse_mechanism(body: &str) -> Option<Mechanism<'_>> {
    let end = body.find([':', '/']).unwrap_or(body.len());
    let (name, rest) = body.split_at(end);
    let is = |wanted: &str| name.eq_ignore_ascii_case(wanted);
    if is("all") {
        rest.is_empty().then_some(Mechanism::All)
    } else if is("include") {
        Some(Mechanism::Include(domain_spec(rest)?))
    } else if is("exists") {
        Some(Mechanism::Exists(domain_spec(rest)?))
    } else if is("ptr") {
        Some(Mechanism::Ptr(optional_domain_spec(rest).ok()?))
    } else if is("a") {
        Some(Mechanism::A(hosts(rest)?))
    } else if is("mx") {
        Some(Mechanism::Mx(hosts(rest)?))
    } else if is("ip4") {
        let (address, length) = network(rest.strip_prefix(':')?, 32)?;
        Some(Mechanism::Ip4(address.parse().ok()?, length))
    } else if is("ip6") {
        let (address, length) = network(rest.strip_prefix(':')?, 128)?;
        Some(Mechanism::Ip6(address.parse().ok()?, length))
    } else {
        None
    }
}

/// `":" domain-spec`.
fn domain_spec(rest: &str) -> Option<&str> {
    rest.strip_prefix(':')
        .filter(|spec| valid_domain_spec(spec))
}

/// `[ ":" domain-spec ]`.
fn optional_domain_spec(rest: &str) -> Result<Option<&str>, ()> {
    if rest.is_empty() {
        Ok(None)
    } else {
        domain_spec(rest).map(Some).ok_or(())
    }
}

/// `[ ":" domain-spec ] [ dual-cidr-length ]`. A domain-spec may hold '/' but cannot end in '/' and digits, so the
/// lengths are taken from the end.
fn hosts(mut rest: &str) -> Option<Hosts<'_>> {
    let (mut v4, mut v6) = (32, 128);
    if let Some((before, digits)) = trailing_length(rest) {
        if let Some(before) = before.strip_suffix('/') {
            v6 = prefix_length(digits, 128)?;
            rest = before;
        }
    }
    if let Some((before, digits)) = trailing_length(rest) {
        v4 = prefix_length(digits, 32)?;
        rest = before;
    }
    Some(Hosts {
        domain: optional_domain_spec(rest).ok()?,
        v4,
        v6,
    })
}

/// Split `before/digits` at the end of the text.
fn trailing_length(text: &str) -> Option<(&str, &str)> {
    let (before, digits) = text.rsplit_once('/')?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some((before, digits))
}

/// A prefix length with no leading zero, no greater than `max`.
fn prefix_length(digits: &str, max: u8) -> Option<u8> {
    let plain = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'));
    digits.parse().ok().filter(|length| plain && *length <= max)
}

/// The address and the prefix length of `ip4` and `ip6`.
fn network(text: &str, max: u8) -> Option<(&str, u8)> {
    match text.split_once('/') {
        Some((address, length)) => Some((address, prefix_length(length, max)?)),
        None => Some((text, max)),
    }
}
