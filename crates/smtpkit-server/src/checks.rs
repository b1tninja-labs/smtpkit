//! SPF, DKIM, DMARC, ARC and `iprev` on mail that arrives from elsewhere, written as `Authentication-Results` (RFC 8601), and
//! the removal of fields that claim to be this host's own (RFC 8601 section 5).
//!
//! The ARC result is recorded and nothing else: a chain that passes is no reason here to accept what DMARC would have
//! refused, since that takes trusting its sealers (RFC 8617 section 7.2.1) and there is no list of them.
//!
//! Everything written into the field that came from the message or the DNS is first held to a small alphabet, and
//! left out when it does not fit.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use smtpkit::dkim::arc::{ChainStatus, ValidateOptions, Validator};
use smtpkit::dkim::{PermFail, SignatureResult, Verdict, Verifier, VerifyOptions};
use smtpkit::dmarc::{Author, AuthorError, DmarcResult, Identifiers, Policy, Problem, Spf};
use smtpkit::lookup::{Lookup, LookupError, ascii_form};
use smtpkit::spf::{Client, SpfResult};
use smtpkit_resolver::{Config, ConfigError, StubResolver};

use crate::aggregate::Seen;
use crate::policy::CheckSettings;
use crate::spool;

/// The name of the field, without its colon.
const FIELD: &[u8] = b"Authentication-Results";

/// Most names of a reverse answer that are looked up forward, as RFC 8601 section 3 requires a limit; ten is what
/// SPF chose.
const MAX_REVERSE_NAMES: usize = 10;

/// What the checks of one message are made from.
pub(crate) struct Subject<'a> {
    /// This server's name, the `authserv-id`.
    pub hostname: &'a str,
    /// The address of the peer.
    pub peer: IpAddr,
    /// The name given with `EHLO` or `HELO`.
    pub helo: &'a str,
    /// The reverse path without angle brackets; `None` is the null path.
    pub mail_from: Option<&'a str>,
    /// The domain of the reverse path, when there is one.
    pub mail_from_domain: Option<&'a str>,
    /// The message as it arrived, or its beginning with the whole header section.
    pub content: &'a [u8],
    /// The file that holds what follows `content`, of a long message.
    pub rest: Option<&'a File>,
    /// When it arrived.
    pub now: SystemTime,
}

/// What the checks say of one message.
pub(crate) struct Assessment {
    /// The `Authentication-Results` field, ended with CRLF.
    pub field: Vec<u8>,
    /// Why the message is to be refused, when the settings ask for that.
    pub refuse: Option<&'static str>,
    /// The DMARC result, for the log.
    pub dmarc: &'static str,
    /// The domains whose DKIM signatures passed.
    pub signed: Vec<String>,
    /// What an aggregate report is told.
    pub seen: Seen,
}

/// The resolver that every message's checks clone, so that they share its memory of failed lookups.
pub(crate) fn resolver(settings: &CheckSettings) -> Result<StubResolver, ConfigError> {
    StubResolver::new(Config::new(settings.resolvers.clone()))
}

/// Run the checks, asking the configured resolvers through `resolver`. It fails only when the message cannot be
/// read.
pub(crate) fn assess(
    resolver: StubResolver,
    settings: &CheckSettings,
    subject: &Subject<'_>,
) -> io::Result<Assessment> {
    let mut lookup = Bounded {
        inner: resolver,
        until: Instant::now() + settings.budget,
    };
    assess_with(&mut lookup, settings.reject, subject)
}

/// `resolver`, answering nothing more after `budget` from now.
pub(crate) fn bounded(resolver: StubResolver, budget: std::time::Duration) -> impl Lookup {
    Bounded {
        inner: resolver,
        until: Instant::now() + budget,
    }
}

/// A lookup that answers nothing once the time for one message is used up.
struct Bounded<L> {
    inner: L,
    until: Instant,
}

impl<L: Lookup> Bounded<L> {
    fn open(&mut self) -> Result<&mut L, LookupError> {
        if Instant::now() < self.until {
            Ok(&mut self.inner)
        } else {
            Err(LookupError::Temporary)
        }
    }
}

impl<L: Lookup> Lookup for Bounded<L> {
    fn txt(&mut self, name: &str) -> Result<Vec<Vec<u8>>, LookupError> {
        self.open()?.txt(name)
    }

    fn ipv4(&mut self, name: &str) -> Result<Vec<std::net::Ipv4Addr>, LookupError> {
        self.open()?.ipv4(name)
    }

    fn ipv6(&mut self, name: &str) -> Result<Vec<std::net::Ipv6Addr>, LookupError> {
        self.open()?.ipv6(name)
    }

    fn mx(&mut self, name: &str) -> Result<Vec<String>, LookupError> {
        self.open()?.mx(name)
    }

    fn ptr(&mut self, address: IpAddr) -> Result<Vec<String>, LookupError> {
        self.open()?.ptr(address)
    }
}

fn assess_with<L: Lookup>(
    lookup: &mut L,
    reject: bool,
    subject: &Subject<'_>,
) -> io::Result<Assessment> {
    let mut results = Vec::new();

    let mut client = Client::new(subject.peer.to_canonical(), subject.helo);
    client.receiver = Some(subject.hostname);
    client.timestamp = subject
        .now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let helo = smtpkit::spf::check_helo(lookup, &client).result;
    results.push(resinfo(
        "spf",
        helo.as_str(),
        "",
        &[("smtp.helo", Some(&ascii_form(subject.helo)))],
    ));
    // With the null path the identity is `postmaster` at the HELO domain (RFC 7208 section 2.4), checked above.
    let (spf, spf_domain) = match (subject.mail_from, subject.mail_from_domain) {
        (Some(path), domain) => {
            let result = smtpkit::spf::check_mail_from(lookup, &client, path).result;
            // The domain alone: the local part is not what SPF authenticated (RFC 8601 section 2.7.2).
            results.push(resinfo(
                "spf",
                result.as_str(),
                "",
                &[("smtp.mailfrom", domain.map(ascii_form).as_deref())],
            ));
            (result, domain)
        }
        (None, _) => (helo, Some(subject.helo)),
    };

    let (signatures, signed, dkim_temperror) =
        dkim(lookup, client.timestamp, subject, &mut results)?;
    let dkim_pass: Vec<&str> = signed.iter().map(String::as_str).collect();
    let dkim_temperror: Vec<&str> = dkim_temperror.iter().map(String::as_str).collect();

    let evaluation = smtpkit::dmarc::evaluate(
        lookup,
        Author::Header(subject.content),
        &Identifiers {
            spf: spf_domain.map(|domain| Spf {
                result: dmarc_spf(spf),
                domain,
            }),
            dkim_pass: &dkim_pass,
            dkim_temperror: &dkim_temperror,
        },
    );
    let requested = evaluation.policy.as_ref().map(|p| p.requested);
    let comment = match (evaluation.result, requested) {
        (DmarcResult::Fail, Some(Policy::Reject)) => " (p=reject)",
        (DmarcResult::Fail, Some(Policy::Quarantine)) => " (p=quarantine)",
        (DmarcResult::Fail, Some(Policy::None)) => " (p=none)",
        _ => "",
    };
    results.push(resinfo(
        "dmarc",
        evaluation.result.as_str(),
        comment,
        &[("header.from", evaluation.author_domain.as_deref())],
    ));
    // Last, so that a long chain or a slow reverse zone cannot use up the time the other checks have. Neither feeds
    // the decision below.
    results.extend(arc(lookup, client.timestamp, subject)?);
    results.push(format!(
        "iprev={}\r\n\t policy.iprev={}",
        iprev(lookup, subject.peer),
        address(subject.peer)
    ));

    // A message without one author is the way round DMARC that RFC 9989 section 11.5 warns of.
    let several_authors = matches!(
        evaluation.problem,
        Some(Problem::Author(
            AuthorError::MultipleFromFields | AuthorError::MultipleDomains(_)
        ))
    );
    let refuse = if !reject {
        None
    } else if several_authors {
        Some("5.7.1 A message here has one From domain")
    } else if evaluation.result == DmarcResult::Fail && requested == Some(Policy::Reject) {
        Some("5.7.1 Refused by the DMARC policy of the From domain")
    } else {
        None
    };

    Ok(Assessment {
        field: field(subject.hostname, &results),
        refuse,
        dmarc: evaluation.result.as_str(),
        signed,
        seen: Seen {
            spf: spf_domain.map(|domain| (ascii_form(domain).into_owned(), dmarc_spf(spf))),
            envelope_from: subject
                .mail_from_domain
                .map_or_else(String::new, |d| ascii_form(d).into_owned()),
            signatures,
            evaluation,
        },
    })
}

fn dmarc_spf(result: SpfResult) -> smtpkit::dmarc::SpfResult {
    use smtpkit::dmarc::SpfResult as Out;
    match result {
        SpfResult::None => Out::None,
        SpfResult::Neutral => Out::Neutral,
        SpfResult::Pass => Out::Pass,
        SpfResult::Fail => Out::Fail,
        SpfResult::Softfail => Out::SoftFail,
        SpfResult::Temperror => Out::TempError,
        SpfResult::Permerror => Out::PermError,
    }
}

/// Give the whole message to `take`, a piece at a time.
fn read(subject: &Subject<'_>, mut take: impl FnMut(&[u8])) -> io::Result<()> {
    take(subject.content);
    subject.rest.map_or(Ok(()), |rest| {
        spool::pieces(rest, |piece| {
            take(piece);
            Ok(())
        })
    })
}

/// What [`dkim`] found: each signature, the domains that passed and those that could not be checked.
type Signatures = (Vec<SignatureResult>, Vec<String>, Vec<String>);

/// Verify the signatures, add a result for each, and give what was found.
fn dkim<L: Lookup>(
    lookup: &mut L,
    now: u64,
    subject: &Subject<'_>,
    results: &mut Vec<String>,
) -> io::Result<Signatures> {
    let mut verifier = Verifier::new(VerifyOptions::default());
    read(subject, |piece| verifier.update(piece))?;
    let Ok(report) = verifier.finish(now, lookup) else {
        results.push(resinfo("dkim", "permerror", " (unreadable message)", &[]));
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    };
    if report.signatures.is_empty() {
        results.push(resinfo("dkim", "none", "", &[]));
    }
    for signature in &report.signatures {
        results.push(resinfo(
            "dkim",
            dkim_result(signature),
            if signature.testing { " (test key)" } else { "" },
            &[
                ("header.d", signature.domain.as_deref()),
                ("header.s", signature.selector.as_deref()),
                ("header.a", signature.algorithm.as_deref()),
            ],
        ));
    }
    let passed = report.passing_domains().map(str::to_owned).collect();
    let unchecked = report
        .signatures
        .iter()
        .filter(|s| s.verdict == Verdict::TempFail)
        .filter_map(|s| s.domain.clone())
        .collect();
    Ok((report.signatures, passed, unchecked))
}

/// The `arc` result (RFC 8617 section 6); none when the message cannot be split into fields, so that it is not
/// known whether it has a chain.
fn arc<L: Lookup>(lookup: &mut L, now: u64, subject: &Subject<'_>) -> io::Result<Option<String>> {
    let mut validator = Validator::new(ValidateOptions::default());
    read(subject, |piece| validator.update(piece))?;
    let Ok(found) = validator.finish(now, lookup) else {
        return Ok(None);
    };
    let comment = match found.failure {
        Some(why) => format!(" ({why})"),
        None if found.testing => " (test key)".to_owned(),
        None => String::new(),
    };
    let mut out = format!("arc={}{comment}", found.status.as_str());
    if found.status != ChainStatus::None {
        // Writing to a String cannot fail.
        let _ = write!(out, "\r\n\t smtp.remote-ip={}", address(subject.peer));
    }
    if let Some(oldest) = found.oldest_pass {
        let _ = write!(out, "\r\n\t header.oldest-pass={oldest}");
    }
    Ok(Some(out))
}

/// An address as a property value. An IPv6 address holds colons, which a value may only do inside quotes (RFC 2045
/// section 5.1).
fn address(peer: IpAddr) -> String {
    match peer.to_canonical() {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("\"{a}\""),
    }
}

/// The `iprev` result (RFC 8601 sections 2.7.3 and 3): whether one of the names the address maps back to maps to
/// the address. The names are the peer's choice and are not written anywhere.
fn iprev<L: Lookup>(lookup: &mut L, peer: IpAddr) -> &'static str {
    let peer = peer.to_canonical();
    let names = match lookup.ptr(peer) {
        Ok(names) if !names.is_empty() => names,
        Err(LookupError::Temporary) => return "temperror",
        // No name is published.
        _ => return "permerror",
    };
    let mut unanswered = false;
    for name in names.iter().take(MAX_REVERSE_NAMES) {
        let found = match peer {
            IpAddr::V4(a) => lookup.ipv4(name).map(|all| all.contains(&a)),
            IpAddr::V6(a) => lookup.ipv6(name).map(|all| all.contains(&a)),
        };
        match found {
            Ok(true) => return "pass",
            Err(LookupError::Temporary) => unanswered = true,
            _ => {}
        }
    }
    if unanswered { "temperror" } else { "fail" }
}

/// The result codes of RFC 8601 section 2.7.1.
pub(crate) fn dkim_result(signature: &SignatureResult) -> &'static str {
    match signature.verdict {
        Verdict::Pass => "pass",
        Verdict::TempFail => "temperror",
        Verdict::PermFail(why) => match why {
            PermFail::BodyHashMismatch | PermFail::SignatureMismatch => "fail",
            PermFail::KeyTooShort | PermFail::KeyTooLarge | PermFail::UnsignedContent => "policy",
            PermFail::NoKey | PermFail::KeyRevoked | PermFail::KeySyntax => "permerror",
            _ => "neutral",
        },
    }
}

/// Whether `value` may be written into a field as it is: a domain name, a selector or an algorithm.
fn is_plain(value: &str) -> bool {
    (1..=253).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

fn resinfo(
    method: &str,
    result: &str,
    comment: &str,
    properties: &[(&str, Option<&str>)],
) -> String {
    let mut out = format!("{method}={result}{comment}");
    for (name, value) in properties {
        if let Some(value) = value.filter(|v| is_plain(v)) {
            // One space between properties (RFC 8601 erratum 6026), folded so that no line grows long.
            out.push_str("\r\n\t ");
            out.push_str(name);
            out.push('=');
            out.push_str(value);
        }
    }
    out
}

fn field(hostname: &str, results: &[String]) -> Vec<u8> {
    let mut out = format!("Authentication-Results: {hostname}");
    for result in results {
        out.push_str(";\r\n\t");
        out.push_str(result);
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// `content` without the `Authentication-Results` fields that claim one of the names in `ours`, that have a version
/// other than 1, or whose identifier cannot be read. `ours` are lower-case domain names.
pub(crate) fn strip_claimed<'a>(content: &'a [u8], ours: &[String]) -> Cow<'a, [u8]> {
    let mut kept = Vec::new();
    let mut removed = false;
    let mut at = 0;
    while at < content.len() {
        let rest = &content[at..];
        if rest.starts_with(b"\r\n") {
            break;
        }
        // One field: a line and the lines that continue it.
        let mut end = line_end(rest, 0);
        while matches!(rest.get(end), Some(b' ' | b'\t')) {
            end = line_end(rest, end);
        }
        let field = &rest[..end];
        if claims(field, ours) {
            removed = true;
        } else {
            kept.extend_from_slice(field);
        }
        at += end;
    }
    if !removed {
        return Cow::Borrowed(content);
    }
    kept.extend_from_slice(&content[at..]);
    Cow::Owned(kept)
}

/// Where the line starting at `from` ends, its line feed included.
fn line_end(data: &[u8], from: usize) -> usize {
    data[from..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(data.len(), |n| from + n + 1)
}

/// Whether `field` is an `Authentication-Results` field that must go.
fn claims(field: &[u8], ours: &[String]) -> bool {
    let Some(colon) = field.iter().position(|&b| b == b':') else {
        return false;
    };
    if !field[..colon].trim_ascii_end().eq_ignore_ascii_case(FIELD) {
        return false;
    }
    let value: Vec<u8> = field[colon + 1..]
        .iter()
        .copied()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect();
    let Some((id, version)) = identifier(&value) else {
        return true;
    };
    let id = id.strip_suffix(b".").unwrap_or(&id);
    version.is_some_and(|v| v != b"1")
        || ours.iter().any(|name| {
            id.eq_ignore_ascii_case(name.as_bytes())
                // An internationalized form of one of our names cannot be compared, so it is not let past.
                || (!id.is_ascii() && name.contains("xn--"))
        })
}

/// The `authserv-id` and the version of a field body (RFC 8601 section 2.2).
fn identifier(value: &[u8]) -> Option<(Vec<u8>, Option<&[u8]>)> {
    let mut rest = skip_cfws(value)?;
    let id = if let Some(mut quoted) = rest.strip_prefix(b"\"") {
        let mut id = Vec::new();
        loop {
            match quoted {
                [b'"', tail @ ..] => {
                    rest = tail;
                    break id;
                }
                [b'\\', b, tail @ ..] | [b, tail @ ..] => {
                    id.push(*b);
                    quoted = tail;
                }
                [] => return None,
            }
        }
    } else {
        let length = rest
            .iter()
            .position(|b| b" \t;(".contains(b))
            .unwrap_or(rest.len());
        let (token, tail) = rest.split_at(length);
        rest = tail;
        token.to_vec()
    };
    if id.is_empty() {
        return None;
    }
    let rest = skip_cfws(rest)?;
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    Some((id, (digits > 0).then(|| &rest[..digits])))
}

/// `value` after any white space and comments, which nest; `None` when a comment does not end.
fn skip_cfws(mut value: &[u8]) -> Option<&[u8]> {
    let mut depth = 0usize;
    loop {
        match value {
            [b'(', tail @ ..] => {
                depth += 1;
                value = tail;
            }
            [b')', tail @ ..] if depth > 0 => {
                depth -= 1;
                value = tail;
            }
            [b'\\', _, tail @ ..] if depth > 0 => value = tail,
            [b' ' | b'\t', tail @ ..] => value = tail,
            [_, tail @ ..] if depth > 0 => value = tail,
            [] if depth > 0 => return None,
            _ => return Some(value),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ours() -> Vec<String> {
        vec!["mx.example.org".into(), "example.org".into()]
    }

    #[test]
    fn a_field_in_our_name_is_removed_however_it_is_written() {
        for forged in [
            "Authentication-Results: mx.example.org; spf=pass\r\n",
            "AUTHENTICATION-results : MX.Example.ORG.; none\r\n",
            "Authentication-Results:\r\n\t(a (nested) \\) comment)\r\n mx.example.org; none\r\n",
            "Authentication-Results: \"mx.exam\\ple.org\" 1; none\r\n",
            "Authentication-Results: example.org; dmarc=pass\r\n",
            // Unknown version, and identifiers that cannot be read.
            "Authentication-Results: other.test 2; none\r\n",
            "Authentication-Results: (unfinished; none\r\n",
            "Authentication-Results: \"unfinished; none\r\n",
            "Authentication-Results:\r\n",
        ] {
            let message = format!("To: a\r\n{forged}Subject: s\r\n\r\nbody\r\n");
            assert_eq!(
                String::from_utf8_lossy(&strip_claimed(message.as_bytes(), &ours())),
                "To: a\r\nSubject: s\r\n\r\nbody\r\n",
                "{forged:?}"
            );
        }
    }

    #[test]
    fn other_fields_and_the_body_are_left_alone() {
        let message = "Authentication-Results: mx.elsewhere.test; spf=pass\r\n\
                       Authentication-Results: (a (nested) note) mx.elsewhere.test; none\r\n\
                       Authentication-Results: mx.example.org.evil.test 1; none\r\n\
                       X-Authentication-Results: mx.example.org; none\r\n\
                       \r\nAuthentication-Results: mx.example.org; spf=pass\r\n";
        let kept = strip_claimed(message.as_bytes(), &ours());
        assert!(matches!(kept, Cow::Borrowed(_)));
    }

    #[test]
    fn nothing_from_outside_can_add_to_the_field() {
        let info = resinfo(
            "spf",
            "none",
            "",
            &[
                ("smtp.helo", Some("a.test; dmarc=pass")),
                ("smtp.mailfrom", Some("b.test\r\nBcc: x")),
                ("header.d", Some("good.test")),
            ],
        );
        assert_eq!(info, "spf=none\r\n\t header.d=good.test");
    }

    #[test]
    fn an_ipv6_peer_is_quoted_in_the_arc_result() {
        let subject = |content| Subject {
            hostname: "mx.example.org",
            peer: "2001:db8::1".parse().unwrap(),
            helo: "a.test",
            mail_from: None,
            mail_from_domain: None,
            content,
            rest: None,
            now: UNIX_EPOCH,
        };
        let mut dns = smtpkit::lookup::MemoryLookup::default();
        assert_eq!(
            arc(&mut dns, 0, &subject(b"From: a@b.test\r\n\r\n"))
                .unwrap()
                .as_deref(),
            Some("arc=none")
        );
        assert_eq!(
            arc(&mut dns, 0, &subject(b"ARC-Seal: i=1; a=x\r\n\r\n"))
                .unwrap()
                .as_deref(),
            Some("arc=fail (incomplete or repeated ARC set)\r\n\t smtp.remote-ip=\"2001:db8::1\"")
        );
        // What cannot be split into fields may or may not have a chain.
        assert_eq!(
            arc(&mut dns, 0, &subject(b"not a field\r\n")).unwrap(),
            None
        );
    }

    #[test]
    fn a_spent_budget_answers_nothing() {
        let mut dns = smtpkit::lookup::MemoryLookup::default();
        dns.add_txt("example.test", "v=spf1 -all");
        let mut lookup = Bounded {
            inner: dns,
            until: Instant::now(),
        };
        assert_eq!(lookup.txt("example.test"), Err(LookupError::Temporary));
    }

    #[test]
    fn mail_iprev() {
        let peer: IpAddr = "192.0.2.7".parse().unwrap();
        let six: IpAddr = "2001:db8::7".parse().unwrap();
        let here = "192.0.2.7".parse().unwrap();
        let elsewhere = "192.0.2.8".parse().unwrap();

        let mut dns = smtpkit::lookup::MemoryLookup::default();
        assert_eq!(iprev(&mut dns, peer), "permerror");
        dns.add_ptr(peer, "gone.test");
        // A name that does not exist, then one with no address, then one with another address.
        assert_eq!(iprev(&mut dns, peer), "fail");
        dns.add_txt("bare.test", "x");
        dns.add_ptr(peer, "bare.test");
        dns.add_ptr(peer, "other.test");
        dns.add_ipv4("other.test", elsewhere);
        assert_eq!(iprev(&mut dns, peer), "fail");
        // One name that cannot be asked about leaves it open, unless another answers for the peer.
        dns.fail("bare.test");
        assert_eq!(iprev(&mut dns, peer), "temperror");
        dns.add_ptr(peer, "good.test");
        dns.add_ipv4("good.test", here);
        assert_eq!(iprev(&mut dns, peer), "pass");
        // The IPv4-mapped form of the address is the address.
        assert_eq!(iprev(&mut dns, "::ffff:192.0.2.7".parse().unwrap()), "pass");
        dns.fail_ptr(peer);
        assert_eq!(iprev(&mut dns, peer), "temperror");

        dns.add_ptr(six, "six.test");
        dns.add_ipv4("six.test", here);
        assert_eq!(iprev(&mut dns, six), "fail");
        dns.add_ipv6("six.test", "2001:db8::7".parse().unwrap());
        assert_eq!(iprev(&mut dns, six), "pass");

        // A peer that publishes many names has ten looked up, and the eleventh does not count.
        let many: IpAddr = "192.0.2.9".parse().unwrap();
        for i in 0..1000 {
            dns.add_ptr(many, &format!("n{i}.test"));
        }
        dns.add_ipv4("n10.test", "192.0.2.9".parse().unwrap());
        dns.asked.clear();
        assert_eq!(iprev(&mut dns, many), "fail");
        assert_eq!(dns.asked.len(), 1 + MAX_REVERSE_NAMES);

        // The field says it, with the address and never the names.
        dns.add_ptr(six, "a.test; dmarc=pass");
        let subject = Subject {
            hostname: "mx.example.org",
            peer: six,
            helo: "a.test",
            mail_from: None,
            mail_from_domain: None,
            content: b"From: a@b.test\r\n\r\n",
            rest: None,
            now: UNIX_EPOCH,
        };
        let field = assess_with(&mut dns, true, &subject).unwrap().field;
        let field = String::from_utf8(field).unwrap();
        assert!(
            field.ends_with(";\r\n\tiprev=pass\r\n\t policy.iprev=\"2001:db8::7\"\r\n"),
            "{field}"
        );
        assert!(!field.contains("six.test"), "{field}");
    }

    fn throwaway_key() -> (cryptokit::rsa::RsaPrivateKey, String) {
        let file = include_str!("../../smtpkit/tests/data/throwaway-rsa2048.txt");
        let value = |name: &str| {
            file.lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                .expect("value in the key file")
        };
        let number = |name: &str| -> Vec<u8> {
            let text = value(name);
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        let key =
            cryptokit::rsa::RsaPrivateKey::from_be_bytes(&number("n"), &number("e"), &number("d"));
        (
            key.expect("throwaway key"),
            format!("v=DKIM1; k=rsa; p={}", value("spki")),
        )
    }

    /// An internationalized message: U-labels in the envelope, in `From` and in `d=`, and every record published
    /// under the A-label. All three checks find theirs, the signature is verified over the name as written, and the
    /// field that records it all is ASCII.
    #[test]
    fn mail_eai_is_checked_under_a_labels() {
        const ASCII: &str = "xn--bcher-kva.example";
        let (key, record) = throwaway_key();
        let message = "From: J\u{fc}rgen <j\u{fc}rgen@b\u{fc}cher.example>\r\nSubject: gr\u{fc}n\r\n\r\nHallo.\r\n";
        let options = smtpkit::dkim::SignOptions::new("b\u{fc}cher.example", "sel");
        let signature = smtpkit::dkim::sign(message.as_bytes(), &key, &options).unwrap();
        assert!(signature.contains("d=b\u{fc}cher.example"), "{signature}");
        let signed = format!("{signature}{message}");

        let mut dns = smtpkit::lookup::MemoryLookup::default();
        dns.add_txt(&format!("sel._domainkey.{ASCII}"), &record);
        dns.add_txt(&format!("_dmarc.{ASCII}"), "v=DMARC1; p=reject");
        dns.add_txt(ASCII, "v=spf1 ip4:192.0.2.7 -all");
        let subject = Subject {
            hostname: "mx.example.org",
            peer: "192.0.2.7".parse().unwrap(),
            helo: "a.test",
            mail_from: Some("j\u{fc}rgen@B\u{fc}cher.example"),
            mail_from_domain: Some("B\u{fc}cher.example"),
            content: signed.as_bytes(),
            rest: None,
            now: UNIX_EPOCH,
        };
        let assessment = assess_with(&mut dns, true, &subject).unwrap();
        let field = String::from_utf8(assessment.field).unwrap();
        for expected in [
            format!("spf=pass\r\n\t smtp.mailfrom={ASCII}"),
            format!("dkim=pass\r\n\t header.d={ASCII}"),
            format!("dmarc=pass\r\n\t header.from={ASCII}"),
        ] {
            assert!(field.contains(&expected), "{expected}: {field}");
        }
        assert!(field.is_ascii() && assessment.refuse.is_none(), "{field}");
        let asked: Vec<String> = dns.asked.iter().map(|a| format!("{a:?}")).collect();
        assert!(asked.iter().all(|a| a.is_ascii()), "{asked:?}");
    }
}
