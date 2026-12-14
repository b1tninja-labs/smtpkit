//! Sender Policy Framework evaluation, version 1 (RFC 7208, with RFC 8616 §4 for internationalized mail), with no I/O:
//! the DNS answers come from a [`Lookup`] the caller supplies.
//!
//! [`check_helo`] and [`check_mail_from`] check the two identities of an SMTP session; §2.3 recommends doing both, in
//! that order. [`check_host`] is the function of §4 itself.
//!
//! Internationalized domain names may be given as U-labels or A-labels: they are converted before anything is looked
//! up or expanded (RFC 8616 §4).
//!
//! # What the caller has to do
//!
//! - Bound the time of a check (§4.6.4 allows for no less than 20 seconds) in the [`Lookup`], which can answer
//!   [`LookupError::Temporary`](smtpkit_lookup::LookupError::Temporary) once it has run out. There is no clock here.
//! - Treat the explanation of a fail as text written by a third party (§11.5).
//!
//! # Choices where the RFC leaves one
//!
//! - A term counts once against the limit of two void lookups, however many of its queries were void. The address
//!   lookups that validate `PTR` names are not counted, since the owner of the client's address controls them.
//! - An `mx` whose target has more than ten exchanges is a "permerror".
//! - A target name that is malformed after macro expansion matches nothing; for `include` and `redirect` it is a
//!   "permerror".
//! - A term that cannot be expanded because the local-part is not ASCII matches nothing; such a `redirect` is ignored.
//! - An explanation is cut at 512 octets.
//!
//! ```
//! use smtpkit_lookup::MemoryLookup;
//! use smtpkit_spf::{Client, SpfResult, check_mail_from};
//!
//! let mut dns = MemoryLookup::default();
//! dns.add_txt("example.com", "v=spf1 ip4:192.0.2.0/24 -all");
//! let client = Client::new("192.0.2.3".parse().unwrap(), "mail.example.com");
//! let outcome = check_mail_from(&mut dns, &client, "someone@example.com");
//! assert_eq!(outcome.result, SpfResult::Pass);
//! ```

#![no_std]

extern crate alloc;

mod eval;
mod macros;
mod record;

use alloc::format;
use alloc::string::String;
use core::fmt;
use core::net::IpAddr;

use smtpkit_lookup::Lookup;

/// How many terms that cause DNS queries one check may evaluate (§4.6.4).
pub const MAX_LOOKUP_TERMS: u8 = 10;

/// How many of those may have a query that answers with nothing (§4.6.4).
pub const MAX_VOID_LOOKUPS: u8 = 2;

/// How many `MX` records an `mx` may have, and how many `PTR` records are looked at (§4.6.4).
pub const MAX_NAMES: usize = 10;

/// The longest sender that is evaluated, well past the 256 octets of an SMTP path (RFC 5321 §4.5.3.1.3). A longer
/// HELO or receiver name expands to "unknown".
pub const MAX_INPUT: usize = 1024;

/// What a check concluded (§2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpfResult {
    /// No domain to check, or it publishes no record.
    None,
    /// The domain says nothing about this client. To be treated as `None` (§8.2).
    Neutral,
    /// The client is authorized.
    Pass,
    /// The client is not authorized.
    Fail,
    /// The client is probably not authorized.
    Softfail,
    /// A DNS error that may not happen again.
    Temperror,
    /// The published records cannot be interpreted.
    Permerror,
}

impl SpfResult {
    /// The name of the result as trace header fields write it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Neutral => "neutral",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Softfail => "softfail",
            Self::Temperror => "temperror",
            Self::Permerror => "permerror",
        }
    }
}

impl fmt::Display for SpfResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why the result is "temperror" or "permerror".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// A query had no answer. This one is the "temperror"; the rest are "permerror".
    Dns,
    /// A record has a syntax error.
    Syntax,
    /// A domain has more than one SPF record.
    MultipleRecords,
    /// More than [`MAX_LOOKUP_TERMS`].
    TooManyLookups,
    /// More than [`MAX_VOID_LOOKUPS`].
    TooManyVoidLookups,
    /// More than [`MAX_NAMES`] `MX` records.
    TooManyMxRecords,
    /// The target of an `include` has no record.
    IncludeWithoutRecord,
    /// The target of a `redirect` has no record.
    RedirectWithoutRecord,
    /// The sender is longer than [`MAX_INPUT`].
    SenderTooLong,
}

/// The explanation of a fail (§6.2), in printable US-ASCII.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explanation {
    /// The text, which is empty when there is neither a published one nor a default.
    pub text: String,
    /// The domain that wrote the text, or `None` when it is [`Client::default_explanation`].
    pub domain: Option<String>,
}

/// The result of a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The result.
    pub result: SpfResult,
    /// The directive that matched, as written. `None` when none did.
    pub mechanism: Option<String>,
    /// Present exactly when the result is [`SpfResult::Fail`].
    pub explanation: Option<Explanation>,
    /// Present exactly when the result is an error.
    pub problem: Option<Problem>,
}

impl Outcome {
    fn plain(result: SpfResult) -> Self {
        Self {
            result,
            mechanism: None,
            explanation: None,
            problem: None,
        }
    }

    fn error(problem: Problem) -> Self {
        let result = if problem == Problem::Dns {
            SpfResult::Temperror
        } else {
            SpfResult::Permerror
        };
        Self {
            problem: Some(problem),
            ..Self::plain(result)
        }
    }
}

/// What is known of the client and of this host.
#[derive(Clone, Copy, Debug)]
pub struct Client<'a> {
    /// The address of the SMTP client.
    pub ip: IpAddr,
    /// What the client gave to `EHLO` or `HELO`, most recently.
    pub helo: &'a str,
    /// The name of this host, for `%{r}` in explanations. `None` expands to "unknown".
    pub receiver: Option<&'a str>,
    /// Seconds since 1970, for `%{t}` in explanations.
    pub timestamp: u64,
    /// The explanation of a fail when the domain gives none. May be empty.
    pub default_explanation: &'a str,
}

impl<'a> Client<'a> {
    /// A client with no receiver name, a timestamp of zero and an empty default explanation.
    #[must_use]
    pub fn new(ip: IpAddr, helo: &'a str) -> Self {
        Self {
            ip,
            helo,
            receiver: None,
            timestamp: 0,
            default_explanation: "",
        }
    }
}

/// `check_host()` (§4): whether `client` may use `sender`, according to the record of `domain`. A sender with no
/// local-part is taken as `postmaster`.
pub fn check_host<L: Lookup + ?Sized>(
    lookup: &mut L,
    client: &Client<'_>,
    domain: &str,
    sender: &str,
) -> Outcome {
    eval::run(lookup, client, domain, sender)
}

/// Check the "HELO" identity (§2.3). The result is "none" when the name is an address literal or has one label.
pub fn check_helo<L: Lookup + ?Sized>(lookup: &mut L, client: &Client<'_>) -> Outcome {
    let sender = format!("postmaster@{}", client.helo);
    eval::run(lookup, client, client.helo, &sender)
}

/// Check the "MAIL FROM" identity (§2.4). `mail_from` is what is between the angle brackets, empty for the null
/// reverse-path, for which the identity is `postmaster` at the HELO name. A source route is dropped.
pub fn check_mail_from<L: Lookup + ?Sized>(
    lookup: &mut L,
    client: &Client<'_>,
    mail_from: &str,
) -> Outcome {
    if mail_from.is_empty() {
        return check_helo(lookup, client);
    }
    let mailbox = match mail_from.split_once(':') {
        Some((route, mailbox)) if route.starts_with('@') => mailbox,
        _ => mail_from,
    };
    let domain = mailbox
        .rsplit_once('@')
        .map_or(mailbox, |(_, domain)| domain);
    eval::run(lookup, client, domain, mailbox)
}
