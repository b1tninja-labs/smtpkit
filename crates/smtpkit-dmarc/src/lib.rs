//! DMARC policy discovery and evaluation (RFC 9989), with no I/O: DNS questions go to the caller's
//! [`Lookup`], and the SPF and DKIM results come in as plain values.
//!
//! [`evaluate`] extracts the Author Domain from the `From` field, finds the DMARC Policy Record with the DNS Tree
//! Walk (§4.10), checks which Authenticated Identifiers align with the Author Domain and says which published policy
//! applies. It does not decide what happens to the message: that is the receiver's local policy (§5.4). RFC 9989 has
//! no `pct` tag, so nothing here samples or needs randomness. Reports (RFC 9990, RFC 9991) are not produced here.
//!
//! One evaluation asks at most eight questions to find the policy, one about the existence of the Author Domain, and
//! eight for each of at most [`MAX_IDENTIFIER_WALKS`] identifiers below the Author Domain's Organizational Domain. No
//! name is asked about twice as a record.

#![no_std]

extern crate alloc;

mod author;
mod name;
mod record;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use smtpkit_lookup::{Lookup, LookupError};

pub use author::{
    AddressField, Author, AuthorError, AuthorMailbox, MAX_ADDRESS_FIELD, MAX_FROM, author_domain,
    author_mailboxes, check_address_field,
};
pub use record::{Alignment, MAX_RECORD, Policy, Psd, Record};

/// The most identifiers for which an Organizational Domain is looked up in one evaluation.
pub const MAX_IDENTIFIER_WALKS: usize = 16;

/// The result of an SPF check (RFC 7208 §2.6), as the caller's SPF implementation gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpfResult {
    /// No record.
    None,
    /// No assertion.
    Neutral,
    /// Authorized.
    Pass,
    /// Not authorized.
    Fail,
    /// Weakly not authorized.
    SoftFail,
    /// A DNS error that may pass.
    TempError,
    /// The record could not be interpreted.
    PermError,
}

/// The SPF check of the `MAIL FROM` identity. DMARC does not use a check of the `HELO` identity (§4.4.2); with a null
/// reverse path the `MAIL FROM` identity is `postmaster` at the `HELO` domain (RFC 7208 §2.4).
#[derive(Clone, Copy, Debug)]
pub struct Spf<'a> {
    /// What the check found.
    pub result: SpfResult,
    /// The domain that was checked.
    pub domain: &'a str,
}

/// What authentication found for a message.
#[derive(Clone, Copy, Debug, Default)]
pub struct Identifiers<'a> {
    /// The SPF check of `MAIL FROM`, if one was made.
    pub spf: Option<Spf<'a>>,
    /// The `d=` domain of every DKIM signature that verified.
    pub dkim_pass: &'a [&'a str],
    /// The `d=` domain of every DKIM signature that could not be checked for a temporary reason.
    pub dkim_temperror: &'a [&'a str],
}

/// The `dmarc` result (§9.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarcResult {
    /// No DMARC Policy Record applies to the Author Domain.
    None,
    /// An Authenticated Identifier aligns with the Author Domain.
    Pass,
    /// A record applies and no Authenticated Identifier aligns.
    Fail,
    /// A DNS or authentication error that may pass prevents a result.
    TempError,
    /// No result can be had, now or later.
    PermError,
}

impl DmarcResult {
    /// The result code for an `Authentication-Results` field.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

/// Why a result is [`DmarcResult::TempError`] or [`DmarcResult::PermError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The message has no single Author Domain. RFC 9989 names no result code for this; it is reported as
    /// `permerror` so that it is not mistaken for a domain that publishes nothing (§11.5).
    Author(AuthorError),
    /// A DNS question had no answer.
    Dns,
    /// SPF or DKIM had a temporary error for an identifier that would align.
    Authentication,
    /// The record that applies has no valid `p`, or an invalid `sp` or `np`, and no valid `rua`, so no DMARC
    /// processing is applied (§4.10.1).
    UnusableRecord {
        /// Where the record is.
        domain: String,
    },
    /// More than [`MAX_IDENTIFIER_WALKS`] identifiers would have needed a Tree Walk, and none checked aligns.
    TooManyIdentifiers,
}

/// Where the record that applies was found (§4.10.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyLocation {
    /// At the Author Domain.
    AuthorDomain,
    /// At the Organizational Domain of the Author Domain.
    OrganizationalDomain,
    /// At the Public Suffix Domain of the Author Domain.
    PublicSuffixDomain,
}

/// The tag the policy was taken from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyTag {
    /// `p`.
    P,
    /// `sp`, for an existing subdomain, or a non-existent one with no `np`.
    Sp,
    /// `np`, for a non-existent subdomain.
    Np,
}

/// The DMARC Policy Record that applies to the Author Domain, and the policy it gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedPolicy {
    /// The DMARC Policy Domain: the record is at `_dmarc.` followed by this.
    pub domain: String,
    /// How that domain relates to the Author Domain.
    pub location: PolicyLocation,
    /// The tag that applies.
    pub tag: PolicyTag,
    /// The policy the tag publishes.
    pub published: Policy,
    /// What the Domain Owner asks to have applied: `published`, lowered one level if the record has `t=y`.
    pub requested: Policy,
    /// The record. A record without a usable policy but with a `rua` is shown as `p=none` (§4.10.1).
    pub record: Record,
}

/// What [`evaluate`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    /// The DMARC result.
    pub result: DmarcResult,
    /// The Author Domain, if the message has exactly one.
    pub author_domain: Option<String>,
    /// The record that applies, if one was found.
    pub policy: Option<AppliedPolicy>,
    /// Whether SPF passed for a domain aligned with the Author Domain.
    pub spf_aligned: bool,
    /// The passing DKIM domains that are aligned, as lower-case A-labels.
    pub dkim_aligned: Vec<String>,
    /// Why there is no pass or fail, for `temperror` and `permerror`.
    pub problem: Option<Problem>,
}

impl Evaluation {
    /// How to treat the message if the receiver knows nothing about it but this result: `None` unless it failed.
    /// A requested `reject` becomes `quarantine`, because a receiver must not reject on that policy alone (§7.4).
    #[must_use]
    pub fn handling_without_other_knowledge(&self) -> Option<Policy> {
        match (self.result, &self.policy) {
            (DmarcResult::Fail, Some(policy)) => Some(policy.requested.min(Policy::Quarantine)),
            _ => None,
        }
    }

    fn end(mut self, result: DmarcResult, problem: Option<Problem>) -> Self {
        self.result = result;
        self.problem = problem;
        self
    }
}

/// A question that had no answer.
#[derive(Clone, Copy)]
struct Unanswered;

/// Why an identifier's alignment is not known.
enum Unknown {
    Dns,
    Limit,
}

/// The records of one evaluation, each asked for once.
struct Walker<'a, L: ?Sized> {
    lookup: &'a mut L,
    records: BTreeMap<String, Result<Option<Record>, Unanswered>>,
    walked: BTreeSet<String>,
}

impl<L: Lookup + ?Sized> Walker<'_, L> {
    /// The one record at `_dmarc.domain` (§4.10 steps 1, 2, 5 and 6).
    fn record(&mut self, domain: &str) -> Result<Option<Record>, Unanswered> {
        if let Some(known) = self.records.get(domain) {
            return known.clone();
        }
        let query = format!("_dmarc.{domain}");
        let answer = if query.len() > name::MAX_NAME {
            Ok(None)
        } else {
            match self.lookup.txt(&query) {
                Ok(texts) => {
                    let mut dmarc = texts.iter().filter(|t| record::after_version(t).is_some());
                    Ok(match (dmarc.next(), dmarc.next()) {
                        (Some(text), None) => Record::parse(text),
                        _ => None,
                    })
                }
                Err(LookupError::NoSuchDomain | LookupError::BadName) => Ok(None),
                Err(LookupError::Temporary) => Err(Unanswered),
            }
        };
        self.records.insert(domain.to_string(), answer.clone());
        answer
    }

    /// The DNS Tree Walk from `start`: the records found, longest name first. At most eight questions.
    fn walk(&mut self, start: &str) -> Result<Vec<(String, Record)>, Unanswered> {
        let mut found = Vec::new();
        // After the start come the parents, the first of them having at most seven labels.
        let parents = (name::labels(start) - 1).min(7);
        let names = core::iter::once(start)
            .chain((1..=parents).rev().map(|count| name::suffix(start, count)));
        for domain in names {
            if let Some(record) = self.record(domain)? {
                let stop = record.psd != Psd::Unknown;
                found.push((domain.to_string(), record));
                if stop {
                    break;
                }
            }
        }
        Ok(found)
    }

    /// Whether `identifier` is aligned with `author` (§4.10.2).
    fn aligned(
        &mut self,
        identifier: &str,
        author: &str,
        mode: Alignment,
    ) -> Result<bool, Unknown> {
        if identifier == author {
            return Ok(true);
        }
        if mode == Alignment::Strict {
            return Ok(false);
        }
        let found = self.walk(author).map_err(|Unanswered| Unknown::Dns)?;
        let organization = organizational_domain(author, &found);
        // An Organizational Domain is the domain itself or above it, so no other name can have this one.
        if !name::is_within(identifier, organization) {
            return Ok(false);
        }
        if !self.walked.contains(identifier) {
            if self.walked.len() >= MAX_IDENTIFIER_WALKS {
                return Err(Unknown::Limit);
            }
            self.walked.insert(identifier.to_string());
        }
        let theirs = self.walk(identifier).map_err(|Unanswered| Unknown::Dns)?;
        Ok(organizational_domain(identifier, &theirs) == organization)
    }
}

/// The Organizational Domain of `start`, given what the Tree Walk from it found (§4.10.2).
fn organizational_domain<'a>(start: &'a str, found: &'a [(String, Record)]) -> &'a str {
    for (domain, record) in found {
        match record.psd {
            Psd::No => return domain,
            // One label below. A record at `start` itself leaves `start`, which has no label below to take.
            Psd::Yes => return name::suffix(start, name::labels(domain) + 1),
            Psd::Unknown => {}
        }
    }
    found.last().map_or(start, |(domain, _)| domain)
}

/// The record that applies to `author`, with its domain and location (§4.10.1).
fn discover<L: Lookup + ?Sized>(
    walker: &mut Walker<'_, L>,
    author: &str,
) -> Result<Option<(String, PolicyLocation, Record)>, Unanswered> {
    if let Some(record) = walker.record(author)? {
        return Ok(Some((
            author.to_string(),
            PolicyLocation::AuthorDomain,
            record,
        )));
    }
    let found = walker.walk(author)?;
    let organization = organizational_domain(author, &found);
    let chosen = found
        .iter()
        .find(|(domain, _)| domain == organization)
        .map(|at| (at, PolicyLocation::OrganizationalDomain))
        .or_else(|| {
            found
                .iter()
                .find(|(_, record)| record.psd == Psd::Yes)
                .map(|at| (at, PolicyLocation::PublicSuffixDomain))
        });
    Ok(chosen.map(|((domain, record), location)| (domain.clone(), location, record.clone())))
}

/// Which tag of the record applies to the Author Domain, and its value. `p` is present in a usable record.
fn select<L: Lookup + ?Sized>(
    walker: &mut Walker<'_, L>,
    author: &str,
    location: PolicyLocation,
    record: &Record,
) -> Result<(PolicyTag, Policy), Unanswered> {
    let p = record.p.unwrap_or(Policy::None);
    if location == PolicyLocation::AuthorDomain {
        return Ok((PolicyTag::P, p));
    }
    let existing = record
        .sp
        .map_or((PolicyTag::P, p), |sp| (PolicyTag::Sp, sp));
    // Whether the name exists is only asked when the answer changes the policy.
    match record.np {
        Some(np) if np != existing.1 => match walker.lookup.txt(author) {
            Err(LookupError::NoSuchDomain) => Ok((PolicyTag::Np, np)),
            Err(LookupError::Temporary) => Err(Unanswered),
            Ok(_) | Err(LookupError::BadName) => Ok(existing),
        },
        _ => Ok(existing),
    }
}

/// The Organizational Domain of `domain` by the DNS Tree Walk (§4.10.2), as a lower-case A-label name: the domain
/// itself where no record says otherwise. A report sender compares two of these to tell an external destination
/// (RFC 9990 §4). At most eight questions.
///
/// # Errors
///
/// [`LookupError::Temporary`] when a question had no answer, and [`LookupError::BadName`] for what is not a domain
/// name.
pub fn find_organizational_domain<L: Lookup + ?Sized>(
    lookup: &mut L,
    domain: &str,
) -> Result<String, LookupError> {
    let domain = name::normalize(domain).ok_or(LookupError::BadName)?;
    let mut walker = Walker {
        lookup,
        records: BTreeMap::new(),
        walked: BTreeSet::new(),
    };
    let found = walker
        .walk(&domain)
        .map_err(|Unanswered| LookupError::Temporary)?;
    Ok(organizational_domain(&domain, &found).to_string())
}

/// Apply DMARC to one message.
pub fn evaluate<L: Lookup + ?Sized>(
    lookup: &mut L,
    author: Author<'_>,
    identifiers: &Identifiers<'_>,
) -> Evaluation {
    let mut evaluation = Evaluation {
        result: DmarcResult::None,
        author_domain: None,
        policy: None,
        spf_aligned: false,
        dkim_aligned: Vec::new(),
        problem: None,
    };
    let author = match author_domain(author) {
        Ok(domain) => domain,
        Err(error) => {
            return evaluation.end(DmarcResult::PermError, Some(Problem::Author(error)));
        }
    };
    evaluation.author_domain = Some(author.clone());

    let mut walker = Walker {
        lookup,
        records: BTreeMap::new(),
        walked: BTreeSet::new(),
    };
    let (domain, location, mut record) = match discover(&mut walker, &author) {
        Ok(Some(found)) => found,
        Ok(None) => return evaluation,
        Err(Unanswered) => return evaluation.end(DmarcResult::TempError, Some(Problem::Dns)),
    };
    if record.p.is_none() || record.invalid_subdomain_policy {
        if record.rua.is_empty() {
            let problem = Problem::UnusableRecord { domain };
            return evaluation.end(DmarcResult::PermError, Some(problem));
        }
        record.p = Some(Policy::None);
        record.sp = None;
        record.np = None;
        record.invalid_subdomain_policy = false;
    }
    let Ok((tag, published)) = select(&mut walker, &author, location, &record) else {
        return evaluation.end(DmarcResult::TempError, Some(Problem::Dns));
    };
    let requested = if record.testing {
        published.lowered()
    } else {
        published
    };
    let (adkim, aspf) = (record.adkim, record.aspf);
    evaluation.policy = Some(AppliedPolicy {
        domain,
        location,
        tag,
        published,
        requested,
        record,
    });

    check(&mut walker, &author, (adkim, aspf), identifiers, evaluation)
}

/// Why identifiers that might have aligned are not known to.
#[derive(Default)]
struct Doubts {
    dns: bool,
    authentication: bool,
    limit: bool,
}

impl Doubts {
    /// Whether an identifier is aligned, noting why if that is not known.
    fn note(&mut self, aligned: &Result<bool, Unknown>) -> bool {
        match *aligned {
            Ok(aligned) => return aligned,
            Err(Unknown::Dns) => self.dns = true,
            Err(Unknown::Limit) => self.limit = true,
        }
        false
    }
}

/// Check the alignment of every identifier and settle the result of a message that a record applies to.
fn check<L: Lookup + ?Sized>(
    walker: &mut Walker<'_, L>,
    author: &str,
    (adkim, aspf): (Alignment, Alignment),
    identifiers: &Identifiers<'_>,
    mut evaluation: Evaluation,
) -> Evaluation {
    let mut doubts = Doubts::default();

    if let Some(spf) = identifiers.spf {
        let counts = matches!(spf.result, SpfResult::Pass | SpfResult::TempError);
        if let Some(domain) = name::normalize(spf.domain).filter(|_| counts) {
            if doubts.note(&walker.aligned(&domain, author, aspf)) {
                if spf.result == SpfResult::Pass {
                    evaluation.spf_aligned = true;
                } else {
                    doubts.authentication = true;
                }
            }
        }
    }
    let mut aligned = BTreeSet::new();
    for domain in identifiers.dkim_pass.iter().copied() {
        let Some(domain) = name::normalize(domain) else {
            continue;
        };
        if doubts.note(&walker.aligned(&domain, author, adkim)) && aligned.insert(domain.clone()) {
            evaluation.dkim_aligned.push(domain);
        }
    }
    for domain in identifiers.dkim_temperror.iter().copied() {
        let Some(domain) = name::normalize(domain) else {
            continue;
        };
        if doubts.note(&walker.aligned(&domain, author, adkim)) {
            doubts.authentication = true;
        }
    }

    // One aligned identifier is a pass whatever else is unknown. A temporary problem outranks the limit, because a
    // later attempt may find an aligned identifier.
    let (result, problem) = if evaluation.spf_aligned || !evaluation.dkim_aligned.is_empty() {
        (DmarcResult::Pass, None)
    } else if doubts.dns {
        (DmarcResult::TempError, Some(Problem::Dns))
    } else if doubts.authentication {
        (DmarcResult::TempError, Some(Problem::Authentication))
    } else if doubts.limit {
        (DmarcResult::PermError, Some(Problem::TooManyIdentifiers))
    } else {
        (DmarcResult::Fail, None)
    };
    evaluation.end(result, problem)
}
