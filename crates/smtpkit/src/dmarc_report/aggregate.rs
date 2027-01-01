//! Counting messages into the rows of a report: one row for each distinct address, result and identifier (§3.1).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;

use crate::dmarc::{Evaluation, Policy, Record, SpfResult};
use crate::report::is_host_name;

/// The most Policy Domains counted in one period.
pub const MAX_DOMAINS: usize = 1000;
/// The most distinct rows, over all domains.
pub const MAX_ROWS: usize = 10_000;
/// The most text kept in all rows together, in octets.
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
/// The most DKIM signatures of one row (§3.1.3).
pub const MAX_DKIM: usize = 100;
/// The most override reasons of one row.
pub const MAX_REASONS: usize = 5;
const MAX_COMMENT: usize = 255;

/// What was done with the message (`ActionDispositionType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Disposition {
    /// Nothing.
    None,
    /// Nothing: it passed under an enforcing policy.
    Pass,
    /// Marked as suspicious.
    Quarantine,
    /// Refused.
    Reject,
}

impl Disposition {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }
}

/// Why what was done is not what the policy asks (§3.1.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OverrideType {
    /// Local policy exempted the message.
    LocalPolicy,
    /// It seems to have come through a mailing list.
    MailingList,
    /// Something else; say what in the comment.
    Other,
    /// The record is in testing mode, `t=y`.
    PolicyTestMode,
    /// A forwarder this receiver trusts.
    TrustedForwarder,
}

impl OverrideType {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::LocalPolicy => "local_policy",
            Self::MailingList => "mailing_list",
            Self::Other => "other",
            Self::PolicyTestMode => "policy_test_mode",
            Self::TrustedForwarder => "trusted_forwarder",
        }
    }
}

/// A reason for an override.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reason {
    /// Its type.
    pub kind: OverrideType,
    /// More about it, for a person.
    pub comment: Option<String>,
}

/// A DKIM result (RFC 8601 §2.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DkimResult {
    /// Not signed.
    None,
    /// Verified.
    Pass,
    /// Did not verify.
    Fail,
    /// Verified but not acceptable.
    Policy,
    /// Could not be processed.
    Neutral,
    /// A temporary error.
    TempError,
    /// A permanent error.
    PermError,
}

impl DkimResult {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Policy => "policy",
            Self::Neutral => "neutral",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

pub(crate) fn spf_word(result: SpfResult) -> &'static str {
    match result {
        SpfResult::None => "none",
        SpfResult::Neutral => "neutral",
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
    }
}

/// One verified or failed DKIM signature.
#[derive(Clone, Copy, Debug)]
pub struct Dkim<'a> {
    /// The `d=` domain.
    pub domain: &'a str,
    /// The `s=` selector.
    pub selector: &'a str,
    /// The result.
    pub result: DkimResult,
}

/// The SPF check of `MAIL FROM`.
#[derive(Clone, Copy, Debug)]
pub struct Spf<'a> {
    /// The domain checked.
    pub domain: &'a str,
    /// The result.
    pub result: SpfResult,
}

/// One message, as it was received and evaluated.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    /// What DMARC found, from [`crate::dmarc::evaluate`]: it has to hold an Author Domain and a policy.
    pub evaluation: &'a Evaluation,
    /// The address the message came from.
    pub source_ip: IpAddr,
    /// The `MAIL FROM` domain the SPF check was made for; empty for the null path.
    pub envelope_from: Option<&'a str>,
    /// The domain of the recipient. Leave it out where it would tell too much (§7.2).
    pub envelope_to: Option<&'a str>,
    /// What was done.
    pub disposition: Disposition,
    /// Why, where that differs from the published policy.
    pub reasons: &'a [Reason],
    /// The DKIM signatures looked at.
    pub dkim: &'a [Dkim<'a>],
    /// The SPF check, if one was made.
    pub spf: Option<Spf<'a>>,
}

/// Why a message was not counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveError {
    /// No policy applied, or there is no Author Domain: there is nothing to report to anyone.
    NoPolicy,
    /// The Author Domain or Policy Domain is not a host name.
    Domain,
    /// The message failed, what was done differs from the published policy, and no reason says why (§3.1.1.9).
    Reason,
    /// [`MAX_DOMAINS`], [`MAX_ROWS`] or [`MAX_BYTES`] is reached: send the reports and start again.
    Full,
}

impl fmt::Display for ObserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoPolicy => "no DMARC policy applied to the message",
            Self::Domain => "unreportable domain name",
            Self::Reason => "an override needs a reason",
            Self::Full => "no room for more in this report period",
        })
    }
}

impl core::error::Error for ObserveError {}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Signature {
    pub domain: String,
    pub selector: String,
    pub result: DkimResult,
}

/// Everything of a row but its count.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Row {
    pub source_ip: IpAddr,
    pub header_from: String,
    pub envelope_from: Option<String>,
    pub envelope_to: Option<String>,
    pub disposition: Disposition,
    pub dkim_aligned: bool,
    pub spf_aligned: bool,
    pub reasons: Vec<Reason>,
    pub dkim: Vec<Signature>,
    /// The domain and result, the result as its word.
    pub spf: Option<(String, &'static str)>,
}

impl Row {
    fn size(&self) -> usize {
        let optional = |s: &Option<String>| s.as_ref().map_or(0, String::len);
        self.header_from.len()
            + optional(&self.envelope_from)
            + optional(&self.envelope_to)
            + self.spf.as_ref().map_or(0, |(domain, _)| domain.len())
            + self
                .reasons
                .iter()
                .map(|r| 16 + optional(&r.comment))
                .sum::<usize>()
            + self
                .dkim
                .iter()
                .map(|d| 16 + d.domain.len() + d.selector.len())
                .sum::<usize>()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Domain {
    /// The record as last seen: a report describes one configuration, the final one of the period (§3.1).
    pub record: Record,
    pub rows: BTreeMap<Row, u64>,
}

/// The messages of one period.
#[derive(Clone, Debug, Default)]
pub struct Aggregator {
    pub(crate) domains: BTreeMap<String, Domain>,
    rows: usize,
    bytes: usize,
}

fn host(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    is_host_name(name).then(|| name.to_ascii_lowercase())
}

/// The signatures worth most first (§3.1.3): a pass for the Author Domain itself, a pass that aligns, any other
/// pass, the rest. One whose domain or selector is not a name is left out.
fn signatures(observation: &Observation<'_>, author: &str) -> Vec<Signature> {
    let rank = |s: &Signature| match s.result {
        DkimResult::Pass if s.domain == author => 0,
        DkimResult::Pass if observation.evaluation.dkim_aligned.contains(&s.domain) => 1,
        DkimResult::Pass => 2,
        _ => 3,
    };
    let mut kept: Vec<(u8, Signature)> = Vec::new();
    for dkim in observation.dkim {
        let (Some(domain), Some(selector)) = (host(dkim.domain), host(dkim.selector)) else {
            continue;
        };
        let signature = Signature {
            domain,
            selector,
            result: dkim.result,
        };
        let rank = rank(&signature);
        // Kept sorted by rank, in the order given within one, and never longer than the limit.
        let at = kept.partition_point(|(other, _)| *other <= rank);
        if at < MAX_DKIM {
            kept.insert(at, (rank, signature));
            kept.truncate(MAX_DKIM);
        }
    }
    kept.into_iter().map(|(_, s)| s).collect()
}

fn comment(text: &str) -> String {
    text.chars().take(MAX_COMMENT).collect()
}

impl Aggregator {
    /// Nothing counted yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The Policy Domains there is something to report to.
    pub fn domains(&self) -> impl Iterator<Item = &str> {
        self.domains.keys().map(String::as_str)
    }

    /// The `rua` of a domain's record, to give [`crate::dmarc_report::destinations`].
    #[must_use]
    pub fn rua(&self, policy_domain: &str) -> &[String] {
        self.domains
            .get(policy_domain)
            .map_or(&[], |d| d.record.rua.as_slice())
    }

    /// Count a message. Only domains whose record has a `rua` asked for reports (§3.4); others give
    /// [`ObserveError::NoPolicy`].
    ///
    /// # Errors
    ///
    /// See [`ObserveError`].
    pub fn observe(&mut self, observation: &Observation<'_>) -> Result<(), ObserveError> {
        let evaluation = observation.evaluation;
        let applied = evaluation.policy.as_ref().ok_or(ObserveError::NoPolicy)?;
        if applied.record.rua.is_empty() {
            return Err(ObserveError::NoPolicy);
        }
        let author = evaluation
            .author_domain
            .as_deref()
            .ok_or(ObserveError::NoPolicy)?;
        let author = host(author).ok_or(ObserveError::Domain)?;
        let domain = host(&applied.domain).ok_or(ObserveError::Domain)?;

        let dkim_aligned = !evaluation.dkim_aligned.is_empty();
        let as_published = match applied.published {
            Policy::None => Disposition::None,
            Policy::Quarantine => Disposition::Quarantine,
            Policy::Reject => Disposition::Reject,
        };
        if !dkim_aligned
            && !evaluation.spf_aligned
            && observation.disposition != as_published
            && observation.reasons.is_empty()
        {
            return Err(ObserveError::Reason);
        }

        let row = Row {
            source_ip: observation.source_ip,
            envelope_from: observation.envelope_from.and_then(|from| {
                if from.is_empty() {
                    Some(String::new())
                } else {
                    host(from)
                }
            }),
            envelope_to: observation.envelope_to.and_then(host),
            disposition: observation.disposition,
            dkim_aligned,
            spf_aligned: evaluation.spf_aligned,
            reasons: observation
                .reasons
                .iter()
                .take(MAX_REASONS)
                .map(|r| Reason {
                    kind: r.kind,
                    comment: r.comment.as_deref().map(comment),
                })
                .collect(),
            dkim: signatures(observation, &author),
            spf: observation
                .spf
                .and_then(|s| host(s.domain).map(|d| (d, spf_word(s.result)))),
            header_from: author,
        };

        let known = self.domains.get(&domain);
        if known.is_none() && self.domains.len() >= MAX_DOMAINS {
            return Err(ObserveError::Full);
        }
        let new_row = known.is_none_or(|d| !d.rows.contains_key(&row));
        let size = row.size();
        if new_row && (self.rows >= MAX_ROWS || self.bytes.saturating_add(size) > MAX_BYTES) {
            return Err(ObserveError::Full);
        }
        if new_row {
            self.rows += 1;
            self.bytes += size;
        }
        let entry = self.domains.entry(domain).or_insert_with(|| Domain {
            record: applied.record.clone(),
            rows: BTreeMap::new(),
        });
        entry.record.clone_from(&applied.record);
        let count = entry.rows.entry(row).or_default();
        *count = count.saturating_add(1);
        Ok(())
    }
}
