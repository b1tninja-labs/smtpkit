//! The Authenticated Received Chain (ARC, RFC 8617, experimental): validate the chain on a message that arrived, and
//! seal a message that is passed on. No I/O.
//!
//! * [`validate`] runs the validator of section 5.2 and gives the Chain Validation Status.
//! * [`seal`] returns the three fields of a new ARC set to put in front of a message (section 5.1).
//!
//! A chain that passes says who handled the message and what each of them claims to have seen. It does not say that
//! any of them is to be believed (sections 9.3 and 9.4), and it does not by itself change what DMARC asks for: whether
//! to trust a sealer is local policy (section 7.2.1), and there is none here. A chain that fails is to be treated as
//! no chain (section 5.2).
//!
//! # Bounds
//!
//! A chain has at most [`MAX_SETS`] sets; the header block and its fields are limited by [`ValidateOptions`]; an
//! `ARC-*` field is at most 16 KiB; and no more than [`ValidateOptions::max_lookups`] key names are asked for, each
//! once. A full chain can need two names a set (section 9.2), which is what the default allows.
//!
//! # What is read more strictly than it might be
//!
//! The instance tag comes first in all three fields, as the grammar has it. A message signature whose `l=` leaves part
//! of the body unsigned does not verify, and one whose `h=` names an ARC field does not either. `d=` and `s=` in
//! U-label form, which section 4.1.4 allows, are looked up as A-labels and hashed as written.

mod seal;

pub use seal::{SealError, SealOptions, seal};

use crate::dkim::key::{self, Algorithm};
use crate::dkim::message::{
    BodyHashes, Canonicalization, Message, MessageError, Passing, Wanted, canonical_field,
};
use crate::dkim::tags;
use crate::dkim::verify::{
    Kind, MAX_SIGNATURE_FIELD, PermFail, SignatureResult, Verdict, Verification, VerifyOptions,
    base64, domain_tag, number, read_signature, signature_is_good, without_signature,
};
use crate::lookup::Lookup;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// The most ARC sets a message may carry (RFC 8617 sections 4.2.1 and 5.2).
pub const MAX_SETS: usize = 50;

/// The longest `ARC-*` field read or written, in octets.
pub const MAX_ARC_FIELD: usize = MAX_SIGNATURE_FIELD;

pub(crate) const RESULTS_FIELD: &str = "ARC-Authentication-Results";
pub(crate) const MESSAGE_FIELD: &str = "ARC-Message-Signature";
pub(crate) const SEAL_FIELD: &str = "ARC-Seal";

/// The three fields of a set, in the order a seal covers them (section 5.1.1).
const FIELDS: [&str; 3] = [RESULTS_FIELD, MESSAGE_FIELD, SEAL_FIELD];

pub(crate) fn is_arc_field(name: &[u8]) -> bool {
    FIELDS
        .iter()
        .any(|f| name.eq_ignore_ascii_case(f.as_bytes()))
}

/// The Chain Validation Status (section 4.4), also the `cv=` of a seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainStatus {
    /// The message carried no chain.
    None,
    /// The chain validated.
    Pass,
    /// There is a chain and it did not validate.
    Fail,
}

impl ChainStatus {
    /// The word used in `cv=` and as the `arc` result.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

/// Why a chain failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// More than [`MAX_SETS`] sets.
    TooManySets,
    /// An `ARC-*` field longer than [`MAX_ARC_FIELD`].
    FieldTooLong,
    /// An `ARC-*` field without a readable instance from 1 to 50 at its start.
    Instance,
    /// The instances do not run from 1 without a gap, each with exactly one of the three fields.
    Structure,
    /// The newest seal says `cv=fail`: an earlier handler found the chain broken.
    SealedAsFailed,
    /// A `cv=` other than `none` on the first set or `pass` on a later one.
    SealStatus,
    /// The newest `ARC-Message-Signature` did not verify.
    MessageSignature(PermFail),
    /// An `ARC-Seal` did not verify.
    Seal {
        /// Which one.
        instance: u8,
        /// Why.
        reason: PermFail,
    },
    /// A key could not be fetched. It is as permanent as any other failure (section 5.2.1).
    KeyUnavailable,
    /// The chain needs more key names than [`ValidateOptions::max_lookups`].
    LookupLimit,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManySets => f.write_str("too many ARC sets"),
            Self::FieldTooLong => f.write_str("ARC field too long"),
            Self::Instance => f.write_str("unreadable instance tag"),
            Self::Structure => f.write_str("incomplete or repeated ARC set"),
            Self::SealedAsFailed => f.write_str("chain already sealed as failed"),
            Self::SealStatus => f.write_str("wrong chain status in a seal"),
            Self::MessageSignature(reason) => write!(f, "message signature: {reason}"),
            Self::Seal { instance, reason } => write!(f, "seal {instance}: {reason}"),
            Self::KeyUnavailable => f.write_str("key unavailable"),
            Self::LookupLimit => f.write_str("too many keys to look up"),
        }
    }
}

/// Who sealed one set: the names its `ARC-Seal` claims, proven when the chain passes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealer {
    /// The instance.
    pub instance: u8,
    /// `d=` of the seal, in lower case.
    pub domain: String,
    /// `s=` of the seal, in lower case.
    pub selector: String,
}

/// What [`validate`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validation {
    /// The Chain Validation Status.
    pub status: ChainStatus,
    /// Why, when it is [`ChainStatus::Fail`].
    pub failure: Option<Failure>,
    /// For a chain that passes, the lowest instance from which every message signature up to the newest still
    /// verifies, or 0 when they all do (section 5.2 step 5). `None` when it was not determined.
    pub oldest_pass: Option<u8>,
    /// For a chain that passes, its sealers, the first set first. Otherwise empty.
    pub sealers: Vec<Sealer>,
    /// A key that was used says `t=y`: treat the chain as unsigned mail would be (RFC 6376 section 3.6.1).
    pub testing: bool,
}

/// The limits and local policy of [`validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateOptions {
    /// The largest header block processed, in octets.
    pub max_header_bytes: usize,
    /// The most header fields processed.
    pub max_header_fields: usize,
    /// The most key names asked for.
    pub max_lookups: usize,
    /// Records tried when a selector name has several.
    pub max_key_records: usize,
    /// Seconds by which the signer's clock may differ, applied to `t=` and `x=` of message signatures.
    pub clock_skew: u64,
    /// Check the older message signatures too, to give [`Validation::oldest_pass`]. It costs one signature check a
    /// set and can cost one lookup a set; it never changes the status.
    pub oldest_pass: bool,
}

impl Default for ValidateOptions {
    fn default() -> Self {
        let dkim = VerifyOptions::default();
        Self {
            max_header_bytes: dkim.max_header_bytes,
            max_header_fields: dkim.max_header_fields,
            max_lookups: 2 * MAX_SETS,
            max_key_records: dkim.max_key_records,
            clock_skew: dkim.clock_skew,
            oldest_pass: true,
        }
    }
}

/// Where the three fields of one set are among the fields of the message, and where their tags start.
#[derive(Clone, Copy)]
pub(crate) struct Set {
    pub(crate) results: usize,
    pub(crate) message: usize,
    pub(crate) seal: usize,
    message_tags: usize,
    seal_tags: usize,
}

/// `value` after any folding white space and comments, which nest; `None` when a comment does not end.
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
            [b' ' | b'\t' | b'\r' | b'\n', tail @ ..] => value = tail,
            [_, tail @ ..] if depth > 0 => value = tail,
            [] if depth > 0 => return None,
            _ => return Some(value),
        }
    }
}

/// `[CFWS] i [CFWS] = [CFWS] position [CFWS] ;` at the start of a field value (section 3.9): the instance, from 1 to
/// [`MAX_SETS`], and how many octets that took.
fn instance(value: &[u8]) -> Option<(u8, usize)> {
    let rest = skip_cfws(value)?.strip_prefix(b"i")?;
    let rest = skip_cfws(rest)?.strip_prefix(b"=")?;
    let rest = skip_cfws(rest)?;
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if !(1..=2).contains(&digits) {
        return None;
    }
    let number = rest[..digits].iter().fold(0, |n, &d| n * 10 + (d - b'0'));
    let rest = skip_cfws(&rest[digits..])?.strip_prefix(b";")?;
    (1..=MAX_SETS)
        .contains(&usize::from(number))
        .then_some((number, value.len() - rest.len()))
}

/// The sets of a message, instance 1 first; empty when it has no `ARC-*` field.
pub(crate) fn collect(message: &Message<'_>) -> Result<Vec<Set>, Failure> {
    let mut slots: [[Option<(usize, usize)>; 3]; MAX_SETS] = [[None; 3]; MAX_SETS];
    let mut highest = 0;
    let count = message
        .fields
        .iter()
        .filter(|f| is_arc_field(f.name))
        .count();
    if count > 3 * MAX_SETS {
        return Err(Failure::TooManySets);
    }
    for (index, field) in message.fields.iter().enumerate() {
        let Some(kind) = FIELDS.iter().position(|name| field.is(name)) else {
            continue;
        };
        if field.raw.len() > MAX_ARC_FIELD {
            return Err(Failure::FieldTooLong);
        }
        let (number, tags_at) = instance(field.value()).ok_or(Failure::Instance)?;
        let slot = &mut slots[usize::from(number) - 1][kind];
        if slot.replace((index, tags_at)).is_some() {
            return Err(Failure::Structure);
        }
        highest = highest.max(usize::from(number));
    }
    slots[..highest]
        .iter()
        .map(|slot| match *slot {
            [
                Some((results, _)),
                Some((message, message_tags)),
                Some((seal, seal_tags)),
            ] => Ok(Set {
                results,
                message,
                seal,
                message_tags,
                seal_tags,
            }),
            _ => Err(Failure::Structure),
        })
        .collect()
}

/// An `ARC-Seal`, read (section 4.1.3).
struct Seal {
    status: ChainStatus,
    algorithm: Algorithm,
    domain: String,
    selector: String,
    signature: Vec<u8>,
    /// The field with the value of `b=` deleted.
    unsigned: Vec<u8>,
}

fn read_seal(message: &Message<'_>, set: &Set) -> Result<Seal, PermFail> {
    let field = &message.fields[set.seal];
    let value = field.value().get(set.seal_tags..).ok_or(PermFail::Syntax)?;
    let tags = tags::parse(value).ok_or(PermFail::Syntax)?;
    let tag = |name| tags::find(&tags, name).map(|t| t.value);
    let required = |name| tag(name).ok_or(PermFail::MissingTag);
    // A second instance tag, or the `h=` that section 4.1.3 forbids.
    if tag("i").is_some() || tag("h").is_some() {
        return Err(PermFail::Syntax);
    }
    let cv = required("cv")?;
    let status = [ChainStatus::None, ChainStatus::Pass, ChainStatus::Fail]
        .into_iter()
        .find(|s| cv.eq_ignore_ascii_case(s.as_str().as_bytes()))
        .ok_or(PermFail::Syntax)?;
    let algorithm = match required("a")? {
        b"rsa-sha256" => Algorithm::Rsa,
        b"ed25519-sha256" => Algorithm::Ed25519,
        b"rsa-sha1" => return Err(PermFail::Sha1),
        _ => return Err(PermFail::UnsupportedAlgorithm),
    };
    let b = tags::find(&tags, "b").ok_or(PermFail::MissingTag)?;
    let signature = base64(b.value)?;
    let domain = domain_tag(required("d")?, 2)?;
    let selector = domain_tag(required("s")?, 1)?;
    tag("t").map(|t| number(t, 12)).transpose()?;
    Ok(Seal {
        status,
        algorithm,
        domain,
        selector,
        signature,
        unsigned: without_signature(field, set.seal_tags, &b.span),
    })
}

/// What the seal of the last of `sets` signs (section 5.1.1): every set given, in order, each field in `relaxed` form,
/// the seal itself last as `unsigned` and without its CRLF.
pub(crate) fn seal_hash(message: &Message<'_>, sets: &[Set], unsigned: [&[u8]; 3]) -> [u8; 32] {
    let mut data = Vec::new();
    let mut add = |raw: &[u8]| canonical_field(raw, Canonicalization::Relaxed, &mut data);
    for set in sets {
        for index in [set.results, set.message, set.seal] {
            add(message.fields[index].raw);
        }
    }
    // The set being sealed or checked is not among `sets`.
    for raw in unsigned {
        add(raw);
    }
    data.truncate(data.len() - 2);
    cryptokit::sha2::sha256(&data)
}

fn failed(failure: Failure, testing: bool) -> Validation {
    Validation {
        status: ChainStatus::Fail,
        failure: Some(failure),
        oldest_pass: None,
        sealers: Vec::new(),
        testing,
    }
}

/// The verdict on the message signature of one set.
fn message_signature<L: Lookup + ?Sized>(
    message: &Message<'_>,
    set: &Set,
    verification: &mut Verification<'_, '_, L>,
    testing: &mut bool,
) -> Verdict {
    let mut result = SignatureResult::unread();
    let kind = Kind::ArcMessage {
        tags_at: set.message_tags,
    };
    let mut signature = match read_signature(&message.fields[set.message], kind, &mut result) {
        Ok(signature) => signature,
        Err(reason) => return Verdict::PermFail(reason),
    };
    // Unsigned content is refused here, so that a chain of different `l=` cannot ask for a hash of the body each.
    if let Some(length) = signature.length.take() {
        let Some((_, whole)) = verification.body(signature.body, None) else {
            return Verdict::PermFail(PermFail::BodyHashMismatch);
        };
        if length != whole {
            return Verdict::PermFail(if length > whole {
                PermFail::BodyLengthTooLong
            } else {
                PermFail::UnsignedContent
            });
        }
    }
    let verdict = verification.judge(set.message, &signature, &mut result);
    *testing |= verdict == Verdict::Pass && result.testing;
    verdict
}

/// Verify one seal against the sets before it.
fn check_seal<L: Lookup + ?Sized>(
    message: &Message<'_>,
    before: &[Set],
    set: &Set,
    seal: &Seal,
    verification: &mut Verification<'_, '_, L>,
    testing: &mut bool,
) -> Result<(), Verdict> {
    let records = verification.records(&seal.selector, &seal.domain)?;
    let digest = seal_hash(
        message,
        before,
        [
            message.fields[set.results].raw,
            message.fields[set.message].raw,
            &seal.unsigned,
        ],
    );
    let mut reason = PermFail::NoKey;
    for record in &records {
        let record = key::parse(record, seal.algorithm);
        match record.and_then(|r| r.key.map(|k| (k, r.testing))) {
            Ok((key, test)) if signature_is_good(&key, &digest, &seal.signature) => {
                *testing |= test;
                return Ok(());
            }
            Ok(_) => reason = PermFail::SignatureMismatch,
            Err(e) => reason = e,
        }
    }
    Err(Verdict::PermFail(reason))
}

/// Why a verdict other than a pass fails the chain.
fn why(verdict: Verdict, limit: bool, permanent: impl Fn(PermFail) -> Failure) -> Failure {
    match verdict {
        Verdict::PermFail(reason) => permanent(reason),
        _ if limit => Failure::LookupLimit,
        _ => Failure::KeyUnavailable,
    }
}

/// Validate the chain of `message`, which has CRLF line ends and is not dot-stuffed, as it arrived (section 5.2).
/// `now` is in seconds since 1970. Every error in the chain, a key that cannot be fetched included, is
/// [`ChainStatus::Fail`].
///
/// The newest message signature and then every seal are checked before the older message signatures, which only
/// [`Validation::oldest_pass`] needs, so that those cannot use up the lookups the status depends on.
///
/// # Errors
///
/// [`MessageError`] if the message cannot be split into header fields and body; it is then not known whether it has a
/// chain.
pub fn validate<L: Lookup + ?Sized>(
    message: &[u8],
    now: u64,
    options: &ValidateOptions,
    lookup: &mut L,
) -> Result<Validation, MessageError> {
    let message = Message::parse(message, options.max_header_bytes, options.max_header_fields)?;
    Ok(judge(&message, None, now, options, lookup))
}

/// [`validate`] for a message that is not held whole: give it in pieces, cut anywhere. Only the header section is
/// kept, up to [`ValidateOptions::max_header_bytes`].
pub struct Validator {
    options: ValidateOptions,
    passing: Passing,
}

/// A message signature here leaves nothing out, so the whole body is all that is ever hashed, and only where there
/// is a chain.
fn wanted(message: &Message<'_>) -> Wanted {
    if !message.fields.iter().any(|f| f.is(MESSAGE_FIELD)) {
        return Wanted::new();
    }
    Wanted::from([
        (Canonicalization::Simple, None),
        (Canonicalization::Relaxed, None),
    ])
}

impl Validator {
    /// Ready for the first octet of a message.
    #[must_use]
    pub fn new(options: ValidateOptions) -> Self {
        let passing = Passing::new(options.max_header_bytes, options.max_header_fields);
        Self { options, passing }
    }

    /// The next octets of the message.
    pub fn update(&mut self, data: &[u8]) {
        self.passing.update(data, wanted);
    }

    /// The message is complete: what [`validate`] says of it.
    ///
    /// # Errors
    ///
    /// As [`validate`].
    pub fn finish<L: Lookup + ?Sized>(
        mut self,
        now: u64,
        lookup: &mut L,
    ) -> Result<Validation, MessageError> {
        let (message, bodies) = self.passing.finish(wanted)?;
        Ok(judge(&message, Some(bodies), now, &self.options, lookup))
    }
}

fn judge<L: Lookup + ?Sized>(
    message: &Message<'_>,
    bodies: Option<BodyHashes>,
    now: u64,
    options: &ValidateOptions,
    lookup: &mut L,
) -> Validation {
    let sets = match collect(message) {
        Ok(sets) => sets,
        Err(failure) => return failed(failure, false),
    };
    let Some(newest) = sets.last() else {
        return Validation {
            status: ChainStatus::None,
            failure: None,
            oldest_pass: None,
            sealers: Vec::new(),
            testing: false,
        };
    };

    // Step 2: what the newest seal says, before anything else of the chain is looked at.
    if read_seal(message, newest).is_ok_and(|s| s.status == ChainStatus::Fail) {
        return failed(Failure::SealedAsFailed, false);
    }
    // Step 3, the statuses.
    let mut seals = Vec::with_capacity(sets.len());
    for (instance, set) in (1u8..).zip(&sets) {
        let seal = match read_seal(message, set) {
            Ok(seal) => seal,
            Err(reason) => return failed(Failure::Seal { instance, reason }, false),
        };
        let wanted = if instance == 1 {
            ChainStatus::None
        } else {
            ChainStatus::Pass
        };
        if seal.status != wanted {
            return failed(Failure::SealStatus, false);
        }
        seals.push(seal);
    }

    let dkim = VerifyOptions {
        max_key_records: options.max_key_records,
        clock_skew: options.clock_skew,
        ..VerifyOptions::default()
    };
    let mut verification = Verification::new(message, now, &dkim, lookup, options.max_lookups);
    if let Some(bodies) = bodies {
        verification.hashed(bodies);
    }
    let mut testing = false;

    // Step 4.
    let verdict = message_signature(message, newest, &mut verification, &mut testing);
    if verdict != Verdict::Pass {
        let failure = why(
            verdict,
            verification.limit_reached,
            Failure::MessageSignature,
        );
        return failed(failure, testing);
    }
    // Step 6, newest first.
    for (at, (set, seal)) in sets.iter().zip(&seals).enumerate().rev() {
        let checked = check_seal(
            message,
            &sets[..at],
            set,
            seal,
            &mut verification,
            &mut testing,
        );
        if let Err(verdict) = checked {
            let instance = u8::try_from(at + 1).unwrap_or(u8::MAX);
            let failure = why(verdict, verification.limit_reached, |reason| {
                Failure::Seal { instance, reason }
            });
            return failed(failure, testing);
        }
    }
    // Step 5.
    let mut oldest_pass = options.oldest_pass.then_some(0);
    if options.oldest_pass {
        for (at, set) in sets.iter().enumerate().rev().skip(1) {
            if message_signature(message, set, &mut verification, &mut testing) != Verdict::Pass {
                // The instance above the one that failed, unless it was never asked about.
                oldest_pass = if verification.limit_reached {
                    None
                } else {
                    u8::try_from(at + 2).ok()
                };
                break;
            }
        }
    }

    Validation {
        status: ChainStatus::Pass,
        failure: None,
        oldest_pass,
        sealers: (1u8..)
            .zip(seals)
            .map(|(instance, seal)| Sealer {
                instance,
                domain: seal.domain,
                selector: seal.selector,
            })
            .collect(),
        testing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_instance_is_read_with_comments_and_folding() {
        fn read(value: &str) -> Option<(u8, &str)> {
            instance(value.as_bytes()).map(|(n, at)| (n, &value[at..]))
        }
        assert_eq!(read(" i=1; a=x"), Some((1, " a=x")));
        assert_eq!(read("\r\n\ti = 50 ;rest"), Some((50, "rest")));
        assert_eq!(read(" (a (b) \\) c) i(d)=(e)07(f); x"), Some((7, " x")));
        for bad in [
            "",
            " i=0;",
            " i=51;",
            " i=100;",
            " i=001;",
            " i=1",
            " i=;",
            " I=1;",
            " a=x; i=1;",
            " (i=1;",
            " i=1x;",
            " i=+1;",
        ] {
            assert_eq!(read(bad), None, "{bad:?}");
        }
    }
}
