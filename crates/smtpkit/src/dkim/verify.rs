//! Verifier actions (RFC 6376 section 6).

use crate::dkim::key::{Algorithm, PublicKey};
use crate::dkim::message::{
    BodyHash, BodyHashes, Canonicalization, Field, Message, MessageError, Passing, Wanted,
    is_field_name,
};
use crate::dkim::{MAX_SIGNED_NAMES, arc, key, tags};
use crate::lookup::{Lookup, LookupError};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;
use cryptokit::ed25519;
use cryptokit::rsa::HashAlg;

/// The longest `DKIM-Signature` field evaluated, in octets.
pub(crate) const MAX_SIGNATURE_FIELD: usize = 16 * 1024;

/// The limits and local policy of [`verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Signatures evaluated, from the top of the header; the rest are only counted (RFC 6376 section 6.1). This
    /// also bounds the DNS questions.
    pub max_signatures: usize,
    /// Records tried when a selector name has several (section 6.1.2).
    pub max_key_records: usize,
    /// The largest header block processed, in octets.
    pub max_header_bytes: usize,
    /// The most header fields processed.
    pub max_header_fields: usize,
    /// Seconds by which the signer's clock may differ, applied to `t=` and `x=`.
    pub clock_skew: u64,
    /// Let a signature pass whose `l=` leaves part of the body unsigned. Off by default, because anything can be
    /// appended under such a signature (sections 6.1.3 and 8.2).
    pub allow_unsigned_body: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            max_signatures: 8,
            max_key_records: 4,
            max_header_bytes: 256 * 1024,
            max_header_fields: 1000,
            clock_skew: 300,
            allow_unsigned_body: false,
        }
    }
}

/// Why a signature failed for good (`PERMFAIL`, RFC 6376 section 3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PermFail {
    /// The signature field is malformed or too long.
    Syntax,
    /// A required tag is absent.
    MissingTag,
    /// `v=` is not 1.
    Version,
    /// `a=rsa-sha1`, which RFC 8301 forbids.
    Sha1,
    /// An algorithm this crate does not implement.
    UnsupportedAlgorithm,
    /// An unknown `c=` algorithm.
    UnsupportedCanonicalization,
    /// `q=` does not offer `dns/txt`.
    UnsupportedQueryMethod,
    /// The `i=` domain is not `d=` or below it, or is below it where the key forbids that.
    DomainMismatch,
    /// `h=` does not name `From`.
    FromNotSigned,
    /// `t=` is in the future.
    FutureTimestamp,
    /// `x=` has passed.
    Expired,
    /// There is no key record.
    NoKey,
    /// The key record is malformed.
    KeySyntax,
    /// The key record's `h=` does not allow SHA-256.
    KeyHashNotAllowed,
    /// The key record is for another key type.
    KeyType,
    /// The key record is not for mail.
    ServiceType,
    /// The key record's `p=` is empty.
    KeyRevoked,
    /// An RSA key under 1024 bits.
    KeyTooShort,
    /// An RSA modulus or exponent larger than this crate accepts.
    KeyTooLarge,
    /// `l=` is longer than the body.
    BodyLengthTooLong,
    /// Part of the body is outside `l=`, and [`VerifyOptions::allow_unsigned_body`] is off.
    UnsignedContent,
    /// The body hash is not `bh=`.
    BodyHashMismatch,
    /// The signature does not verify.
    SignatureMismatch,
}

impl fmt::Display for PermFail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "signature syntax error",
            Self::MissingTag => "signature missing required tag",
            Self::Version => "incompatible version",
            Self::Sha1 => "rsa-sha1 is not accepted",
            Self::UnsupportedAlgorithm => "unsupported algorithm",
            Self::UnsupportedCanonicalization => "unsupported canonicalization",
            Self::UnsupportedQueryMethod => "unsupported query method",
            Self::DomainMismatch => "domain mismatch",
            Self::FromNotSigned => "From field not signed",
            Self::FutureTimestamp => "signature timestamp in the future",
            Self::Expired => "signature expired",
            Self::NoKey => "no key for signature",
            Self::KeySyntax => "key syntax error",
            Self::KeyHashNotAllowed => "inappropriate hash algorithm",
            Self::KeyType => "inappropriate key algorithm",
            Self::ServiceType => "key is not for email",
            Self::KeyRevoked => "key revoked",
            Self::KeyTooShort => "key too short",
            Self::KeyTooLarge => "key too large",
            Self::BodyLengthTooLong => "body length tag exceeds the body",
            Self::UnsignedContent => "unsigned content",
            Self::BodyHashMismatch => "body hash did not verify",
            Self::SignatureMismatch => "signature did not verify",
        })
    }
}

/// The state one signature ends in (RFC 6376 section 3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `SUCCESS`.
    Pass,
    /// `PERMFAIL`.
    PermFail(PermFail),
    /// `TEMPFAIL`: the key could not be fetched now.
    TempFail,
}

/// What became of one `DKIM-Signature` field. The names and numbers are what the field claims; they mean something
/// only as far as `verdict` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureResult {
    /// The outcome.
    pub verdict: Verdict,
    /// `d=`, in lower-case A-labels, if it is a well-formed domain name.
    pub domain: Option<String>,
    /// `s=`, in lower case, if it is well formed.
    pub selector: Option<String>,
    /// `i=` decoded, or `@` and the domain; set once that far into the field has been validated.
    pub identity: Option<String>,
    /// `a=`.
    pub algorithm: Option<String>,
    /// The key record says `t=y`: treat the message no differently from unsigned mail (section 3.6.1).
    pub testing: bool,
    /// `t=`.
    pub timestamp: Option<u64>,
    /// `x=`.
    pub expiration: Option<u64>,
    /// Octets of the canonical body outside `l=`.
    pub unsigned_body: u64,
    /// The names in `h=`, as written.
    pub signed_fields: Vec<String>,
}

impl SignatureResult {
    /// Before anything of the field has been read.
    pub(crate) fn unread() -> Self {
        Self {
            verdict: Verdict::TempFail,
            domain: None,
            selector: None,
            identity: None,
            algorithm: None,
            testing: false,
            timestamp: None,
            expiration: None,
            unsigned_body: 0,
            signed_fields: Vec::new(),
        }
    }
}

/// The results, in the order the signature fields appear.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// One result per signature evaluated.
    pub signatures: Vec<SignatureResult>,
    /// Signature fields beyond [`VerifyOptions::max_signatures`], not looked at.
    pub skipped: usize,
}

impl Report {
    /// The `d=` domains that signed this message, for identifier alignment: those of signatures that pass with a key
    /// not in testing mode. A domain appears once per such signature.
    pub fn passing_domains(&self) -> impl Iterator<Item = &str> {
        self.signatures
            .iter()
            .filter(|s| s.verdict == Verdict::Pass && !s.testing)
            .filter_map(|s| s.domain.as_deref())
    }

    /// Some signature could not be checked for now; a caller with no passing signature may defer the message.
    #[must_use]
    pub fn has_temporary_failure(&self) -> bool {
        self.signatures
            .iter()
            .any(|s| s.verdict == Verdict::TempFail)
    }
}

/// `sub-domain *("." sub-domain)` with at least `labels` labels (RFC 6376 sections 3.1 and 3.5), within the limits
/// of a DNS name.
pub(crate) fn is_domain(name: &str, labels: usize) -> bool {
    name.len() <= 253
        && name.split('.').count() >= labels
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Is `name` the domain `parent` or below it?
pub(crate) fn is_within(name: &str, parent: &str) -> bool {
    let (name, parent) = (name.as_bytes(), parent.as_bytes());
    name.len().checked_sub(parent.len()).is_some_and(|at| {
        name[at..].eq_ignore_ascii_case(parent) && (at == 0 || name[at - 1] == b'.')
    })
}

pub(crate) fn domain_tag(value: &[u8], labels: usize) -> Result<String, PermFail> {
    core::str::from_utf8(value)
        .ok()
        .and_then(|name| a_labels(name, labels))
        .ok_or(PermFail::Syntax)
}

/// The domain name in lower-case A-labels, as it is looked up and compared. A message with internationalized header
/// fields may write U-labels (RFC 8616 section 5); what is hashed stays as it was written.
pub(crate) fn a_labels(name: &str, labels: usize) -> Option<String> {
    if name.ends_with('.') {
        return None;
    }
    let ascii = crate::lookup::ascii_form(name);
    is_domain(&ascii, labels).then(|| ascii.to_ascii_lowercase())
}

/// 1 to `digits` decimal digits; a value past `u64` saturates.
pub(crate) fn number(value: &[u8], digits: usize) -> Result<u64, PermFail> {
    if value.is_empty() || value.len() > digits || !value.iter().all(u8::is_ascii_digit) {
        return Err(PermFail::Syntax);
    }
    Ok(value.iter().fold(0u64, |n, &d| {
        n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
    }))
}

/// DKIM-Quoted-Printable (section 2.11), with the UTF-8 of RFC 8616 section 5 left as it is.
fn quoted_printable(value: &[u8]) -> Result<String, PermFail> {
    let text = tags::without_fws(value);
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.into_iter();
    let hex = |b: Option<u8>| match b {
        Some(b @ b'0'..=b'9') => Ok(b - b'0'),
        Some(b @ b'A'..=b'F') => Ok(b - b'A' + 10),
        _ => Err(PermFail::Syntax),
    };
    while let Some(b) = bytes.next() {
        if b == b'=' {
            let high = hex(bytes.next())?;
            let low = hex(bytes.next())?;
            out.push(high << 4 | low);
        } else {
            out.push(b);
        }
    }
    let text = String::from_utf8(out).map_err(|_| PermFail::Syntax)?;
    if text.chars().any(char::is_control) {
        return Err(PermFail::Syntax);
    }
    Ok(text)
}

pub(crate) fn base64(value: &[u8]) -> Result<Vec<u8>, PermFail> {
    mxkit::base64::decode(&tags::without_fws(value))
        .ok()
        .filter(|data| !data.is_empty())
        .ok_or(PermFail::Syntax)
}

/// Which field a signature was read from.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    /// `DKIM-Signature`.
    Dkim,
    /// `ARC-Message-Signature`, whose tag list starts `tags_at` octets into the value, after the instance. It has no
    /// `v=`, and no `i=` of the DKIM kind (RFC 8617 section 4.1.2).
    ArcMessage { tags_at: usize },
}

pub(crate) struct Signature<'a> {
    pub(crate) algorithm: Algorithm,
    header: Canonicalization,
    pub(crate) body: Canonicalization,
    pub(crate) domain: String,
    pub(crate) selector: String,
    identity_domain: String,
    names: Vec<&'a [u8]>,
    pub(crate) length: Option<u64>,
    value: Vec<u8>,
    body_hash: Vec<u8>,
    /// The field with the value of `b=` deleted.
    unsigned: Vec<u8>,
}

/// The header and body algorithms of `c=`, `simple` where it does not say.
fn canonicalizations(c: Option<&[u8]>) -> Result<(Canonicalization, Canonicalization), PermFail> {
    let (mut header, mut body) = (Canonicalization::Simple, Canonicalization::Simple);
    if let Some(c) = c {
        let canon = |n| Canonicalization::from_name(n).ok_or(PermFail::UnsupportedCanonicalization);
        let mut parts = c.splitn(2, |&b| b == b'/');
        header = canon(parts.next().unwrap_or_default())?;
        if let Some(second) = parts.next() {
            body = canon(second)?;
        }
    }
    Ok((header, body))
}

/// Section 6.1.1. Fills `result` with what it can read, then returns the signature if every check passes.
pub(crate) fn read_signature<'a>(
    field: &Field<'a>,
    kind: Kind,
    result: &mut SignatureResult,
) -> Result<Signature<'a>, PermFail> {
    if field.raw.len() > MAX_SIGNATURE_FIELD {
        return Err(PermFail::Syntax);
    }
    let tags_at = match kind {
        Kind::Dkim => 0,
        Kind::ArcMessage { tags_at } => tags_at,
    };
    let value = field.value().get(tags_at..).ok_or(PermFail::Syntax)?;
    let tags = tags::parse(value).ok_or(PermFail::Syntax)?;
    let tag = |name| tags::find(&tags, name).map(|t| t.value);
    let required = |name| tag(name).ok_or(PermFail::MissingTag);

    let domain = tag("d").map(|d| domain_tag(d, 2));
    let selector = tag("s").map(|s| domain_tag(s, 1));
    result.domain = domain.clone().and_then(Result::ok);
    result.selector = selector.clone().and_then(Result::ok);
    result.algorithm = tag("a").and_then(|a| String::from_utf8(a.to_vec()).ok());

    match kind {
        Kind::Dkim if required("v")? != b"1" => return Err(PermFail::Version),
        // A second instance tag.
        Kind::ArcMessage { .. } if tag("i").is_some() => return Err(PermFail::Syntax),
        _ => {}
    }
    let algorithm = match required("a")? {
        b"rsa-sha256" => Algorithm::Rsa,
        b"ed25519-sha256" => Algorithm::Ed25519,
        b"rsa-sha1" => return Err(PermFail::Sha1),
        _ => return Err(PermFail::UnsupportedAlgorithm),
    };
    let b = tags::find(&tags, "b").ok_or(PermFail::MissingTag)?;
    let signed = base64(b.value)?;
    let body_hash = base64(required("bh")?)?;
    let domain = domain.ok_or(PermFail::MissingTag)??;
    let selector = selector.ok_or(PermFail::MissingTag)??;

    let mut names = Vec::new();
    for name in tags::list(required("h")?) {
        if names.len() >= MAX_SIGNED_NAMES || !is_field_name(name) {
            return Err(PermFail::Syntax);
        }
        // RFC 8617 section 4.1.2: the message signature covers no ARC field.
        if matches!(kind, Kind::ArcMessage { .. }) && arc::is_arc_field(name) {
            return Err(PermFail::Syntax);
        }
        names.push(name);
    }
    result.signed_fields = names
        .iter()
        .map(|n| String::from_utf8_lossy(n).to_string())
        .collect();
    if !names.iter().any(|n| n.eq_ignore_ascii_case(b"from")) {
        return Err(PermFail::FromNotSigned);
    }

    let (header, body) = canonicalizations(tag("c"))?;

    let identity = match tag("i") {
        Some(i) => quoted_printable(i)?,
        None => format!("@{domain}"),
    };
    let (_, identity_domain) = identity.rsplit_once('@').ok_or(PermFail::Syntax)?;
    let identity_domain = a_labels(identity_domain, 2).ok_or(PermFail::Syntax)?;
    if !is_within(&identity_domain, &domain) {
        return Err(PermFail::DomainMismatch);
    }
    result.identity = Some(identity);

    let length = tag("l").map(|l| number(l, 76)).transpose()?;
    if let Some(q) = tag("q") {
        if !tags::list(q).any(|m| m == b"dns/txt") {
            return Err(PermFail::UnsupportedQueryMethod);
        }
    }
    result.timestamp = tag("t").map(|t| number(t, 12)).transpose()?;
    result.expiration = tag("x").map(|x| number(x, 12)).transpose()?;
    if let (Some(t), Some(x)) = (result.timestamp, result.expiration) {
        if x <= t {
            return Err(PermFail::Syntax);
        }
    }

    let unsigned = without_signature(field, tags_at, &b.span);

    Ok(Signature {
        algorithm,
        header,
        body,
        domain,
        selector,
        identity_domain,
        names,
        length,
        value: signed,
        body_hash,
        unsigned,
    })
}

/// `field` with the whole value of `b=`, and the white space around it, deleted (section 3.7). `span` indexes the
/// value from `tags_at` on.
pub(crate) fn without_signature(field: &Field<'_>, tags_at: usize, span: &Range<usize>) -> Vec<u8> {
    let start = field.value_start() + tags_at;
    let mut unsigned = field.raw[..start + span.start].to_vec();
    unsigned.extend_from_slice(&field.raw[start + span.end..]);
    unsigned
}

/// Whether `value` signs `digest` with `key`.
pub(crate) fn signature_is_good(key: &PublicKey, digest: &[u8; 32], value: &[u8]) -> bool {
    match key {
        PublicKey::Rsa(key) => key.verify_pkcs1_v15(HashAlg::Sha256, digest, value).is_ok(),
        // PureEdDSA over the SHA-256 hash (RFC 8463 section 3).
        PublicKey::Ed25519(key) => value
            .try_into()
            .is_ok_and(|value| ed25519::verify(key, digest, value).is_ok()),
    }
}

type Answers = BTreeMap<String, Result<Vec<Vec<u8>>, LookupError>>;

pub(crate) struct Verification<'a, 'm, L: ?Sized> {
    message: &'a Message<'m>,
    now: u64,
    options: &'a VerifyOptions,
    lookup: &'a mut L,
    answers: Answers,
    bodies: BodyHashes,
    /// The most key names asked about.
    max_lookups: usize,
    /// A key was not asked for because of `max_lookups`.
    pub(crate) limit_reached: bool,
}

impl<'a, 'm, L: Lookup + ?Sized> Verification<'a, 'm, L> {
    pub(crate) fn new(
        message: &'a Message<'m>,
        now: u64,
        options: &'a VerifyOptions,
        lookup: &'a mut L,
        max_lookups: usize,
    ) -> Self {
        Self {
            message,
            now,
            options,
            lookup,
            answers: Answers::new(),
            bodies: BodyHashes::new(),
            max_lookups,
            limit_reached: false,
        }
    }

    fn evaluate(&mut self, index: usize, result: &mut SignatureResult) -> Verdict {
        match read_signature(&self.message.fields[index], Kind::Dkim, result) {
            Ok(signature) => self.judge(index, &signature, result),
            Err(reason) => Verdict::PermFail(reason),
        }
    }

    /// The key records of `selector` under `domain`, each name asked once.
    pub(crate) fn records(
        &mut self,
        selector: &str,
        domain: &str,
    ) -> Result<Vec<Vec<u8>>, Verdict> {
        let name = format!("{selector}._domainkey.{domain}");
        if name.len() > 253 {
            return Err(Verdict::PermFail(PermFail::Syntax));
        }
        if !self.answers.contains_key(&name) && self.answers.len() >= self.max_lookups {
            self.limit_reached = true;
            return Err(Verdict::TempFail);
        }
        let lookup = &mut *self.lookup;
        let answer = self
            .answers
            .entry(name)
            .or_insert_with_key(|name| lookup.txt(name));
        match answer {
            Ok(records) if records.is_empty() => Err(Verdict::PermFail(PermFail::NoKey)),
            Ok(records) => Ok(records
                .iter()
                .take(self.options.max_key_records)
                .cloned()
                .collect()),
            Err(LookupError::Temporary) => Err(Verdict::TempFail),
            Err(LookupError::NoSuchDomain | LookupError::BadName) => {
                Err(Verdict::PermFail(PermFail::NoKey))
            }
        }
    }

    /// Hashes made while the body went past.
    pub(crate) fn hashed(&mut self, bodies: BodyHashes) {
        self.bodies = bodies;
    }

    /// The hash of the whole canonical body, or of its first `length` octets, and its whole length. `None` for a
    /// body that went past without this hash being made, which no signature then matches.
    pub(crate) fn body(
        &mut self,
        canon: Canonicalization,
        length: Option<u64>,
    ) -> Option<BodyHash> {
        if let Some(known) = self.bodies.get(&(canon, length)) {
            return Some(*known);
        }
        let made = self.message.body_hash(canon, length)?;
        self.bodies.insert((canon, length), made);
        Some(made)
    }

    /// The time, the key and the hashes of a signature that was read from the field at `index`.
    pub(crate) fn judge(
        &mut self,
        index: usize,
        signature: &Signature<'_>,
        result: &mut SignatureResult,
    ) -> Verdict {
        let skew = self.options.clock_skew;
        if result
            .timestamp
            .is_some_and(|t| t > self.now.saturating_add(skew))
        {
            return Verdict::PermFail(PermFail::FutureTimestamp);
        }
        if result
            .expiration
            .is_some_and(|x| self.now > x.saturating_add(skew))
        {
            return Verdict::PermFail(PermFail::Expired);
        }
        let records = match self.records(&signature.selector, &signature.domain) {
            Ok(records) => records,
            Err(verdict) => return verdict,
        };
        let mut reason = PermFail::NoKey;
        for record in &records {
            match self.check(index, signature, record, result) {
                Ok(()) => return Verdict::Pass,
                Err(e) => reason = e,
            }
        }
        Verdict::PermFail(reason)
    }

    /// Sections 6.1.2 and 6.1.3, for one key record.
    fn check(
        &mut self,
        index: usize,
        signature: &Signature<'_>,
        record: &[u8],
        result: &mut SignatureResult,
    ) -> Result<(), PermFail> {
        result.testing = false;
        result.unsigned_body = 0;
        let record = key::parse(record, signature.algorithm)?;
        result.testing = record.testing;
        let key = record.key?;
        if record.strict_identity && signature.identity_domain != signature.domain {
            return Err(PermFail::DomainMismatch);
        }
        let (digest, length) = self
            .body(signature.body, signature.length)
            .ok_or(PermFail::BodyHashMismatch)?;
        if signature.length.is_some_and(|l| l > length) {
            return Err(PermFail::BodyLengthTooLong);
        }
        if digest[..] != signature.body_hash[..] {
            return Err(PermFail::BodyHashMismatch);
        }
        let digest = self.message.header_hash(
            &signature.names,
            &signature.unsigned,
            signature.header,
            Some(index),
        );
        if !signature_is_good(&key, &digest, &signature.value) {
            return Err(PermFail::SignatureMismatch);
        }
        result.unsigned_body = signature.length.map_or(0, |l| length - l);
        if result.unsigned_body > 0 && !self.options.allow_unsigned_body {
            return Err(PermFail::UnsignedContent);
        }
        Ok(())
    }
}

/// Verify the `DKIM-Signature` fields of `message`, which has CRLF line ends and is not dot-stuffed. `now` is in
/// seconds since 1970, best the time the message was received (RFC 6376 section 3.5, `x=`). A message with no
/// signature gives an empty report.
///
/// # Errors
///
/// [`MessageError`] if the message cannot be split into header fields and body; nothing in it is then verified.
pub fn verify<L: Lookup + ?Sized>(
    message: &[u8],
    now: u64,
    options: &VerifyOptions,
    lookup: &mut L,
) -> Result<Report, MessageError> {
    let message = Message::parse(message, options.max_header_bytes, options.max_header_fields)?;
    // `max_signatures` bounds the questions.
    let verification = Verification::new(&message, now, options, lookup, usize::MAX);
    Ok(all(&message, verification, options))
}

fn all<L: Lookup + ?Sized>(
    message: &Message<'_>,
    mut verification: Verification<'_, '_, L>,
    options: &VerifyOptions,
) -> Report {
    let mut report = Report::default();
    for (index, field) in message.fields.iter().enumerate() {
        if !field.is("DKIM-Signature") {
            continue;
        }
        if report.signatures.len() >= options.max_signatures {
            report.skipped += 1;
            continue;
        }
        let mut result = SignatureResult::unread();
        result.verdict = verification.evaluate(index, &mut result);
        report.signatures.push(result);
    }
    report
}

/// The body hashes the signatures of a message will ask for.
fn wanted(message: &Message<'_>, max_signatures: usize) -> Wanted {
    message
        .fields
        .iter()
        .filter(|f| f.is("DKIM-Signature"))
        .take(max_signatures)
        .filter_map(|f| {
            let signature = read_signature(f, Kind::Dkim, &mut SignatureResult::unread()).ok()?;
            Some((signature.body, signature.length))
        })
        .collect()
}

/// [`verify`] for a message that is not held whole: give it in pieces, cut anywhere. Only the header section is
/// kept, up to [`VerifyOptions::max_header_bytes`].
pub struct Verifier {
    options: VerifyOptions,
    passing: Passing,
}

impl Verifier {
    /// Ready for the first octet of a message.
    #[must_use]
    pub fn new(options: VerifyOptions) -> Self {
        let passing = Passing::new(options.max_header_bytes, options.max_header_fields);
        Self { options, passing }
    }

    /// The next octets of the message.
    pub fn update(&mut self, data: &[u8]) {
        let most = self.options.max_signatures;
        self.passing.update(data, |m| wanted(m, most));
    }

    /// The message is complete: what [`verify`] says of it.
    ///
    /// # Errors
    ///
    /// As [`verify`].
    pub fn finish<L: Lookup + ?Sized>(
        mut self,
        now: u64,
        lookup: &mut L,
    ) -> Result<Report, MessageError> {
        let options = &self.options;
        let (message, bodies) = self.passing.finish(|m| wanted(m, options.max_signatures))?;
        let mut verification = Verification::new(&message, now, options, lookup, usize::MAX);
        verification.hashed(bodies);
        Ok(all(&message, verification, options))
    }
}
