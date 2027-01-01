//! Sealer actions (RFC 8617 section 5.1).

use super::{
    ChainStatus, MAX_ARC_FIELD, MAX_SETS, MESSAGE_FIELD, RESULTS_FIELD, SEAL_FIELD, collect,
    instance, is_arc_field, read_seal, seal_hash,
};
use crate::dkim::message::{Canonicalization, Message};
use crate::dkim::sign::{
    DEFAULT_OVERSIGNED_FIELDS, DEFAULT_SIGNED_FIELDS, Folded, SignError, SignOptions, check_signer,
    names,
};
use crate::dkim::tags;
use crate::dkim::verify::VerifyOptions;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use cryptokit::rsa::RsaPrivateKey;

/// The longest line of the results, leaving room in the 998 octets of a line for what stands before the first one
/// (RFC 5322 section 2.1.1).
const MAX_RESULTS_LINE: usize = 950;

/// What [`seal`] puts in the new set.
#[derive(Clone, Debug)]
pub struct SealOptions<'a> {
    /// `d=` of both signatures: the sealing domain, in A-labels.
    pub domain: &'a str,
    /// `s=`: the selector.
    pub selector: &'a str,
    /// What this handler found when the message arrived, as an `Authentication-Results` field body (RFC 8601 section
    /// 2.2): the name of the service, `;`, then the results. All of this handler's results belong here, its `arc=`
    /// result among them (RFC 8617 section 4.1.1). Lines may be folded, with CRLF and white space.
    pub results: &'a str,
    /// The Chain Validation Status found when the message arrived, before it was changed here: the
    /// [`status`](super::Validation::status) that [`validate`](super::validate) gave. [`seal`] does not validate.
    pub chain: ChainStatus,
    /// `t=`: the time now, in seconds since 1970, if the signatures are to carry it.
    pub timestamp: Option<u64>,
    /// The header canonicalization of the message signature.
    pub header: Canonicalization,
    /// The body canonicalization of the message signature.
    pub body: Canonicalization,
    /// The fields the message signature signs where present. `DKIM-Signature` is signed whether listed or not
    /// (section 4.1.2).
    pub signed_fields: &'a [&'a str],
    /// The fields it names once more than they occur.
    pub oversigned_fields: &'a [&'a str],
}

impl<'a> SealOptions<'a> {
    /// `relaxed/relaxed`, the field lists of DKIM signing and no `t=`.
    #[must_use]
    pub fn new(domain: &'a str, selector: &'a str, results: &'a str, chain: ChainStatus) -> Self {
        Self {
            domain,
            selector,
            results,
            chain,
            timestamp: None,
            header: Canonicalization::Relaxed,
            body: Canonicalization::Relaxed,
            signed_fields: DEFAULT_SIGNED_FIELDS,
            oversigned_fields: DEFAULT_OVERSIGNED_FIELDS,
        }
    }
}

/// Why nothing was sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealError {
    /// What a signature needs is wrong: the message, the domain, the selector, a field name, the time or the key.
    Sign(SignError),
    /// The results are not the body of one header field: no `;`, a control character, a line break that is not
    /// followed by white space, a blank or over-long line, or too long in all.
    Results,
    /// The newest seal already says `cv=fail`; nothing is added to such a chain (section 5.1 step 2).
    ChainAlreadyFailed,
    /// The status given cannot be that of this message: `none` with a chain on it, `pass` or `fail` without one, or
    /// `pass` over a chain that is not well formed.
    ChainStatus,
    /// The message already has [`MAX_SETS`] sets.
    TooManySets,
    /// With the new set, the header block or a field would be larger than a validator here reads.
    TooLarge,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sign(e) => return e.fmt(f),
            Self::Results => "invalid authentication results",
            Self::ChainAlreadyFailed => "chain already sealed as failed",
            Self::ChainStatus => "chain status does not fit the message",
            Self::TooManySets => "too many ARC sets",
            Self::TooLarge => "header block too large to seal",
        })
    }
}

impl core::error::Error for SealError {}

impl From<SignError> for SealError {
    fn from(error: SignError) -> Self {
        Self::Sign(error)
    }
}

/// The results without a final CRLF, if they can stand in a header field.
fn checked_results(results: &str) -> Result<&str, SealError> {
    let results = results.strip_suffix("\r\n").unwrap_or(results);
    let good = results.len() <= MAX_ARC_FIELD - 64
        && results.contains(';')
        && results.split("\r\n").enumerate().all(|(i, line)| {
            (i == 0 || line.starts_with([' ', '\t']))
                && line.len() <= MAX_RESULTS_LINE
                && !line.trim_matches([' ', '\t']).is_empty()
                && !line.chars().any(|c| c.is_control() && c != '\t')
        });
    good.then_some(results).ok_or(SealError::Results)
}

/// The instance the new set takes, checking `chain` against what the message carries.
fn next_instance(message: &Message<'_>, chain: ChainStatus) -> Result<usize, SealError> {
    let mut carried = false;
    let mut highest = 0;
    let mut failed = 0;
    for field in &message.fields {
        if !is_arc_field(field.name) {
            continue;
        }
        carried = true;
        let value = field.value();
        let Some((number, tags_at)) = instance(value) else {
            continue;
        };
        highest = highest.max(usize::from(number));
        let says_failed = field.is(SEAL_FIELD)
            && tags::parse(&value[tags_at..]).is_some_and(|tags| {
                tags::find(&tags, "cv").is_some_and(|cv| cv.value.eq_ignore_ascii_case(b"fail"))
            });
        if says_failed {
            failed = failed.max(usize::from(number));
        }
    }
    if highest > 0 && failed == highest {
        return Err(SealError::ChainAlreadyFailed);
    }
    let fits = match chain {
        ChainStatus::None => !carried,
        ChainStatus::Fail => carried,
        ChainStatus::Pass => collect(message).is_ok_and(|sets| {
            !sets.is_empty()
                && sets.iter().enumerate().all(|(at, set)| {
                    let wanted = if at == 0 {
                        ChainStatus::None
                    } else {
                        ChainStatus::Pass
                    };
                    read_seal(message, set).is_ok_and(|s| s.status == wanted)
                })
        }),
    };
    if !fits {
        return Err(SealError::ChainStatus);
    }
    if highest >= MAX_SETS {
        return Err(SealError::TooManySets);
    }
    Ok(highest + 1)
}

/// Seal `message` with `rsa-sha256`: the result is the `ARC-Seal`, `ARC-Message-Signature` and
/// `ARC-Authentication-Results` fields of a new set, each ended with CRLF, to be put before the first header field.
///
/// The message must be in the form in which it will be sent: CRLF line ends, not dot-stuffed, and with every change
/// this handler makes already made, its own `DKIM-Signature` included (section 5.1 step 1). With
/// [`ChainStatus::Fail`] the seal covers the new set alone (section 5.1.2).
///
/// # Errors
///
/// See [`SealError`]. A message without exactly one `From` field is not sealed.
pub fn seal(
    message: &[u8],
    key: &RsaPrivateKey,
    options: &SealOptions<'_>,
) -> Result<String, SealError> {
    let SealOptions {
        domain,
        selector,
        chain,
        timestamp,
        ..
    } = *options;
    check_signer(domain, selector, timestamp, None, key)?;
    let results = checked_results(options.results)?;
    let limits = VerifyOptions::default();
    let message = Message::parse(message, limits.max_header_bytes, limits.max_header_fields)
        .map_err(SignError::from)?;
    let instance = next_instance(&message, chain)?;
    // With `cv=fail` there may be no sets that can be read, and none are covered.
    let before = match chain {
        ChainStatus::Pass => collect(&message).map_err(|_| SealError::ChainStatus)?,
        ChainStatus::None | ChainStatus::Fail => Vec::new(),
    };

    let results_field = format!("{RESULTS_FIELD}: i={instance}; {results}\r\n");

    // Authentication-Results may be removed downstream and the ARC fields are never covered (section 4.1.2).
    let forbidden = |name: &&str| {
        is_arc_field(name.as_bytes()) || name.eq_ignore_ascii_case("Authentication-Results")
    };
    if options.signed_fields.iter().any(forbidden)
        || options.oversigned_fields.iter().any(forbidden)
    {
        return Err(SignError::FieldName.into());
    }
    let mut signed_fields = options.signed_fields.to_vec();
    signed_fields.push("DKIM-Signature");
    let mut sign_options = SignOptions::new(domain, selector);
    sign_options.signed_fields = &signed_fields;
    sign_options.oversigned_fields = options.oversigned_fields;
    let names = names(&message, &sign_options)?;

    // A message parsed from a slice has its body.
    let (body_hash, _) = message
        .body_hash(options.body, None)
        .ok_or(SignError::Key)?;
    let mut field = Folded::new(&format!("{MESSAGE_FIELD}:"));
    field.push(" ", &format!("i={instance};"));
    field.push(" ", "a=rsa-sha256;");
    let (header, body) = (options.header.name(), options.body.name());
    field.push(" ", &format!("c={header}/{body};"));
    field.push(" ", &format!("d={domain};"));
    field.push(" ", &format!("s={selector};"));
    if let Some(t) = timestamp {
        field.push(" ", &format!("t={t};"));
    }
    field.push_names(&names);
    let body_hash = mxkit::base64::encode(&body_hash);
    field.push(" ", &format!("bh={body_hash};"));
    field.push(" ", "b=");
    let signed_names: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let digest = message.header_hash(&signed_names, field.text.as_bytes(), options.header, None);
    let message_field = field.sign(key, &digest)?;

    let mut field = Folded::new(&format!("{SEAL_FIELD}:"));
    field.push(" ", &format!("i={instance};"));
    field.push(" ", "a=rsa-sha256;");
    if let Some(t) = timestamp {
        field.push(" ", &format!("t={t};"));
    }
    field.push(" ", &format!("cv={};", chain.as_str()));
    field.push(" ", &format!("d={domain};"));
    field.push(" ", &format!("s={selector};"));
    field.push(" ", "b=");
    let digest = seal_hash(
        &message,
        &before,
        [
            results_field.as_bytes(),
            message_field.as_bytes(),
            field.text.as_bytes(),
        ],
    );
    let seal_field = field.sign(key, &digest)?;

    let set = [seal_field, message_field, results_field];
    let header_bytes: usize = message.fields.iter().map(|f| f.raw.len()).sum();
    let added: usize = set.iter().map(String::len).sum();
    if set.iter().any(|f| f.len() > MAX_ARC_FIELD)
        || header_bytes + added > limits.max_header_bytes
        || message.fields.len() + set.len() > limits.max_header_fields
    {
        return Err(SealError::TooLarge);
    }
    Ok(set.concat())
}
