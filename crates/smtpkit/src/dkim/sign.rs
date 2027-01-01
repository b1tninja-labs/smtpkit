//! Signer actions (RFC 6376 section 5).

use crate::dkim::message::{
    Canonicalization, Message, MessageError, Passing, Wanted, is_field_name,
};
use crate::dkim::verify::{VerifyOptions, a_labels, is_domain, is_within};
use crate::dkim::{MAX_KEY_BITS, MAX_SIGNED_NAMES, MIN_KEY_BITS};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use cryptokit::rsa::{HashAlg, RsaPrivateKey};

/// The fields signed, every instance present, unless the caller says otherwise: those of RFC 6376 sections 5.4
/// and 5.4.1, the MIME fields, and `List-Unsubscribe-Post` (RFC 8058 section 4).
pub const DEFAULT_SIGNED_FIELDS: &[&str] = &[
    "From",
    "Sender",
    "Reply-To",
    "Subject",
    "Date",
    "Message-ID",
    "To",
    "Cc",
    "In-Reply-To",
    "References",
    "Resent-Date",
    "Resent-From",
    "Resent-To",
    "Resent-Cc",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
    "List-Id",
    "List-Help",
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
    "List-Subscribe",
    "List-Post",
    "List-Owner",
    "List-Archive",
];

/// The fields named once more than they occur, so that adding one breaks the signature (sections 5.4 and 8.15).
/// `From` is always treated so, whether or not it is listed.
pub const DEFAULT_OVERSIGNED_FIELDS: &[&str] = &[
    "From",
    "Reply-To",
    "Subject",
    "Date",
    "To",
    "Cc",
    "Content-Type",
];

/// What [`sign`] puts in the signature. The body is always signed whole: no `l=` is written (section 8.2).
#[derive(Clone, Debug)]
pub struct SignOptions<'a> {
    /// `d=`: the signing domain, in A-labels; U-labels, which RFC 8616 section 5 prefers there, are for a message
    /// with internationalized header fields, and are written as given.
    pub domain: &'a str,
    /// `s=`: the selector.
    pub selector: &'a str,
    /// The header canonicalization.
    pub header: Canonicalization,
    /// The body canonicalization.
    pub body: Canonicalization,
    /// `t=`: the time now, in seconds since 1970, if the signature is to carry it.
    pub timestamp: Option<u64>,
    /// `x=`: when the signature expires.
    pub expiration: Option<u64>,
    /// `i=`: an address or `@domain`, at or below the signing domain.
    pub identity: Option<&'a str>,
    /// The fields to sign where present.
    pub signed_fields: &'a [&'a str],
    /// The fields to name once more than they occur.
    pub oversigned_fields: &'a [&'a str],
}

impl<'a> SignOptions<'a> {
    /// `relaxed/relaxed`, the default field lists, and no `t=`, `x=` or `i=`.
    #[must_use]
    pub fn new(domain: &'a str, selector: &'a str) -> Self {
        Self {
            domain,
            selector,
            header: Canonicalization::Relaxed,
            body: Canonicalization::Relaxed,
            timestamp: None,
            expiration: None,
            identity: None,
            signed_fields: DEFAULT_SIGNED_FIELDS,
            oversigned_fields: DEFAULT_OVERSIGNED_FIELDS,
        }
    }
}

/// Why nothing was signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignError {
    /// The message cannot be processed.
    Message(MessageError),
    /// The signing domain is not a domain name.
    Domain,
    /// The selector is not well formed, or too long with the domain.
    Selector,
    /// The identity is not an address at or below the signing domain.
    Identity,
    /// A name given for signing is not a header field name that `h=` can hold.
    FieldName,
    /// `t=` or `x=` is over 12 digits, or `x=` is not after `t=`.
    Time,
    /// The message has no `From` field.
    NoFrom,
    /// The message has more than one `From` field (RFC 5322 allows one).
    MultipleFrom,
    /// `h=` would name more than [`MAX_SIGNED_NAMES`] fields.
    TooManyFields,
    /// The key is outside [`MIN_KEY_BITS`] to [`MAX_KEY_BITS`], or the private operation failed.
    Key,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Message(e) => return e.fmt(f),
            Self::Domain => "invalid signing domain",
            Self::Selector => "invalid selector",
            Self::Identity => "invalid signing identity",
            Self::FieldName => "invalid header field name",
            Self::Time => "invalid signature time",
            Self::NoFrom => "no From field",
            Self::MultipleFrom => "more than one From field",
            Self::TooManyFields => "too many header fields to sign",
            Self::Key => "unusable signing key",
        })
    }
}

impl core::error::Error for SignError {}

impl From<MessageError> for SignError {
    fn from(error: MessageError) -> Self {
        Self::Message(error)
    }
}

/// Fold before a piece that would pass this column.
const WIDTH: usize = 76;

/// A header field being written, folded as it grows.
pub(crate) struct Folded {
    pub(crate) text: String,
    column: usize,
}

impl Folded {
    /// `name` is the field name with its colon.
    pub(crate) fn new(name: &str) -> Self {
        Self {
            text: String::from(name),
            column: name.len(),
        }
    }

    /// Append the signature of `digest`, which ends the field.
    pub(crate) fn sign(
        mut self,
        key: &RsaPrivateKey,
        digest: &[u8; 32],
    ) -> Result<String, SignError> {
        let signature = key
            .sign_pkcs1_v15(HashAlg::Sha256, digest)
            .map_err(|_| SignError::Key)?;
        let encoded = mxkit::base64::encode(&signature);
        let mut rest = encoded.as_str();
        while !rest.is_empty() {
            if self.column >= WIDTH {
                self.fold();
            }
            // Base64 is ASCII, so any index is a character boundary.
            let (piece, after) = rest.split_at(rest.len().min(WIDTH - self.column));
            self.push("", piece);
            rest = after;
        }
        self.text.push_str("\r\n");
        Ok(self.text)
    }

    /// The `h=` tag.
    pub(crate) fn push_names(&mut self, names: &[&str]) {
        for (i, name) in names.iter().enumerate() {
            let (space, lead) = if i == 0 { (" ", "h=") } else { ("", "") };
            let end = if i + 1 == names.len() { ';' } else { ':' };
            self.push(space, &format!("{lead}{name}{end}"));
        }
    }

    pub(crate) fn fold(&mut self) {
        self.text.push_str("\r\n\t");
        self.column = 1;
    }

    /// Append `piece`, on a new line if it does not fit; `space` separates it on the same line.
    pub(crate) fn push(&mut self, space: &str, piece: &str) {
        if self.column + space.len() + piece.len() > WIDTH {
            self.fold();
        } else {
            self.text.push_str(space);
            self.column += space.len();
        }
        self.text.push_str(piece);
        self.column += piece.len();
    }
}

/// `i=` in DKIM-Quoted-Printable (section 2.11).
fn encode_identity(identity: &str, domain: &str) -> Result<String, SignError> {
    let (_, at_domain) = identity.rsplit_once('@').ok_or(SignError::Identity)?;
    if identity.len() > 320
        || !identity.is_ascii()
        || identity.bytes().any(|b| b.is_ascii_control())
        || !is_domain(at_domain, 2)
        || !is_within(at_domain, &crate::lookup::ascii_form(domain))
    {
        return Err(SignError::Identity);
    }
    let mut out = String::new();
    for b in identity.bytes() {
        if b.is_ascii_graphic() && b != b';' && b != b'=' {
            out.push(char::from(b));
        } else {
            // Writing to a String cannot fail.
            let _ = write!(out, "={b:02X}");
        }
    }
    Ok(out)
}

/// The names for `h=`: every instance of each signed field, and one more of each oversigned one.
pub(crate) fn names<'a>(
    message: &Message<'_>,
    options: &SignOptions<'a>,
) -> Result<Vec<&'a str>, SignError> {
    let count = |name: &str| message.fields.iter().filter(|f| f.is(name)).count();
    match count("From") {
        0 => return Err(SignError::NoFrom),
        1 => {}
        _ => return Err(SignError::MultipleFrom),
    }
    let mut wanted: Vec<&str> = Vec::new();
    for &name in ["From"]
        .iter()
        .chain(options.signed_fields)
        .chain(options.oversigned_fields)
    {
        if !is_field_name(name.as_bytes()) || name.contains(';') {
            return Err(SignError::FieldName);
        }
        if !wanted.iter().any(|w| w.eq_ignore_ascii_case(name)) {
            wanted.push(name);
        }
    }
    let mut names = Vec::new();
    for name in wanted {
        let over = name.eq_ignore_ascii_case("From")
            || options
                .oversigned_fields
                .iter()
                .any(|o| o.eq_ignore_ascii_case(name));
        let times = count(name) + usize::from(over);
        if names.len() + times > MAX_SIGNED_NAMES {
            return Err(SignError::TooManyFields);
        }
        names.extend(core::iter::repeat_n(name, times));
    }
    Ok(names)
}

/// The checks on `d=`, `s=`, the times and the key that come before anything is signed.
pub(crate) fn check_signer(
    domain: &str,
    selector: &str,
    timestamp: Option<u64>,
    expiration: Option<u64>,
    key: &RsaPrivateKey,
) -> Result<(), SignError> {
    let domain = a_labels(domain, 2).ok_or(SignError::Domain)?;
    let query = selector.len() + "._domainkey.".len() + domain.len();
    if !is_domain(selector, 1) || query > 253 {
        return Err(SignError::Selector);
    }
    let too_large = |t: u64| t >= 1_000_000_000_000;
    if timestamp.is_some_and(too_large)
        || expiration.is_some_and(too_large)
        || matches!((timestamp, expiration), (Some(t), Some(x)) if x <= t)
    {
        return Err(SignError::Time);
    }
    let bits = key.public_key().modulus_bits();
    if !(MIN_KEY_BITS..=MAX_KEY_BITS).contains(&bits) {
        return Err(SignError::Key);
    }
    Ok(())
}

/// Sign `message` with `rsa-sha256`. The result is one `DKIM-Signature` field, CRLF included, to be put before the
/// first header field. The message must be in the form in which it will be sent (RFC 6376 section 5.3): CRLF line
/// ends, not dot-stuffed, and with the fields that are to be signed already present.
///
/// # Errors
///
/// See [`SignError`].
pub fn sign(
    message: &[u8],
    key: &RsaPrivateKey,
    options: &SignOptions<'_>,
) -> Result<String, SignError> {
    let identity = checked(key, options)?;
    let limits = VerifyOptions::default();
    let message = Message::parse(message, limits.max_header_bytes, limits.max_header_fields)?;
    let names = names(&message, options)?;
    // A message parsed from a slice has its body.
    let body = message
        .body_hash(options.body, None)
        .ok_or(SignError::Key)?;
    write(&message, &names, body.0, key, options, identity)
}

/// What can be told of the options before there is a message, and `i=` as it is written.
fn checked(key: &RsaPrivateKey, options: &SignOptions<'_>) -> Result<Option<String>, SignError> {
    let SignOptions {
        domain, selector, ..
    } = *options;
    check_signer(domain, selector, options.timestamp, options.expiration, key)?;
    options
        .identity
        .map(|i| encode_identity(i, domain))
        .transpose()
}

/// [`sign`] for a message that is not held whole: give it in pieces, cut anywhere. Only the header section is
/// kept, up to the limit of [`VerifyOptions::default`].
pub struct Signer<'a> {
    key: &'a RsaPrivateKey,
    options: SignOptions<'a>,
    identity: Option<String>,
    passing: Passing,
}

impl<'a> Signer<'a> {
    /// Ready for the first octet of a message.
    ///
    /// # Errors
    ///
    /// As [`sign`], for what is wrong with the key or the options.
    pub fn new(key: &'a RsaPrivateKey, options: SignOptions<'a>) -> Result<Self, SignError> {
        let identity = checked(key, &options)?;
        let limits = VerifyOptions::default();
        Ok(Self {
            key,
            options,
            identity,
            passing: Passing::new(limits.max_header_bytes, limits.max_header_fields),
        })
    }

    /// The next octets of the message.
    pub fn update(&mut self, data: &[u8]) {
        let body = self.options.body;
        self.passing.update(data, |_| wanted(body));
    }

    /// The message is complete: the `DKIM-Signature` field [`sign`] would give for it.
    ///
    /// # Errors
    ///
    /// As [`sign`].
    pub fn finish(mut self) -> Result<String, SignError> {
        let canon = self.options.body;
        let (message, bodies) = self.passing.finish(|_| wanted(canon))?;
        let names = names(&message, &self.options)?;
        let body = bodies.get(&(canon, None)).ok_or(SignError::Key)?;
        write(
            &message,
            &names,
            body.0,
            self.key,
            &self.options,
            self.identity,
        )
    }
}

fn wanted(canon: Canonicalization) -> Wanted {
    Wanted::from([(canon, None)])
}

/// The signature field over the fields `names` of `message` and a body with the hash `body_hash`.
fn write(
    message: &Message<'_>,
    names: &[&str],
    body_hash: [u8; 32],
    key: &RsaPrivateKey,
    options: &SignOptions<'_>,
    identity: Option<String>,
) -> Result<String, SignError> {
    let SignOptions {
        domain, selector, ..
    } = *options;
    let mut field = Folded::new("DKIM-Signature:");
    field.push(" ", "v=1;");
    field.push(" ", "a=rsa-sha256;");
    let (header, body) = (options.header.name(), options.body.name());
    field.push(" ", &format!("c={header}/{body};"));
    field.push(" ", &format!("d={domain};"));
    field.push(" ", &format!("s={selector};"));
    if let Some(identity) = identity {
        field.push(" ", &format!("i={identity};"));
    }
    if let Some(t) = options.timestamp {
        field.push(" ", &format!("t={t};"));
    }
    if let Some(x) = options.expiration {
        field.push(" ", &format!("x={x};"));
    }
    field.push_names(names);
    let body_hash = mxkit::base64::encode(&body_hash);
    field.push(" ", &format!("bh={body_hash};"));
    field.push(" ", "b=");

    let signed_names: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
    let digest = message.header_hash(&signed_names, field.text.as_bytes(), options.header, None);
    field.sign(key, &digest)
}
