//! Key records (RFC 6376 section 3.6.1, RFC 8463 section 4.2) and the public keys inside them.

use crate::dkim::verify::PermFail;
use crate::dkim::{MAX_KEY_BITS, MIN_KEY_BITS, tags};
use cryptokit::ed25519;
use cryptokit::rsa::RsaPublicKey;

/// The longest key record read. A 4096-bit key takes under 800 characters.
const MAX_RECORD: usize = 4096;

/// The longest public exponent accepted, in octets (RFC 6376 section 8.13).
const MAX_EXPONENT: usize = 4;

/// What the `a=` tag of a signature says made it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Algorithm {
    /// `rsa-sha256`.
    Rsa,
    /// `ed25519-sha256`.
    Ed25519,
}

pub(crate) enum PublicKey {
    Rsa(RsaPublicKey),
    Ed25519([u8; ed25519::PUBLIC_KEY_LEN]),
}

pub(crate) struct KeyRecord {
    /// `t=y`.
    pub(crate) testing: bool,
    /// `t=s`: the `i=` domain must be `d=` itself.
    pub(crate) strict_identity: bool,
    pub(crate) key: Result<PublicKey, PermFail>,
}

/// Read a record for a signature made with `algorithm`. A record that cannot be read at all is the outer `Err`, so that the
/// flags of a record whose key is unusable are still reported.
pub(crate) fn parse(record: &[u8], algorithm: Algorithm) -> Result<KeyRecord, PermFail> {
    if record.len() > MAX_RECORD {
        return Err(PermFail::KeySyntax);
    }
    let tags = tags::parse(record).ok_or(PermFail::KeySyntax)?;
    // `v=`, if there, comes first and is exactly this.
    if let Some(at) = tags.iter().position(|t| t.name == b"v") {
        if at != 0 || tags[at].value != b"DKIM1" {
            return Err(PermFail::KeySyntax);
        }
    }
    let flag = |wanted: &[u8]| {
        tags::find(&tags, "t").is_some_and(|t| tags::list(t.value).any(|f| f == wanted))
    };
    let testing = flag(b"y");
    let strict_identity = flag(b"s");
    let key = (|| {
        if let Some(h) = tags::find(&tags, "h") {
            if !tags::list(h.value).any(|a| a == b"sha256") {
                return Err(PermFail::KeyHashNotAllowed);
            }
        }
        // `k=` is `rsa` when absent, and must be the kind of key the signature was made with.
        let kind: &[u8] = tags::find(&tags, "k").map_or(b"rsa", |k| k.value);
        let wanted: &[u8] = match algorithm {
            Algorithm::Rsa => b"rsa",
            Algorithm::Ed25519 => b"ed25519",
        };
        if kind != wanted {
            return Err(PermFail::KeyType);
        }
        if let Some(s) = tags::find(&tags, "s") {
            if !tags::list(s.value).any(|a| a == b"*" || a == b"email") {
                return Err(PermFail::ServiceType);
            }
        }
        let p = tags::find(&tags, "p").ok_or(PermFail::KeySyntax)?;
        if p.value.is_empty() {
            return Err(PermFail::KeyRevoked);
        }
        let octets =
            mxkit::base64::decode(&tags::without_fws(p.value)).map_err(|_| PermFail::KeySyntax)?;
        match algorithm {
            Algorithm::Rsa => rsa_key(&octets).map(PublicKey::Rsa),
            // The key itself, with no wrapping (RFC 8463 section 4.2).
            Algorithm::Ed25519 => <[u8; ed25519::PUBLIC_KEY_LEN]>::try_from(octets.as_slice())
                .map(PublicKey::Ed25519)
                .map_err(|_| PermFail::KeySyntax),
        }
    })();
    Ok(KeyRecord {
        testing,
        strict_identity,
        key,
    })
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;

/// `rsaEncryption`, 1.2.840.113549.1.1.1 (RFC 8017 appendix C), with its tag and length.
const RSA_ENCRYPTION: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
];

/// One DER element with the given tag: its content and what follows it.
fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let [t, first, rest @ ..] = input else {
        return None;
    };
    if *t != tag {
        return None;
    }
    let (length, rest) = match (*first, rest) {
        (0..=0x7f, _) => (usize::from(*first), rest),
        (0x81, [n, rest @ ..]) if *n >= 0x80 => (usize::from(*n), rest),
        (0x82, [high, low, rest @ ..]) if *high > 0 => {
            (usize::from(u16::from_be_bytes([*high, *low])), rest)
        }
        _ => return None,
    };
    (length <= rest.len()).then(|| rest.split_at(length))
}

/// A positive INTEGER in minimal form, without its sign octet.
fn positive(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (content, rest) = element(input, INTEGER)?;
    match content {
        [0, tail @ ..] if tail.first().is_some_and(|&b| b >= 0x80) => Some((tail, rest)),
        [1..=0x7f, ..] => Some((content, rest)),
        _ => None,
    }
}

/// `RSAPublicKey` (RFC 8017 appendix A.1.1): the modulus and the exponent.
fn pkcs1(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (body, after) = element(der, SEQUENCE)?;
    let (n, rest) = positive(body)?;
    let (e, rest) = positive(rest)?;
    (after.is_empty() && rest.is_empty()).then_some((n, e))
}

/// The `RSAPublicKey` inside a `SubjectPublicKeyInfo` (RFC 5280 section 4.1) for `rsaEncryption`.
fn subject_public_key(der: &[u8]) -> Option<&[u8]> {
    let (body, after) = element(der, SEQUENCE)?;
    let (algorithm, rest) = element(body, SEQUENCE)?;
    let parameters = algorithm.strip_prefix(RSA_ENCRYPTION)?;
    let (bits, rest) = element(rest, BIT_STRING)?;
    let ok = after.is_empty() && rest.is_empty() && matches!(parameters, [] | [0x05, 0x00]);
    ok.then(|| bits.strip_prefix(&[0]))?
}

/// `p=` is an `RSAPublicKey` by the text of RFC 6376, and a `SubjectPublicKeyInfo` in nearly every record published
/// (appendix C of RFC 6376, erratum 3017). Both are read.
fn rsa_key(der: &[u8]) -> Result<RsaPublicKey, PermFail> {
    let (n, e) = pkcs1(subject_public_key(der).unwrap_or(der)).ok_or(PermFail::KeySyntax)?;
    let bits = n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize);
    if bits < MIN_KEY_BITS {
        return Err(PermFail::KeyTooShort);
    }
    if bits > MAX_KEY_BITS || e.len() > MAX_EXPONENT {
        return Err(PermFail::KeyTooLarge);
    }
    RsaPublicKey::from_be_bytes(n, e).map_err(|_| PermFail::KeySyntax)
}
