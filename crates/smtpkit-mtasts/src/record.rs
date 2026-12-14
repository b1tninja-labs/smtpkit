//! The `_mta-sts` TXT record (§3.1) and the names a policy is found at (§3.2).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use smtpkit_lookup::{Lookup, LookupError};

/// The longest record read, in octets.
pub const MAX_RECORD: usize = 4096;
const VERSION: &[u8] = b"v=STSv1";

/// What the record says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StsRecord {
    /// The identifier of the policy now published.
    pub id: String,
}

/// A Policy Domain in the form names are built from: a host name in A-labels, so no address literal.
fn domain(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let good = !name.is_empty()
        && name.len() <= 253 - "_mta-sts.".len()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    good.then(|| name.to_ascii_lowercase())
}

/// `_mta-sts.` followed by the Policy Domain, or `None` if it is not a domain name.
#[must_use]
pub fn record_name(policy_domain: &str) -> Option<String> {
    domain(policy_domain).map(|d| format!("_mta-sts.{d}"))
}

/// The Policy Host, whose certificate has to name it (§3.3).
#[must_use]
pub fn policy_host(policy_domain: &str) -> Option<String> {
    domain(policy_domain).map(|d| format!("mta-sts.{d}"))
}

/// Where the policy is fetched from.
#[must_use]
pub fn policy_url(policy_domain: &str) -> Option<String> {
    policy_host(policy_domain).map(|h| format!("https://{h}/.well-known/mta-sts.txt"))
}

fn trim_start(mut text: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = text {
        text = rest;
    }
    text
}

fn is_name(name: &[u8]) -> bool {
    name.len() <= 32
        && name.first().is_some_and(u8::is_ascii_alphanumeric)
        && name
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

/// `sts-ext-value`: printable, without `=`, `;` and space.
fn is_value(value: &[u8]) -> bool {
    !value.is_empty()
        && value
            .iter()
            .all(|&b| (0x21..=0x7e).contains(&b) && b != b'=' && b != b';')
}

impl StsRecord {
    /// Read one record. It has to begin with `v=STSv1` and carry an `id` of 1 to 32 letters and digits; unknown
    /// fields are ignored and only the first `id` counts (§3.2).
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        if text.len() > MAX_RECORD {
            return None;
        }
        let rest = trim_start(text.strip_prefix(VERSION)?);
        let mut fields = rest.strip_prefix(b";")?.split(|&b| b == b';').peekable();
        let mut id = None;
        while let Some(raw) = fields.next() {
            let last = fields.peek().is_none();
            let mut field = trim_start(raw);
            // White space belongs to the delimiter: before a `;` it may trail the field, at the very end it may not.
            if !last {
                while let [rest @ .., b' ' | b'\t'] = field {
                    field = rest;
                }
            }
            if field.is_empty() {
                // Only what follows the final delimiter may be empty.
                if last {
                    break;
                }
                return None;
            }
            let equals = field.iter().position(|&b| b == b'=')?;
            let (name, value) = (&field[..equals], &field[equals + 1..]);
            if !is_name(name) || !is_value(value) {
                return None;
            }
            if name == b"id" && id.is_none() {
                if value.len() > 32 || !value.iter().all(u8::is_ascii_alphanumeric) {
                    return None;
                }
                id = core::str::from_utf8(value).ok().map(String::from);
            }
        }
        id.map(|id| Self { id })
    }

    /// The policy record among the `TXT` records of the name, each with its strings joined. Records that do not begin
    /// with `v=STSv1;` are discarded; unless exactly one is left and it is valid, the domain has none (§3.1).
    #[must_use]
    pub fn select(texts: &[Vec<u8>]) -> Option<Self> {
        let mut ours = texts.iter().filter(|t| t.starts_with(b"v=STSv1;"));
        match (ours.next(), ours.next()) {
            (Some(text), None) => Self::parse(text),
            _ => None,
        }
    }
}

/// Ask for the record of a Policy Domain. `Ok(None)` is a domain that publishes none, which by itself does not end a
/// cached policy (§5.1).
///
/// # Errors
///
/// [`LookupError::Temporary`] when there was no answer, and [`LookupError::BadName`] for what is not a domain name.
pub fn discover<L: Lookup + ?Sized>(
    lookup: &mut L,
    policy_domain: &str,
) -> Result<Option<StsRecord>, LookupError> {
    let name = record_name(policy_domain).ok_or(LookupError::BadName)?;
    match lookup.txt(&name) {
        Ok(texts) => Ok(StsRecord::select(&texts)),
        Err(LookupError::NoSuchDomain) => Ok(None),
        Err(error) => Err(error),
    }
}
