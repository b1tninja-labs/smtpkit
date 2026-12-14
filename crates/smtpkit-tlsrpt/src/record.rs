//! The `_smtp._tls` TXT record (§3).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use smtpkit_lookup::{Lookup, LookupError};
use smtpkit_report::{Address, is_host_name};

/// The longest record read, in octets.
pub const MAX_RECORD: usize = 4096;
/// The most destinations taken from one record.
pub const MAX_RUA: usize = 8;

/// Where a domain wants its reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// By mail.
    Mail(Address),
    /// By `POST` to this `https` URI. The recipient domain chose it: the caller decides which hosts and addresses it
    /// is willing to connect to.
    Https(String),
}

/// What the record asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsRptRecord {
    /// The destinations this crate can use, in the order given, at least one.
    pub rua: Vec<Destination>,
}

fn trim(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

/// An `https` URI with a host, no user information, and only the characters of a URI that need no encoding here.
fn is_https(uri: &str) -> bool {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host_good, port) = if let Some(literal) = authority.strip_prefix('[') {
        let Some((address, port)) = literal.split_once(']') else {
            return false;
        };
        (address.parse::<core::net::Ipv6Addr>().is_ok(), port)
    } else {
        let colon = authority.find(':').unwrap_or(authority.len());
        (is_host_name(&authority[..colon]), &authority[colon..])
    };
    let port_good = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| p.parse::<u16>().is_ok());
    scheme.eq_ignore_ascii_case("https")
        && host_good
        && port_good
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@$&'()*+=%".contains(&b))
}

impl Destination {
    fn parse(uri: &str) -> Option<Self> {
        if is_https(uri) {
            Some(Self::Https(uri.into()))
        } else {
            Address::from_mailto(uri).map(Self::Mail)
        }
    }
}

/// Whether `name=value` is a `tlsrpt-extension`.
fn is_extension(name: &str, value: &str) -> bool {
    name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        && !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
}

impl TlsRptRecord {
    /// Read one record: `v=TLSRPTv1` first, then fields after `;`, one of them `rua`. Unknown fields are ignored, only
    /// the first `rua` counts, and a destination that is neither `mailto` nor `https` is passed over. `None` if it is
    /// not such a record or names nowhere to send.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        if text.len() > MAX_RECORD {
            return None;
        }
        let text = core::str::from_utf8(text).ok().filter(|t| t.is_ascii())?;
        let rest = text.strip_prefix("v=TLSRPTv1")?;
        let rest = rest.trim_start_matches([' ', '\t']).strip_prefix(';')?;
        let mut rua: Option<Vec<Destination>> = None;
        let mut fields = rest.split(';').peekable();
        while let Some(field) = fields.next() {
            let field = trim(field);
            if field.is_empty() {
                // Only what follows the final delimiter may be empty.
                if fields.peek().is_none() {
                    break;
                }
                return None;
            }
            let (name, value) = field.split_once('=')?;
            if name == "rua" {
                rua.get_or_insert_with(|| {
                    value
                        .split(',')
                        .map(trim)
                        // An exclamation point has to be encoded.
                        .filter(|uri| !uri.contains('!'))
                        .filter_map(Destination::parse)
                        .take(MAX_RUA)
                        .collect()
                });
            } else if !is_extension(name, value) {
                return None;
            }
        }
        rua.filter(|r| !r.is_empty()).map(|rua| Self { rua })
    }

    /// The reporting record among the `TXT` records of the name, each with its strings joined. Records that do not
    /// begin with `v=TLSRPTv1;` are discarded; unless exactly one is left and it is valid, the domain wants none.
    #[must_use]
    pub fn select(texts: &[Vec<u8>]) -> Option<Self> {
        let mut ours = texts.iter().filter(|t| t.starts_with(b"v=TLSRPTv1;"));
        match (ours.next(), ours.next()) {
            (Some(text), None) => Self::parse(text),
            _ => None,
        }
    }
}

/// `_smtp._tls.` followed by the Policy Domain, or `None` if it is not a domain name.
#[must_use]
pub fn record_name(policy_domain: &str) -> Option<String> {
    let domain = policy_domain.strip_suffix('.').unwrap_or(policy_domain);
    (is_host_name(domain) && domain.len() <= 253 - "_smtp._tls.".len())
        .then(|| format!("_smtp._tls.{}", domain.to_ascii_lowercase()))
}

/// Ask whether a domain wants reports.
///
/// # Errors
///
/// [`LookupError::Temporary`] when there was no answer, and [`LookupError::BadName`] for what is not a domain name.
pub fn discover<L: Lookup + ?Sized>(
    lookup: &mut L,
    policy_domain: &str,
) -> Result<Option<TlsRptRecord>, LookupError> {
    let name = record_name(policy_domain).ok_or(LookupError::BadName)?;
    match lookup.txt(&name) {
        Ok(texts) => Ok(TlsRptRecord::select(&texts)),
        Err(LookupError::NoSuchDomain) => Ok(None),
        Err(error) => Err(error),
    }
}
