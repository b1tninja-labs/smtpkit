//! Which addresses of a `rua` may be sent a report (§3.5, §4): one outside the Policy Domain's Organizational Domain
//! only where its own domain says in the DNS that it wants them.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use smtpkit_dmarc::{Record, find_organizational_domain};
use smtpkit_lookup::{Lookup, LookupError};
use smtpkit_report::Address;

/// The most URIs of one record looked at.
pub const MAX_URIS: usize = 10;
/// The most addresses one report goes to.
pub const MAX_DESTINATIONS: usize = 10;

/// What was found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Destinations {
    /// Where to send the report.
    pub to: Vec<Address>,
    /// URIs that could not be checked for a temporary reason: ask again later.
    pub deferred: Vec<String>,
}

/// What an address's domain says about taking reports of `policy_domain`: the addresses to use in its place, or none.
fn authorized<L: Lookup + ?Sized>(
    lookup: &mut L,
    policy_domain: &str,
    address: Address,
) -> Result<Vec<Address>, LookupError> {
    let host = address.domain().to_ascii_lowercase();
    let ours = find_organizational_domain(lookup, policy_domain)?;
    let theirs = find_organizational_domain(lookup, &host)?;
    if ours == theirs {
        return Ok(Vec::from([address]));
    }
    let name = format!("{policy_domain}._report._dmarc.{host}");
    if name.len() > 253 {
        return Ok(Vec::new());
    }
    let texts = match lookup.txt(&name) {
        Ok(texts) => texts,
        Err(LookupError::Temporary) => return Err(LookupError::Temporary),
        Err(LookupError::NoSuchDomain | LookupError::BadName) => return Ok(Vec::new()),
    };
    let records: Vec<Record> = texts.iter().filter_map(|t| Record::parse(t)).collect();
    if records.is_empty() {
        return Ok(Vec::new());
    }
    let mut replaced = Vec::new();
    for uri in records.iter().flat_map(|r| &r.rua).take(MAX_URIS) {
        // An override has to stay on the same host, or nothing is sent at all (§4 step 9).
        match Address::from_mailto(uri) {
            Some(other) if other.domain().eq_ignore_ascii_case(&host) => replaced.push(other),
            _ => return Ok(Vec::new()),
        }
    }
    Ok(if replaced.is_empty() {
        Vec::from([address])
    } else {
        replaced
    })
}

/// Choose the addresses for a report about `policy_domain`, whose record lists `rua`, in that order. URIs that are not
/// `mailto` with an address this crate can write are passed over, as are those whose domain has not agreed.
pub fn destinations<L: Lookup + ?Sized>(
    lookup: &mut L,
    policy_domain: &str,
    rua: &[String],
) -> Destinations {
    let mut found = Destinations::default();
    for uri in rua.iter().take(MAX_URIS) {
        let Some(address) = Address::from_mailto(uri) else {
            continue;
        };
        match authorized(lookup, policy_domain, address) {
            Ok(addresses) => {
                for address in addresses {
                    if found.to.len() < MAX_DESTINATIONS && !found.to.contains(&address) {
                        found.to.push(address);
                    }
                }
            }
            Err(LookupError::Temporary) => found.deferred.push(uri.clone()),
            Err(LookupError::NoSuchDomain | LookupError::BadName) => {}
        }
    }
    found
}
