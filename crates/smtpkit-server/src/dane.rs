//! DANE for SMTP (RFC 7672) as direct delivery applies it: which exchangers have `TLSA` records that DNSSEC vouches
//! for, and what those records say.
//!
//! **Nothing is validated here.** The validating is the configured resolver's, and its word is the `AD` bit of its
//! answer. That is worth something only from a resolver this host trusts over a path nobody else can write to
//! (RFC 7672 section 2.1.3, RFC 4035 section 4.9.3), so the settings take `dane on` only with resolvers on loopback.
//!
//! An answer the resolver could not validate is a failure (`SERVFAIL`), and a failed `TLSA` question leaves the
//! exchanger unused: it is never read as "no records". An answer without `AD` is as good as none.

use smtpkit::lookup::LookupError;
use smtpkit_resolver::{StubResolver, Tlsa};

/// The most usable `TLSA` records of one name that are kept. A name with more is not used.
const MAX_RECORDS: usize = 32;

/// The certificate usages of RFC 7672 section 3.1: a trust anchor of the chain, and the server's own certificate.
pub(crate) const DANE_TA: u8 = 2;
pub(crate) const DANE_EE: u8 = 3;

/// What authenticates one exchanger.
#[derive(Debug, Clone)]
pub(crate) struct Dane {
    /// The name the records were found under: the server name sent, and the first name a certificate may be for.
    pub base: String,
    /// The usable records. Empty when there are records and none is usable: TLS is then required of the exchanger,
    /// with nothing to authenticate it by (RFC 7672 section 2.2).
    pub records: Vec<Tlsa>,
    /// The names a certificate issued under a `DANE-TA` record may be for (section 3.2.2).
    pub names: Vec<String>,
}

/// Whether a record is one section 3.1 gives a meaning to.
fn usable(record: &Tlsa) -> bool {
    let digest = match record.matching {
        0 => !record.data.is_empty(),
        1 => record.data.len() == 32,
        2 => record.data.len() == 64,
        _ => false,
    };
    matches!(record.usage, DANE_TA | DANE_EE) && record.selector <= 1 && digest
}

/// Of the records of one usage and selector, only those of the strongest digest count, beside whole ones
/// (RFC 7671 section 9).
fn strongest(records: &[Tlsa]) -> Vec<Tlsa> {
    let best = |usage: u8, selector: u8| {
        records
            .iter()
            .filter(|r| r.usage == usage && r.selector == selector)
            .map(|r| r.matching)
            .max()
    };
    records
        .iter()
        .filter(|r| r.matching == 0 || best(r.usage, r.selector) == Some(r.matching))
        .cloned()
        .collect()
}

/// Why an exchanger must not be used (section 2.1.2).
#[derive(Debug)]
pub(crate) enum Unusable {
    /// A question could not be answered.
    Lookup(LookupError),
    /// More usable records than are kept: some would be left out, so the name is not judged by the rest.
    TooMany,
}

impl From<LookupError> for Unusable {
    fn from(error: LookupError) -> Self {
        Self::Lookup(error)
    }
}

/// The records that are judged by. Those that mean nothing are set aside before anything is counted, so that no
/// number of them hides a usable one.
fn select(records: Vec<Tlsa>) -> Result<Vec<Tlsa>, Unusable> {
    let usable: Vec<Tlsa> = records.into_iter().filter(usable).collect();
    let kept = strongest(&usable);
    if kept.len() > MAX_RECORDS {
        return Err(Unusable::TooMany);
    }
    Ok(kept)
}

/// An exchanger's name as the DNS gave it.
pub(crate) struct Host<'a> {
    pub name: &'a str,
    /// Where its `CNAME` chain ends, when it has one.
    pub expanded: Option<&'a str>,
    /// The address answers were validated.
    pub secure: bool,
}

/// The `TLSA` records that apply to `host` at `port`, if DNSSEC vouches for any. `next_hops` are the names of the
/// recipient domain, given when the way from it to the host was validated (an `MX` answer, or no `MX` at all).
///
/// # Errors
///
/// [`Unusable`]: the exchanger must not be used.
pub(crate) fn find(
    dns: &mut StubResolver,
    host: &Host<'_>,
    port: u16,
    next_hops: &[&str],
) -> Result<Option<Dane>, Unusable> {
    // Section 2.2.2: with an address answer that is not secure, the records are asked for only when the name is
    // itself an alias and the alias is secure.
    let mut bases = Vec::new();
    match host.expanded {
        Some(expanded) if host.secure => bases.extend([expanded, host.name]),
        Some(_) => {
            if dns.cname_validated(host.name)? {
                bases.push(host.name);
            }
        }
        None if host.secure => bases.push(host.name),
        None => {}
    }
    for base in bases {
        let (records, secure) = match dns.tlsa(&format!("_{port}._tcp.{base}")) {
            Ok(answer) => answer,
            // No such name is no records; a name that cannot be asked about cannot have any.
            Err(LookupError::NoSuchDomain | LookupError::BadName) => continue,
            Err(e) => return Err(e.into()),
        };
        if !secure || records.is_empty() {
            continue;
        }
        let records = select(records)?;
        let base = base.trim_end_matches('.');
        let mut names = vec![base.to_owned()];
        for next_hop in next_hops.iter().map(|n| n.trim_end_matches('.')) {
            if !names.iter().any(|n| n.eq_ignore_ascii_case(next_hop)) {
                names.push(next_hop.to_owned());
            }
        }
        return Ok(Some(Dane {
            base: base.to_owned(),
            records,
            names,
        }));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(usage: u8, selector: u8, matching: u8, len: usize) -> Tlsa {
        Tlsa {
            usage,
            selector,
            matching,
            data: vec![1; len],
        }
    }

    #[test]
    fn only_dane_usages_of_the_right_shape_are_usable() {
        assert!(usable(&record(3, 1, 1, 32)));
        assert!(usable(&record(2, 0, 2, 64)));
        for wrong in [
            record(0, 0, 1, 32),
            record(1, 1, 1, 32),
            record(3, 2, 1, 32),
            record(3, 1, 3, 32),
            record(3, 1, 1, 31),
            record(3, 1, 0, 0),
        ] {
            assert!(!usable(&wrong), "{wrong:?}");
        }
    }

    #[test]
    fn records_that_mean_nothing_do_not_crowd_out_usable_ones_and_too_many_usable_ones_are_refused()
    {
        let mut records: Vec<Tlsa> = (0..100).map(|_| record(1, 1, 1, 32)).collect();
        records.push(record(3, 1, 1, 32));
        assert_eq!(select(records).unwrap(), [record(3, 1, 1, 32)]);
        let many: Vec<Tlsa> = (0..=MAX_RECORDS).map(|_| record(3, 1, 1, 32)).collect();
        assert!(matches!(select(many), Err(Unusable::TooMany)));
    }

    #[test]
    fn a_weaker_digest_gives_way_to_a_stronger_one_of_its_kind() {
        let kept = strongest(&[
            record(3, 1, 1, 32),
            record(3, 1, 2, 64),
            record(3, 1, 0, 9),
            record(2, 0, 1, 32),
        ]);
        let matching: Vec<_> = kept.iter().map(|r| (r.usage, r.matching)).collect();
        assert_eq!(matching, [(3, 2), (3, 0), (2, 1)]);
    }
}
