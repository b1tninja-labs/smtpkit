//! Records and messages shared by the tests.

#![allow(dead_code)]

use smtpkit::dmarc::{Author, Evaluation, Identifiers, Spf, SpfResult, evaluate};
use smtpkit::lookup::MemoryLookup;

/// A zone with a `TXT` record at `_dmarc.` under each name given.
pub fn zone(records: &[(&str, &str)]) -> MemoryLookup {
    let mut dns = MemoryLookup::default();
    for (domain, record) in records {
        dns.add_txt(&format!("_dmarc.{domain}"), record);
    }
    dns
}

pub fn spf(domain: &str) -> Spf<'_> {
    Spf {
        result: SpfResult::Pass,
        domain,
    }
}

/// Evaluate a message from `author` with an SPF pass for `spf_domain` and DKIM passes for `dkim`.
pub fn run(
    dns: &mut MemoryLookup,
    author: &str,
    spf_domain: Option<&str>,
    dkim: &[&str],
) -> Evaluation {
    let identifiers = Identifiers {
        spf: spf_domain.map(spf),
        dkim_pass: dkim,
        dkim_temperror: &[],
    };
    evaluate(dns, Author::Domain(author), &identifiers)
}
