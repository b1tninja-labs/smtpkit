//! The in-memory lookup tells a missing name from a name with no record of the type.

use smtpkit_lookup::{Lookup, LookupError, MemoryLookup};

#[test]
fn a_missing_name_is_not_an_empty_answer() {
    let mut dns = MemoryLookup::default();
    dns.add_txt("_dmarc.Example.ORG.", "v=DMARC1");
    assert_eq!(
        dns.txt("_dmarc.example.org"),
        Ok(vec![b"v=DMARC1".to_vec()])
    );
    assert_eq!(dns.txt("example.org"), Ok(Vec::new()));
    assert_eq!(dns.ipv4("_dmarc.example.org"), Ok(Vec::new()));
    assert_eq!(
        dns.txt("nowhere.example.org"),
        Err(LookupError::NoSuchDomain)
    );
    dns.fail("example.org");
    assert_eq!(dns.txt("example.org"), Err(LookupError::Temporary));
}
