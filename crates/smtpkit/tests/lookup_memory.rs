//! The in-memory lookup tells a missing name from a name with no record of the type.

use smtpkit::lookup::{Caa, Lookup, LookupError, MemoryLookup, RecordLookup, Soa};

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

#[test]
fn mx_preferences_are_kept_and_ordered() {
    let mut dns = MemoryLookup::default();
    dns.add_mx_preference("example.org", 20, "second.example.org");
    dns.add_mx("example.org", "first.example.org");
    dns.add_mx_preference("example.org", 5, "best.example.org");
    dns.add_mx("example.org", "also-ten.example.org");
    dns.add_mx("null.example.org", ".");
    let expected = [
        (5, "best.example.org"),
        (10, "first.example.org"),
        (10, "also-ten.example.org"),
        (20, "second.example.org"),
    ];
    let expected: Vec<(u16, String)> = expected.iter().map(|&(p, e)| (p, e.to_string())).collect();
    assert_eq!(dns.mx_preferences("Example.org."), Ok(expected.clone()));
    let names: Vec<String> = expected.into_iter().map(|(_, e)| e).collect();
    assert_eq!(dns.mx("example.org"), Ok(names));
    assert_eq!(
        dns.mx_preferences("null.example.org"),
        Ok(vec![(0, ".".to_string())])
    );
}

#[test]
fn soa_and_caa_tell_absent_from_unknown() {
    let soa = |serial| Soa {
        mname: "ns.example.org".to_string(),
        rname: "hostmaster.example.org".to_string(),
        serial,
        refresh: 2,
        retry: 3,
        expire: 4,
        minimum: 5,
    };
    let caa = Caa {
        flags: 128,
        tag: "issue".to_string(),
        value: b"ca.example.net".to_vec(),
    };
    let mut dns = MemoryLookup::default();
    dns.add_soa("example.org", soa(1));
    dns.add_soa("example.org", soa(2));
    dns.add_caa("example.org", caa.clone());
    dns.add_txt("www.example.org", "x");
    assert_eq!(dns.soa("EXAMPLE.org."), Ok(Some(soa(2))));
    assert_eq!(dns.caa("example.org"), Ok(vec![caa.clone()]));
    // Nothing is inherited from the parent.
    assert_eq!(dns.soa("www.example.org"), Ok(None));
    assert_eq!(dns.caa("www.example.org"), Ok(Vec::new()));
    assert_eq!(dns.soa("no.example.org"), Err(LookupError::NoSuchDomain));
    assert_eq!(dns.caa("no.example.org"), Err(LookupError::NoSuchDomain));
    assert_eq!(
        dns.mx_preferences("no.example.org"),
        Err(LookupError::NoSuchDomain)
    );
    dns.fail("example.org");
    assert_eq!(dns.soa("example.org"), Err(LookupError::Temporary));
    assert_eq!(dns.caa("example.org"), Err(LookupError::Temporary));
    assert_eq!(
        dns.mx_preferences("example.org"),
        Err(LookupError::Temporary)
    );
    assert!(caa.critical());
    assert!(!Caa { flags: 1, ..caa }.critical());
}
