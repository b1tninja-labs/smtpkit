//! The `RecordLookup` questions: `MX` with preferences, `SOA` and `CAA`.

mod common;

use common::{Server, a, cname, encode, name, record, response, zone};
use dnskit::wire::{Rcode, Rdata, Record, Soa as WireSoa, Type};
use smtpkit::lookup::{Caa, LookupError, RecordLookup, Soa};

const CAA: Type = Type(257);

fn raw_caa(owner: &str, data: &[u8]) -> Record {
    record(
        owner,
        Rdata::Unknown {
            rtype: CAA,
            data: data.to_vec(),
        },
    )
}

fn caa(owner: &str, flags: u8, tag: &str, value: &[u8]) -> Record {
    let mut data = vec![flags, u8::try_from(tag.len()).unwrap()];
    data.extend_from_slice(tag.as_bytes());
    data.extend_from_slice(value);
    raw_caa(owner, &data)
}

fn soa_record(owner: &str, serial: u32) -> Record {
    record(
        owner,
        Rdata::Soa(WireSoa {
            mname: name("ns.lab.test"),
            rname: dnskit::wire::Name::from_presentation(r"host\.master.lab.test").unwrap(),
            serial,
            refresh: 7200,
            retry: 900,
            expire: 1_209_600,
            minimum: 300,
        }),
    )
}

fn lab() -> Server {
    let mx = |owner: &str, preference, exchange: &str| {
        record(
            owner,
            Rdata::Mx {
                preference,
                exchange: name(exchange),
            },
        )
    };
    Server::zones(vec![zone(
        "lab.test",
        &[
            mx("lab.test", 20, "second.lab.test"),
            mx("lab.test", 10, "first.lab.test"),
            mx("null.lab.test", 0, "."),
            caa("lab.test", 0, "issue", b"ca.example.net; a=1"),
            caa("lab.test", 128, "Future", b"\x00\xff"),
            caa("lab.test", 1, "iodef", b""),
            a("host.lab.test", 1),
            cname("alias.lab.test", "lab.test"),
            cname("dangling.lab.test", "missing.lab.test"),
        ],
    )])
}

#[test]
fn mx_preferences_come_with_the_exchanges() {
    let server = lab();
    let mut resolver = server.resolver();
    let expected = vec![
        (10, "first.lab.test".to_string()),
        (20, "second.lab.test".to_string()),
    ];
    assert_eq!(resolver.mx_preferences("lab.test."), Ok(expected));
    assert_eq!(
        resolver.mx_preferences("null.lab.test"),
        Ok(vec![(0, ".".to_string())])
    );
    assert_eq!(resolver.mx_preferences("host.lab.test"), Ok(Vec::new()));
    assert_eq!(
        resolver.mx_preferences("missing.lab.test"),
        Err(LookupError::NoSuchDomain)
    );
}

#[test]
fn the_soa_is_that_of_the_top_of_a_zone() {
    let server = lab();
    let mut resolver = server.resolver();
    let expected = Soa {
        mname: "ns.lab.test".to_string(),
        rname: "hostmaster.lab.test".to_string(),
        serial: 1,
        refresh: 7200,
        retry: 900,
        expire: 1_209_600,
        minimum: 300,
    };
    assert_eq!(resolver.soa("lab.test"), Ok(Some(expected.clone())));
    // An alias is followed.
    assert_eq!(resolver.soa("alias.lab.test"), Ok(Some(expected)));
    assert_eq!(resolver.soa("host.lab.test"), Ok(None));
    for gone in ["missing.lab.test", "dangling.lab.test"] {
        assert_eq!(resolver.soa(gone), Err(LookupError::NoSuchDomain), "{gone}");
    }
}

#[test]
fn a_dot_in_a_mailbox_label_stays_escaped_and_two_soas_are_not_read() {
    let server = Server::start(|query, _| {
        let asked = query.questions[0].name.to_string();
        let mut answers = vec![soa_record(&asked, 7)];
        if asked == "two.lab.test." {
            answers.push(soa_record(&asked, 8));
        }
        vec![encode(&response(query, Rcode::NOERROR, answers))]
    });
    let mut resolver = server.resolver();
    let one = resolver.soa("one.lab.test").unwrap().unwrap();
    assert_eq!(one.rname, r"host\.master.lab.test");
    assert_eq!(one.serial, 7);
    assert_eq!(resolver.soa("two.lab.test"), Err(LookupError::Temporary));
}

#[test]
fn caa_records_are_read_at_the_name_only() {
    let server = lab();
    let mut resolver = server.resolver();
    let entry = |flags, tag: &str, value: &[u8]| Caa {
        flags,
        tag: tag.to_string(),
        value: value.to_vec(),
    };
    let mut records = resolver.caa("lab.test").unwrap();
    records.sort_by_key(|r| r.flags);
    let expected = vec![
        entry(0, "issue", b"ca.example.net; a=1"),
        entry(1, "iodef", b""),
        entry(128, "Future", b"\x00\xff"),
    ];
    assert_eq!(records, expected);
    assert_eq!(resolver.caa("alias.lab.test").map(|r| r.len()), Ok(3));
    // The parent has records; the tree is the caller's to climb.
    assert_eq!(resolver.caa("host.lab.test"), Ok(Vec::new()));
    for gone in ["missing.lab.test", "dangling.lab.test"] {
        assert_eq!(resolver.caa(gone), Err(LookupError::NoSuchDomain), "{gone}");
    }
}

#[test]
fn a_caa_record_that_cannot_be_read_spoils_the_set() {
    let bad: [&[u8]; 7] = [
        b"",
        b"\x00",
        b"\x00\x00value",
        b"\x00\x06issue",
        b"\x00\xffissue",
        b"\x00\x05is-ueca",
        b"\x00\x02\xc3\xa9",
    ];
    for data in bad {
        let server = Server::start(move |query, _| {
            let asked = query.questions[0].name.to_string();
            let answers = vec![
                caa(&asked, 0, "issue", b"ca.example.net"),
                raw_caa(&asked, data),
            ];
            vec![encode(&response(query, Rcode::NOERROR, answers))]
        });
        assert_eq!(
            server.resolver().caa("lab.test"),
            Err(LookupError::Temporary),
            "{data:?}"
        );
    }
}

#[test]
fn a_failure_is_not_an_absence() {
    let server =
        Server::start(|query, _| vec![encode(&response(query, Rcode::SERVFAIL, Vec::new()))]);
    let mut resolver = server.resolver();
    assert_eq!(
        resolver.mx_preferences("lab.test"),
        Err(LookupError::Temporary)
    );
    assert_eq!(resolver.soa("lab.test"), Err(LookupError::Temporary));
    assert_eq!(resolver.caa("lab.test"), Err(LookupError::Temporary));
    assert_eq!(resolver.soa("bad..name"), Err(LookupError::BadName));
    assert_eq!(resolver.caa("bad..name"), Err(LookupError::BadName));
}
