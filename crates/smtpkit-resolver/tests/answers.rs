//! What the resolver returns for well-behaved answers.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use common::{Server, a, cname, encode, name, record, response, zone};
use dnskit::wire::{Rcode, Rdata, Type};
use smtpkit::lookup::{Lookup, LookupError};

fn lab() -> Server {
    let mx = |preference, exchange: &str| {
        record(
            "lab.test",
            Rdata::Mx {
                preference,
                exchange: name(exchange),
            },
        )
    };
    Server::zones(vec![zone(
        "lab.test",
        &[
            record(
                "lab.test",
                Rdata::Txt(vec![b"v=spf1 ".to_vec(), b"-all".to_vec()]),
            ),
            mx(20, "second.lab.test"),
            mx(10, "First.lab.test"),
            record(
                "null.lab.test",
                Rdata::Mx {
                    preference: 0,
                    exchange: name("."),
                },
            ),
            a("host.lab.test", 1),
            a("host.lab.test", 2),
            record(
                "host.lab.test",
                Rdata::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ),
            cname("alias.lab.test", "host.lab.test"),
            cname("dangling.lab.test", "missing.lab.test"),
            record("lab.test", Rdata::Ns(name("NS1.host.test"))),
            record("lab.test", Rdata::Ns(name("ns2.host.test"))),
        ],
    )])
}

#[test]
fn txt_joins_character_strings() {
    let server = lab();
    assert_eq!(
        server.resolver().txt("LAB.test."),
        Ok(vec![b"v=spf1 -all".to_vec()])
    );
}

#[test]
fn addresses_and_mx_in_preference_order() {
    let server = lab();
    let mut resolver = server.resolver();
    let both = vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
    assert_eq!(resolver.ipv4("host.lab.test"), Ok(both.clone()));
    assert_eq!(resolver.ipv4("alias.lab.test"), Ok(both));
    assert_eq!(
        resolver.ipv6("host.lab.test"),
        Ok(vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)])
    );
    assert_eq!(
        resolver.mx("lab.test"),
        Ok(vec![
            "First.lab.test".to_string(),
            "second.lab.test".to_string()
        ])
    );
    assert_eq!(resolver.mx("null.lab.test"), Ok(vec![".".to_string()]));
}

#[test]
fn name_servers_are_returned() {
    let server = lab();
    let mut resolver = server.resolver();
    let mut servers = resolver.name_servers("LAB.test.").unwrap();
    servers.sort();
    assert_eq!(servers, ["NS1.host.test", "ns2.host.test"]);
    // A name inside the zone has none, and that is an answer; a name that does not exist is not.
    assert_eq!(resolver.name_servers("host.lab.test"), Ok(vec![]));
    assert_eq!(
        resolver.name_servers("missing.lab.test"),
        Err(LookupError::NoSuchDomain)
    );
    assert_eq!(
        resolver.name_servers("bad..name"),
        Err(LookupError::BadName)
    );
}

#[test]
fn ptr_asks_the_reverse_name() {
    let ptr = |owner: &str, target: &str| record(owner, Rdata::Ptr(name(target)));
    let v6_owner = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
    let server = Server::zones(vec![
        zone(
            "2.0.192.in-addr.arpa",
            &[ptr("7.2.0.192.in-addr.arpa", "seven.lab.test")],
        ),
        zone("8.b.d.0.1.0.0.2.ip6.arpa", &[ptr(v6_owner, "six.lab.test")]),
    ]);
    let mut resolver = server.resolver();
    assert_eq!(
        resolver.ptr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
        Ok(vec!["seven.lab.test".to_string()])
    );
    assert_eq!(
        resolver.ptr(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
        Ok(vec!["six.lab.test".to_string()])
    );
    assert_eq!(
        resolver.ptr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8))),
        Err(LookupError::NoSuchDomain)
    );
}

#[test]
fn nxdomain_and_nodata_differ() {
    let server = lab();
    let mut resolver = server.resolver();
    assert_eq!(resolver.txt("host.lab.test"), Ok(Vec::new()));
    assert_eq!(
        resolver.txt("missing.lab.test"),
        Err(LookupError::NoSuchDomain)
    );
    assert_eq!(
        resolver.ipv4("dangling.lab.test"),
        Err(LookupError::NoSuchDomain)
    );
}

#[test]
fn partial_cname_chain_is_followed_by_more_queries() {
    let server = Server::start(|query, _| {
        let answers = match query.questions[0].name.to_string().as_str() {
            "a.lab.test." => vec![cname("a.lab.test", "b.lab.test")],
            "b.lab.test." => vec![cname("b.lab.test", "c.lab.test")],
            _ => vec![a("c.lab.test", 3)],
        };
        vec![encode(&response(query, Rcode::NOERROR, answers))]
    });
    assert_eq!(
        server.resolver().ipv4("a.lab.test"),
        Ok(vec![Ipv4Addr::new(192, 0, 2, 3)])
    );
    assert_eq!(server.seen().len(), 3);
}

/// A server that answers `hopN` with a CNAME to `hopN+1`, up to `hop{last}` which has an address.
fn hops(last: u32) -> Server {
    Server::start(move |query, _| {
        let asked = query.questions[0].name.to_string();
        let number: u32 = asked
            .trim_start_matches("hop")
            .trim_end_matches(".lab.test.")
            .parse()
            .unwrap();
        let owner = format!("hop{number}.lab.test");
        let answer = if number < last {
            cname(&owner, &format!("hop{}.lab.test", number + 1))
        } else {
            a(&owner, 9)
        };
        vec![encode(&response(query, Rcode::NOERROR, vec![answer]))]
    })
}

#[test]
fn cname_chains_are_bounded_across_queries() {
    assert_eq!(
        hops(8).resolver().ipv4("hop0.lab.test"),
        Ok(vec![Ipv4Addr::new(192, 0, 2, 9)])
    );
    let server = hops(9);
    assert_eq!(
        server.resolver().ipv4("hop0.lab.test"),
        Err(LookupError::Temporary)
    );
    assert_eq!(server.seen().len(), 9);
}

#[test]
fn cname_loop_is_temporary() {
    let server = Server::start(|query, _| {
        let answer = if query.questions[0].name.to_string() == "a.lab.test." {
            cname("a.lab.test", "b.lab.test")
        } else {
            cname("b.lab.test", "a.lab.test")
        };
        vec![encode(&response(query, Rcode::NOERROR, vec![answer]))]
    });
    assert_eq!(
        server.resolver().ipv4("a.lab.test"),
        Err(LookupError::Temporary)
    );
    assert_eq!(server.seen().len(), 2);
}

#[test]
fn records_of_other_names_and_types_are_not_read() {
    let server = Server::start(|query, _| {
        let asked = query.questions[0].name.to_string();
        let answers = vec![
            a("other.lab.test", 66),
            record(&asked, Rdata::Txt(vec![b"not an address".to_vec()])),
        ];
        vec![encode(&response(query, Rcode::NOERROR, answers))]
    });
    assert_eq!(server.resolver().ipv4("host.lab.test"), Ok(Vec::new()));
}

#[test]
fn referral_is_temporary() {
    let server = Server::start(|query, _| {
        let mut reply = response(query, Rcode::NOERROR, Vec::new());
        reply.authority = vec![record("lab.test", Rdata::Ns(name("ns.lab.test")))];
        vec![encode(&reply)]
    });
    assert_eq!(
        server.resolver().ipv4("host.lab.test"),
        Err(LookupError::Temporary)
    );
}

#[test]
fn escapes_are_read_and_bad_names_are_not_sent() {
    // Answers with the first label of the name asked, so the test sees the octets that went out.
    let server = Server::start(|query, _| {
        let asked = query.questions[0].name.clone();
        let first = asked.labels().next().unwrap().to_vec();
        let mut answer = record("lab.test", Rdata::Txt(vec![first]));
        answer.name = asked;
        vec![encode(&response(query, Rcode::NOERROR, vec![answer]))]
    });
    let mut resolver = server.resolver();
    assert_eq!(
        resolver.txt(r"a\.b\032c.lab.test"),
        Ok(vec![b"a.b c".to_vec()])
    );
    let long_label = format!("{}.test", "x".repeat(64));
    let long_name = "abcdefgh.".repeat(29);
    for bad in [
        "",
        "..",
        "a..test",
        ".test",
        "caf\u{e9}.test",
        "a\nb.test",
        r"a\",
        r"a\25.test",
        r"a\256.test",
        &long_label,
        &long_name,
    ] {
        assert_eq!(resolver.txt(bad), Err(LookupError::BadName), "{bad:?}");
    }
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].query.header.rd);
    assert_eq!(seen[0].query.questions[0].qtype, Type::TXT);
}
