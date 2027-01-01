//! The examples RFC 7208 gives.

mod spf_common;

use smtpkit::lookup::MemoryLookup;
use smtpkit::spf::SpfResult::{Fail, Pass};
use smtpkit::spf::{Client, check_host};
use spf_common::{check, ip, zone};

/// The DNS setup of Appendix A.
fn appendix_a(record: &str) -> MemoryLookup {
    let mut dns = zone(&[("example.com", record)]);
    let a = |text: &str| text.parse().unwrap();
    dns.add_mx("example.com", "mail-a.example.com");
    dns.add_mx("example.com", "mail-b.example.com");
    dns.add_mx("example.org", "mail-c.example.org");
    for (name, address) in [
        ("example.com", "192.0.2.10"),
        ("example.com", "192.0.2.11"),
        ("amy.example.com", "192.0.2.65"),
        ("bob.example.com", "192.0.2.66"),
        ("mail-a.example.com", "192.0.2.129"),
        ("mail-b.example.com", "192.0.2.130"),
        ("mail-c.example.org", "192.0.2.140"),
    ] {
        dns.add_ipv4(name, a(address));
    }
    for (address, name) in [
        ("192.0.2.10", "example.com."),
        ("192.0.2.11", "example.com."),
        ("192.0.2.65", "amy.example.com."),
        ("192.0.2.66", "bob.example.com."),
        ("192.0.2.129", "mail-a.example.com."),
        ("192.0.2.130", "mail-b.example.com."),
        ("192.0.2.140", "mail-c.example.org."),
        // The rogue reverse zone.
        ("10.0.0.4", "bob.example.com."),
    ] {
        dns.add_ptr(ip(address), name);
    }
    dns
}

#[test]
fn appendix_a1_simple_examples() {
    let everyone = [
        "192.0.2.10",
        "192.0.2.11",
        "192.0.2.65",
        "192.0.2.66",
        "192.0.2.129",
        "192.0.2.130",
        "192.0.2.140",
        "10.0.0.4",
    ];
    let cases: [(&str, &[&str]); 8] = [
        ("v=spf1 +all", &everyone),
        ("v=spf1 a -all", &["192.0.2.10", "192.0.2.11"]),
        ("v=spf1 a:example.org -all", &[]),
        ("v=spf1 mx -all", &["192.0.2.129", "192.0.2.130"]),
        ("v=spf1 mx:example.org -all", &["192.0.2.140"]),
        (
            "v=spf1 mx mx:example.org -all",
            &["192.0.2.129", "192.0.2.130", "192.0.2.140"],
        ),
        (
            "v=spf1 mx/30 mx:example.org/30 -all",
            &["192.0.2.129", "192.0.2.130", "192.0.2.140"],
        ),
        (
            "v=spf1 ip4:192.0.2.128/28 -all",
            &["192.0.2.129", "192.0.2.130", "192.0.2.140"],
        ),
    ];
    for (record, passing) in cases {
        for address in everyone {
            let expected = if passing.contains(&address) {
                Pass
            } else {
                Fail
            };
            let outcome = check(&mut appendix_a(record), address);
            assert_eq!(outcome.result, expected, "{record} {address}");
        }
    }
}

#[test]
fn appendix_a1_prefix_edges() {
    let mut dns = appendix_a("v=spf1 mx/30 mx:example.org/30 -all");
    for (address, expected) in [
        ("192.0.2.128", Pass),
        ("192.0.2.131", Pass),
        ("192.0.2.132", Fail),
        ("192.0.2.143", Pass),
        ("192.0.2.144", Fail),
    ] {
        assert_eq!(check(&mut dns, address).result, expected, "{address}");
    }
}

#[test]
fn appendix_a1_ptr() {
    let mut dns = appendix_a("v=spf1 ptr -all");
    assert_eq!(check(&mut dns, "192.0.2.65").result, Pass);
    // Valid reverse DNS, outside example.com.
    assert_eq!(check(&mut dns, "192.0.2.140").result, Fail);
    // The reverse name does not have this address.
    assert_eq!(check(&mut dns, "10.0.0.4").result, Fail);
}

#[test]
fn appendix_a2_include_and_redirect() {
    let mut dns = zone(&[
        (
            "example.org",
            "v=spf1 include:example.com include:example.net -all",
        ),
        ("example.com", "v=spf1 ip4:192.0.2.1 -all"),
        ("example.net", "v=spf1 ip4:192.0.2.2 -all"),
        ("la.example.org", "v=spf1 redirect=example.org"),
    ]);
    for (address, expected) in [
        ("192.0.2.1", Pass),
        ("192.0.2.2", Pass),
        ("192.0.2.3", Fail),
    ] {
        let client = Client::new(ip(address), "mail.example.org");
        for domain in ["example.org", "la.example.org"] {
            let outcome = check_host(&mut dns, &client, domain, "a@example.org");
            assert_eq!(outcome.result, expected, "{domain} {address}");
        }
    }
}

#[test]
fn appendix_a3_dnsbl_style() {
    let mut dns = zone(&[
        (
            "example.com",
            "v=spf1 mx include:mobile-users._spf.%{d} include:remote-users._spf.%{d} -all",
        ),
        (
            "mobile-users._spf.example.com",
            "v=spf1 exists:%{l1r+}.%{d}",
        ),
        (
            "remote-users._spf.example.com",
            "v=spf1 exists:%{ir}.%{l1r+}.%{d}",
        ),
    ]);
    // "In addition to the domain records listed above": with the two exchanges, an unlisted client makes two void
    // lookups, which is the limit.
    dns.add_mx("example.com", "mail-a.example.com");
    dns.add_ipv4("mail-a.example.com", "192.0.2.129".parse().unwrap());
    let listed = "127.0.0.2".parse().unwrap();
    // The listings are relative to the domain of the record that asks.
    dns.add_ipv4("mary.mobile-users._spf.example.com", listed);
    dns.add_ipv4("15.15.168.192.joel.remote-users._spf.example.com", listed);
    for (sender, address, expected) in [
        ("mary@example.com", "203.0.113.9", Pass),
        ("mary+tag@example.com", "203.0.113.9", Pass),
        ("joel@example.com", "192.168.15.15", Pass),
        ("joel@example.com", "192.168.15.17", Fail),
    ] {
        let client = Client::new(ip(address), "mail.example.com");
        let outcome = check_host(&mut dns, &client, "example.com", sender);
        assert_eq!(outcome.result, expected, "{sender} {address}");
    }
}

#[test]
fn appendix_a4_multiple_requirements() {
    // TXT for the type the RFC prints (erratum 4001), and a ptr target that can match (erratum 6216, reported).
    let records = [
        (
            "example.com",
            "v=spf1 -include:ip4._spf.%{d} -include:ptr._spf.%{d} +all",
        ),
        ("ip4._spf.example.com", "v=spf1 -ip4:192.0.2.0/24 +all"),
        ("ptr._spf.example.com", "v=spf1 -ptr:example.com +all"),
    ];
    for (address, name, expected) in [
        ("192.0.2.5", "a.example.com", Pass),
        ("192.0.2.5", "a.example.net", Fail),
        ("198.51.100.5", "a.example.com", Fail),
    ] {
        let mut dns = zone(&records);
        dns.add_ptr(ip(address), name);
        dns.add_ipv4(name, address.parse().unwrap());
        assert_eq!(
            check(&mut dns, address).result,
            expected,
            "{address} {name}"
        );
    }
}

/// The explanation is the one place that returns an expansion whole.
fn expand(macros: &str, address: &str) -> String {
    let mut dns = zone(&[
        ("email.example.com", "v=spf1 -all exp=why.example.com"),
        ("why.example.com", macros),
    ]);
    let client = Client::new(ip(address), "mail.example.com");
    let outcome = check_host(
        &mut dns,
        &client,
        "email.example.com",
        "strong-bad@email.example.com",
    );
    outcome.explanation.unwrap().text
}

#[test]
fn section_7_4_expansions() {
    for (macros, expected) in [
        ("%{s}", "strong-bad@email.example.com"),
        ("%{o}", "email.example.com"),
        ("%{d}", "email.example.com"),
        ("%{d4}", "email.example.com"),
        ("%{d3}", "email.example.com"),
        ("%{d2}", "example.com"),
        ("%{d1}", "com"),
        ("%{dr}", "com.example.email"),
        ("%{d2r}", "example.email"),
        ("%{l}", "strong-bad"),
        ("%{l-}", "strong.bad"),
        ("%{lr}", "strong-bad"),
        ("%{lr-}", "bad.strong"),
        ("%{l1r-}", "strong"),
        (
            "%{ir}.%{v}._spf.%{d2}",
            "3.2.0.192.in-addr._spf.example.com",
        ),
        ("%{lr-}.lp._spf.%{d2}", "bad.strong.lp._spf.example.com"),
        (
            "%{lr-}.lp.%{ir}.%{v}._spf.%{d2}",
            "bad.strong.lp.3.2.0.192.in-addr._spf.example.com",
        ),
        (
            "%{ir}.%{v}.%{l1r-}.lp._spf.%{d2}",
            "3.2.0.192.in-addr.strong.lp._spf.example.com",
        ),
        (
            "%{d2}.trusted-domains.example.net",
            "example.com.trusted-domains.example.net",
        ),
    ] {
        assert_eq!(expand(macros, "192.0.2.3"), expected, "{macros}");
    }
    assert_eq!(
        expand("%{ir}.%{v}._spf.%{d2}", "2001:db8::cb01"),
        "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com"
    );
}

#[test]
fn section_6_1_redirect() {
    let mut dns = zone(&[
        ("la.example.com", "v=spf1 redirect=_spf.example.com"),
        ("_spf.example.com", "v=spf1 mx:example.com -all"),
    ]);
    dns.add_mx("example.com", "mx.example.com");
    dns.add_ipv4("mx.example.com", "192.0.2.25".parse().unwrap());
    for (address, expected) in [("192.0.2.25", Pass), ("192.0.2.26", Fail)] {
        let client = Client::new(ip(address), "mail.example.com");
        let outcome = check_host(&mut dns, &client, "la.example.com", "a@la.example.com");
        assert_eq!(outcome.result, expected);
    }
}

#[test]
fn section_6_2_explanations() {
    let explain = |published: &str| {
        let mut dns = zone(&[
            ("example.com", "v=spf1 mx -all exp=explain._spf.%{d}"),
            ("explain._spf.example.com", published),
        ]);
        check(&mut dns, "192.0.2.3").explanation.unwrap()
    };
    let constant = "Mail from example.com should only be sent by its own servers.";
    assert_eq!(explain(constant).text, constant);
    assert_eq!(explain(constant).domain.as_deref(), Some("example.com"));
    assert_eq!(
        explain("%{i} is not one of %{d}'s designated mail servers.").text,
        "192.0.2.3 is not one of example.com's designated mail servers."
    );
    assert_eq!(
        explain("See http://%{d}/why.html?s=%{S}&i=%{I}").text,
        "See http://example.com/why.html?s=someone%40example.com&i=192.0.2.3"
    );
}

#[test]
fn section_5_2_include_in_another_administration() {
    let mut dns = zone(&[
        (
            "example.net",
            "v=spf1 include:example.com include:example.org -all",
        ),
        ("example.com", "v=spf1 -all"),
        ("example.org", "v=spf1 ip4:192.0.2.7 -all"),
    ]);
    let client = Client::new(ip("192.0.2.7"), "mail.example.net");
    // A "-all" in an included record does not end the check.
    let outcome = check_host(&mut dns, &client, "example.net", "a@example.net");
    assert_eq!(outcome.result, Pass);
    assert_eq!(outcome.mechanism.as_deref(), Some("include:example.org"));
}
