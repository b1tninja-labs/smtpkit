//! The rules of RFC 7208: identities, record selection, syntax, limits, errors and hostile input.

mod spf_common;

use smtpkit::lookup::MemoryLookup;
use smtpkit::spf::SpfResult::{Fail, Neutral, None, Pass, Permerror, Softfail, Temperror};
use smtpkit::spf::{Client, Problem, SpfResult, check_helo, check_host, check_mail_from};
use spf_common::{check, ip, zone};

/// The result and problem of checking `record` as the record of `example.com` for 192.0.2.1.
fn evaluate(record: &str) -> (SpfResult, Option<Problem>) {
    let outcome = check(&mut zone(&[("example.com", record)]), "192.0.2.1");
    (outcome.result, outcome.problem)
}

#[test]
fn helo_and_mail_from_identities() {
    // Each record passes only for the sender it expects, so the identity and the domain are both checked.
    let records = [
        ("mail.example.net", "v=spf1 exists:%{l}.%{o}.ok.test"),
        ("example.com", "v=spf1 exists:%{l}.%{o}.ok.test"),
    ];
    let mut dns = zone(&records);
    let listed = "127.0.0.2".parse().unwrap();
    dns.add_ipv4("postmaster.mail.example.net.ok.test", listed);
    dns.add_ipv4("someone.example.com.ok.test", listed);
    let client = Client::new(ip("192.0.2.1"), "mail.example.net");

    assert_eq!(check_helo(&mut dns, &client).result, Pass);
    for mail_from in [
        "someone@example.com",
        "@relay.example,@other.example:someone@example.com",
    ] {
        assert_eq!(
            check_mail_from(&mut dns, &client, mail_from).result,
            Pass,
            "{mail_from}"
        );
    }
    // The null reverse-path (§2.4).
    assert_eq!(check_mail_from(&mut dns, &client, "").result, Pass);
    // No local-part (§4.3).
    let outcome = check_host(&mut dns, &client, "mail.example.net", "mail.example.net");
    assert_eq!(outcome.result, Pass);
    // The domain is what follows the last "@", and the local-part is all before it.
    dns.asked.clear();
    check_mail_from(&mut dns, &client, "\"a@nowhere.test\"@example.com");
    assert_eq!(dns.asked[0], "example.com");
}

#[test]
fn helo_that_is_not_a_multi_label_domain_is_none() {
    for helo in [
        "[192.0.2.1]",
        "[IPv6:2001:db8::1]",
        "localhost",
        "localhost.",
        "a..example.com",
        ".example.com",
        "exa mple.com",
        "",
    ] {
        let mut dns = zone(&[(helo, "v=spf1 -all")]);
        let client = Client::new(ip("192.0.2.1"), helo);
        assert_eq!(check_helo(&mut dns, &client).result, None, "{helo}");
        assert_eq!(dns.asked.len(), 0, "{helo}");
    }
    // A label too long, and a name too long to be a sender's domain.
    for long in [format!("{}.example.com", "a".repeat(64)), "a.".repeat(1000)] {
        let mut dns = MemoryLookup::default();
        let client = Client::new(ip("192.0.2.1"), &long);
        assert_eq!(check_helo(&mut dns, &client).result, None);
        assert_eq!(dns.asked.len(), 0);
    }
}

#[test]
fn record_selection() {
    // No such domain, no record, and records that are not SPF.
    assert_eq!(
        check(&mut MemoryLookup::default(), "192.0.2.1").result,
        None
    );
    for record in ["v=spf10 -all", "v=spf1-all", "spf1 -all", " v=spf1 -all"] {
        assert_eq!(evaluate(record), (None, Option::None), "{record:?}");
    }
    assert_eq!(evaluate("V=SPF1 -all").0, Fail);
    assert_eq!(evaluate("v=spf1").0, Neutral);
    // One SPF record among others.
    let mut dns = zone(&[
        ("example.com", "google-site-verification=x"),
        ("example.com", "v=spf1 -all"),
    ]);
    assert_eq!(check(&mut dns, "192.0.2.1").result, Fail);
    // Two are an error.
    dns.add_txt("example.com", "v=spf1 +all");
    let outcome = check(&mut dns, "192.0.2.1");
    assert_eq!(
        (outcome.result, outcome.problem),
        (Permerror, Some(Problem::MultipleRecords))
    );
}

#[test]
fn qualifiers_default_and_names_without_case() {
    assert_eq!(evaluate("v=spf1 +all").0, Pass);
    assert_eq!(evaluate("v=spf1 -all").0, Fail);
    assert_eq!(evaluate("v=spf1 ~all").0, Softfail);
    assert_eq!(evaluate("v=spf1 ?all").0, Neutral);
    assert_eq!(evaluate("v=spf1   ALL   ").0, Pass);
    assert_eq!(evaluate("v=spf1 IP4:192.0.2.1 -All").0, Pass);
    let outcome = check(
        &mut zone(&[("example.com", "v=spf1 ip4:203.0.113.1")]),
        "192.0.2.1",
    );
    assert_eq!((outcome.result, outcome.mechanism), (Neutral, Option::None));
}

#[test]
fn a_syntax_error_anywhere_is_permerror() {
    for term in [
        "foo",
        "al",
        "all:example.com",
        "all/24",
        "ip4",
        "ip4:192.0.2",
        "ip4:192.0.2.1/33",
        "ip4:192.0.2.1/024",
        "ip4:192.0.2.1/",
        "ip4:192.0.2.01",
        "ip6:192.0.2.1",
        "ip6:2001:db8::/129",
        "ip4/192.0.2.1",
        "a:",
        "a/",
        "a/33",
        "a//129",
        "a/24/64",
        "a:/24",
        "a:example",
        "a:example.123",
        "a:example.-com",
        "a:example.com-",
        "mx:%{d}.",
        "include",
        "include:",
        "exists",
        "exists:%(ir).example.com",
        "exists:%{x}.example.com",
        "exists:%{d0}.example.com",
        "exists:%{d",
        "exists:%",
        "exists:%{c}.example.com",
        "exists:%{r}.example.com",
        "exists:%{t}.example.com",
        "exists:%{d2x}.example.com",
        "ptr/24",
        "-redirect=example.com",
        "redirect=",
        "exp=",
        "moo=%{z}",
        "=x",
        "1x=y",
        "\t-all",
        "-all\u{e9}",
        "+",
    ] {
        // After a term that matches, so the whole record has to have been read.
        let record = format!("v=spf1 +all {term}");
        assert_eq!(
            evaluate(&record),
            (Permerror, Some(Problem::Syntax)),
            "{term:?}"
        );
    }
}

#[test]
fn well_formed_terms() {
    for term in [
        "a//64",
        "a/0//0",
        "a/32//128",
        "mx:a.example.com./24",
        "a:foo/bar.example.com",
        "a:%{d}",
        "a:%{d}.example.com",
        "exists:%{ir}.%{l1r+-}._spf.%{d}",
        "exists:%%%_%-.example.com",
        "exists:%{S}.example.xn--p1ai",
        "ip6:::ffff:192.0.2.1/96",
        "ip6:2001:db8::1",
        "unknown.modifier-_=%{c}%{r}%{t}",
        "moo=",
        "moo=a moo=b",
    ] {
        let record = format!("v=spf1 -all {term}");
        assert_eq!(evaluate(&record).0, Fail, "{term}");
    }
}

#[test]
fn modifiers_appear_once() {
    for record in [
        "v=spf1 redirect=a.example redirect=b.example",
        "v=spf1 -all exp=a.example EXP=b.example",
    ] {
        assert_eq!(
            evaluate(record),
            (Permerror, Some(Problem::Syntax)),
            "{record}"
        );
    }
}

#[test]
fn redirect_is_ignored_beside_all() {
    let mut dns = zone(&[
        ("example.com", "v=spf1 redirect=other.example ?all"),
        ("other.example", "v=spf1 -all"),
    ]);
    assert_eq!(check(&mut dns, "192.0.2.1").result, Neutral);
    assert_eq!(dns.asked, ["example.com"]);
}

#[test]
fn include_results() {
    for (included, expected) in [
        ("v=spf1 +all", (Fail, Option::None)),
        ("v=spf1 -all", (Softfail, Option::None)),
        ("v=spf1 ~all", (Softfail, Option::None)),
        ("v=spf1 ?all", (Softfail, Option::None)),
        ("v=spf1 bad", (Permerror, Some(Problem::Syntax))),
        (
            "unrelated",
            (Permerror, Some(Problem::IncludeWithoutRecord)),
        ),
    ] {
        let mut dns = zone(&[
            ("example.com", "v=spf1 -include:other.example ~all"),
            ("other.example", included),
        ]);
        let outcome = check(&mut dns, "192.0.2.1");
        assert_eq!((outcome.result, outcome.problem), expected, "{included}");
    }
    let mut dns = zone(&[("example.com", "v=spf1 include:other.example -all")]);
    assert_eq!(
        check(&mut dns, "192.0.2.1").problem,
        Some(Problem::IncludeWithoutRecord)
    );
    dns.fail("other.example");
    assert_eq!(check(&mut dns, "192.0.2.1").result, Temperror);
}

#[test]
fn redirect_without_a_record_is_permerror() {
    for target in ["nowhere.example", "single", "a..example"] {
        let record = format!("v=spf1 redirect={target}.%{{h}}");
        let mut dns = zone(&[("example.com", &record)]);
        let client = Client::new(ip("192.0.2.1"), "test");
        let outcome = check_host(&mut dns, &client, "example.com", "a@example.com");
        assert_eq!(
            (outcome.result, outcome.problem),
            (Permerror, Some(Problem::RedirectWithoutRecord)),
            "{target}"
        );
    }
}

#[test]
fn dns_errors_are_temperror_except_for_ptr() {
    for record in [
        "v=spf1 a:down.example -all",
        "v=spf1 mx:down.example -all",
        "v=spf1 exists:down.example -all",
        "v=spf1 redirect=down.example",
    ] {
        let mut dns = zone(&[("example.com", record)]);
        dns.fail("down.example");
        let outcome = check(&mut dns, "192.0.2.1");
        assert_eq!(
            (outcome.result, outcome.problem),
            (Temperror, Some(Problem::Dns)),
            "{record}"
        );
    }
    // The record itself, and the address of an exchange.
    let mut dns = zone(&[("example.com", "v=spf1 mx -all")]);
    dns.add_mx("example.com", "down.example");
    dns.fail("down.example");
    assert_eq!(check(&mut dns, "192.0.2.1").result, Temperror);
    dns.fail("example.com");
    assert_eq!(check(&mut dns, "192.0.2.1").result, Temperror);

    // A name whose addresses cannot be had is skipped (§5.5).
    let mut dns = zone(&[("example.com", "v=spf1 ptr -all")]);
    dns.add_ptr(ip("192.0.2.1"), "down.example.com");
    dns.add_ptr(ip("192.0.2.1"), "up.example.com");
    dns.add_ipv4("up.example.com", "192.0.2.1".parse().unwrap());
    dns.fail("down.example.com");
    assert_eq!(check(&mut dns, "192.0.2.1").result, Pass);
}

#[test]
fn a_ptr_question_that_fails_is_not_a_void_lookup() {
    // Two void lookups follow, which is the limit: a third would be a permerror.
    let record = "v=spf1 ptr a:gone.example.com a:lost.example.com -all";
    let mut dns = zone(&[("example.com", record)]);
    dns.fail_ptr(ip("192.0.2.1"));
    assert_eq!(check(&mut dns, "192.0.2.1").result, Fail);
}

/// `count` records, each the include of the next, and the last passing.
fn chain(count: usize, term: &str) -> MemoryLookup {
    let mut dns = MemoryLookup::default();
    let name = |i: usize| {
        if i == 0 {
            "example.com".into()
        } else {
            format!("d{i}.example")
        }
    };
    for i in 0..count {
        dns.add_txt(&name(i), format!("v=spf1 {term}{}", name(i + 1)));
    }
    dns.add_txt(&name(count), "v=spf1 +all");
    dns
}

#[test]
fn ten_terms_that_query_are_the_limit_across_recursion() {
    for term in ["include:", "redirect="] {
        assert_eq!(
            check(&mut chain(10, term), "192.0.2.1").result,
            Pass,
            "{term}"
        );
        let outcome = check(&mut chain(11, term), "192.0.2.1");
        assert_eq!(
            (outcome.result, outcome.problem),
            (Permerror, Some(Problem::TooManyLookups)),
            "{term}"
        );
    }
    // A record that includes itself stops at the limit.
    let mut dns = zone(&[("example.com", "v=spf1 include:example.com")]);
    assert_eq!(
        check(&mut dns, "192.0.2.1").problem,
        Some(Problem::TooManyLookups)
    );
    assert_eq!(dns.asked.len(), 11);
}

#[test]
fn every_querying_term_counts_and_no_other() {
    let evaluate = |record: &str| {
        let mut dns = zone(&[("example.com", record)]);
        // Answers for every query, so that no lookup is void.
        dns.add_ipv4("example.com", "203.0.113.1".parse().unwrap());
        dns.add_mx("example.com", "example.com");
        dns.add_ptr(ip("192.0.2.1"), "other.test");
        dns.add_ipv4("other.test", "192.0.2.1".parse().unwrap());
        dns.add_ipv4("other.test.example.com", "203.0.113.1".parse().unwrap());
        check(&mut dns, "192.0.2.1").result
    };
    let ten = |term: &str, count: usize| vec![term; count].join(" ");
    // `%{p}` counts as well as the term that holds it.
    for (term, count) in [
        ("a", 10),
        ("mx", 10),
        ("ptr", 10),
        ("a:%{p}.example.com", 5),
    ] {
        assert_eq!(evaluate(&format!("v=spf1 {} -all", ten(term, count))), Fail);
        let over = format!("v=spf1 {} -all", ten(term, count + 1));
        assert_eq!(evaluate(&over), Permerror, "{over}");
    }
    // `exists` matches whenever its query is not void, so it is tried as the eleventh.
    let record = format!("v=spf1 {} exists:example.com -all", ten("a", 9));
    assert_eq!(evaluate(&record), Pass);
    let record = format!("v=spf1 {} exists:example.com -all", ten("a", 10));
    assert_eq!(evaluate(&record), Permerror);
    // `ip4`, `ip6` and `exp` are free.
    let free = ten("ip4:203.0.113.1 ip6:2001:db8::1", 40);
    let record = format!("v=spf1 {free} {} -all exp=why.test", ten("a", 10));
    assert_eq!(evaluate(&record), Fail);
}

#[test]
fn two_void_lookups_are_the_limit() {
    // "No such domain" and an answer with no records of the type are both void.
    for (record, expected) in [
        ("v=spf1 a:v1.test a:v2.test -all", Fail),
        ("v=spf1 a:v1.test a:v2.test a:v3.test -all", Permerror),
        (
            "v=spf1 a:empty.test mx:empty.test exists:empty.test -all",
            Permerror,
        ),
        ("v=spf1 ptr a:v1.test exists:v2.test -all", Permerror),
        ("v=spf1 ptr a:v1.test -all", Fail),
    ] {
        let mut dns = zone(&[("example.com", record), ("empty.test", "text only")]);
        let outcome = check(&mut dns, "192.0.2.1");
        assert_eq!(outcome.result, expected, "{record}");
        if expected == Permerror {
            assert_eq!(outcome.problem, Some(Problem::TooManyVoidLookups));
        }
    }
    // They count across includes.
    let mut dns = zone(&[
        ("example.com", "v=spf1 a:v1.test include:other.test -all"),
        ("other.test", "v=spf1 a:v2.test a:v3.test"),
    ]);
    assert_eq!(
        check(&mut dns, "192.0.2.1").problem,
        Some(Problem::TooManyVoidLookups)
    );
}

#[test]
fn a_term_is_void_once() {
    // An IPv6 client and exchanges with no AAAA records.
    let mut dns = zone(&[("example.com", "v=spf1 mx a:v1.test -all")]);
    for i in 0..5 {
        let name = format!("mx{i}.example.com");
        dns.add_mx("example.com", &name);
        dns.add_ipv4(&name, "192.0.2.1".parse().unwrap());
    }
    assert_eq!(check(&mut dns, "2001:db8::1").result, Fail);
}

#[test]
fn an_mx_has_at_most_ten_exchanges() {
    for (count, expected) in [(10, Pass), (11, Permerror)] {
        let mut dns = zone(&[("example.com", "v=spf1 mx -all")]);
        for i in 0..count {
            let name = format!("mx{i}.example.com");
            dns.add_mx("example.com", &name);
            dns.add_ipv4(&name, "192.0.2.1".parse().unwrap());
        }
        let outcome = check(&mut dns, "192.0.2.1");
        assert_eq!(outcome.result, expected, "{count}");
    }
}

#[test]
fn no_implicit_or_null_mx() {
    let mut dns = zone(&[("example.com", "v=spf1 mx -all")]);
    dns.add_ipv4("example.com", "192.0.2.1".parse().unwrap());
    assert_eq!(check(&mut dns, "192.0.2.1").result, Fail);
    dns.add_mx("example.com", ".");
    dns.asked.clear();
    assert_eq!(check(&mut dns, "192.0.2.1").result, Fail);
    assert_eq!(dns.asked, ["example.com", "example.com"]);
}

#[test]
fn only_the_first_ten_ptr_names_are_looked_at() {
    for (before, expected) in [(9, Pass), (10, Fail)] {
        let mut dns = zone(&[("example.com", "v=spf1 ptr -all")]);
        for i in 0..before {
            dns.add_ptr(ip("192.0.2.1"), &format!("n{i}.other.test"));
        }
        dns.add_ptr(ip("192.0.2.1"), "mail.example.com");
        dns.add_ipv4("mail.example.com", "192.0.2.1".parse().unwrap());
        assert_eq!(check(&mut dns, "192.0.2.1").result, expected, "{before}");
    }
}

#[test]
fn ptr_wants_the_target_or_a_subdomain() {
    for (name, expected) in [
        ("example.com", Pass),
        ("MAIL.Example.COM.", Pass),
        ("mail.bad-example.com", Fail),
        ("com", Fail),
    ] {
        let mut dns = zone(&[("example.com", "v=spf1 ptr -all")]);
        dns.add_ptr(ip("192.0.2.1"), name);
        dns.add_ipv4(name, "192.0.2.1".parse().unwrap());
        assert_eq!(check(&mut dns, "192.0.2.1").result, expected, "{name}");
    }
}

#[test]
fn p_prefers_the_domain_then_a_subdomain() {
    let explain = |names: &[&str]| {
        let mut dns = zone(&[
            ("example.com", "v=spf1 -all exp=why.test"),
            ("why.test", "%{p}"),
        ]);
        for name in names {
            dns.add_ptr(ip("192.0.2.1"), name);
            dns.add_ipv4(name, "192.0.2.1".parse().unwrap());
        }
        check(&mut dns, "192.0.2.1").explanation.unwrap().text
    };
    assert_eq!(
        explain(&["x.test", "a.example.com", "example.com"]),
        "example.com"
    );
    assert_eq!(explain(&["x.test", "a.example.com."]), "a.example.com");
    assert_eq!(explain(&["x.test", "y.test"]), "x.test");
    assert_eq!(explain(&[]), "unknown");
}

#[test]
fn ipv6_and_ipv4_mapped_clients() {
    let mut dns = zone(&[(
        "example.com",
        "v=spf1 a//64 ip4:192.0.2.0/24 ip6:2001:db8:1::/48 -all",
    )]);
    dns.add_ipv6("example.com", "2001:db8::1".parse().unwrap());
    dns.add_ipv4("example.com", "203.0.113.1".parse().unwrap());
    for (address, expected) in [
        ("2001:db8::ffff", Pass),
        ("2001:db8:0:1::1", Fail),
        ("2001:db8:1:ffff::", Pass),
        ("2001:db8:2::", Fail),
        ("::ffff:192.0.2.9", Pass),
        ("::ffff:203.0.113.1", Pass),
        ("203.0.113.2", Fail),
    ] {
        assert_eq!(check(&mut dns, address).result, expected, "{address}");
    }
    // A zero prefix takes in the whole family and only that.
    assert_eq!(evaluate("v=spf1 ip4:203.0.113.1/0 -all").0, Pass);
    assert_eq!(evaluate("v=spf1 ip6:::/0 -all").0, Fail);
}

#[test]
fn exists_asks_for_a_records_even_for_ipv6() {
    let mut dns = zone(&[("example.com", "v=spf1 exists:yes.test -all")]);
    dns.add_ipv4("yes.test", "127.0.0.2".parse().unwrap());
    assert_eq!(check(&mut dns, "2001:db8::1").result, Pass);
}

#[test]
fn explanation_only_for_a_fail_from_the_right_record() {
    let client = Client {
        default_explanation: "default",
        ..Client::new(ip("192.0.2.1"), "mail.example.com")
    };
    let records = [
        ("why.test", "outer"),
        ("why-inner.test", "inner"),
        ("inner.test", "v=spf1 -all exp=why-inner.test"),
        (
            "include.test",
            "v=spf1 -include:pass.test -all exp=why.test",
        ),
        ("pass.test", "v=spf1 +all exp=why-inner.test"),
        ("includes-fail.test", "v=spf1 include:inner.test -all"),
        ("redirect.test", "v=spf1 exp=why.test redirect=inner.test"),
        (
            "redirect-bare.test",
            "v=spf1 exp=why.test redirect=bare.test",
        ),
        ("bare.test", "v=spf1 -all"),
        ("soft.test", "v=spf1 ~all exp=why.test"),
    ];
    let explain = |domain: &str| {
        let mut dns = zone(&records);
        check_host(&mut dns, &client, domain, "a@example.com")
            .explanation
            .map(|e| (e.text, e.domain))
    };
    let from = |text: &str, domain: &str| Some((text.to_string(), Some(domain.to_string())));
    let default = Some(("default".to_string(), Option::None));
    assert_eq!(explain("include.test"), from("outer", "include.test"));
    assert_eq!(explain("includes-fail.test"), default);
    assert_eq!(explain("redirect.test"), from("inner", "inner.test"));
    assert_eq!(explain("redirect-bare.test"), default);
    assert_eq!(explain("soft.test"), Option::None);
}

#[test]
fn an_explanation_that_cannot_be_used_gives_the_default() {
    let explain = |setup: &dyn Fn(&mut MemoryLookup)| {
        let mut dns = zone(&[("example.com", "v=spf1 -all exp=why.test")]);
        setup(&mut dns);
        let outcome = check(&mut dns, "192.0.2.1");
        assert_eq!(outcome.result, Fail);
        outcome.explanation.unwrap()
    };
    let none: [&dyn Fn(&mut MemoryLookup); 8] = [
        &|_| {},
        &|dns| dns.fail("why.test"),
        &|dns| dns.add_ipv4("why.test", "192.0.2.1".parse().unwrap()),
        &|dns| {
            dns.add_txt("why.test", "one");
            dns.add_txt("why.test", "two");
        },
        &|dns| dns.add_txt("why.test", "bad %{z}"),
        &|dns| dns.add_txt("why.test", "line\r\n250 ok"),
        &|dns| dns.add_txt("why.test", "caf\u{e9}"),
        &|dns| dns.add_txt("why.test", format!("{} %", "x".repeat(600))),
    ];
    for (index, setup) in none.iter().enumerate() {
        let explanation = explain(setup);
        assert_eq!(
            (explanation.text.as_str(), explanation.domain),
            ("", Option::None),
            "{index}"
        );
    }
    let long = explain(&|dns| dns.add_txt("why.test", "x".repeat(2000)));
    assert_eq!(long.text.len(), 512);
}

#[test]
fn macros_cannot_put_control_characters_in_an_explanation() {
    let mut dns = zone(&[
        ("example.com", "v=spf1 -all exp=why.test"),
        ("why.test", "hello %{h}"),
    ]);
    let client = Client::new(ip("192.0.2.1"), "a\r\n250 ok");
    let outcome = check_host(&mut dns, &client, "example.com", "a@example.com");
    assert_eq!(outcome.explanation.unwrap().text, "");
}

#[test]
fn explanation_only_macros_and_url_escaping() {
    let mut dns = zone(&[
        ("example.com", "v=spf1 -all exp=why.test"),
        ("why.test", "%{c} %{r} %{t} %{H}%_%%%-"),
    ]);
    let mut client = Client::new(ip("2001:db8::cb01"), "a b~c");
    client.receiver = Some("mx.example.org");
    client.timestamp = 1_700_000_000;
    let outcome = check_host(&mut dns, &client, "example.com", "a@example.com");
    assert_eq!(
        outcome.explanation.unwrap().text,
        "2001:db8::cb01 mx.example.org 1700000000 a%20b~c %%20"
    );
}

#[test]
fn a_long_expansion_loses_labels_from_the_left() {
    let mut dns = zone(&[("example.com", "v=spf1 exists:%{l}.%{l}.%{l}.test -all")]);
    let local = vec!["abcdefghi"; 20].join(".");
    let client = Client::new(ip("192.0.2.1"), "mail.example.com");
    let sender = format!("{local}@example.com");
    check_host(&mut dns, &client, "example.com", &sender);
    let asked = dns.asked.last().unwrap();
    let full = format!("{local}.{local}.{local}.test");
    assert!(full.ends_with(&format!(".{asked}")), "{asked}");
    assert!(asked.len() <= 253 && asked.len() > 243, "{}", asked.len());
}

#[test]
fn a_local_part_that_is_not_ascii_matches_nothing() {
    // RFC 8616 §4.
    let record = "v=spf1 exists:%{l}.test include:%{s}.test redirect=%{l}.test";
    let mut dns = zone(&[("example.com", record)]);
    dns.add_ipv4("j\u{fc}rgen.test", "127.0.0.2".parse().unwrap());
    let client = Client::new(ip("192.0.2.1"), "mail.example.com");
    let outcome = check_mail_from(&mut dns, &client, "j\u{fc}rgen@example.com");
    assert_eq!((outcome.result, outcome.problem), (Neutral, Option::None));
    assert_eq!(dns.asked, ["example.com"]);
}

#[test]
fn a_target_that_is_not_a_name_matches_nothing() {
    // An empty label, and a label of more than 63 octets (§4.8).
    for local in ["a..b".to_string(), "a".repeat(64)] {
        let mut dns = zone(&[("example.com", "v=spf1 a:%{l}.test -all")]);
        let client = Client::new(ip("192.0.2.1"), "mail.example.com");
        let sender = format!("{local}@example.com");
        let outcome = check_mail_from(&mut dns, &client, &sender);
        assert_eq!(outcome.result, Fail, "{local}");
        assert_eq!(dns.asked, ["example.com"]);
    }
}

#[test]
fn hostile_input_is_bounded() {
    let mut dns = zone(&[("example.com", "v=spf1 -all")]);
    let client = Client::new(ip("192.0.2.1"), "mail.example.com");
    let sender = format!("{}@example.com", "a".repeat(2000));
    let outcome = check_mail_from(&mut dns, &client, &sender);
    assert_eq!(outcome.problem, Some(Problem::SenderTooLong));
    assert_eq!(dns.asked.len(), 0);

    let record = format!("v=spf1 {}-all", "ip4:203.0.113.1 ".repeat(5000));
    assert_eq!(evaluate(&record), (Permerror, Some(Problem::Syntax)));
    // Many large macros and counts beyond any integer.
    let record = format!(
        "v=spf1 exists:{}.%{{d99999999999999999999999999}} -all",
        "%{h}".repeat(10_000)
    );
    let mut dns = zone(&[("example.com", &record)]);
    let helo = "a.".repeat(500);
    let client = Client::new(ip("192.0.2.1"), &helo);
    let outcome = check_host(&mut dns, &client, "example.com", "a@example.com");
    assert_eq!(outcome.result, Fail);
}

#[test]
fn no_record_panics() {
    // Every record of three terms drawn from pieces of the syntax, and every cut of one with multibyte characters.
    let pieces = [
        "",
        "a",
        "mx",
        "ptr",
        "all",
        "include:",
        "exists:",
        "ip4:",
        "ip6:",
        "redirect=",
        "exp=",
        "-",
        "~",
        "?",
        "+",
        ":",
        "/",
        "//",
        "=",
        ".",
        "%",
        "%{",
        "}",
        "%{d}",
        "%{ir}",
        "0",
        "33",
        "::",
        "example.com",
        "\u{fc}",
        "\0",
    ];
    let client = Client::new(ip("192.0.2.1"), "%{d}..\u{fc}");
    for one in pieces {
        for two in pieces {
            for three in pieces {
                let record = format!("v=spf1 {one}{two}{three} {three}{one}");
                let mut dns = zone(&[("example.com", &record)]);
                check_host(&mut dns, &client, "example.com", "\u{fc}@example.com");
                check_host(&mut dns, &client, "example.com", &record);
            }
        }
    }
    let record = "v=spf1 a:%{dr}.example.com/24//64 -all exp=%{p1r-}.example.com";
    for end in 0..=record.len() {
        let mut dns = zone(&[("example.com", &record[..end])]);
        check(&mut dns, "2001:db8::1");
    }
}

/// RFC 8616 section 4: U-labels become A-labels for the first lookup and in macro expansion, and a term that would
/// expand a non-ASCII local-part matches nothing.
#[test]
fn internationalized_domains_are_evaluated_as_a_labels() {
    let mut dns = MemoryLookup::default();
    dns.add_txt(
        "xn--bcher-kva.example",
        "v=spf1 exists:%{l}.local.example exists:%{o}.%{h}.of.example -all",
    );
    let both = "xn--bcher-kva.example.xn--mller-kva.example.of.example";
    dns.add_ipv4(both, "192.0.2.1".parse().unwrap());
    dns.add_ipv4("joe.local.example", "192.0.2.1".parse().unwrap());
    let client = Client::new("192.0.2.3".parse().unwrap(), "m\u{fc}ller.example");

    for sender in [
        "j\u{fc}rgen@b\u{fc}cher.example",
        "j\u{fc}rgen@B\u{dc}CHER.example",
        "j\u{fc}rgen@xn--bcher-kva.example",
    ] {
        dns.asked.clear();
        assert_eq!(
            check_mail_from(&mut dns, &client, sender).result,
            SpfResult::Pass,
            "{sender}"
        );
        assert!(format!("{:?}", dns.asked).is_ascii(), "{:?}", dns.asked);
    }
    assert_eq!(
        check_mail_from(&mut dns, &client, "joe@b\u{fc}cher.example").result,
        SpfResult::Pass
    );
    // What is not a name even so is "none".
    assert_eq!(
        check_mail_from(&mut dns, &client, "a@b\u{fc}cher\u{3002}example").result,
        SpfResult::None
    );
}
