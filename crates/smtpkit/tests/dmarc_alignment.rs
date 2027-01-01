//! Identifier alignment: RFC 9989 §4.4, §4.10.2, §5.3.3 to §5.3.6 and Appendix B.

mod dmarc_support;

use dmarc_support::{run, spf, zone};
use smtpkit::dmarc::{
    Author, DmarcResult, Identifiers, MAX_IDENTIFIER_WALKS, Problem, Spf, SpfResult, evaluate,
};

const RELAXED: &str = "v=DMARC1; p=reject";
const STRICT: &str = "v=DMARC1; p=reject; aspf=s; adkim=s";

#[test]
fn table_1_alignment_examples() {
    for (identifier, pass) in [
        ("foo.example.com", true),
        ("news.example.com", true),
        ("foo.example.net", false),
    ] {
        let mut dns = zone(&[("example.com", RELAXED), ("example.net", RELAXED)]);
        let found = run(&mut dns, "news.example.com", None, &[identifier]);
        assert_eq!(found.result == DmarcResult::Pass, pass, "{identifier}");
    }
}

#[test]
fn appendix_b_1_spf_and_dkim_examples() {
    // (Author Domain, authenticated domain, relaxed result, strict result)
    for (author, identifier, relaxed, strict) in [
        ("example.com", "example.com", true, true),
        ("example.com", "child.example.com", true, false),
        ("child.example.com", "example.net", false, false),
        ("child.example.com", "example.com", true, false),
    ] {
        for (record, pass) in [(RELAXED, relaxed), (STRICT, strict)] {
            let zones = [("example.com", record)];
            let by_spf = run(&mut zone(&zones), author, Some(identifier), &[]);
            assert_eq!(by_spf.spf_aligned, pass, "spf {author} {identifier}");
            assert_eq!(by_spf.result == DmarcResult::Pass, pass);
            let by_dkim = run(&mut zone(&zones), author, None, &[identifier]);
            assert_eq!(by_dkim.result == DmarcResult::Pass, pass, "dkim {author}");
        }
    }
}

#[test]
fn appendix_b_3_1_both_identifiers_align() {
    let record = "v=DMARC1; p=reject; aspf=r; rua=mailto:dmarc-feedback@example.com";
    let found = run(
        &mut zone(&[("example.com", record)]),
        "example.com",
        Some("mail.example.com"),
        &["example.com"],
    );
    assert_eq!(found.result, DmarcResult::Pass);
    assert!(found.spf_aligned);
    assert_eq!(found.dkim_aligned, ["example.com"]);
}

#[test]
fn aspf_and_adkim_are_separate() {
    let zones = [("example.com", "v=DMARC1; p=reject; aspf=s")];
    let found = run(
        &mut zone(&zones),
        "example.com",
        Some("a.example.com"),
        &["b.example.com"],
    );
    assert!(!found.spf_aligned);
    assert_eq!(found.dkim_aligned, ["b.example.com"]);
}

#[test]
fn any_aligned_signature_is_a_pass_and_names_compare_without_case() {
    let found = run(
        &mut zone(&[("example.com", STRICT)]),
        "Example.COM",
        None,
        &["mailer.example.net", "EXAMPLE.com.", "not a domain"],
    );
    assert_eq!(found.result, DmarcResult::Pass);
    assert_eq!(found.dkim_aligned, ["example.com"]);
}

#[test]
fn only_an_spf_pass_authenticates() {
    for result in [
        SpfResult::None,
        SpfResult::Neutral,
        SpfResult::Fail,
        SpfResult::SoftFail,
        SpfResult::PermError,
    ] {
        let identifiers = Identifiers {
            spf: Some(Spf {
                result,
                domain: "example.com",
            }),
            ..Identifiers::default()
        };
        let mut dns = zone(&[("example.com", RELAXED)]);
        let found = evaluate(&mut dns, Author::Domain("example.com"), &identifiers);
        assert_eq!(found.result, DmarcResult::Fail, "{result:?}");
    }
}

#[test]
fn a_temporary_authentication_error_that_could_align_is_temperror() {
    let at = |spf_domain: &str, dkim: &[&str], pass: &[&str]| {
        let identifiers = Identifiers {
            spf: Some(Spf {
                result: SpfResult::TempError,
                domain: spf_domain,
            }),
            dkim_pass: pass,
            dkim_temperror: dkim,
        };
        let mut dns = zone(&[("example.com", RELAXED)]);
        evaluate(&mut dns, Author::Domain("example.com"), &identifiers)
    };
    let found = at("example.com", &[], &[]);
    assert_eq!(found.result, DmarcResult::TempError);
    assert_eq!(found.problem, Some(Problem::Authentication));
    assert!(!found.spf_aligned);
    assert_eq!(
        at("example.net", &["example.com"], &[]).result,
        DmarcResult::TempError
    );
    // Nothing that could align is in doubt, or something else already aligns.
    assert_eq!(
        at("example.net", &["example.net"], &[]).result,
        DmarcResult::Fail
    );
    assert_eq!(
        at("example.com", &[], &["example.com"]).result,
        DmarcResult::Pass
    );
}

#[test]
fn a_dns_failure_in_an_identifier_walk_is_temperror_unless_another_aligns() {
    let records = [("example.com", RELAXED)];
    let mut dns = zone(&records);
    dns.fail("_dmarc.a.example.com");
    let found = run(&mut dns, "example.com", None, &["a.example.com"]);
    assert_eq!(found.result, DmarcResult::TempError);
    assert_eq!(found.problem, Some(Problem::Dns));
    assert!(found.policy.is_some());

    let mut dns = zone(&records);
    dns.fail("_dmarc.a.example.com");
    let both = ["a.example.com", "example.com"];
    let found = run(&mut dns, "example.com", None, &both);
    assert_eq!(found.result, DmarcResult::Pass);
}

#[test]
fn identifiers_outside_the_organizational_domain_cost_no_queries() {
    let mut dns = zone(&[("example.com", RELAXED)]);
    let names: Vec<String> = (0..100).map(|i| format!("a{i}.example.net")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let found = run(&mut dns, "example.com", Some("notexample.com"), &names);
    assert_eq!(found.result, DmarcResult::Fail);
    assert_eq!(dns.asked, ["_dmarc.example.com", "_dmarc.com"]);
}

#[test]
fn identifier_walks_are_bounded() {
    let names: Vec<String> = (0..=MAX_IDENTIFIER_WALKS)
        .map(|i| format!("a{i}.example.com"))
        .collect();
    let mut names: Vec<&str> = names.iter().map(String::as_str).collect();
    // Every one is a different Organizational Domain, so none aligns.
    let mut dns = zone(&[("example.com", RELAXED)]);
    for name in &names {
        dns.add_txt(&format!("_dmarc.{name}"), "v=DMARC1; p=none; psd=n");
    }
    let found = run(&mut dns, "example.com", None, &names);
    assert_eq!(found.result, DmarcResult::PermError);
    assert_eq!(found.problem, Some(Problem::TooManyIdentifiers));
    assert_eq!(dns.asked.len(), 2 + MAX_IDENTIFIER_WALKS);
    // An identifier that needs no walk still counts.
    names.push("example.com");
    let found = run(&mut dns, "example.com", None, &names);
    assert_eq!(found.result, DmarcResult::Pass);
}

#[test]
fn a_delegated_organizational_domain_does_not_align_with_its_parent() {
    // §11.8, with erratum 9295: psd=n at mail.example.com separates it from evil.example.com.
    let mut dns = zone(&[
        ("example.com", RELAXED),
        ("mail.example.com", "v=DMARC1; p=reject; psd=n"),
    ]);
    let identifiers = Identifiers {
        spf: Some(spf("evil.example.com")),
        ..Identifiers::default()
    };
    let found = evaluate(&mut dns, Author::Domain("a.mail.example.com"), &identifiers);
    assert_eq!(found.result, DmarcResult::Fail);
}
