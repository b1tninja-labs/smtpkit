//! The record and the policy it gives: RFC 9989 §4.7, §4.8, §4.10.1, §5.4 and §7.4.

mod dmarc_support;

use dmarc_support::{run, zone};
use smtpkit::dmarc::{Alignment, DmarcResult, Policy, PolicyTag, Problem, Psd, Record};

#[test]
fn sp_np_and_p_apply_as_published() {
    let record = "v=DMARC1; p=reject; sp=quarantine; np=none";
    let at = |author: &str| {
        let mut dns = zone(&[("example.com", record)]);
        dns.add_txt("mail.example.com", "exists");
        let found = run(&mut dns, author, None, &[]).policy.unwrap();
        (found.tag, found.published)
    };
    assert_eq!(at("example.com"), (PolicyTag::P, Policy::Reject));
    assert_eq!(at("mail.example.com"), (PolicyTag::Sp, Policy::Quarantine));
    assert_eq!(at("nothing.example.com"), (PolicyTag::Np, Policy::None));
}

#[test]
fn absent_np_takes_sp_and_absent_sp_takes_p() {
    let at = |record: &str| {
        let mut dns = zone(&[("example.com", record)]);
        let found = run(&mut dns, "nothing.example.com", None, &[]);
        // With no np the existence of the name does not matter and is not asked.
        assert!(!dns.asked.contains(&"nothing.example.com".to_owned()));
        let policy = found.policy.unwrap();
        (policy.tag, policy.published)
    };
    assert_eq!(
        at("v=DMARC1; p=reject; sp=none"),
        (PolicyTag::Sp, Policy::None)
    );
    assert_eq!(at("v=DMARC1; p=reject"), (PolicyTag::P, Policy::Reject));
}

#[test]
fn a_failed_existence_query_is_temperror() {
    let mut dns = zone(&[("example.com", "v=DMARC1; p=none; np=reject")]);
    dns.fail("a.example.com");
    let found = run(&mut dns, "a.example.com", None, &[]);
    assert_eq!(found.result, DmarcResult::TempError);
    assert!(found.policy.is_none());
}

#[test]
fn testing_lowers_the_policy_one_level() {
    for (p, requested) in [
        ("reject", Policy::Quarantine),
        ("quarantine", Policy::None),
        ("none", Policy::None),
    ] {
        let record = format!("v=DMARC1; p={p}; t=y");
        let mut dns = zone(&[("example.com", &record)]);
        let policy = run(&mut dns, "example.com", None, &[]).policy.unwrap();
        assert_eq!(policy.published.as_str(), p);
        assert_eq!(policy.requested, requested);
    }
}

#[test]
fn a_reject_policy_alone_quarantines() {
    let at = |record: &str, dkim: &[&str]| {
        let mut dns = zone(&[("example.com", record)]);
        run(&mut dns, "example.com", None, dkim).handling_without_other_knowledge()
    };
    assert_eq!(at("v=DMARC1; p=reject", &[]), Some(Policy::Quarantine));
    assert_eq!(at("v=DMARC1; p=none", &[]), Some(Policy::None));
    assert_eq!(at("v=DMARC1; p=quarantine; t=y", &[]), Some(Policy::None));
    assert_eq!(at("v=DMARC1; p=reject", &["example.com"]), None);
}

#[test]
fn a_bad_policy_with_a_report_address_is_p_none() {
    for record in [
        "v=DMARC1; rua=mailto:d@example.com",
        "v=DMARC1; p=bogus; rua=mailto:d@example.com!10m",
        "v=DMARC1; p=reject; sp=bogus; rua=junk, mailto:d@example.com",
        "v=DMARC1; p=reject; np=; rua=mailto:d@example.com",
    ] {
        let mut dns = zone(&[("example.com", record)]);
        let found = run(&mut dns, "a.example.com", None, &[]);
        assert_eq!(found.result, DmarcResult::Fail, "{record}");
        let policy = found.policy.unwrap();
        assert_eq!(policy.published, Policy::None, "{record}");
        assert_eq!(policy.record.rua, ["mailto:d@example.com"]);
    }
}

#[test]
fn a_bad_policy_without_a_report_address_is_not_applied() {
    for record in [
        "v=DMARC1",
        "v=DMARC1; p=bogus",
        "v=DMARC1; p=reject; sp=bogus",
        "v=DMARC1; p=reject; np=bogus; rua=not-a-uri",
        "v=DMARC1; rua=mailto:d@example.com!x",
    ] {
        let mut dns = zone(&[("example.com", record)]);
        let found = run(&mut dns, "example.com", None, &["example.com"]);
        assert_eq!(found.result, DmarcResult::PermError, "{record}");
        assert_eq!(
            found.problem,
            Some(Problem::UnusableRecord {
                domain: "example.com".into()
            })
        );
        assert!(found.policy.is_none());
    }
}

#[test]
fn records_parse_with_defaults_and_ignore_what_is_unknown() {
    let record =
        Record::parse(b"v = DMARC1 ;p=REJECT; pct=50; x; adkim=z; psd=q; future=1;").unwrap();
    assert_eq!(record.p, Some(Policy::Reject));
    assert_eq!(record.adkim, Alignment::Relaxed);
    assert_eq!(record.psd, Psd::Unknown);
    assert!(!record.testing);
    assert!(!record.invalid_subdomain_policy);
}

#[test]
fn what_is_not_a_record() {
    for text in [
        "",
        "p=reject; v=DMARC1",
        " v=DMARC1; p=reject",
        "v=dmarc1; p=reject",
        "v=DMARC1 p=reject",
        "v=DMARC1; p=reject; p=none",
        "v=DMARC1; v=DMARC1; p=none",
    ] {
        assert_eq!(Record::parse(text.as_bytes()), None, "{text:?}");
    }
    let long = format!("v=DMARC1; p=none; x={}", "a".repeat(5000));
    assert_eq!(Record::parse(long.as_bytes()), None);
}

#[test]
fn hostile_records_do_not_panic() {
    let seed = b"v=DMARC1; p=reject; rua=mailto:a@b.c!1k,; ruf=:; fo=1\xff\0=;=; sp";
    for end in 0..=seed.len() {
        for at in 0..end {
            let mut text = seed[..end].to_vec();
            text[at] = seed[(at * 7 + end) % seed.len()];
            let _ = Record::parse(&text);
        }
    }
}
