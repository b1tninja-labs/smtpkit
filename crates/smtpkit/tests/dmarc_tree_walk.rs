//! The DNS Tree Walk, policy discovery and the Organizational Domain: RFC 9989 §4.10 and Appendix B.4.

mod dmarc_support;

use dmarc_support::{run, zone};
use smtpkit::dmarc::{DmarcResult, Policy, PolicyLocation, Problem};

const R: &str = "v=DMARC1; p=reject";

#[test]
fn a_long_author_domain_takes_eight_queries() {
    let mut dns = zone(&[]);
    let found = run(&mut dns, "a.b.c.d.e.f.g.h.i.j.mail.example.com", None, &[]);
    assert_eq!(found.result, DmarcResult::None);
    assert!(found.policy.is_none());
    assert_eq!(
        dns.asked,
        [
            "_dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com",
            "_dmarc.g.h.i.j.mail.example.com",
            "_dmarc.h.i.j.mail.example.com",
            "_dmarc.i.j.mail.example.com",
            "_dmarc.j.mail.example.com",
            "_dmarc.mail.example.com",
            "_dmarc.example.com",
            "_dmarc.com",
        ]
    );
}

#[test]
fn a_domain_of_eight_labels_or_fewer_is_walked_label_by_label() {
    let mut dns = zone(&[]);
    run(&mut dns, "a.b.c.d.e.f.example.com", None, &[]);
    assert_eq!(dns.asked.len(), 8);
    assert_eq!(dns.asked[1], "_dmarc.b.c.d.e.f.example.com");
}

#[test]
fn the_organizational_domain_has_the_fewest_labels() {
    // §4.10.2: records at mail.example.com and example.com make example.com the Organizational Domain.
    let mut dns = zone(&[("mail.example.com", "v=DMARC1; p=none"), ("example.com", R)]);
    let found = run(&mut dns, "a.mail.example.com", None, &[]);
    let policy = found.policy.unwrap();
    assert_eq!(policy.domain, "example.com");
    assert_eq!(policy.location, PolicyLocation::OrganizationalDomain);
    assert_eq!(policy.published, Policy::Reject);
    assert_eq!(found.result, DmarcResult::Fail);
}

#[test]
fn psd_n_marks_the_organizational_domain_and_ends_the_walk() {
    let mut dns = zone(&[
        ("mail.example.com", "v=DMARC1; p=quarantine; psd=n"),
        ("example.com", R),
    ]);
    let found = run(&mut dns, "a.mail.example.com", None, &[]);
    assert_eq!(found.policy.unwrap().domain, "mail.example.com");
    assert_eq!(
        dns.asked,
        ["_dmarc.a.mail.example.com", "_dmarc.mail.example.com"]
    );
}

#[test]
fn below_a_public_suffix_the_public_suffix_policy_applies() {
    // §4.10.2: only _dmarc.com, with psd=y, makes example.com the Organizational Domain.
    let mut dns = zone(&[("com", "v=DMARC1; p=reject; sp=quarantine; psd=y")]);
    let found = run(&mut dns, "a.mail.example.com", None, &["example.com"]);
    assert_eq!(found.result, DmarcResult::Pass);
    let policy = found.policy.unwrap();
    assert_eq!(policy.domain, "com");
    assert_eq!(policy.location, PolicyLocation::PublicSuffixDomain);
    assert_eq!(policy.published, Policy::Quarantine);
}

#[test]
fn a_child_of_a_public_suffix_is_its_own_organizational_domain() {
    let records = [("bank.example", "v=DMARC1; p=reject; psd=y")];
    let found = run(
        &mut zone(&records),
        "giant.bank.example",
        None,
        &["bank.example"],
    );
    assert_eq!(found.result, DmarcResult::Fail);
    assert_eq!(
        found.policy.unwrap().location,
        PolicyLocation::PublicSuffixDomain
    );
}

#[test]
fn a_public_suffix_that_sends_mail_is_its_own_organizational_domain() {
    let mut dns = zone(&[("bank.example", "v=DMARC1; p=reject; psd=y")]);
    let found = run(&mut dns, "bank.example", None, &["bank.example"]);
    assert_eq!(found.result, DmarcResult::Pass);
    assert_eq!(found.policy.unwrap().location, PolicyLocation::AuthorDomain);
}

#[test]
fn appendix_b_4_1_simple_example() {
    let mut dns = zone(&[("example.com", R), ("signing.example.com", R)]);
    let found = run(
        &mut dns,
        "example.com",
        Some("example.com"),
        &["signing.example.com"],
    );
    assert_eq!(found.result, DmarcResult::Pass);
    assert!(found.spf_aligned);
    assert_eq!(found.dkim_aligned, ["signing.example.com"]);
    assert_eq!(found.policy.unwrap().location, PolicyLocation::AuthorDomain);
    // Each name is asked about once.
    assert_eq!(
        dns.asked,
        [
            "_dmarc.example.com",
            "_dmarc.com",
            "_dmarc.signing.example.com"
        ]
    );
}

#[test]
fn appendix_b_4_2_deep_example() {
    let mut dns = zone(&[("example.com", R), ("signing.example.com", R)]);
    let found = run(
        &mut dns,
        "a.b.c.d.e.f.g.h.i.j.k.example.com",
        Some("example.com"),
        &["signing.example.com"],
    );
    assert_eq!(found.result, DmarcResult::Pass);
    assert!(found.spf_aligned);
    assert_eq!(found.dkim_aligned, ["signing.example.com"]);
    let policy = found.policy.unwrap();
    assert_eq!(policy.domain, "example.com");
    assert_eq!(policy.location, PolicyLocation::OrganizationalDomain);
    assert_eq!(dns.asked[1], "_dmarc.g.h.i.j.k.example.com");
}

#[test]
fn appendix_b_4_3_public_suffix_example() {
    let mut dns = zone(&[
        ("bank.example", "v=DMARC1; p=reject; psd=y"),
        ("giant.bank.example", "v=DMARC1; p=quarantine"),
    ]);
    let found = run(
        &mut dns,
        "giant.bank.example",
        Some("mail.giant.bank.example"),
        &["mail.mega.bank.example"],
    );
    assert_eq!(found.result, DmarcResult::Pass);
    assert!(found.spf_aligned);
    assert_eq!(found.dkim_aligned.len(), 0);
    assert_eq!(found.policy.unwrap().domain, "giant.bank.example");
}

#[test]
fn several_records_at_a_name_are_all_discarded() {
    let mut dns = zone(&[
        ("mail.example.com", "v=DMARC1; p=none"),
        ("mail.example.com", "v=DMARC1; p=quarantine"),
        ("example.com", R),
    ]);
    let found = run(&mut dns, "mail.example.com", None, &[]);
    assert_eq!(found.policy.unwrap().domain, "example.com");
}

#[test]
fn other_txt_records_at_the_name_are_ignored() {
    let mut dns = zone(&[
        ("example.com", "v=spf1 -all"),
        ("example.com", "V=DMARC10; p=none"),
        ("example.com", R),
    ]);
    let found = run(&mut dns, "example.com", None, &[]);
    assert_eq!(found.policy.unwrap().published, Policy::Reject);
}

#[test]
fn a_dns_failure_is_temperror_not_the_parent_policy() {
    let mut dns = zone(&[("example.com", R)]);
    dns.fail("_dmarc.mail.example.com");
    let found = run(&mut dns, "mail.example.com", None, &["example.com"]);
    assert_eq!(found.result, DmarcResult::TempError);
    assert_eq!(found.problem, Some(Problem::Dns));
    assert!(found.policy.is_none());
    assert_eq!(dns.asked.len(), 1);
}

#[test]
fn a_name_too_long_to_prefix_is_walked_from_its_parents() {
    let long = format!(
        "{0}.{0}.{0}.{1}.example.com",
        "a".repeat(63),
        "b".repeat(49)
    );
    assert_eq!(long.len(), 253);
    let mut dns = zone(&[("example.com", R)]);
    let found = run(&mut dns, &long, None, &[]);
    assert_eq!(found.policy.unwrap().domain, "example.com");
    assert!(dns.asked.iter().all(|name| name.len() <= 253));
}
