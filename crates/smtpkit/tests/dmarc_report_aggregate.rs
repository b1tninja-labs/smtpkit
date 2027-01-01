//! Aggregate reports from real evaluations over records in memory, destinations, and hostile input.

use std::net::IpAddr;

use mxkit::message::multipart::{Entity, EntityLimits};
use smtpkit::dmarc::{Author, Evaluation, Identifiers, Spf as CheckedSpf, SpfResult, evaluate};
use smtpkit::dmarc_report::{
    Address, Aggregator, Disposition, Dkim, DkimResult, MAX_DKIM, MAX_ROWS, Metadata, Observation,
    ObserveError, OverrideType, Reason, ReportError, Spf, destinations,
};
use smtpkit::lookup::MemoryLookup;

fn dns() -> MemoryLookup {
    let mut dns = MemoryLookup::default();
    dns.add_txt(
        "_dmarc.example.com",
        "v=DMARC1; p=reject; sp=none; rua=mailto:dmarc-feedback@example.com",
    );
    dns.add_txt("_dmarc.quiet.example", "v=DMARC1; p=none");
    dns
}

fn evaluated(dns: &mut MemoryLookup, from: &str, spf: SpfResult, dkim: &[&str]) -> Evaluation {
    let identifiers = Identifiers {
        spf: Some(CheckedSpf {
            result: spf,
            domain: from,
        }),
        dkim_pass: dkim,
        dkim_temperror: &[],
    };
    evaluate(dns, Author::Domain(from), &identifiers)
}

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn message<'a>(
    evaluation: &'a Evaluation,
    source: &str,
    disposition: Disposition,
) -> Observation<'a> {
    Observation {
        evaluation,
        source_ip: address(source),
        envelope_from: Some("example.com"),
        envelope_to: None,
        disposition,
        reasons: &[],
        dkim: &[],
        spf: Some(Spf {
            domain: "example.com",
            result: SpfResult::Fail,
        }),
    }
}

fn metadata(email: &Address) -> Metadata<'_> {
    Metadata {
        organization: "Sample <Reporter> & Co",
        email,
        extra_contact_info: None,
        receiver: "mail.receiver.example",
        report_id: "2024-03-27_example.com@example.org",
        begin: 302_832_000,
        end: 302_918_399,
        error: None,
        generator: Some("smtpkit"),
    }
}

#[test]
fn a_day_of_messages_becomes_the_report_of_one_domain() {
    let mut dns = dns();
    let passed = evaluated(&mut dns, "example.com", SpfResult::Fail, &["example.com"]);
    let failed = evaluated(&mut dns, "example.com", SpfResult::Fail, &[]);
    let signature = [Dkim {
        domain: "Example.com",
        selector: "abc123",
        result: DkimResult::Pass,
    }];
    let mut aggregator = Aggregator::new();
    for _ in 0..123 {
        let observation = Observation {
            dkim: &signature,
            ..message(&passed, "192.0.2.123", Disposition::Pass)
        };
        aggregator.observe(&observation).unwrap();
    }
    aggregator
        .observe(&message(&failed, "2001:db8::1", Disposition::Reject))
        .unwrap();
    assert_eq!(aggregator.domains().collect::<Vec<_>>(), ["example.com"]);
    assert_eq!(
        aggregator.rua("example.com"),
        ["mailto:dmarc-feedback@example.com"]
    );

    let email = Address::new("report_sender@example-reporter.com").unwrap();
    let report = aggregator.report("example.com", &metadata(&email)).unwrap();
    let expected = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<feedback xmlns=\"urn:ietf:params:xml:ns:dmarc-2.0\"><version>1.0</version>",
        "<report_metadata><org_name>Sample &lt;Reporter&gt; &amp; Co</org_name>",
        "<email>report_sender@example-reporter.com</email>",
        "<report_id>2024-03-27_example.com@example.org</report_id>",
        "<date_range><begin>302832000</begin><end>302918399</end></date_range>",
        "<generator>smtpkit</generator></report_metadata>",
        "<policy_published><domain>example.com</domain><p>reject</p><sp>none</sp><np>none</np>",
        "<adkim>r</adkim><aspf>r</aspf><discovery_method>treewalk</discovery_method>",
        "<testing>n</testing></policy_published>",
        "<record><row><source_ip>192.0.2.123</source_ip><count>123</count><policy_evaluated>",
        "<disposition>pass</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>",
        "<identifiers><envelope_from>example.com</envelope_from>",
        "<header_from>example.com</header_from></identifiers>",
        "<auth_results><dkim><domain>example.com</domain><selector>abc123</selector>",
        "<result>pass</result></dkim><spf><domain>example.com</domain><scope>mfrom</scope>",
        "<result>fail</result></spf></auth_results></record>",
        "<record><row><source_ip>2001:db8::1</source_ip><count>1</count><policy_evaluated>",
        "<disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>",
        "<identifiers><envelope_from>example.com</envelope_from>",
        "<header_from>example.com</header_from></identifiers>",
        "<auth_results><spf><domain>example.com</domain><scope>mfrom</scope>",
        "<result>fail</result></spf></auth_results></record></feedback>\n",
    );
    assert_eq!(report.xml(), expected);
    let name = "mail.receiver.example!example.com!302832000!302918399.xml.gz";
    assert_eq!(report.file_name(None).unwrap(), name);
    assert_eq!(report.file_name(Some("../x")), None);

    let to = destinations(&mut dns, "example.com", aggregator.rua("example.com")).to;
    let mail = report
        .message(&email, &to, 302_920_000, "1@mail.receiver.example", "=_b")
        .unwrap();
    let entity = Entity::parse(&mail, &EntityLimits::default()).unwrap();
    let value = |name: &str| entity.header.get_unique(name).unwrap().unwrap().value();
    assert_eq!(value("To"), b"dmarc-feedback@example.com");
    assert_eq!(
        value("Subject"),
        b"Report Domain: example.com Submitter: mail.receiver.example \
          Report-ID: <2024-03-27_example.com@example.org>"
    );
    assert_eq!(entity.content_type.essence(), "multipart/mixed");
    assert_eq!(entity.parts[1].content_type.essence(), "application/gzip");
    assert_eq!(
        entity.parts[1].decoded_body().unwrap().data,
        report.compressed()
    );
}

#[test]
fn what_is_not_counted() {
    let mut dns = dns();
    let failed = evaluated(&mut dns, "example.com", SpfResult::Fail, &[]);
    let mut aggregator = Aggregator::new();
    // Failing mail let through against `p=reject` needs its reason.
    let spared = message(&failed, "192.0.2.1", Disposition::None);
    assert_eq!(aggregator.observe(&spared), Err(ObserveError::Reason));
    let reasons = [Reason {
        kind: OverrideType::MailingList,
        comment: Some("list\r\n</comment>".into()),
    }];
    aggregator
        .observe(&Observation {
            reasons: &reasons,
            ..spared
        })
        .unwrap();
    // No record, and a record that asks for no reports.
    for from in ["none.example", "quiet.example"] {
        let other = evaluated(&mut dns, from, SpfResult::Fail, &[]);
        let observation = message(&other, "192.0.2.1", Disposition::None);
        assert_eq!(
            aggregator.observe(&observation),
            Err(ObserveError::NoPolicy)
        );
    }

    let email = Address::new("a@receiver.example").unwrap();
    let good = metadata(&email);
    let xml = aggregator.report("example.com", &good).unwrap();
    assert!(xml.xml().contains(
        "<reason><type>mailing_list</type><comment>list  &lt;/comment&gt;</comment></reason>"
    ));
    let error = |m: Metadata<'_>| aggregator.report("example.com", &m).unwrap_err();
    for report_id in ["", "<a>", "a b", "a@b@c"] {
        assert_eq!(error(Metadata { report_id, ..good }), ReportError::ReportId);
    }
    assert_eq!(error(Metadata { end: 0, ..good }), ReportError::Date);
    let receiver = "a/b";
    assert_eq!(error(Metadata { receiver, ..good }), ReportError::Receiver);
    assert_eq!(
        aggregator.report("quiet.example", &good).unwrap_err(),
        ReportError::Empty
    );
}

#[test]
fn a_hostile_sender_cannot_grow_a_report_without_end() {
    let mut dns = dns();
    let failed = evaluated(&mut dns, "example.com", SpfResult::Fail, &[]);
    let domains: Vec<String> = (0..1000).map(|i| format!("d{i}.example")).collect();
    let mut signatures: Vec<Dkim<'_>> = domains
        .iter()
        .map(|domain| Dkim {
            domain,
            selector: "s",
            result: DkimResult::Fail,
        })
        .collect();
    signatures.push(Dkim {
        domain: "example.com",
        selector: "last",
        result: DkimResult::Pass,
    });
    signatures.push(Dkim {
        domain: "<bad>",
        selector: "s",
        result: DkimResult::Pass,
    });
    let hostile = Observation {
        envelope_from: Some("a\"><evil>"),
        dkim: &signatures,
        ..message(&failed, "192.0.2.1", Disposition::Reject)
    };
    let mut aggregator = Aggregator::new();
    aggregator.observe(&hostile).unwrap();
    let email = Address::new("a@receiver.example").unwrap();
    let report = aggregator.report("example.com", &metadata(&email)).unwrap();
    assert_eq!(report.xml().matches("<dkim><domain>").count(), MAX_DKIM);
    // The signature that passed for the author's domain is kept, and first.
    assert!(
        report
            .xml()
            .contains("<auth_results><dkim><domain>example.com</domain><selector>last</selector>")
    );
    assert!(!report.xml().contains("evil"));
    assert!(!report.xml().contains("bad"));

    let mut aggregator = Aggregator::new();
    let row = message(&failed, "192.0.2.1", Disposition::Reject);
    let mut counted = 0;
    for i in 0..u32::try_from(MAX_ROWS).unwrap() + 10 {
        let observation = Observation {
            source_ip: IpAddr::from(i.to_be_bytes()),
            ..row
        };
        match aggregator.observe(&observation) {
            Ok(()) => counted += 1,
            Err(error) => assert_eq!(error, ObserveError::Full),
        }
    }
    assert_eq!(counted, MAX_ROWS);
    // A row already there still counts.
    let again = Observation {
        source_ip: IpAddr::from(0_u32.to_be_bytes()),
        ..row
    };
    assert_eq!(aggregator.observe(&again), Ok(()));
}

#[test]
fn an_outside_destination_has_to_agree() {
    let mut dns = MemoryLookup::default();
    let ask = |dns: &mut MemoryLookup, uris: &[&str]| {
        let uris: Vec<String> = uris.iter().map(|u| (*u).into()).collect();
        destinations(dns, "blue.example.com", &uris)
    };
    let names = |found: smtpkit::dmarc_report::Destinations| -> Vec<String> {
        found.to.iter().map(ToString::to_string).collect()
    };
    let outside = "mailto:reports@red.example.net";
    let agreement = "blue.example.com._report._dmarc.red.example.net";
    // An Organizational Domain that covers both needs no agreement.
    dns.add_txt("_dmarc.example.com", "v=DMARC1; p=none; psd=n");
    assert_eq!(
        names(ask(
            &mut dns,
            &["mailto:a@example.com", outside, "https://x/"]
        )),
        ["a@example.com"]
    );
    dns.add_txt(agreement, "v=spf1 -all");
    assert_eq!(names(ask(&mut dns, &[outside])), [""; 0]);
    dns.add_txt(agreement, "v=DMARC1");
    assert_eq!(
        names(ask(&mut dns, &[outside])),
        ["reports@red.example.net"]
    );
    // It may move the reports, on its own host only.
    dns.add_txt(agreement, "v=DMARC1; rua=mailto:other@red.example.net");
    assert_eq!(names(ask(&mut dns, &[outside])), ["other@red.example.net"]);
    dns.add_txt(agreement, "v=DMARC1; rua=mailto:v@victim.example");
    assert_eq!(names(ask(&mut dns, &[outside])), [""; 0]);

    dns.fail("blue.example.com._report._dmarc.slow.example");
    let found = ask(&mut dns, &["mailto:r@slow.example"]);
    assert_eq!(found.deferred, ["mailto:r@slow.example"]);
    assert_eq!(names(found), [""; 0]);
    let long = format!("mailto:r@{}example", "a23456789.".repeat(24));
    assert_eq!(names(ask(&mut dns, &[&long])), [""; 0]);
    let many: Vec<String> = (0..1000)
        .map(|i| format!("mailto:r{i}@example.com"))
        .collect();
    let found = destinations(&mut dns, "blue.example.com", &many);
    assert_eq!(found.to.len(), 10);
}
