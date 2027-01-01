//! The reporting record, the JSON report and the message, on RFC 8460's examples and on hostile input.

use mxkit::message::multipart::{Entity, EntityLimits};
use smtpkit::lookup::{LookupError, MemoryLookup};
use smtpkit::tlsrpt::{
    Address, Collector, Destination, FailureDetail, MAX_DETAILS, MAX_POLICIES, MAX_RUA, Metadata,
    Policy, PolicyType, ReportError, ResultType, TlsRptRecord, discover,
};

#[test]
fn records() {
    let mail = |a: &str| Destination::Mail(Address::new(a).unwrap());
    let record = TlsRptRecord::parse(b"v=TLSRPTv1;rua=mailto:reports@example.com").unwrap();
    assert_eq!(record.rua, [mail("reports@example.com")]);
    let record = TlsRptRecord::parse(
        b"v=TLSRPTv1; x=1; rua=https://reporting.example.com/v1/tlsrpt?a=b , mailto:a@b.example, ftp://x ;",
    )
    .unwrap();
    assert_eq!(
        record.rua,
        [
            Destination::Https("https://reporting.example.com/v1/tlsrpt?a=b".into()),
            mail("a@b.example"),
        ]
    );
    for good in ["https://[2001:db8::1]:8443/r", "HTTPS://h.example"] {
        let text = format!("v=TLSRPTv1;rua={good}");
        assert!(TlsRptRecord::parse(text.as_bytes()).is_some(), "{good}");
    }
    for bad in [
        "",
        "v=TLSRPTv1",
        "v=TLSRPTv1;",
        "v=TLSRPTv2;rua=mailto:a@b.example",
        "rua=mailto:a@b.example",
        "v=TLSRPTv1;rua=",
        "v=TLSRPTv1;rua=http://h.example",
        "v=TLSRPTv1;rua=https://",
        "v=TLSRPTv1;rua=https://user@h.example/",
        "v=TLSRPTv1;rua=https://h.example:99999/",
        "v=TLSRPTv1;rua=https://[::1/",
        "v=TLSRPTv1;rua=https://h.example/a b",
        "v=TLSRPTv1;rua=https://h.example/!",
        "v=TLSRPTv1;rua=https://h.example/\r\n",
        "v=TLSRPTv1;rua=mailto:a@b.example%0d%0a",
        "v=TLSRPTv1;;rua=mailto:a@b.example",
        "v=TLSRPTv1;x;rua=mailto:a@b.example",
    ] {
        assert_eq!(TlsRptRecord::parse(bad.as_bytes()), None, "{bad:?}");
    }
    let many = format!("v=TLSRPTv1;rua={}", "mailto:a@b.example,".repeat(100));
    assert_eq!(
        TlsRptRecord::parse(many.as_bytes()).unwrap().rua.len(),
        MAX_RUA
    );
    let long = format!("v=TLSRPTv1;rua=mailto:a@b.example;x={}", "y".repeat(5000));
    assert_eq!(TlsRptRecord::parse(long.as_bytes()), None);

    let mut dns = MemoryLookup::default();
    let name = "_smtp._tls.example.com";
    dns.add_txt(name, "v=TLSRPTv1;rua=mailto:a@b.example");
    dns.add_txt(name, "v=spf1 -all");
    assert!(discover(&mut dns, "Example.com.").unwrap().is_some());
    assert_eq!(discover(&mut dns, "none.example"), Ok(None));
    assert_eq!(discover(&mut dns, "a b"), Err(LookupError::BadName));
    dns.add_txt(name, "v=TLSRPTv1;rua=mailto:c@d.example");
    assert_eq!(discover(&mut dns, "example.com"), Ok(None));
}

fn sts() -> Policy {
    Policy {
        kind: PolicyType::Sts,
        strings: vec!["version: STSv1".into(), "mode: testing".into()],
        mx_host: vec!["*.mail.company-y.example".into()],
    }
}

fn expired() -> FailureDetail {
    FailureDetail {
        sending_mta_ip: Some("2001:db8:abcd:12::1".parse().unwrap()),
        receiving_mx_hostname: Some("mx1.mail.company-y.example".into()),
        receiving_mx_helo: Some("say \"hi\"\\\u{1}\u{ffff}".into()),
        receiving_ip: Some("203.0.113.56".parse().unwrap()),
        ..FailureDetail::new(ResultType::CertificateExpired)
    }
}

fn example() -> Collector {
    let mut collector = Collector::new("Company-Y.example").unwrap();
    for _ in 0..5326 {
        collector.session(&sts(), &[]);
    }
    collector.session(&sts(), &[expired()]);
    let second = FailureDetail::new(ResultType::StartTlsNotSupported);
    collector.session(&sts(), &[expired(), second]);
    collector
}

fn metadata(contact: &Address) -> Metadata<'_> {
    Metadata {
        organization: "Company-X",
        contact,
        report_id: "5065427c-23d3@company-x.example",
        start: 1_459_468_800,
        end: 1_459_555_199,
    }
}

#[test]
fn the_report_and_its_message() {
    let contact = Address::new("sts-reporting@company-x.example").unwrap();
    let report = example().report(&metadata(&contact)).unwrap();
    let expected = concat!(
        r#"{"organization-name":"Company-X","date-range":{"start-datetime":"2016-04-01T00:00:00Z","#,
        r#""end-datetime":"2016-04-01T23:59:59Z"},"contact-info":"sts-reporting@company-x.example","#,
        r#""report-id":"5065427c-23d3@company-x.example","policies":[{"policy":{"policy-type":"sts","#,
        r#""policy-string":["version: STSv1","mode: testing"],"policy-domain":"company-y.example","#,
        r#""mx-host":["*.mail.company-y.example"]},"summary":{"total-successful-session-count":5326,"#,
        r#""total-failure-session-count":2},"failure-details":[{"result-type":"starttls-not-supported","#,
        r#""failed-session-count":1},{"result-type":"certificate-expired","#,
        r#""sending-mta-ip":"2001:db8:abcd:12::1","receiving-mx-hostname":"mx1.mail.company-y.example","#,
        r#""receiving-mx-helo":"say \"hi\"\\\u0001"#,
        "\u{fffd}",
        r#"","receiving-ip":"203.0.113.56","failed-session-count":2}]}]}"#,
    );
    assert_eq!(report.json(), expected);
    assert_eq!(
        report.file_name(Some("001")).unwrap(),
        "company-x.example!company-y.example!1459468800!1459555199!001.json.gz"
    );
    assert_eq!(report.file_name(Some("a!b")), None);

    let to = Address::new("tlsrpt@company-y.example").unwrap();
    let message = report
        .message(&contact, &to, 1_459_580_000, "1@company-x.example", "=_b")
        .unwrap();
    let parsed = Entity::parse(&message, &EntityLimits::default()).unwrap();
    let value = |name: &str| parsed.header.get_unique(name).unwrap().unwrap().value();
    assert_eq!(value("TLS-Report-Domain"), b"company-y.example");
    assert_eq!(value("TLS-Report-Submitter"), b"company-x.example");
    assert_eq!(
        value("Subject"),
        b"Report Domain: company-y.example Submitter: company-x.example \
          Report-ID: <5065427c-23d3@company-x.example>"
    );
    assert_eq!(parsed.content_type.essence(), "multipart/report");
    let report_type = parsed.content_type.parameters.get("report-type").unwrap();
    assert_eq!(report_type.value, b"tlsrpt");
    assert_eq!(
        parsed.parts[1].content_type.essence(),
        "application/tlsrpt+gzip"
    );
    assert_eq!(
        parsed.parts[1].decoded_body().unwrap().data,
        report.compressed()
    );
}

#[test]
fn what_a_report_refuses() {
    let contact = Address::new("a@company-x.example").unwrap();
    let good = metadata(&contact);
    let empty = Collector::new("company-y.example").unwrap();
    assert_eq!(empty.report(&good).unwrap_err(), ReportError::Empty);
    let error = |metadata: Metadata<'_>| example().report(&metadata).unwrap_err();
    for report_id in ["", "a b", "a@b@c", "<a@b>", "a\r\nb"] {
        assert_eq!(error(Metadata { report_id, ..good }), ReportError::ReportId);
    }
    assert_eq!(error(Metadata { end: 0, ..good }), ReportError::Date);
    let end = u64::MAX;
    assert_eq!(error(Metadata { end, ..good }), ReportError::Date);
    for domain in ["", "a b", "a\r\n", "a..b"] {
        assert!(Collector::new(domain).is_none(), "{domain:?}");
    }
}

#[test]
fn what_a_hostile_server_says_is_bounded() {
    let contact = Address::new("a@company-x.example").unwrap();
    let mut collector = Collector::new("company-y.example").unwrap();
    for i in 0..1000 {
        let detail = FailureDetail {
            receiving_mx_helo: Some(format!("{i}{}", "é".repeat(10_000))),
            failure_reason_code: Some("x".repeat(100_000)),
            ..FailureDetail::new(ResultType::ValidationFailure)
        };
        collector.session(&sts(), &[detail]);
    }
    let report = collector.report(&metadata(&contact)).unwrap();
    assert!(report.json().len() < MAX_DETAILS * 1000);
    assert!(
        report
            .json()
            .contains(r#""total-failure-session-count":1000"#)
    );
    assert_eq!(report.json().matches("result-type").count(), MAX_DETAILS);

    for i in 0..100 {
        let policy = Policy {
            strings: vec![format!("{i}{}", "y".repeat(100_000))],
            ..sts()
        };
        collector.session(&policy, &[]);
    }
    let kept = u64::try_from(MAX_POLICIES - 1).unwrap();
    assert_eq!(collector.dropped(), 100 - kept);
    let report = collector.report(&metadata(&contact)).unwrap();
    assert!(report.json().len() < 200_000);
}
