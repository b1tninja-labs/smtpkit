//! Feedback reports shaped like those of RFC 5965 appendix B, and hostile ones.

use smtpkit::feedback::{
    FeedbackError, FeedbackReport, FeedbackType, MAX_FIELDS, MAX_FIELDS_PART, MAX_MESSAGE,
};

const ORIGINAL: &str = "From: <somespammer@example.net>\r\nSubject: Earn money\r\n\
Message-ID: <8787@example.net>\r\n\r\nSpam Spam Spam\r\n";

const REQUIRED: &str = "Feedback-Type: abuse\r\nUser-Agent: SomeGenerator/1.0\r\nVersion: 1\r\n";

fn message_of(fields: &str, original_type: &str, original: &str) -> String {
    format!(
        "From: <abusedesk@example.com>\r\nSubject: FW: Earn money\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=feedback-report;\r\n boundary=\"b1\"\r\n\r\n\
         --b1\r\nContent-Type: text/plain\r\n\r\nThis is an email abuse report.\r\n\
         --b1\r\nContent-Type: message/feedback-report\r\n\r\n{fields}\r\n\
         --b1\r\nContent-Type: {original_type}\r\nContent-Disposition: inline\r\n\r\n{original}\r\n\
         --b1--\r\n"
    )
}

fn message(fields: &str) -> String {
    message_of(fields, "message/rfc822", ORIGINAL)
}

fn parse(text: &str) -> Result<FeedbackReport, FeedbackError> {
    FeedbackReport::parse(text.as_bytes())
}

#[test]
fn the_full_report_of_appendix_b() {
    let fields = format!(
        "{REQUIRED}Original-Mail-From: <somespammer@example.net>\r\n\
         Original-Rcpt-To: <user@example.com>\r\nArrival-Date: Thu, 8 Mar 2005 14:00:00 EDT\r\n\
         Reporting-MTA: dns; mail.example.com\r\nSource-IP: 192.0.2.1\r\n\
         Authentication-Results: mail.example.com;\r\n    spf=fail smtp.mail=somespammer@example.com\r\n\
         Reported-Domain: example.net\r\nReported-Uri: http://example.net/earn_money.html\r\n\
         Reported-Uri: mailto:user@example.com\r\nRemoval-Recipient: user@example.com\r\n"
    );
    let report = parse(&message(&fields)).unwrap();
    assert_eq!(report.kind, FeedbackType::Abuse);
    assert_eq!(report.user_agent, "SomeGenerator/1.0");
    assert_eq!(report.version, 1);
    assert_eq!(
        report.original_mail_from.as_deref(),
        Some("somespammer@example.net")
    );
    assert_eq!(report.original_rcpt_to, ["user@example.com"]);
    assert_eq!(report.arrival_date, Some(1_110_304_800));
    assert_eq!(report.reporting_mta.as_deref(), Some("mail.example.com"));
    assert_eq!(report.source_ip, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(report.incidents, 1);
    assert_eq!(report.reported_domains, ["example.net"]);
    assert_eq!(report.reported_uris.len(), 2);
    assert_eq!(
        report.authentication_results,
        ["mail.example.com;    spf=fail smtp.mail=somespammer@example.com"]
    );
    assert!(!report.headers_only);
    assert_eq!(report.original, ORIGINAL.as_bytes());
    let header = report.original_header().unwrap();
    assert_eq!(
        header.get_unique("Message-ID").unwrap().unwrap().value(),
        b"<8787@example.net>"
    );
    let shown = format!("{report:?}");
    for secret in ["spammer", "user@", "Spam", "Earn", "192.0.2.1"] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

#[test]
fn optional_forms() {
    let fields = "Feedback-Type: not-spam (by (nested) \\) comment)\r\nUser-Agent: a (b)\r\nVersion: (v) 1\r\n\
                  Received-Date: 8 Mar 2005 14:00 +0000\r\nSource-IP: IPv6:2001:db8::1\r\n\
                  Incidents: 4294967295\r\nOriginal-Mail-From: <>\r\n";
    let report = parse(&message_of(fields, "text/rfc822-headers", "Subject: x\r\n")).unwrap();
    assert_eq!(report.kind, FeedbackType::Unrecognized);
    assert_eq!(report.type_name, "not-spam");
    assert_eq!(report.user_agent, "a (b)");
    assert_eq!(report.original_mail_from.as_deref(), Some(""));
    assert_eq!(report.incidents, u32::MAX);
    assert_eq!(report.source_ip, Some("2001:db8::1".parse().unwrap()));
    assert!(report.arrival_date.is_some());
    assert!(report.headers_only);
}

#[test]
fn fields_that_deviate() {
    let error = |fields: &str| parse(&message(fields)).unwrap_err();
    let without = |line: &str| error(&REQUIRED.replace(line, ""));
    assert_eq!(
        without("Feedback-Type: abuse\r\n"),
        FeedbackError::Missing("Feedback-Type")
    );
    assert_eq!(
        without("User-Agent: SomeGenerator/1.0\r\n"),
        FeedbackError::Missing("User-Agent")
    );
    assert_eq!(without("Version: 1\r\n"), FeedbackError::Missing("Version"));
    let plus = |line: &str| error(&format!("{REQUIRED}{line}\r\n"));
    assert_eq!(plus("Version: 1"), FeedbackError::Repeated("Version"));
    assert_eq!(
        plus("Source-IP: 192.0.2.1\r\nsource-ip: 192.0.2.2"),
        FeedbackError::Repeated("Source-IP")
    );
    assert_eq!(
        plus("Arrival-Date: 8 Mar 2005 14:00 +0000\r\nReceived-Date: 8 Mar 2005 14:00 +0000"),
        FeedbackError::Repeated("Arrival-Date")
    );
    for (line, name) in [
        ("Incidents: 4294967296", "Incidents"),
        ("Incidents: -1", "Incidents"),
        ("Incidents: +1", "Incidents"),
        ("Source-IP: example.com", "Source-IP"),
        ("Source-IP: IPv6:192.0.2.1", "Source-IP"),
        ("Arrival-Date: yesterday", "Arrival-Date"),
        ("Reporting-MTA: mail.example.com", "Reporting-MTA"),
        ("Original-Mail-From: <a@b", "Original-Mail-From"),
        ("Original-Rcpt-To: (", "Original-Rcpt-To"),
        ("Original-Rcpt-To: a\u{0}b", "Original-Rcpt-To"),
        ("Reported-Domain: a)", "Reported-Domain"),
    ] {
        assert_eq!(plus(line), FeedbackError::Invalid(name), "{line:?}");
    }
    assert_eq!(
        error(&REQUIRED.replace("abuse", "a b")),
        FeedbackError::Invalid("Feedback-Type")
    );
    assert_eq!(
        error(&REQUIRED.replace("Version: 1", "Version: 0")),
        FeedbackError::Invalid("Version")
    );
    assert_eq!(plus("no colon"), FeedbackError::Fields);
    assert_eq!(plus("X: bare\nline feed"), FeedbackError::Fields);
    assert_eq!(plus("\r\nSource-IP: 192.0.2.1"), FeedbackError::Fields);
    assert_eq!(plus(&"X: y\r\n".repeat(MAX_FIELDS)), FeedbackError::Fields);
    let long = format!("X: y\r\n z{}\r\n", "\r\n z".repeat(MAX_FIELDS_PART / 4));
    assert_eq!(plus(&long), FeedbackError::Fields);
}

#[test]
fn structures_that_deviate() {
    let good = message(REQUIRED);
    let change = |from: &str, to: &str| {
        assert!(good.contains(from), "{from}");
        parse(&good.replacen(from, to, 1)).unwrap_err()
    };
    assert_eq!(
        change("report-type=feedback-report", "report-type=delivery-status"),
        FeedbackError::NotFeedbackReport
    );
    assert_eq!(
        change("multipart/report", "multipart/mixed"),
        FeedbackError::NotFeedbackReport
    );
    assert_eq!(parse(ORIGINAL), Err(FeedbackError::NotFeedbackReport));
    assert_eq!(
        change("message/feedback-report", "text/plain"),
        FeedbackError::Parts
    );
    assert_eq!(change("message/rfc822", "text/plain"), FeedbackError::Parts);
    assert_eq!(change("--b1--\r\n", ""), FeedbackError::Parts);
    assert_eq!(
        change(
            "--b1\r\nContent-Type: text/plain\r\n\r\nThis is an email abuse report.\r\n",
            ""
        ),
        FeedbackError::Parts
    );
    assert_eq!(
        change(
            "message/feedback-report\r\n",
            "message/feedback-report\r\nContent-Transfer-Encoding: base64\r\n"
        ),
        FeedbackError::Encoding
    );
    assert_eq!(
        change("boundary=\"b1\"", "boundary=\"b2\""),
        FeedbackError::Mime
    );
    let huge = vec![b'a'; MAX_MESSAGE + 1];
    assert_eq!(FeedbackReport::parse(&huge), Err(FeedbackError::TooLong));
    let nested = "Content-Type: multipart/mixed; boundary=n\r\n\r\n--n\r\n".repeat(10_000);
    assert_eq!(parse(&nested), Err(FeedbackError::Mime));
}

#[test]
fn no_input_panics() {
    let base = message(&format!(
        "{REQUIRED}Source-IP: 192.0.2.1\r\nOriginal-Mail-From: <a@b.example> (c)\r\n"
    ))
    .into_bytes();
    for at in 0..base.len() {
        let _ = FeedbackReport::parse(&base[..at]);
        for octet in [0, b'\r', b'\n', b'(', b')', b'\\', b'"', b':', b'-', 0xff] {
            let mut changed = base.clone();
            changed[at] = octet;
            let _ = FeedbackReport::parse(&changed);
        }
    }
}
