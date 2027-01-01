//! Trace fields and loop detection.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mxkit::message::header::{self, Limits};
use smtpkit_server::trace::{TraceInfo, too_many_hops, trace_fields};

fn info() -> TraceInfo<'static> {
    TraceInfo {
        helo: "client.example.com",
        peer: "192.0.2.7".parse().unwrap(),
        hostname: "mx.example.org",
        extended: true,
        lmtp: false,
        tls: false,
        authenticated: false,
        smtputf8: false,
        cipher: None,
        id: "q1a2b3",
        return_path: Some("sender@example.com"),
        recipient: Some("alice@example.org"),
        now: UNIX_EPOCH + Duration::from_secs(1_709_208_000),
    }
}

/// The two fields, checked for shape and unfolded.
fn fields(info: &TraceInfo) -> (String, String) {
    let out = trace_fields(info);
    assert!(out.ends_with(b"\r\n"));
    let text = String::from_utf8(out.clone()).unwrap();
    for line in text.split_terminator("\r\n") {
        assert!(!line.contains(['\r', '\n']), "{text:?}");
        assert!(line.len() <= 998 && !line.trim().is_empty(), "{text:?}");
    }
    let (parsed, body) = header::parse(&out, &Limits::default()).unwrap();
    assert_eq!(body, b"");
    assert_eq!(parsed.fields().len(), 2, "{text:?}");
    assert!(parsed.fields()[0].is("Return-Path"));
    assert!(parsed.fields()[1].is("Received"));
    let value = |i: usize| {
        String::from_utf8(parsed.fields()[i].value())
            .unwrap()
            .replace('\t', " ")
    };
    (value(0), value(1))
}

#[test]
fn return_path_then_received() {
    let text = String::from_utf8(trace_fields(&info())).unwrap();
    assert!(text.starts_with("Return-Path: <sender@example.com>\r\nReceived: from "));
    assert!(text.lines().all(|l| l.len() <= 78), "{text}");
    assert_eq!(
        fields(&info()).1,
        "from client.example.com ([192.0.2.7]) by mx.example.org with ESMTP id q1a2b3 \
         for <alice@example.org>; Thu, 29 Feb 2024 12:00:00 +0000"
    );
}

#[test]
fn with_type_peer_and_optional_clauses() {
    let with = |extended, tls| {
        fields(&TraceInfo {
            extended,
            tls,
            ..info()
        })
        .1
    };
    assert!(with(false, false).contains(" with SMTP id "));
    assert!(with(false, true).contains(" with SMTP id "));
    assert!(with(true, false).contains(" with ESMTP id "));
    assert!(with(true, true).contains(" with ESMTPS id "));
    let peer = |text: &str| {
        let peer: IpAddr = text.parse().unwrap();
        fields(&TraceInfo { peer, ..info() }).1
    };
    assert!(peer("2001:db8::1").contains("([IPv6:2001:db8::1])"));
    assert!(peer("::1").contains("([IPv6:::1])"));
    assert!(peer("::ffff:192.0.2.9").contains("([192.0.2.9])"));
    let bare = TraceInfo {
        return_path: None,
        recipient: None,
        ..info()
    };
    let (path, received) = fields(&bare);
    assert_eq!(path, "<>");
    assert!(!received.contains(" for "), "{received}");
    assert!(received.contains("id q1a2b3; Thu"), "{received}");
    // The domainless postmaster is not a mailbox, so there is no `for` clause to write.
    let postmaster = TraceInfo {
        recipient: Some("Postmaster"),
        ..info()
    };
    assert!(!fields(&postmaster).1.contains(" for "));
}

#[test]
fn hostile_values_cannot_inject() {
    let long = "a".repeat(5000);
    let hostile = [
        "x\r\nBcc: victim@example.net",
        "x\ny",
        "x\ry",
        "x\0y",
        "a@b.example>\r\nSubject: hi",
        "\"a\r\n b\"@example.com",
        "\"a\u{85}b\"@example.com",
        "a\u{2028}b@example.com",
        "(comment)",
        "a b",
        "a;b",
        "",
        &long,
    ];
    for value in hostile {
        let bad = TraceInfo {
            helo: value,
            hostname: value,
            id: value,
            return_path: Some(value),
            recipient: Some(value),
            ..info()
        };
        let (path, received) = fields(&bad);
        assert_eq!(path, "<>", "{value:?}");
        assert!(
            received.starts_with("from [192.0.2.7] ([192.0.2.7]) by unknown.invalid with ESMTP"),
            "{value:?}: {received}"
        );
        assert!(!received.contains(" for "), "{received}");
        assert!(!received.contains("Bcc") && !received.contains("Subject"));
    }
}

#[test]
fn longest_values_stay_within_lines() {
    let helo = format!("{}com", "abcdefghi.".repeat(25));
    let local = "l".repeat(64);
    let path = format!("{local}@{}example", "abcdefghi.".repeat(18));
    let long = TraceInfo {
        helo: &helo,
        return_path: Some(&path),
        recipient: Some(&path),
        ..info()
    };
    let (written, received) = fields(&long);
    assert_eq!(written, format!("<{path}>"));
    assert!(received.contains(&helo));
}

#[test]
fn utf8_and_quoted_addresses_are_kept() {
    for path in [
        "\u{e9}l\u{e8}ve@ex\u{e4}mple.org",
        "\"a >b\"@example.com",
        "a@[192.0.2.1]",
    ] {
        let kept = TraceInfo {
            return_path: Some(path),
            ..info()
        };
        assert_eq!(fields(&kept).0, format!("<{path}>"));
    }
}

fn dated(now: SystemTime) -> String {
    let (_, received) = fields(&TraceInfo { now, ..info() });
    received.rsplit_once("; ").unwrap().1.to_string()
}

#[test]
fn dates_in_universal_time() {
    let cases: [(i64, &str); 11] = [
        (0, "Thu, 01 Jan 1970 00:00:00"),
        (-1, "Wed, 31 Dec 1969 23:59:59"),
        (951_782_399, "Mon, 28 Feb 2000 23:59:59"),
        (951_782_400, "Tue, 29 Feb 2000 00:00:00"),
        (1_709_208_000, "Thu, 29 Feb 2024 12:00:00"),
        (4_107_542_399, "Sun, 28 Feb 2100 23:59:59"),
        (4_107_542_400, "Mon, 01 Mar 2100 00:00:00"),
        (-2_203_977_600, "Wed, 28 Feb 1900 00:00:00"),
        (-2_203_891_200, "Thu, 01 Mar 1900 00:00:00"),
        (-2_208_988_800, "Mon, 01 Jan 1900 00:00:00"),
        (253_402_300_799, "Fri, 31 Dec 9999 23:59:59"),
    ];
    for (seconds, expected) in cases {
        let span = Duration::from_secs(seconds.unsigned_abs());
        let now = if seconds < 0 {
            UNIX_EPOCH - span
        } else {
            UNIX_EPOCH + span
        };
        assert_eq!(dated(now), format!("{expected} +0000"), "{seconds}");
    }
    // A fraction before the epoch belongs to the second before it.
    assert_eq!(
        dated(UNIX_EPOCH - Duration::from_millis(500)),
        "Wed, 31 Dec 1969 23:59:59 +0000"
    );
    // RFC 5322 has no year before 1900.
    assert_eq!(
        dated(UNIX_EPOCH - Duration::from_secs(9_000_000_000)),
        "Mon, 01 Jan 1900 00:00:00 +0000"
    );
}

fn message(received: usize, before: &str, after: &str) -> Vec<u8> {
    let trace = "Received: from a.example by b.example;\r\n Thu, 01 Jan 1970 00:00:00 +0000\r\n";
    format!("{before}{}{after}", trace.repeat(received)).into_bytes()
}

#[test]
fn a_hundred_received_fields_is_a_loop() {
    let rest = "Subject: hi\r\n\r\nbody\r\n";
    assert!(!too_many_hops(&message(0, "", rest)));
    assert!(!too_many_hops(&message(99, "", rest)));
    assert!(too_many_hops(&message(100, "", rest)));
    assert!(too_many_hops(&message(101, "", "")));
    let spelled = "RECEIVED : x\r\n".repeat(100);
    assert!(too_many_hops(spelled.as_bytes()));
    // Only the header section counts, and only this field name.
    assert!(!too_many_hops(&message(100, "Subject: hi\r\n\r\n", "")));
    assert!(!too_many_hops(&message(100, "\r\n", "")));
    let other = "Received-SPF: pass\r\nX-Received: y\r\n".repeat(100);
    assert!(!too_many_hops(other.as_bytes()));
}

#[test]
fn a_refused_header_section_neither_bounces_nor_hides_a_loop() {
    // Ordinary broken mail is not a loop.
    for content in [
        &b"hello there\r\n"[..],
        b" folded first\r\n\r\nbody\r\n",
        b"",
        b"\xff\xfe\r\n",
    ] {
        assert!(!too_many_hops(content), "{content:?}");
    }
    let rest = "\r\nbody\r\n";
    for bad in [
        "no colon here\r\n".to_string(),
        " folded first\r\n".to_string(),
        format!("X: {}\r\n", "a".repeat(10_000)),
        "X: y\r\n".repeat(2000),
        "bare\rreturn: x\r\n".to_string(),
    ] {
        assert!(too_many_hops(&message(100, &bad, rest)), "{bad:.20}");
        assert!(!too_many_hops(&message(99, &bad, rest)), "{bad:.20}");
    }
    // The body still does not count.
    assert!(!too_many_hops(&message(100, "no colon\r\n\r\n", "")));
}

/// The names RFC 6531 section 4.3 registers, when `MAIL` carried `SMTPUTF8`.
#[test]
fn received_utf8() {
    let with = |extended, lmtp, tls, authenticated| {
        fields(&TraceInfo {
            extended,
            lmtp,
            tls,
            authenticated,
            smtputf8: true,
            recipient: Some("j\u{fc}rgen@b\u{fc}cher.example"),
            return_path: Some("\u{e9}mile@example.org"),
            ..info()
        })
    };
    for (lmtp, tls, authenticated, protocol) in [
        (false, false, false, "UTF8SMTP"),
        (false, false, true, "UTF8SMTPA"),
        (false, true, false, "UTF8SMTPS"),
        (false, true, true, "UTF8SMTPSA"),
        (true, false, false, "UTF8LMTP"),
        (true, false, true, "UTF8LMTPA"),
        (true, true, false, "UTF8LMTPS"),
        (true, true, true, "UTF8LMTPSA"),
    ] {
        let (path, received) = with(true, lmtp, tls, authenticated);
        assert!(
            received.contains(&format!(" with {protocol} id ")),
            "{received}"
        );
        assert!(received.contains("for <j\u{fc}rgen@b\u{fc}cher.example>"));
        assert_eq!(path.trim(), "<\u{e9}mile@example.org>");
    }
    // A parameter takes EHLO, so there is no such name after HELO.
    assert!(
        with(false, false, false, false)
            .1
            .contains(" with SMTP id ")
    );
}
