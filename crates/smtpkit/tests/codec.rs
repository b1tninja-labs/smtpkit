//! Addresses, commands, replies, `EHLO` keywords, message data and xtext.

use mailkit_core::LineBuffer;
use smtpkit::{
    AddressError, Command, CommandError, DataError, DataReader, Domain, EnhancedCode, Extensions,
    Mailbox, Param, Recipient, Reply, ReplyError, ReplyParser, Secret, write_data, xtext_decode,
    xtext_encode,
};

fn parse(line: &str) -> Result<Command, CommandError> {
    Command::parse(line.as_bytes(), false)
}

fn path(line: &str) -> String {
    match parse(line) {
        Ok(Command::Rcpt {
            to: Recipient::Mailbox(m),
            ..
        }) => m.to_string(),
        other => panic!("{line}: {other:?}"),
    }
}

#[test]
fn paths_and_mailboxes() {
    assert_eq!(path("RCPT TO:<userc@d.bar.org>"), "userc@d.bar.org");
    // A source route is accepted and dropped.
    assert_eq!(
        path("RCPT TO:<@hosta.int,@jkl.org:userc@d.bar.org>"),
        "userc@d.bar.org"
    );
    assert_eq!(
        path("RCPT TO:<\"a b>@c\\\"d\"@example.org>"),
        "\"a b>@c\\\"d\"@example.org"
    );
    assert_eq!(path("rcpt to:<e=mc2@[192.0.2.1]>"), "e=mc2@[192.0.2.1]");
    assert_eq!(path("RCPT TO:<a@[X-tag:v>1]>"), "a@[X-tag:v>1]");
    assert_eq!(
        path("RCPT TO:<a@[IPv6:2001:db8::1]>"),
        "a@[IPv6:2001:db8::1]"
    );
    for bad in [
        "a@",
        "@b.example",
        "a.@b.example",
        "a..b@b.example",
        "a b@b.example",
        "a@b_c.example",
        "a@-b.example",
        "a@b.example.",
        "a@[300.0.0.1]",
        "a@[IPv6:1:2:3:4:5:6:7::]",
        "a@[IPv6:gg::]",
        "a@[]",
        "\"a@b.example",
    ] {
        assert!(Mailbox::parse(bad).is_err(), "{bad}");
        assert!(parse(&format!("RCPT TO:<{bad}>")).is_err(), "{bad}");
    }
    let quoted = Mailbox::parse("\"Joe\\,Smith\"@example.org").unwrap();
    assert_eq!(quoted.local_unquoted(), "Joe,Smith");
    assert!(Mailbox::parse("jos\u{e9}@example.org").is_err());
    assert!(Mailbox::parse_with("jos\u{e9}@b\u{fc}cher.example", true).is_ok());
    assert!(matches!(
        parse("RCPT TO:<PostMaster>"),
        Ok(Command::Rcpt {
            to: Recipient::Postmaster,
            ..
        })
    ));
    assert!(matches!(
        parse("MAIL FROM:<>"),
        Ok(Command::Mail { from: None, .. })
    ));
    assert!(parse("RCPT TO:<>").is_err());
    assert!(parse("MAIL FROM:<Postmaster>").is_err());
}

#[test]
fn address_limits() {
    let local = "l".repeat(64);
    assert!(Mailbox::parse(&format!("{local}@example.org")).is_ok());
    assert_eq!(
        Mailbox::parse(&format!("l{local}@example.org")),
        Err(AddressError::LocalPartTooLong)
    );
    let label = "d".repeat(63);
    assert_eq!(
        Domain::parse(&format!("{label}d")),
        Err(AddressError::DomainTooLong)
    );
    let domain = [label.as_str(); 4].join(".");
    assert_eq!(domain.len(), 255);
    assert!(Domain::parse(&domain).is_ok());
    assert_eq!(
        Domain::parse(&format!("{domain}.d")),
        Err(AddressError::DomainTooLong)
    );
    // "<" local "@" domain ">" may be 256 octets.
    let domain = format!("{label}.{label}.{}", "d".repeat(61));
    let fits = format!("RCPT TO:<{local}@{domain}>");
    assert_eq!(fits.len() - "RCPT TO:".len(), 256);
    assert!(parse(&fits).is_ok());
    let over = format!("RCPT TO:<{local}@{domain}d>");
    assert_eq!(
        parse(&over),
        Err(CommandError::Path(AddressError::PathTooLong))
    );
}

#[test]
fn commands_round_trip() {
    for line in [
        "EHLO bar.com",
        "HELO bar.com",
        "LHLO foo.edu",
        "MAIL FROM:<>",
        "MAIL FROM:<Smith@bar.com> SIZE=500000 BODY=8BITMIME",
        "RCPT TO:<Jones@foo.com> NOTIFY=SUCCESS,FAILURE",
        "RCPT TO:<Postmaster>",
        "DATA",
        "RSET",
        "VRFY Smith",
        "EXPN list",
        "HELP",
        "HELP MAIL",
        "NOOP",
        "QUIT",
        "STARTTLS",
        "AUTH PLAIN dGVzdAB0ZXN0ADEyMzQ=",
        "AUTH EXTERNAL =",
        "AUTH CRAM-MD5",
        "BDAT 100000",
        "BDAT 0 LAST",
    ] {
        let command = parse(line).unwrap_or_else(|e| panic!("{line}: {e}"));
        let mut out = Vec::new();
        command.write(&mut out, false).unwrap();
        assert_eq!(out, format!("{line}\r\n").into_bytes());
    }
}

#[test]
fn command_syntax() {
    // Verbs and keywords are not case sensitive; trailing white space is tolerated.
    assert_eq!(parse("quit \t"), Ok(Command::Quit));
    assert!(parse("Mail From:<a@b.example>").is_ok());
    // Information after an address literal is ignored.
    assert!(matches!(parse("EHLO [192.0.2.1] (me)"), Ok(Command::Ehlo(d)) if d.is_literal()));
    for bad in [
        "DATA now",
        "EHLO",
        "EHLO two names",
        "MAIL FROM: <a@b.example>",
        "MAIL FROM :<a@b.example>",
        "MAIL FROM:a@b.example",
        "MAIL FROM:<a@b.example>x",
        "MAIL FROM:<a@b.example>  SIZE=1",
        "MAIL FROM:<a@b.example> SIZE=",
        "BDAT -1",
        "BDAT 1 FIRST",
        "BDAT 99999999999999999999999",
        "AUTH plain!",
        "AUTH PLAIN a b",
        "AUTH PLAIN abc",
        "VRFY",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    assert_eq!(parse("TURN"), Err(CommandError::Unrecognized));
    assert_eq!(parse("NOOP \0"), Err(CommandError::Syntax));
    let many = "MAIL FROM:<>".to_string() + &" A".repeat(17);
    assert_eq!(parse(&many), Err(CommandError::Parameter));
    assert_eq!(
        parse(&format!("NOOP {}", "x".repeat(600))),
        Err(CommandError::TooLong)
    );
}

#[test]
fn writing_refuses_injection() {
    let from = Some(Mailbox::parse("a@b.example").unwrap());
    let hostile = [
        Command::Noop(Some("a\r\nQUIT".into())),
        Command::Help(Some("a\nb".into())),
        Command::Vrfy {
            user: "x\0".into(),
            smtputf8: false,
        },
        Command::Mail {
            from: from.clone(),
            params: vec![Param::new("SIZE", "1\r\nRCPT TO:<c@d.example>")],
        },
        Command::Mail {
            from: from.clone(),
            params: vec![Param::flag("A B")],
        },
        Command::Mail {
            from,
            params: vec![Param::new("A", "1 B=2")],
        },
        Command::Auth {
            mechanism: "PLAIN".into(),
            initial: Some(Secret::new(b"AA==\r\nQUIT".to_vec())),
        },
    ];
    for command in hostile {
        let mut out = Vec::new();
        assert!(command.write(&mut out, true).is_err(), "{command:?}");
        assert_eq!(out.len(), 0);
    }
    let secret = Secret::new(b"dGVzdA==".to_vec());
    assert_eq!(format!("{secret:?}"), "Secret(..)");
}

fn replies(input: &[u8]) -> Result<Vec<Reply>, ReplyError> {
    let mut parser = ReplyParser::new();
    parser.push(input);
    let mut out = Vec::new();
    while let Some(r) = parser.next_reply()? {
        out.push(r);
    }
    Ok(out)
}

#[test]
fn replies_multiline_and_enhanced() {
    let input = b"250-First line\r\n250-Second line\r\n250-234 Text beginning with numbers\r\n250 The last line\r\n";
    let r = &replies(input).unwrap()[0];
    assert_eq!(r.code(), 250);
    assert_eq!(r.lines()[2], "234 Text beginning with numbers");
    assert_eq!(r.enhanced(), None);

    let r = &replies(b"550-5.1.1 no such\r\n550 5.1.1 user\r\n").unwrap()[0];
    assert_eq!(r.enhanced(), Some(EnhancedCode::new(5, 1, 1)));
    assert_eq!(r.lines(), ["no such", "user"]);
    assert!(r.is_permanent());

    // A code of another class, or not on every line, is only text.
    let r = &replies(b"250 4.0.0 odd\r\n").unwrap()[0];
    assert_eq!((r.enhanced(), r.lines()[0].as_str()), (None, "4.0.0 odd"));
    let r = &replies(b"250-2.0.0 a\r\n250 b\r\n").unwrap()[0];
    assert_eq!(r.enhanced(), None);
    assert_eq!(EnhancedCode::parse("2.01.0"), None);
    assert_eq!(EnhancedCode::parse("3.0.0"), None);
    assert_eq!(EnhancedCode::parse("2.1000.0"), None);

    // The bare code is accepted; control characters do not reach the caller.
    let r = replies(b"250\r\n354 \x1b[2J\r\n").unwrap();
    assert_eq!(r[0].lines(), [""]);
    assert_eq!(r[1].lines(), ["?[2J"]);
}

#[test]
fn hostile_replies() {
    assert_eq!(replies(b"250-a\r\n251 b\r\n"), Err(ReplyError::Mismatch));
    assert_eq!(replies(b"25 no\r\n"), Err(ReplyError::Code));
    assert_eq!(replies(b"150 no\r\n"), Err(ReplyError::Code));
    assert_eq!(replies(b"250x\r\n"), Err(ReplyError::Code));
    assert!(matches!(replies(b"250 ok\n"), Err(ReplyError::Line(_))));
    assert!(matches!(replies(&[b'2'; 600]), Err(ReplyError::Line(_))));
    let endless = b"250-x\r\n".repeat(129);
    assert_eq!(replies(&endless), Err(ReplyError::TooManyLines));
    // Truncated input is simply not yet a reply.
    assert_eq!(replies(b"250-a\r\n250 ").unwrap(), []);
    // The failure is permanent.
    let mut parser = ReplyParser::new();
    parser.push(b"bad\r\n");
    assert!(parser.next_reply().is_err());
    parser.push(b"250 ok\r\n");
    assert!(parser.next_reply().is_err());
}

#[test]
fn replies_written() {
    let reply = Reply::multiline(550, ["no such", "user", ""])
        .unwrap()
        .with_enhanced(EnhancedCode::new(5, 1, 1))
        .unwrap();
    let mut out = Vec::new();
    reply.write(&mut out);
    assert_eq!(out, b"550-5.1.1 no such\r\n550-5.1.1 user\r\n550 5.1.1\r\n");
    assert_eq!(replies(&out).unwrap()[0], reply);
    assert_eq!(Reply::new(250, "a\r\nb"), Err(ReplyError::Text));
    assert_eq!(Reply::new(250, &"x".repeat(507)), Err(ReplyError::Text));
    assert!(Reply::new(250, &"x".repeat(506)).is_ok());
    assert_eq!(Reply::new(199, ""), Err(ReplyError::Code));
    assert_eq!(Reply::new(260, ""), Err(ReplyError::Code));
    let wrong = Reply::new(250, "")
        .unwrap()
        .with_enhanced(EnhancedCode::new(5, 0, 0));
    assert_eq!(wrong, Err(ReplyError::Class));
}

#[test]
fn ehlo_keywords() {
    let input = b"250-foo.com greets bar.com\r\n250-8bitmime\r\n250-SIZE 1000\r\n250-DSN\r\n250-AUTH PLAIN login bad!\r\n250-PIPELINING\r\n250-STARTTLS\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250-BINARYMIME\r\n250-SMTPUTF8 future\r\n250-REQUIRETLS\r\n250-=junk\r\n250 HELP\r\n";
    let e = Extensions::from_reply(&replies(input).unwrap()[0]);
    assert!(e.eight_bit_mime && e.dsn && e.pipelining && e.starttls && e.enhanced_status_codes);
    assert!(e.chunking && e.binary_mime && e.smtputf8 && e.require_tls);
    assert_eq!(e.size, Some(1000));
    assert_eq!(e.auth, ["PLAIN", "LOGIN"]);
    assert_eq!(e.other, [("HELP".to_string(), vec![])]);
    let e = Extensions::from_reply(&replies(b"250-x\r\n250 SIZE\r\n").unwrap()[0]);
    assert_eq!(e.size, Some(0));
    // The greeting line is not a keyword.
    let e = Extensions::from_reply(&replies(b"250 STARTTLS\r\n").unwrap()[0]);
    assert_eq!(e, Extensions::default());
}

#[test]
fn data_is_stuffed_and_bounded() {
    let message = b".\r\n..two\r\nplain\r\n\r\n";
    let mut wire = Vec::new();
    write_data(message, 1000, &mut wire).unwrap();
    assert_eq!(wire, b"..\r\n...two\r\nplain\r\n\r\n.\r\n");
    // Fed one octet at a time it reads back.
    let mut input = LineBuffer::new();
    let mut reader = DataReader::new(100, 1000);
    let mut got = None;
    for &b in &wire {
        input.push(&[b]);
        assert!(got.is_none());
        got = reader.read(&mut input).unwrap();
    }
    assert_eq!(got, Some(Ok(message.to_vec())));

    let mut out = Vec::new();
    for bad in [&b"a\n.\nb"[..], b"a\rb", b"end\r"] {
        assert!(matches!(
            write_data(bad, 1000, &mut out),
            Err(DataError::Framing(_))
        ));
    }
    assert_eq!(
        write_data(&[b'x'; 999], 1000, &mut out),
        Err(DataError::LineTooLong)
    );
    assert_eq!(out.len(), 0);

    let mut input = LineBuffer::new();
    input.push(b"0123456789\r\n.\r\n");
    let mut reader = DataReader::new(11, 1000);
    assert_eq!(reader.read(&mut input), Ok(Some(Err(DataError::TooLarge))));
}

#[test]
fn xtext() {
    // RFC 4954 section 5.1.
    assert_eq!(xtext_encode(b"e=mc2@example.com"), "e+3Dmc2@example.com");
    assert_eq!(
        xtext_decode("e+3Dmc2@example.com").unwrap(),
        b"e=mc2@example.com"
    );
    assert_eq!(xtext_encode(b"a+ \0"), "a+2B+20+00");
    for bad in ["a=b", "+3d", "+3", "+", "a b"] {
        assert!(xtext_decode(bad).is_err(), "{bad}");
    }
}
