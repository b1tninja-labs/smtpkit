//! The receiving side, driven through the public API with in-memory transcripts.

use smtpkit::{
    Config, ConfigError, Domain, Event, Message, Notify, RcptDsn, Recipient, Reply, Return, Server,
    StateError,
};

fn domain(name: &str) -> Domain {
    Domain::parse(name).unwrap()
}

fn config() -> Config {
    Config::new(domain("foo.com"))
}

fn server(config: Config) -> Server {
    let mut server = Server::new(config).unwrap();
    assert_eq!(text(&mut server), "220 foo.com ESMTP\r\n");
    server
}

fn text(server: &mut Server) -> String {
    String::from_utf8(server.take_output()).unwrap()
}

/// Accept every sender and every recipient at foo.com; collect what else happens.
fn drive(server: &mut Server) -> Vec<Event> {
    let mut events = Vec::new();
    while let Some(event) = server.poll() {
        match &event {
            Event::Mail(_) | Event::Message(_) => server.accept().unwrap(),
            Event::Recipient(to) => {
                let local = to
                    .mailbox()
                    .is_none_or(|m| m.domain().as_str() == "foo.com");
                if local {
                    server.accept().unwrap();
                }
            }
            _ => {}
        }
        events.push(event);
    }
    events
}

fn send(server: &mut Server, input: &str) -> String {
    server.receive(input.as_bytes());
    drive(server);
    text(server)
}

fn messages(events: &[Event]) -> Vec<&Message> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Message(m) => Some(m),
            _ => None,
        })
        .collect()
}

/// A server with an open transaction and one accepted recipient.
fn in_transaction(config: Config) -> Server {
    let mut s = server(config);
    let out = send(
        &mut s,
        "EHLO bar.com\r\nMAIL FROM:<a@bar.com>\r\nRCPT TO:<b@foo.com>\r\n",
    );
    assert!(out.ends_with("250 2.1.0 OK\r\n250 2.1.5 OK\r\n"), "{out}");
    s
}

#[test]
fn greeting_and_hello() {
    let mut s = server(config());
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com>\r\n"),
        "503 5.5.1 Send EHLO first\r\n"
    );
    assert_eq!(
        send(&mut s, "EHLO bar.com\r\n"),
        "250-foo.com\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250 SIZE 10485760\r\n"
    );
    assert!(s.is_extended());
    assert_eq!(s.helo().unwrap().as_str(), "bar.com");
    assert_eq!(send(&mut s, "helo [192.0.2.1]\r\n"), "250 foo.com\r\n");
    assert!(!s.is_extended());
    // Without EHLO there are no parameters.
    assert!(send(&mut s, "MAIL FROM:<a@bar.com> SIZE=1\r\n").starts_with("555 "));
    assert!(send(&mut s, "EHLO under_score\r\n").starts_with("501 "));
}

#[test]
fn rfc5321_d1_transaction() {
    let mut s = server(config());
    send(&mut s, "EHLO bar.com\r\n");
    s.receive(b"MAIL FROM:<Smith@bar.com>\r\n");
    drive(&mut s);
    assert_eq!(text(&mut s), "250 2.1.0 OK\r\n");
    assert_eq!(
        send(&mut s, "RCPT TO:<Jones@foo.com>\r\n"),
        "250 2.1.5 OK\r\n"
    );
    s.receive(b"RCPT TO:<Green@foo.com>\r\n");
    assert!(matches!(s.poll(), Some(Event::Recipient(_))));
    s.reject(&Reply::new(550, "No such user here").unwrap())
        .unwrap();
    assert_eq!(text(&mut s), "550 No such user here\r\n");
    send(&mut s, "RCPT TO:<Brown@foo.com>\r\n");
    assert_eq!(
        send(&mut s, "DATA\r\n"),
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    s.receive(b"Blah blah blah...\r\n..etc. etc. etc.\r\n.\r\n");
    let events = drive(&mut s);
    let message = messages(&events)[0];
    assert_eq!(message.content, b"Blah blah blah...\r\n.etc. etc. etc.\r\n");
    assert_eq!(
        message.mail.from.as_ref().unwrap().to_string(),
        "Smith@bar.com"
    );
    let names: Vec<String> = message.recipients.iter().map(ToString::to_string).collect();
    assert_eq!(names, ["Jones@foo.com", "Brown@foo.com"]);
    assert_eq!(text(&mut s), "250 2.0.0 OK\r\n");
    assert_eq!(send(&mut s, "QUIT\r\n"), "221 2.0.0 Bye\r\n");
    assert!(s.is_closed());
    assert_eq!(send(&mut s, "NOOP\r\n"), "");
}

#[test]
fn undecided_is_refused() {
    let mut s = server(config());
    send(&mut s, "EHLO bar.com\r\n");
    s.receive(b"MAIL FROM:<a@bar.com>\r\n");
    assert!(matches!(s.poll(), Some(Event::Mail(_))));
    assert_eq!(s.poll(), None);
    assert_eq!(text(&mut s), "550 5.7.1 Sender refused\r\n");
    send(&mut s, "MAIL FROM:<a@bar.com>\r\n");
    // A recipient elsewhere is not decided by `drive`, so nothing is relayed.
    assert_eq!(
        send(&mut s, "RCPT TO:<victim@elsewhere.example>\r\n"),
        "550 5.7.1 Relaying denied\r\n"
    );
    assert_eq!(
        send(&mut s, "DATA\r\n"),
        "554 5.5.1 No valid recipients\r\n"
    );
    send(&mut s, "RCPT TO:<b@foo.com>\r\n");
    send(&mut s, "DATA\r\n");
    s.receive(b"hello\r\n.\r\n");
    assert!(matches!(s.poll(), Some(Event::Message(_))));
    assert_eq!(s.poll(), None);
    assert_eq!(text(&mut s), "451 4.3.0 Message not stored\r\n");
}

#[test]
fn answers_must_fit_what_is_pending() {
    let mut s = server(config());
    assert_eq!(s.accept(), Err(StateError));
    assert_eq!(s.tls_started(), Err(StateError));
    assert_eq!(s.auth_challenge(b""), Err(StateError));
    send(&mut s, "EHLO bar.com\r\n");
    s.receive(b"MAIL FROM:<a@bar.com>\r\n");
    s.poll();
    // A refusal must be 4yz or 5yz.
    assert_eq!(s.reject(&Reply::new(250, "OK").unwrap()), Err(StateError));
    assert_eq!(s.accept(), Ok(()));
}

#[test]
fn recipient_limit() {
    let utf8 = Domain::parse_with("b\u{fc}cher.example", true).unwrap();
    assert_eq!(
        Server::new(Config::new(utf8)).err(),
        Some(ConfigError::Domain)
    );
    let mut low = config();
    low.max_recipients = 99;
    assert_eq!(Server::new(low).err(), Some(ConfigError::RecipientLimit));
    let mut s = server(config());
    send(&mut s, "EHLO bar.com\r\nMAIL FROM:<a@bar.com>\r\n");
    for i in 0..100 {
        let out = send(&mut s, &format!("RCPT TO:<u{i}@foo.com>\r\n"));
        assert_eq!(out, "250 2.1.5 OK\r\n");
    }
    assert_eq!(
        send(&mut s, "RCPT TO:<u100@foo.com>\r\n"),
        "452 4.5.3 Too many recipients\r\n"
    );
    send(&mut s, "DATA\r\n");
    s.receive(b".\r\n");
    assert_eq!(messages(&drive(&mut s))[0].recipients.len(), 100);
}

#[test]
fn too_many_errors_close() {
    let mut s = server(config());
    for _ in 0..20 {
        assert_eq!(
            send(&mut s, "WHAT\r\n"),
            "500 5.5.1 Command unrecognized\r\n"
        );
    }
    assert_eq!(
        send(&mut s, "WHAT\r\nNOOP\r\n"),
        "500 5.5.1 Command unrecognized\r\n421 4.7.0 Too many errors\r\n"
    );
    assert!(s.is_closed());
    // Refused recipients count too, which bounds address harvesting.
    let mut s = server(config());
    send(&mut s, "EHLO bar.com\r\nMAIL FROM:<a@bar.com>\r\n");
    let probes = "RCPT TO:<x@elsewhere.example>\r\n".repeat(30);
    let out = send(&mut s, &probes);
    assert_eq!(out.matches("550 ").count(), 21);
    assert!(out.ends_with("421 4.7.0 Too many errors\r\n"));
    assert!(s.is_closed());
}

#[test]
fn size_limit() {
    let mut small = config();
    small.max_message_size = 20;
    let mut s = server(small.clone());
    assert!(send(&mut s, "EHLO bar.com\r\n").contains("250 SIZE 20\r\n"));
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com> SIZE=21\r\n"),
        "552 5.3.4 Message too large\r\n"
    );
    assert!(
        send(
            &mut s,
            "MAIL FROM:<a@bar.com> SIZE=99999999999999999999\r\n"
        )
        .starts_with("552")
    );
    assert!(send(&mut s, "MAIL FROM:<a@bar.com> SIZE=20\r\n").starts_with("250"));

    // Twenty octets with CRLF fit; the stuffed dot is not counted.
    let mut s = in_transaction(small.clone());
    send(&mut s, "DATA\r\n");
    s.receive(b"..2345678\r\n12345678\r\n.\r\n");
    assert_eq!(messages(&drive(&mut s))[0].content.len(), 20);
    // One more does not, and the dialogue stays in step.
    let mut s = in_transaction(small);
    send(&mut s, "DATA\r\n");
    s.receive(b"123456789\r\n12345678\r\nRSET\r\n.\r\nNOOP\r\n");
    assert_eq!(messages(&drive(&mut s)).len(), 0);
    assert_eq!(
        text(&mut s),
        "552 5.3.4 Message too large\r\n250 2.0.0 OK\r\n"
    );
}

#[test]
fn line_limits() {
    let mut s = server(config());
    // 512 octets with CRLF pass, 513 do not, and the connection goes on.
    let at = format!("NOOP {}\r\n", "x".repeat(505));
    assert_eq!(at.len(), 512);
    assert_eq!(send(&mut s, &at), "250 2.0.0 OK\r\n");
    let over = format!("NOOP {}\r\n", "x".repeat(506));
    assert_eq!(send(&mut s, &over), "500 5.5.2 Line too long\r\n");
    assert!(!s.is_closed());
    // A line with no end in sight closes it.
    assert_eq!(
        send(&mut s, &"x".repeat(2000)),
        "421 4.5.2 Line too long\r\n"
    );
    assert!(s.is_closed());

    let mut s = in_transaction(config());
    send(&mut s, "DATA\r\n");
    let longest = format!("{}\r\n", "y".repeat(998));
    let stuffed = format!("..{}\r\n", "y".repeat(997));
    s.receive(format!("{longest}{stuffed}.\r\n").as_bytes());
    assert_eq!(messages(&drive(&mut s))[0].content.len(), 2000);
    send(
        &mut s,
        "MAIL FROM:<a@bar.com>\r\nRCPT TO:<b@foo.com>\r\nDATA\r\n",
    );
    s.receive(format!("{}\r\n.\r\n", "y".repeat(999)).as_bytes());
    assert_eq!(messages(&drive(&mut s)).len(), 0);
    assert_eq!(text(&mut s), "554 5.6.0 Text line too long\r\n");
}

/// The server sees each of these after `DATA`; none may deliver a message or run the smuggled commands.
#[test]
fn smuggling_is_refused() {
    let smuggled = "MAIL FROM:<evil@bar.com>\r\nRCPT TO:<b@foo.com>\r\nDATA\r\nfake\r\n.\r\n";
    for fake_end in [
        "\n.\n",
        "\n.\r\n",
        "\r\n.\n",
        "\r.\r",
        "\r\n.\r\r\n",
        "\n\r.\r\n",
    ] {
        let mut s = in_transaction(config());
        send(&mut s, "DATA\r\n");
        s.receive(format!("real{fake_end}{smuggled}").as_bytes());
        let events = drive(&mut s);
        assert!(events.is_empty(), "{fake_end:?}: {events:?}");
        assert_eq!(
            text(&mut s),
            "421 4.5.2 Bare CR or LF not allowed\r\n",
            "{fake_end:?}"
        );
        assert!(s.is_closed());
    }
    // The same in a command.
    for command in [
        "NOOP\n",
        "NOOP\rQUIT\r\n",
        "EHLO a.example\nMAIL FROM:<>\r\n",
    ] {
        let mut s = server(config());
        assert!(send(&mut s, command).starts_with("421 "), "{command:?}");
        assert!(s.is_closed());
    }
}

#[test]
fn starttls_resets_the_session() {
    let mut c = config();
    c.starttls = true;
    let mut s = server(c);
    assert!(send(&mut s, "EHLO bar.com\r\n").contains("250-STARTTLS\r\n"));
    send(&mut s, "MAIL FROM:<a@bar.com>\r\n");
    s.receive(b"STARTTLS\r\n");
    assert_eq!(s.poll(), Some(Event::StartTls));
    assert_eq!(text(&mut s), "220 2.0.0 Ready to start TLS\r\n");
    assert_eq!(s.poll(), None);
    assert!(!s.is_tls());
    s.tls_started().unwrap();
    assert!(s.is_tls());
    assert!(s.helo().is_none());
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com>\r\n"),
        "503 5.5.1 Send EHLO first\r\n"
    );
    assert!(!send(&mut s, "EHLO bar.com\r\n").contains("STARTTLS"));
    // The transaction from before TLS is gone.
    assert_eq!(
        send(&mut s, "RCPT TO:<b@foo.com>\r\n"),
        "503 5.5.1 Send MAIL first\r\n"
    );
    assert_eq!(
        send(&mut s, "STARTTLS\r\n"),
        "503 5.5.1 TLS already active\r\n"
    );

    let mut s = server(config());
    send(&mut s, "EHLO bar.com\r\n");
    assert_eq!(
        send(&mut s, "STARTTLS\r\n"),
        "502 5.5.1 Not implemented\r\n"
    );
}

#[test]
fn starttls_plaintext_injection_is_refused() {
    let mut c = config();
    c.starttls = true;
    // Behind the command in the same read, a whole line or a fragment.
    for tail in ["MAIL FROM:<evil@bar.com>\r\n", "M"] {
        let mut s = server(c.clone());
        send(&mut s, "EHLO bar.com\r\n");
        s.receive(format!("STARTTLS\r\n{tail}").as_bytes());
        assert_eq!(s.poll(), None);
        assert_eq!(text(&mut s), "554 5.5.0 Data pipelined after STARTTLS\r\n");
        assert!(s.is_closed());
        assert_eq!(s.tls_started(), Err(StateError));
    }
    // In a later read, before the handshake.
    let mut s = server(c);
    send(&mut s, "EHLO bar.com\r\n");
    s.receive(b"STARTTLS\r\n");
    assert_eq!(s.poll(), Some(Event::StartTls));
    s.receive(b"NOOP\r\n");
    assert!(s.is_closed());
    assert_eq!(s.tls_started(), Err(StateError));
}

#[test]
fn other_commands() {
    let mut s = server(config());
    for (command, reply) in [
        ("NOOP", "250 2.0.0 OK"),
        ("noop anything", "250 2.0.0 OK"),
        ("RSET", "250 2.0.0 OK"),
        ("RSET now", "501 5.5.2 Syntax error"),
        (
            "VRFY postmaster",
            "252 2.0.0 Cannot verify, send to find out",
        ),
        ("HELP", "214 2.0.0 See RFC 5321"),
        ("EXPN list", "502 5.5.1 Not implemented"),
        ("LHLO bar.com", "500 5.5.1 This is SMTP, not LMTP"),
        ("DATA", "503 5.5.1 Send MAIL first"),
        ("AUTH PLAIN", "502 5.5.1 Not implemented"),
        (
            "MAIL FROM: <a@bar.com>",
            "501 5.1.7 Bad sender address syntax",
        ),
    ] {
        assert_eq!(
            send(&mut s, &format!("{command}\r\n")),
            format!("{reply}\r\n"),
            "{command}"
        );
    }
    let mut s = in_transaction(config());
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com>\r\n"),
        "503 5.5.1 Sender already given\r\n"
    );
    assert_eq!(
        send(&mut s, "RSET\r\nDATA\r\n"),
        "250 2.0.0 OK\r\n503 5.5.1 Send MAIL first\r\n"
    );
    s.shutdown();
    assert_eq!(text(&mut s), "421 4.3.2 Service closing\r\n");
    assert!(s.is_closed());
}

#[test]
fn pipelined_commands_wait_for_decisions() {
    let mut s = server(config());
    s.receive(b"EHLO bar.com\r\nMAIL FROM:<>\r\nRCPT TO:<Postmaster>\r\nDATA\r\n.\r\nQUIT\r\n");
    assert!(matches!(s.poll(), Some(Event::Mail(m)) if m.from.is_none()));
    assert!(!text(&mut s).contains("250 2.1.0"));
    s.accept().unwrap();
    assert_eq!(s.poll(), Some(Event::Recipient(Recipient::Postmaster)));
    assert_eq!(text(&mut s), "250 2.1.0 OK\r\n");
    s.accept().unwrap();
    assert!(matches!(s.poll(), Some(Event::Message(m)) if m.content.is_empty()));
    s.accept().unwrap();
    assert_eq!(s.poll(), None);
    assert!(s.is_closed());
}

#[test]
fn unoffered_bdat_closes() {
    for line in ["BDAT 6 LAST", "bdat junk"] {
        let mut s = in_transaction(config());
        let out = send(&mut s, &format!("{line}\r\nNOOP\r\n"));
        assert!(out.starts_with("50"), "{out}");
        assert!(!out.contains("250"), "{out}");
        assert!(s.is_closed());
    }
}

#[test]
fn mail_parameters() {
    let mut s = server(config());
    send(&mut s, "EHLO bar.com\r\n");
    for (params, code) in [
        ("SIZE", "501"),
        ("SIZE=x", "501"),
        ("SIZE=1 size=2", "501"),
        ("BODY=BINARYMIME", "501"),
        ("RET=HDRS", "555"),
        ("SMTPUTF8", "555"),
        ("AUTH=<>", "555"),
        ("X==1", "501"),
    ] {
        let out = send(&mut s, &format!("MAIL FROM:<a@bar.com> {params}\r\n"));
        assert_eq!(&out[..3], code, "{params}");
    }
    s.receive(b"MAIL FROM:<a@bar.com> BODY=8BITMIME SIZE=10\r\n");
    let Some(Event::Mail(mail)) = s.poll() else {
        panic!("no MAIL event")
    };
    assert!(mail.eight_bit);
    assert_eq!(mail.size, Some(10));
    s.accept().unwrap();
    assert_eq!(text(&mut s), "250 2.1.0 OK\r\n");
    assert!(send(&mut s, "RCPT TO:<b@foo.com> NOTIFY=NEVER\r\n").starts_with("555 "));
}

#[test]
fn smtputf8_addresses() {
    let mut s = server(config());
    send(&mut s, "EHLO bar.com\r\n");
    assert!(send(&mut s, "MAIL FROM:<jos\u{e9}@bar.com>\r\n").starts_with("501 "));

    let mut c = config();
    c.smtputf8 = true;
    let mut s = server(c);
    assert!(send(&mut s, "EHLO bar.com\r\n").contains("SMTPUTF8"));
    assert_eq!(
        send(&mut s, "MAIL FROM:<jos\u{e9}@bar.com>\r\n"),
        "550 5.6.7 Address needs SMTPUTF8\r\n"
    );
    assert!(send(&mut s, "MAIL FROM:<a@bar.com>\r\n").starts_with("250"));
    assert_eq!(
        send(&mut s, "RCPT TO:<p\u{e9}@foo.com>\r\n"),
        "553 5.6.7 Address needs SMTPUTF8\r\n"
    );
    send(&mut s, "RSET\r\n");
    let out = send(
        &mut s,
        "MAIL FROM:<jos\u{e9}@bar.com> SMTPUTF8\r\nRCPT TO:<p\u{e9}@foo.com>\r\n",
    );
    assert_eq!(out, "250 2.1.0 OK\r\n250 2.1.5 OK\r\n");
}

#[test]
fn auth_exchange_is_carried() {
    let c = Config::submission(domain("foo.com"), &["PLAIN", "LOGIN"]);
    let mut s = server(c);
    // Nothing before TLS.
    assert!(!send(&mut s, "EHLO bar.com\r\n").contains("AUTH"));
    assert_eq!(
        send(&mut s, "AUTH PLAIN AHUAcA==\r\n"),
        "504 5.5.4 Encryption required\r\n"
    );
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com>\r\n"),
        "530 5.7.0 Must issue a STARTTLS command first\r\n"
    );
    s.receive(b"STARTTLS\r\n");
    s.poll();
    s.tls_started().unwrap();
    text(&mut s);
    assert!(send(&mut s, "EHLO bar.com\r\n").ends_with("250 AUTH PLAIN LOGIN\r\n"));
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com>\r\n"),
        "530 5.7.0 Authentication required\r\n"
    );
    assert!(send(&mut s, "AUTH CRAM-MD5\r\n").starts_with("504 "));
    assert!(send(&mut s, "AUTH PLAIN !!\r\n").starts_with("501 "));

    // Cancelled, then undecodable.
    for (answer, code) in [("*", "501 5.7.0"), ("####", "501 5.5.2")] {
        s.receive(b"AUTH LOGIN\r\n");
        assert!(matches!(s.poll(), Some(Event::Auth { .. })));
        s.auth_challenge(b"Username:").unwrap();
        assert_eq!(text(&mut s), "334 VXNlcm5hbWU6\r\n");
        assert!(send(&mut s, &format!("{answer}\r\n")).starts_with(code));
    }

    s.receive(b"AUTH PLAIN\r\n");
    let event = s.poll().unwrap();
    assert!(matches!(&event, Event::Auth { initial: None, .. }));
    s.auth_challenge(b"").unwrap();
    assert_eq!(text(&mut s), "334 \r\n");
    s.receive(b"dGVzdAB0ZXN0ADEyMzQ=\r\n");
    let event = s.poll().unwrap();
    let Event::AuthResponse(secret) = &event else {
        panic!("{event:?}")
    };
    assert_eq!(secret.decode().unwrap(), b"test\0test\x001234");
    assert_eq!(format!("{event:?}"), "AuthResponse(Secret(..))");
    assert!(!format!("{s:?}").contains("dGVz"));
    s.accept().unwrap();
    assert_eq!(text(&mut s), "235 2.7.0 Authentication successful\r\n");
    assert!(s.is_authenticated());
    assert!(send(&mut s, "AUTH PLAIN\r\n").starts_with("503 "));
    // AUTH= is checked and ignored.
    assert!(send(&mut s, "MAIL FROM:<a@bar.com> AUTH=<>\r\n").starts_with("250"));

    // An undecided authentication does not succeed.
    let mut c = Config::submission(domain("foo.com"), &["PLAIN"]);
    c.implicit_tls = true;
    c.starttls = false;
    let mut s = server(c);
    send(&mut s, "EHLO bar.com\r\n");
    s.receive(b"AUTH PLAIN AHUAcA==\r\n");
    assert!(s.poll().is_some());
    assert_eq!(s.poll(), None);
    assert_eq!(text(&mut s), "454 4.7.0 Authentication unavailable\r\n");
    assert!(!s.is_authenticated());
}

#[test]
fn any_split_gives_the_same_dialogue() {
    let session: &[u8] = b"EHLO bar.com\r\nMAIL FROM:<a@bar.com>\r\nRCPT TO:<b@foo.com>\r\nDATA\r\n..dot\r\n\r\n.\r\nQUIT\r\n";
    let run = |pieces: &[&[u8]]| {
        let mut s = Server::new(config()).unwrap();
        let mut events = Vec::new();
        for piece in pieces {
            s.receive(piece);
            events.extend(drive(&mut s));
        }
        (s.take_output(), events)
    };
    let whole = run(&[session]);
    assert_eq!(messages(&whole.1)[0].content, b".dot\r\n\r\n");
    for at in 0..=session.len() {
        assert_eq!(
            run(&[&session[..at], &session[at..]]),
            whole,
            "split at {at}"
        );
    }
    let octets: Vec<&[u8]> = session.chunks(1).collect();
    assert_eq!(run(&octets), whole);
}

#[test]
fn unread_input_is_bounded() {
    let mut s = server(config());
    send(&mut s, "EHLO bar.com\r\n");
    let flood = "NOOP\r\n".repeat(100_000);
    s.receive(flood.as_bytes());
    s.receive(flood.as_bytes());
    assert!(s.is_closed());
    assert!(text(&mut s).starts_with("421 4.7.0 "));
}

#[test]
fn refused_at_the_greeting_serves_only_quit() {
    for (code, again) in [(554, "503 "), (521, "521 ")] {
        let reply = smtpkit::Reply::new(code, "No mail here").unwrap();
        let mut server = Server::refused(config(), &reply).unwrap();
        assert!(text(&mut server).starts_with(&format!("{code} ")));
        let out = send(
            &mut server,
            "EHLO a.example\r\nMAIL FROM:<a@example.com>\r\n",
        );
        assert_eq!(out.lines().count(), 2, "{out}");
        assert!(out.lines().all(|l| l.starts_with(again)), "{out}");
        assert!(send(&mut server, "quit\r\n").starts_with("221 "));
        assert!(server.is_closed());
    }
    let ok = smtpkit::Reply::new(220, "hello").unwrap();
    assert!(Server::refused(config(), &ok).is_err());
}

#[test]
fn data_phase_is_reported() {
    let mut server = in_transaction(config());
    assert!(!server.is_receiving_data());
    send(&mut server, "DATA\r\n");
    assert!(server.is_receiving_data());
    send(&mut server, ".\r\n");
    assert!(!server.is_receiving_data());
}

#[test]
fn command_lines_are_counted() {
    let mut s = server(config());
    assert_eq!(s.commands_received(), 0);
    send(&mut s, "EHLO a.example\r\nNOOP\r\nbogus\r\n");
    assert_eq!(s.commands_received(), 3);
}

#[test]
fn submission_requires_qualified_domains() {
    let mut c = Config::submission(domain("foo.com"), &["PLAIN"]);
    c.implicit_tls = true;
    c.starttls = false;
    let mut s = server(c);
    send(&mut s, "EHLO bar.com\r\n");
    s.receive(b"AUTH PLAIN AHUAcA==\r\n");
    assert!(s.poll().is_some());
    s.accept().unwrap();
    text(&mut s);

    assert_eq!(
        send(&mut s, "MAIL FROM:<a@sales>\r\n"),
        "554 5.1.8 Sender domain is not fully qualified\r\n"
    );
    assert!(send(&mut s, "MAIL FROM:<a@bar.com>\r\n").starts_with("250"));
    assert_eq!(
        send(&mut s, "RCPT TO:<b@sales>\r\n"),
        "554 5.1.2 Recipient domain is not fully qualified\r\n"
    );
    // An address literal and the domainless postmaster name no partial domain.
    assert!(send(&mut s, "RCPT TO:<b@[192.0.2.1]>\r\n").ends_with("\r\n"));
    assert!(!send(&mut s, "RCPT TO:<Postmaster>\r\n").starts_with("554"));
    assert!(send(&mut s, "RSET\r\nMAIL FROM:<>\r\n").ends_with("250 2.1.0 OK\r\n"));

    // A server that only receives takes what it is given.
    let mut s = server(config());
    assert!(send(&mut s, "EHLO bar.com\r\nMAIL FROM:<a@sales>\r\n").ends_with("250 2.1.0 OK\r\n"));
}

#[test]
fn failed_authentication_closes_after_three() {
    let mut c = Config::submission(domain("foo.com"), &["PLAIN"]);
    c.implicit_tls = true;
    c.starttls = false;
    c.max_auth_failures = 2;
    assert_eq!(
        Server::new(c.clone()).unwrap_err(),
        ConfigError::AuthFailureLimit
    );
    c.max_auth_failures = 3;
    let mut s = server(c);
    send(&mut s, "EHLO bar.com\r\n");
    let fail = |s: &mut Server, code| {
        s.receive(b"AUTH PLAIN AHUAcA==\r\n");
        assert!(s.poll().is_some());
        s.reject(&Reply::new(code, "no").unwrap()).unwrap();
        text(s)
    };
    // A temporary failure is not the client's and is not counted.
    for _ in 0..3 {
        assert_eq!(fail(&mut s, 454), "454 no\r\n");
    }
    assert_eq!(fail(&mut s, 535), "535 no\r\n");
    assert_eq!(fail(&mut s, 535), "535 no\r\n");
    assert_eq!(
        fail(&mut s, 535),
        "535 no\r\n421 4.7.0 Too many failed authentications\r\n"
    );
    assert!(s.is_closed());
}

#[test]
fn an_over_long_authentication_line_fails_with_500() {
    let mut c = Config::submission(domain("foo.com"), &["PLAIN"]);
    c.implicit_tls = true;
    c.starttls = false;
    let mut s = server(c);
    send(&mut s, "EHLO bar.com\r\n");
    s.receive(b"AUTH PLAIN\r\n");
    assert!(s.poll().is_some());
    s.auth_challenge(b"").unwrap();
    text(&mut s);
    s.receive(&vec![b'A'; 13_000]);
    assert_eq!(s.poll(), None);
    assert_eq!(
        text(&mut s),
        "500 5.5.6 Authentication exchange line too long\r\n"
    );
    assert!(s.is_closed());
}

fn dsn_config() -> Config {
    let mut config = config();
    config.dsn = true;
    config.max_errors = 100;
    config
}

#[test]
fn delivery_status_requests_are_read_and_bounded() {
    let mut s = server(dsn_config());
    assert!(send(&mut s, "EHLO bar.com\r\n").contains("250-DSN\r\n"));
    s.receive(
        b"MAIL FROM:<a@bar.com> RET=hdrs ENVID=QQ+3D314159\r\n\
          RCPT TO:<b@foo.com> notify=success,FAILURE ORCPT=rfc822;Bob@Example.ORG\r\n\
          RCPT TO:<c@foo.com>\r\n\
          RCPT TO:<d@foo.com> NOTIFY=NEVER\r\n\
          DATA\r\nhello\r\n.\r\n",
    );
    let events = drive(&mut s);
    let message = messages(&events)[0];
    assert_eq!(message.mail.dsn.ret, Some(Return::Headers));
    let envid = message.mail.dsn.envid.as_ref().unwrap();
    assert_eq!(
        (envid.as_str(), envid.decoded().as_str()),
        ("QQ+3D314159", "QQ=314159")
    );
    assert_eq!(message.recipient_dsn.len(), 3);
    let first = &message.recipient_dsn[0];
    let notify = Notify {
        success: true,
        failure: true,
        delay: false,
    };
    assert_eq!(first.notify, Some(notify));
    assert_eq!(
        first.orcpt.as_ref().unwrap().as_str(),
        "rfc822;Bob@Example.ORG"
    );
    assert_eq!(message.recipient_dsn[1], RcptDsn::default());
    assert_eq!(message.recipient_dsn[2].notify, Some(Notify::default()));
    let _ = text(&mut s);

    let long = "e".repeat(101);
    for mail in [
        "RET=ALL",
        "RET",
        "ENVID",
        "ENVID=a+0D+0AInjected",
        "ENVID=a+00",
        "ENVID=a+zz",
        "ENVID=a+4",
        &format!("ENVID={long}"),
        "RET=FULL RET=FULL",
        "ENVID=a ENVID=a",
    ] {
        let reply = send(&mut s, &format!("MAIL FROM:<a@bar.com> {mail}\r\n"));
        assert!(reply.starts_with("501 "), "{mail}: {reply}");
    }
    let longest = format!("ENVID={}", "e".repeat(100));
    let mail = format!("MAIL FROM:<a@bar.com> {longest} RET=FULL\r\n");
    assert!(send(&mut s, &mail).starts_with("250 "));
    for rcpt in [
        "NOTIFY",
        "NOTIFY=NEVER,SUCCESS",
        "NOTIFY=SUCCESS,SUCCESS",
        "NOTIFY=SUCCESS,",
        "NOTIFY=ALWAYS",
        "NOTIFY=NEVER NOTIFY=NEVER",
        "ORCPT",
        "ORCPT=bob@example.org",
        "ORCPT=rfc822;",
        "ORCPT=rfc822;a+0Ab",
        "ORCPT=rf(c;bob",
        "ORCPT=rfc822;a ORCPT=rfc822;a",
        &format!("ORCPT=rfc822;{}", "o".repeat(494)),
    ] {
        let reply = send(&mut s, &format!("RCPT TO:<b@foo.com> {rcpt}\r\n"));
        assert!(reply.starts_with("501 "), "{rcpt}: {reply}");
    }
    let reply = send(&mut s, "RCPT TO:<b@foo.com> FOO=1\r\n");
    assert!(reply.starts_with("555 "), "{reply}");
    // RFC 3461 section 5.4: an ORCPT of 500 and a NOTIFY of 28 fit on one line.
    let widest = format!(
        "RCPT TO:<b@foo.com> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT=rfc822;{}\r\n",
        "o".repeat(493)
    );
    assert!(send(&mut s, &widest).starts_with("250 "));
    let over = format!("RCPT TO:<b@foo.com>{}x\r\n", " ".repeat(1042));
    assert!(send(&mut s, &over).starts_with("500 "));
}

#[test]
fn delivery_status_requests_need_the_offer_and_ehlo() {
    // Not offered by default.
    let mut s = server(config());
    assert!(!send(&mut s, "EHLO bar.com\r\n").contains("DSN"));
    assert!(send(&mut s, "MAIL FROM:<a@bar.com> ENVID=x\r\n").starts_with("555 "));
    // Offered, but not after HELO.
    let mut s = server(dsn_config());
    send(&mut s, "HELO bar.com\r\n");
    send(&mut s, "MAIL FROM:<a@bar.com>\r\n");
    assert!(send(&mut s, "RCPT TO:<b@foo.com> NOTIFY=NEVER\r\n").starts_with("555 "));
}

#[test]
fn requiretls_is_offered_and_read_only_inside_tls() {
    let mut config = config();
    config.starttls = true;
    config.requiretls = true;
    let mut s = server(config);
    let clear = send(&mut s, "EHLO bar.com\r\n");
    assert!(!clear.contains("REQUIRETLS"), "{clear}");
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com> REQUIRETLS\r\n"),
        "555 5.5.4 Parameter not recognized\r\n"
    );
    assert!(send(&mut s, "STARTTLS\r\n").starts_with("220 "));
    s.tls_started().unwrap();
    let inside = send(&mut s, "EHLO bar.com\r\n");
    assert!(inside.contains("250-REQUIRETLS\r\n"), "{inside}");
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com> REQUIRETLS=yes\r\n"),
        "501 5.5.4 Bad parameter value\r\n"
    );
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com> REQUIRETLS requiretls\r\n"),
        "501 5.5.4 Parameter repeated\r\n"
    );
    for (parameter, tagged) in [(" requiretls", true), ("", false)] {
        s.receive(format!("RSET\r\nMAIL FROM:<a@bar.com>{parameter}\r\n").as_bytes());
        let Some(Event::Mail(mail)) = s.poll() else {
            panic!("no MAIL")
        };
        assert_eq!(mail.requiretls, tagged, "{parameter:?}");
        s.accept().unwrap();
    }

    // Not asked for, it is neither announced nor known, inside TLS or out.
    let mut plain_config = config_with_implicit_tls();
    plain_config.requiretls = false;
    let mut s = server(plain_config);
    assert!(!send(&mut s, "EHLO bar.com\r\n").contains("REQUIRETLS"));
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com> REQUIRETLS\r\n"),
        "555 5.5.4 Parameter not recognized\r\n"
    );
}

fn config_with_implicit_tls() -> Config {
    Config {
        implicit_tls: true,
        ..config()
    }
}

fn lmtp_config() -> Config {
    let mut config = config();
    config.lmtp = true;
    config
}

/// An LMTP server with a message of three recipients, the last two the same, waiting for its answers.
fn lmtp_message(mut config: Config, body: &str) -> Server {
    config.lmtp = true;
    let mut s = Server::new(config).unwrap();
    assert_eq!(text(&mut s), "220 foo.com LMTP\r\n");
    s.receive(
        format!(
            "LHLO bar.com\r\nMAIL FROM:<a@bar.com>\r\nRCPT TO:<b@foo.com>\r\nRCPT TO:<c@foo.com>\r\n\
             RCPT TO:<c@foo.com>\r\nDATA\r\n{body}"
        )
        .as_bytes(),
    );
    loop {
        match s.poll() {
            Some(Event::Mail(_) | Event::Recipient(_)) => s.accept().unwrap(),
            Some(Event::Message(m)) => {
                assert_eq!(m.recipients.len(), 3);
                break;
            }
            None => break,
            other => panic!("{other:?}"),
        }
    }
    let out = text(&mut s);
    assert!(out.contains("354 "), "{out}");
    s
}

#[test]
fn lmtp_greets_with_lhlo_and_answers_each_recipient() {
    let mut s = Server::new(lmtp_config()).unwrap();
    let _ = s.take_output();
    for hello in ["EHLO bar.com\r\n", "HELO bar.com\r\n"] {
        assert_eq!(send(&mut s, hello), "500 5.5.1 This is LMTP, send LHLO\r\n");
    }
    assert_eq!(
        send(&mut s, "MAIL FROM:<a@bar.com>\r\n"),
        "503 5.5.1 Send LHLO first\r\n"
    );
    let greeted = send(&mut s, "LHLO bar.com\r\n");
    for offered in ["250-PIPELINING", "250-8BITMIME", "250-ENHANCEDSTATUSCODES"] {
        assert!(greeted.contains(offered), "{greeted}");
    }
    // No recipient was taken: DATA is refused (RFC 2033 section 4.2).
    assert!(
        send(&mut s, "MAIL FROM:<a@bar.com>\r\nDATA\r\n")
            .ends_with("503 5.5.1 No valid recipients\r\n")
    );

    let ok = Reply::new(250, "2.0.0 stored").unwrap();
    let full = Reply::new(452, "4.2.2 over quota").unwrap();
    let mut s = lmtp_message(config(), "hi\r\n.\r\nNOOP\r\n");
    // Nothing is said for the message as a whole.
    assert_eq!(text(&mut s), "");
    assert_eq!(
        s.answer_recipient(&Reply::new(354, "go").unwrap()),
        Err(StateError)
    );
    s.answer_recipient(&ok).unwrap();
    s.answer_recipient(&full).unwrap();
    s.answer_recipient(&ok).unwrap();
    assert_eq!(
        text(&mut s),
        "250 2.0.0 stored\r\n452 4.2.2 over quota\r\n250 2.0.0 stored\r\n"
    );
    assert_eq!(s.answer_recipient(&ok), Err(StateError));
    // The pipelined command waited, and the transaction is over.
    assert_eq!(send(&mut s, ""), "250 2.0.0 OK\r\n");

    // One answer for all that are left, whether given or not decided.
    let mut s = lmtp_message(config(), "hi\r\n.\r\n");
    s.answer_recipient(&full).unwrap();
    s.accept().unwrap();
    assert_eq!(
        text(&mut s),
        "452 4.2.2 over quota\r\n250 2.0.0 OK\r\n250 2.0.0 OK\r\n"
    );
    let mut s = lmtp_message(config(), "hi\r\n.\r\n");
    s.answer_recipient(&ok).unwrap();
    assert_eq!(s.poll(), None);
    assert_eq!(
        text(&mut s),
        "250 2.0.0 stored\r\n451 4.3.0 Message not stored\r\n451 4.3.0 Message not stored\r\n"
    );

    // A message the server itself refuses is refused once for each recipient.
    let mut small = config();
    small.max_message_size = 4;
    let mut s = lmtp_message(small, "");
    assert_eq!(
        send(&mut s, "too long\r\n.\r\n"),
        "552 5.3.4 Message too large\r\n".repeat(3)
    );

    // Refusing many recipients of one message is one error: the limit cuts no answer off.
    let mut strict = config();
    strict.max_errors = 1;
    let mut s = lmtp_message(strict, "hi\r\n.\r\n");
    s.reject(&full).unwrap();
    assert_eq!(text(&mut s), "452 4.2.2 over quota\r\n".repeat(3));
    assert!(!s.is_closed());

    // Outside LMTP there is one reply and no per-recipient answer.
    let mut s = in_transaction(config());
    s.receive(b"DATA\r\nhi\r\n.\r\n");
    assert!(matches!(s.poll(), Some(Event::Message(_))));
    assert_eq!(s.answer_recipient(&ok), Err(StateError));
}
