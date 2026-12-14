//! The sending side, against scripted replies and against the crate's own server.

use smtpkit::sasl::PlainClient;
use smtpkit::{
    Client, ClientConfig, ClientError, ClientEvent, Config, DataError, Domain, EnvelopeId, Event,
    MailDsn, Mailbox, Notify, OriginalRecipient, Outcome, PIPELINE_WINDOW, RcptDsn, Recipient,
    Reply, Return, Server, Stage, TlsPolicy, Transaction,
};

fn transaction(recipients: &[&str], content: &[u8]) -> Transaction {
    Transaction {
        from: Some(Mailbox::parse_with("Smith@bar.com", true).unwrap()),
        recipients: recipients
            .iter()
            .map(|r| Recipient::Mailbox(Mailbox::parse_with(r, true).unwrap()))
            .collect(),
        content: content.to_vec(),
    }
}

fn client(tls: TlsPolicy, t: Transaction) -> Client {
    let name = Domain::parse("bar.com").unwrap();
    Client::new(ClientConfig { name, tls }, t).unwrap()
}

fn plain(t: Transaction) -> Client {
    client(TlsPolicy::Never, t)
}

fn sent(c: &mut Client) -> String {
    String::from_utf8(c.take_output()).unwrap()
}

/// Give one reply, expect no event, return what is sent next.
fn step(c: &mut Client, reply: &str) -> String {
    c.receive(reply.as_bytes());
    assert_eq!(c.poll(), Ok(None), "{reply}");
    sent(c)
}

/// What a caller needs to limit how long each reply may take.
#[test]
fn the_stage_whose_reply_is_awaited_is_told() {
    let mut c = plain(transaction(&["a@b.test"], b"x\r\n"));
    assert_eq!(c.awaiting(), Some(Stage::Greeting));
    for (reply, stage) in [
        ("220 hi", Some(Stage::Hello)),
        ("250 hi", Some(Stage::Mail)),
        ("250 ok", Some(Stage::Recipient)),
        ("250 ok", Some(Stage::Data)),
        ("354 go on", Some(Stage::Content)),
    ] {
        step(&mut c, &format!("{reply}\r\n"));
        assert_eq!(c.awaiting(), stage, "after {reply}");
    }
    // Delivered: only the answer to `QUIT` is left, which nothing waits for.
    c.receive(b"250 taken\r\n");
    assert!(matches!(c.poll(), Ok(Some(ClientEvent::Delivered(_)))));
    assert_eq!(c.awaiting(), None);
}

#[test]
fn rfc5321_d1_as_client() {
    let t = transaction(
        &["Jones@foo.com", "Green@foo.com", "Brown@foo.com"],
        b"Blah blah blah...\r\n.etc. etc. etc.",
    );
    let mut c = plain(t);
    assert_eq!(c.poll(), Ok(None));
    assert_eq!(
        step(&mut c, "220 foo.com Simple Mail Transfer Service Ready\r\n"),
        "EHLO bar.com\r\n"
    );
    let ehlo = "250-foo.com greets bar.com\r\n250-8BITMIME\r\n250-SIZE\r\n250-DSN\r\n250 HELP\r\n";
    assert_eq!(step(&mut c, ehlo), "MAIL FROM:<Smith@bar.com> SIZE=36\r\n");
    assert_eq!(step(&mut c, "250 OK\r\n"), "RCPT TO:<Jones@foo.com>\r\n");
    assert_eq!(step(&mut c, "250 OK\r\n"), "RCPT TO:<Green@foo.com>\r\n");
    assert_eq!(
        step(&mut c, "550 No such user here\r\n"),
        "RCPT TO:<Brown@foo.com>\r\n"
    );
    assert_eq!(step(&mut c, "250 OK\r\n"), "DATA\r\n");
    assert_eq!(
        step(&mut c, "354 Start mail input; end with <CRLF>.<CRLF>\r\n"),
        "Blah blah blah...\r\n..etc. etc. etc.\r\n.\r\n"
    );
    c.receive(b"250 OK\r\n");
    let Ok(Some(ClientEvent::Delivered(outcome))) = c.poll() else {
        panic!("not delivered")
    };
    assert_eq!(outcome.accepted.len(), 2);
    assert_eq!(outcome.refused[0].0.to_string(), "Green@foo.com");
    assert_eq!(outcome.refused[0].1.code(), 550);
    assert_eq!(sent(&mut c), "QUIT\r\n");
    c.receive(b"221 foo.com Service closing transmission channel\r\n");
    assert_eq!(c.poll(), Ok(Some(ClientEvent::Closed)));
}

/// Join a client and a server; `None` for the server's choice refuses that recipient.
fn converse(
    c: &mut Client,
    s: &mut Server,
    split: usize,
) -> (Option<Outcome>, Vec<Vec<u8>>, Result<(), ClientError>) {
    let mut outcome = None;
    let mut stored = Vec::new();
    loop {
        let to_client = s.take_output();
        for chunk in to_client.chunks(split) {
            c.receive(chunk);
            loop {
                match c.poll() {
                    Ok(Some(ClientEvent::StartTls)) => c.tls_started().unwrap(),
                    Ok(Some(ClientEvent::Delivered(o))) => outcome = Some(o),
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) => return (outcome, stored, Err(e)),
                }
            }
        }
        let to_server = c.take_output();
        if to_server.is_empty() {
            return (outcome, stored, Ok(()));
        }
        for chunk in to_server.chunks(split) {
            s.receive(chunk);
            while let Some(event) = s.poll() {
                match event {
                    Event::Recipient(to) if to.to_string().starts_with("no") => {}
                    Event::Mail(_) | Event::Recipient(_) => s.accept().unwrap(),
                    Event::Message(m) => {
                        stored.push(m.content);
                        s.accept().unwrap();
                    }
                    Event::StartTls => {}
                    other => panic!("{other:?}"),
                }
            }
        }
        // The test stands in for TLS: once the client has moved on, so has the server.
        let _ = s.tls_started();
    }
}

#[test]
fn client_and_server_agree_at_any_chunk_size() {
    let content = b".start\r\n\r\n..\r\ncaf\xc3\xa9\r\n";
    for split in [1, 2, 3, 7, 4096] {
        let mut config = Config::new(Domain::parse("foo.com").unwrap());
        config.starttls = true;
        config.smtputf8 = true;
        let mut s = Server::new(config).unwrap();
        let t = transaction(&["a@foo.com", "nobody@foo.com", "j\u{e9}@foo.com"], content);
        let mut c = client(TlsPolicy::Required, t);
        let (outcome, stored, result) = converse(&mut c, &mut s, split);
        result.unwrap();
        let outcome = outcome.unwrap();
        assert_eq!(outcome.accepted.len(), 2, "split {split}");
        assert_eq!(outcome.refused.len(), 1);
        assert_eq!(stored, [content.to_vec()]);
        assert!(s.is_tls() && s.is_closed());
    }
}

#[test]
fn all_refused_sends_no_data() {
    let mut s = Server::new(Config::new(Domain::parse("foo.com").unwrap())).unwrap();
    let mut c = plain(transaction(&["nobody@foo.com", "no2@foo.com"], b"x\r\n"));
    let (outcome, stored, result) = converse(&mut c, &mut s, 4096);
    result.unwrap();
    assert!(outcome.is_none() && stored.is_empty());
    assert!(s.is_closed());
}

#[test]
fn starttls_is_required_and_forgets() {
    let mut c = client(TlsPolicy::Required, transaction(&["a@foo.com"], b""));
    step(&mut c, "220 foo.com\r\n");
    c.receive(b"250-foo.com\r\n250 SIZE 10\r\n");
    assert_eq!(c.poll(), Err(ClientError::TlsUnavailable));
    assert_eq!(sent(&mut c), "QUIT\r\n");

    let mut c = client(TlsPolicy::Required, transaction(&["a@foo.com"], b""));
    step(&mut c, "220 foo.com\r\n");
    assert_eq!(
        step(&mut c, "250-foo.com\r\n250-SIZE 10\r\n250 STARTTLS\r\n"),
        "STARTTLS\r\n"
    );
    c.receive(b"220 go\r\n");
    assert_eq!(c.poll(), Ok(Some(ClientEvent::StartTls)));
    assert_eq!(sent(&mut c), "");
    c.tls_started().unwrap();
    assert_eq!(c.extensions().size, None);
    assert_eq!(sent(&mut c), "EHLO bar.com\r\n");
    assert_eq!(
        step(&mut c, "250 foo.com\r\n"),
        "MAIL FROM:<Smith@bar.com>\r\n"
    );

    // A refused STARTTLS ends a required session and not an opportunistic one.
    for (policy, next) in [
        (TlsPolicy::Required, "QUIT\r\n"),
        (TlsPolicy::Opportunistic, "MAIL FROM:<Smith@bar.com>\r\n"),
    ] {
        let mut c = client(policy, transaction(&["a@foo.com"], b""));
        step(&mut c, "220 foo.com\r\n");
        step(&mut c, "250-foo.com\r\n250 STARTTLS\r\n");
        c.receive(b"454 4.7.0 not now\r\n");
        let _ = c.poll();
        assert_eq!(sent(&mut c), next);
    }
    // HELO is never a way around required TLS.
    let mut c = client(TlsPolicy::Required, transaction(&["a@foo.com"], b""));
    step(&mut c, "220 foo.com\r\n");
    c.receive(b"502 no\r\n");
    assert!(matches!(
        c.poll(),
        Err(ClientError::Refused(Stage::Hello, _))
    ));
}

#[test]
fn starttls_plaintext_injection_is_refused_by_the_client() {
    let ready = |c: &mut Client| {
        step(c, "220 foo.com\r\n");
        step(c, "250-foo.com\r\n250 STARTTLS\r\n");
    };
    // In the same read as the 220.
    for tail in ["250 injected\r\n", "2"] {
        let mut c = client(TlsPolicy::Required, transaction(&["a@foo.com"], b""));
        ready(&mut c);
        c.receive(format!("220 go\r\n{tail}").as_bytes());
        assert_eq!(c.poll(), Err(ClientError::PlaintextInjection));
        assert_eq!(c.tls_started(), Err(ClientError::State));
        assert_eq!(sent(&mut c), "");
    }
    // In a later read, before the handshake.
    let mut c = client(TlsPolicy::Required, transaction(&["a@foo.com"], b""));
    ready(&mut c);
    c.receive(b"220 go\r\n");
    assert_eq!(c.poll(), Ok(Some(ClientEvent::StartTls)));
    c.receive(b"250 injected\r\n");
    assert_eq!(c.tls_started(), Err(ClientError::PlaintextInjection));
    assert_eq!(c.poll(), Ok(None));
}

#[test]
fn client_requirements_and_fallback() {
    let fails = |t: Transaction, ehlo: &str| {
        let mut c = plain(t);
        step(&mut c, "220 foo.com\r\n");
        c.receive(ehlo.as_bytes());
        let e = c.poll().unwrap_err();
        assert_eq!(sent(&mut c), "QUIT\r\n");
        e
    };
    let bare = "250 foo.com\r\n";
    assert_eq!(
        fails(transaction(&["a@foo.com"], b"\xff\r\n"), bare),
        ClientError::Needs8BitMime
    );
    assert_eq!(
        fails(transaction(&["j\u{e9}@foo.com"], b""), bare),
        ClientError::NeedsSmtpUtf8
    );
    assert_eq!(
        fails(
            transaction(&["a@foo.com"], b"12345"),
            "250-foo.com\r\n250 SIZE 6\r\n"
        ),
        ClientError::TooLarge
    );
    // No EHLO: fall back to HELO, then send no parameters.
    let mut c = plain(transaction(&["a@foo.com"], b""));
    step(&mut c, "220 foo.com\r\n");
    assert_eq!(step(&mut c, "500 what\r\n"), "HELO bar.com\r\n");
    assert_eq!(
        step(&mut c, "250 foo.com\r\n"),
        "MAIL FROM:<Smith@bar.com>\r\n"
    );

    let config = ClientConfig {
        name: Domain::parse("bar.com").unwrap(),
        tls: TlsPolicy::Never,
    };
    let smuggle = transaction(&["a@foo.com"], b"a\n.\nMAIL FROM:<x@y.example>\r\n");
    assert!(matches!(
        Client::new(config.clone(), smuggle),
        Err(ClientError::Content(DataError::Framing(_)))
    ));
    assert!(matches!(
        Client::new(config, transaction(&[], b"")),
        Err(ClientError::NoRecipients)
    ));
}

#[test]
fn server_refusals_end_the_transaction() {
    let cases = [
        (vec!["554 go away\r\n"], Stage::Greeting),
        (vec!["220 x\r\n", "421 busy\r\n"], Stage::Hello),
        (vec!["220 x\r\n", "250 x\r\n", "451 later\r\n"], Stage::Mail),
        (
            vec!["220 x\r\n", "250 x\r\n", "250 ok\r\n", "421 bye\r\n"],
            Stage::Recipient,
        ),
        (
            vec![
                "220 x\r\n",
                "250 x\r\n",
                "250 ok\r\n",
                "250 ok\r\n",
                "554 no\r\n",
            ],
            Stage::Data,
        ),
        (
            vec![
                "220 x\r\n",
                "250 x\r\n",
                "250 ok\r\n",
                "250 ok\r\n",
                "354 go\r\n",
                "552 big\r\n",
            ],
            Stage::Content,
        ),
    ];
    for (script, stage) in cases {
        let mut c = plain(transaction(&["a@foo.com"], b"x\r\n"));
        let (last, first) = script.split_last().unwrap();
        for reply in first {
            step(&mut c, reply);
        }
        c.receive(last.as_bytes());
        match c.poll() {
            Err(ClientError::Refused(at, _)) => assert_eq!(at, stage),
            other => panic!("{stage:?}: {other:?}"),
        }
        assert_eq!(c.poll(), Ok(None));
    }
}

fn with_password(tls: TlsPolicy) -> Client {
    let mut c = client(tls, transaction(&["b@foo.com"], b"hi\r\n"));
    let plain = PlainClient::new("", "tim", "tanstaaftanstaaf").unwrap();
    c.authenticate(Box::new(plain));
    c
}

/// Greet a client that is inside TLS with these extensions and return what it sends.
fn greet(c: &mut Client, extensions: &str) -> Result<String, ClientError> {
    assert_eq!(step(c, "220 foo.com\r\n"), "EHLO bar.com\r\n");
    c.receive(format!("250-foo.com\r\n{extensions}").as_bytes());
    c.poll()?;
    Ok(sent(c))
}

#[test]
fn authenticates_before_mail_inside_tls_only() {
    let mut c = with_password(TlsPolicy::Active);
    let line = greet(&mut c, "250 AUTH LOGIN PLAIN\r\n").unwrap();
    assert_eq!(line, "AUTH PLAIN AHRpbQB0YW5zdGFhZnRhbnN0YWFm\r\n");
    assert!(!format!("{c:?}").contains("AHRpbQ"));
    assert!(step(&mut c, "235 2.7.0 ok\r\n").starts_with("MAIL FROM:"));

    // Refused: nothing is sent but QUIT.
    let mut c = with_password(TlsPolicy::Active);
    greet(&mut c, "250 AUTH PLAIN\r\n").unwrap();
    c.receive(b"535 5.7.8 no\r\n");
    let Err(ClientError::Refused(Stage::Auth, reply)) = c.poll() else {
        panic!("not refused")
    };
    assert_eq!((reply.code(), sent(&mut c)), (535, "QUIT\r\n".into()));

    let mut c = with_password(TlsPolicy::Active);
    assert_eq!(
        greet(&mut c, "250 AUTH LOGIN\r\n"),
        Err(ClientError::AuthUnavailable)
    );

    let mut c = with_password(TlsPolicy::Never);
    assert_eq!(
        greet(&mut c, "250 AUTH PLAIN\r\n"),
        Err(ClientError::AuthNeedsTls)
    );
    assert_eq!(sent(&mut c), "QUIT\r\n");

    // A challenge PLAIN has no answer to is cancelled.
    let mut c = with_password(TlsPolicy::Active);
    greet(&mut c, "250 AUTH PLAIN\r\n").unwrap();
    c.receive(b"334 Zm9v\r\n");
    assert!(matches!(c.poll(), Err(ClientError::Auth(_))));
    assert_eq!(sent(&mut c), "*\r\nQUIT\r\n");

    // Too long for the command line: the response waits for the empty challenge.
    let mut c = client(TlsPolicy::Active, transaction(&["b@foo.com"], b"hi\r\n"));
    let long = "p".repeat(400);
    c.authenticate(Box::new(PlainClient::new("", "tim", &long).unwrap()));
    assert_eq!(
        greet(&mut c, "250 AUTH PLAIN\r\n").unwrap(),
        "AUTH PLAIN\r\n"
    );
    let response = step(&mut c, "334 \r\n");
    assert!(response.starts_with("AHRpbQBwcHBw"), "{response}");
}

#[test]
fn delivery_status_requests_are_sent_only_where_offered() {
    let requests = || {
        let mail = MailDsn {
            ret: Some(Return::Full),
            envid: EnvelopeId::encode("id 1=2"),
        };
        let first = RcptDsn {
            notify: Notify::parse("SUCCESS,DELAY"),
            orcpt: OriginalRecipient::rfc822("Bob@Example.ORG"),
        };
        (mail, vec![first])
    };
    for (offer, mail, first) in [
        (
            "250-foo.com\r\n250 DSN\r\n",
            "MAIL FROM:<Smith@bar.com> RET=FULL ENVID=id+201+3D2\r\n",
            "RCPT TO:<a@foo.com> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;Bob@Example.ORG\r\n",
        ),
        (
            "250 foo.com\r\n",
            "MAIL FROM:<Smith@bar.com>\r\n",
            "RCPT TO:<a@foo.com>\r\n",
        ),
    ] {
        let mut c = plain(transaction(&["a@foo.com", "b@foo.com"], b"hi\r\n"));
        let (envelope, recipients) = requests();
        c.request_notifications(envelope, recipients);
        step(&mut c, "220 ready\r\n");
        assert_eq!(step(&mut c, offer), mail);
        assert_eq!(step(&mut c, "250 OK\r\n"), first);
        // Nothing was asked for the second.
        assert_eq!(step(&mut c, "250 OK\r\n"), "RCPT TO:<b@foo.com>\r\n");
    }
}

/// A client that has greeted a server offering `PIPELINING`, and what it sent then.
fn pipelining(recipients: &[&str]) -> (Client, String) {
    let mut c = plain(transaction(recipients, b"hi\r\n"));
    step(&mut c, "220 ready\r\n");
    let group = step(&mut c, "250-foo.com\r\n250 PIPELINING\r\n");
    (c, group)
}

fn quit_and_close(c: &mut Client) {
    assert_eq!(sent(c), "QUIT\r\n");
    c.receive(b"221 bye\r\n");
    assert_eq!(c.poll(), Ok(Some(ClientEvent::Closed)));
}

#[test]
fn commands_are_grouped_and_every_reply_is_checked() {
    let (mut c, group) = pipelining(&["a@foo.com", "b@foo.com", "c@foo.com"]);
    assert_eq!(
        group,
        "MAIL FROM:<Smith@bar.com>\r\nRCPT TO:<a@foo.com>\r\nRCPT TO:<b@foo.com>\r\n\
         RCPT TO:<c@foo.com>\r\nDATA\r\n"
    );
    // Counted, not matched by code or text: a multiline refusal is one reply.
    assert_eq!(
        step(
            &mut c,
            "250 OK\r\n250 OK\r\n550-no\r\n550 such\r\n250 OK\r\n"
        ),
        ""
    );
    assert_eq!(step(&mut c, "354 go\r\n"), "hi\r\n.\r\n");
    c.receive(b"250 queued\r\n");
    let Ok(Some(ClientEvent::Delivered(outcome))) = c.poll() else {
        panic!("not delivered");
    };
    let to = |all: &[Recipient]| all.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(to(&outcome.accepted), ["a@foo.com", "c@foo.com"]);
    assert_eq!(outcome.refused.len(), 1);
    assert_eq!(outcome.refused[0].0.to_string(), "b@foo.com");
}

#[test]
fn a_data_accepted_without_a_recipient_gets_a_lone_dot() {
    for (answer, then) in [("554 no recipients\r\n", ""), ("354 go\r\n", ".\r\n")] {
        let (mut c, _) = pipelining(&["a@foo.com", "b@foo.com"]);
        c.receive(b"250 OK\r\n550 no\r\n550 no\r\n");
        assert_eq!(c.poll(), Ok(None), "the reply to DATA is awaited");
        assert_eq!(sent(&mut c), "");
        c.receive(answer.as_bytes());
        if !then.is_empty() {
            assert_eq!(c.poll(), Ok(None));
            assert_eq!(sent(&mut c), then);
            c.receive(b"250 nothing sent\r\n");
        }
        let Ok(Some(ClientEvent::AllRefused(all))) = c.poll() else {
            panic!("not refused");
        };
        assert_eq!(all.len(), 2);
        quit_and_close(&mut c);
    }
}

#[test]
fn a_refused_sender_is_reported_after_the_whole_group_is_read() {
    let refused = |c: &mut Client| {
        matches!(
            c.poll(),
            Err(ClientError::Refused(Stage::Mail, reply)) if reply.code() == 550
        )
    };
    let (mut c, _) = pipelining(&["a@foo.com", "b@foo.com"]);
    c.receive(b"550 not you\r\n503 no\r\n503 no\r\n");
    assert_eq!(c.poll(), Ok(None));
    c.receive(b"503 no\r\n");
    assert!(refused(&mut c));
    assert_eq!(sent(&mut c), "QUIT\r\n");

    // A server that takes DATA all the same gets a lone dot when it took nobody.
    let (mut c, _) = pipelining(&["a@foo.com"]);
    c.receive(b"550 not you\r\n503 no\r\n354 go\r\n");
    assert_eq!(c.poll(), Ok(None));
    assert_eq!(sent(&mut c), ".\r\n");
    c.receive(b"250 nothing\r\n");
    assert!(refused(&mut c));

    // And nothing at all when it says it took somebody.
    let (mut c, _) = pipelining(&["a@foo.com"]);
    c.receive(b"550 not you\r\n250 OK\r\n354 go\r\n");
    assert!(refused(&mut c));
    assert_eq!(sent(&mut c), "");
}

#[test]
fn a_421_ends_a_group_at_once() {
    for (replies, stage) in [
        ("421 closing\r\n", Stage::Mail),
        ("250 OK\r\n421 closing\r\n", Stage::Recipient),
        ("250 OK\r\n250 OK\r\n250 OK\r\n421 closing\r\n", Stage::Data),
    ] {
        let (mut c, _) = pipelining(&["a@foo.com", "b@foo.com"]);
        c.receive(replies.as_bytes());
        assert!(
            matches!(c.poll(), Err(ClientError::Refused(at, _)) if at == stage),
            "{replies}"
        );
    }
}

#[test]
fn a_group_fits_the_window() {
    let names: Vec<String> = (0..300).map(|i| format!("user{i:04}@foo.com")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let (mut c, mut group) = pipelining(&names);
    let (mut recipients, mut groups, mut first) = (0, 0, true);
    loop {
        assert!(group.len() <= PIPELINE_WINDOW, "{}", group.len());
        let commands = group.matches("\r\n").count();
        recipients += group.matches("RCPT TO:").count();
        groups += 1;
        // Nothing more is sent until every reply of the group has been read.
        c.receive("250 OK\r\n".repeat(commands - 1).as_bytes());
        assert_eq!(c.poll(), Ok(None));
        assert_eq!(sent(&mut c), "");
        if group.ends_with("DATA\r\n") {
            break;
        }
        first = false;
        group = step(&mut c, "250 OK\r\n");
    }
    assert!(!first && groups > 1);
    assert_eq!(recipients, 300);
    assert_eq!(step(&mut c, "354 go\r\n"), "hi\r\n.\r\n");
}

#[test]
fn requiretls_is_sent_only_where_the_server_offers_it_inside_tls() {
    let tagged = |tls, from: Option<&str>| {
        let mut t = transaction(&["b@foo.com"], b"hi\r\n");
        t.from = from.map(|f| Mailbox::parse(f).unwrap());
        let mut c = client(tls, t);
        c.require_tls();
        c
    };
    let sender = Some("a@bar.com");

    let mut c = tagged(TlsPolicy::Active, sender);
    assert_eq!(
        greet(&mut c, "250 REQUIRETLS\r\n").unwrap(),
        "MAIL FROM:<a@bar.com> REQUIRETLS\r\n"
    );

    let mut c = tagged(TlsPolicy::Active, sender);
    assert_eq!(
        greet(&mut c, "250 8BITMIME\r\n"),
        Err(ClientError::RequireTlsUnavailable)
    );
    assert_eq!(sent(&mut c), "QUIT\r\n");

    // Without TLS it is not enough that the server claims the extension.
    for tls in [TlsPolicy::Never, TlsPolicy::Opportunistic] {
        let mut c = tagged(tls, sender);
        assert_eq!(
            greet(&mut c, "250 REQUIRETLS\r\n"),
            Err(ClientError::TlsUnavailable)
        );
        assert_eq!(sent(&mut c), "QUIT\r\n");
    }

    // A report is not lost for want of the extension (RFC 8689 section 5).
    let mut c = tagged(TlsPolicy::Active, None);
    assert_eq!(
        greet(&mut c, "250 8BITMIME\r\n").unwrap(),
        "MAIL FROM:<>\r\n"
    );
    let mut c = tagged(TlsPolicy::Active, None);
    assert_eq!(
        greet(&mut c, "250 REQUIRETLS\r\n").unwrap(),
        "MAIL FROM:<> REQUIRETLS\r\n"
    );
}

/// An LMTP client with three recipients, the second of them refused, up to the data being sent.
fn lmtp_data_sent() -> Client {
    let mut c = plain(transaction(
        &["a@foo.com", "b@foo.com", "c@foo.com"],
        b"hi\r\n",
    ));
    c.use_lmtp();
    assert_eq!(step(&mut c, "220 foo.com LMTP\r\n"), "LHLO bar.com\r\n");
    step(&mut c, "250-foo.com\r\n250 PIPELINING\r\n");
    let data = step(&mut c, "250 OK\r\n250 OK\r\n550 no\r\n250 OK\r\n354 go\r\n");
    assert_eq!(data, "hi\r\n.\r\n");
    c
}

#[test]
fn an_lmtp_client_reads_a_reply_for_each_accepted_recipient() {
    let names = |all: &[(Recipient, Reply)]| -> Vec<(String, u16)> {
        all.iter()
            .map(|(to, r)| (to.to_string(), r.code()))
            .collect()
    };

    let mut c = lmtp_data_sent();
    assert_eq!(step(&mut c, "250 OK\r\n"), "");
    // What has arrived stands, should the connection end here (RFC 2033 section 5).
    assert_eq!(names(c.data_replies()), [("a@foo.com".into(), 250)]);
    c.receive(b"452-over\r\n452 quota\r\n");
    let Ok(Some(ClientEvent::Delivered(outcome))) = c.poll() else {
        panic!("not delivered");
    };
    assert_eq!(
        outcome
            .accepted
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["a@foo.com"]
    );
    assert_eq!(
        names(&outcome.refused),
        [("b@foo.com".into(), 550), ("c@foo.com".into(), 452)]
    );
    assert_eq!(sent(&mut c), "QUIT\r\n");

    // A 421 is not an answer for a recipient.
    let mut c = lmtp_data_sent();
    c.receive(b"250 OK\r\n421 closing\r\n");
    assert!(matches!(
        c.poll(),
        Err(ClientError::Refused(Stage::Content, _))
    ));
    assert_eq!(c.data_replies().len(), 1);

    // No HELO to fall back on.
    let mut c = plain(transaction(&["a@foo.com"], b"hi\r\n"));
    c.use_lmtp();
    step(&mut c, "220 ready\r\n");
    c.receive(b"500 unknown\r\n");
    assert!(matches!(
        c.poll(),
        Err(ClientError::Refused(Stage::Hello, _))
    ));
}

#[test]
fn an_lmtp_client_and_server_agree() {
    let mut config = Config::new(Domain::parse("foo.com").unwrap());
    config.lmtp = true;
    let mut server = Server::new(config).unwrap();
    let mut c = plain(transaction(&["a@foo.com", "b@foo.com"], b"hi\r\n"));
    c.use_lmtp();
    let mut outcome = None;
    for _ in 0..20 {
        c.receive(&server.take_output());
        if let Some(ClientEvent::Delivered(o)) = c.poll().unwrap() {
            outcome = Some(o);
        }
        server.receive(&c.take_output());
        while let Some(event) = server.poll() {
            match event {
                Event::Message(_) => {
                    let ok = Reply::new(250, "2.0.0 one").unwrap();
                    server.answer_recipient(&ok).unwrap();
                    let no = Reply::new(550, "5.2.1 two").unwrap();
                    server.answer_recipient(&no).unwrap();
                }
                _ => server.accept().unwrap(),
            }
        }
    }
    let outcome = outcome.unwrap();
    assert_eq!(outcome.accepted.len(), 1);
    assert_eq!(outcome.refused.len(), 1);
}

#[test]
fn bdat_is_used_when_asked_for_and_offered() {
    let message = transaction(&["a@foo.com", "b@foo.com"], b".dot\r\nno end");
    let mut c = plain(message.clone());
    c.use_chunking();
    step(&mut c, "220 ready\r\n");
    assert_eq!(
        step(&mut c, "250-foo.com\r\n250-PIPELINING\r\n250 CHUNKING\r\n"),
        "MAIL FROM:<Smith@bar.com>\r\nRCPT TO:<a@foo.com>\r\nRCPT TO:<b@foo.com>\r\n"
    );
    // No stuffing, one last chunk, and the line end DATA would have added.
    assert_eq!(
        step(&mut c, "250 OK\r\n250 OK\r\n250 OK\r\n"),
        "BDAT 14 LAST\r\n.dot\r\nno end\r\n"
    );
    c.receive(b"250 queued\r\n");
    assert!(matches!(c.poll(), Ok(Some(ClientEvent::Delivered(_)))));

    // Refused recipients, every one: no chunk is sent.
    let mut c = plain(message.clone());
    c.use_chunking();
    step(&mut c, "220 ready\r\n");
    step(&mut c, "250-foo.com\r\n250-PIPELINING\r\n250 CHUNKING\r\n");
    c.receive(b"250 OK\r\n550 no\r\n550 no\r\n");
    assert!(matches!(c.poll(), Ok(Some(ClientEvent::AllRefused(_)))));
    assert_eq!(sent(&mut c), "QUIT\r\n");

    // Not offered: DATA.
    let mut c = plain(message);
    c.use_chunking();
    step(&mut c, "220 ready\r\n");
    step(&mut c, "250 foo.com\r\n");
    step(&mut c, "250 OK\r\n");
    step(&mut c, "250 OK\r\n");
    assert_eq!(step(&mut c, "250 OK\r\n"), "DATA\r\n");
}

#[test]
fn binary_content_goes_only_by_bdat_to_a_server_that_takes_it() {
    let content = b"S: s\r\n\r\n\0\n\r.\r\nend";
    let binary = || {
        let name = Domain::parse("bar.com").unwrap();
        let config = ClientConfig {
            name,
            tls: TlsPolicy::Never,
        };
        Client::binary(config, transaction(&["a@foo.com"], content)).unwrap()
    };
    for offer in [
        "250 foo.com\r\n",
        "250-foo.com\r\n250 CHUNKING\r\n",
        "250-foo.com\r\n250 BINARYMIME\r\n",
    ] {
        let mut c = binary();
        step(&mut c, "220 ready\r\n");
        c.receive(offer.as_bytes());
        assert_eq!(c.poll(), Err(ClientError::NeedsBinaryMime), "{offer}");
        assert_eq!(sent(&mut c), "QUIT\r\n");
    }

    // End to end, at any split, every octet arrives.
    for split in [1, 3, 4096] {
        let mut config = Config::new(Domain::parse("foo.com").unwrap());
        config.chunking = true;
        config.binary_mime = true;
        let mut s = Server::new(config).unwrap();
        let mut c = binary();
        let (outcome, stored, result) = converse(&mut c, &mut s, split);
        result.unwrap();
        assert!(outcome.is_some());
        assert_eq!(stored, [content.to_vec()], "split {split}");
    }
}

/// An ASCII envelope does not spare a message with UTF-8 header fields (RFC 6531 section 3.2), and a `utf-8`
/// `ORCPT` takes its 7 bit form where `SMTPUTF8` is not in use (RFC 6533 section 3).
#[test]
fn utf8_header_fields_need_smtputf8() {
    let international = b"Subject: \xc3\xa9\r\n\r\nbody\r\n";
    let ehlo = |utf8: &str| format!("250-foo.com\r\n250-8BITMIME\r\n250-DSN\r\n{utf8}250 HELP\r\n");

    let mut c = plain(transaction(&["a@foo.com"], international));
    step(&mut c, "220 foo.com\r\n");
    c.receive(ehlo("").as_bytes());
    assert_eq!(c.poll(), Err(ClientError::NeedsSmtpUtf8));

    let mut c = plain(transaction(&["a@foo.com"], international));
    step(&mut c, "220 foo.com\r\n");
    assert_eq!(
        step(&mut c, &ehlo("250-SMTPUTF8\r\n")),
        "MAIL FROM:<Smith@bar.com> BODY=8BITMIME SMTPUTF8\r\n"
    );

    // Octets above ASCII in the body, or a header section that is not UTF-8, ask for 8BITMIME alone.
    for content in [
        b"Subject: a\r\n\r\n\xc3\xa9\r\n".as_slice(),
        b"Subject: \xe9\r\n\r\n",
    ] {
        let mut c = plain(transaction(&["a@foo.com"], content));
        step(&mut c, "220 foo.com\r\n");
        assert_eq!(
            step(&mut c, &ehlo("")),
            "MAIL FROM:<Smith@bar.com> BODY=8BITMIME\r\n"
        );
    }

    let orcpt = OriginalRecipient::parse("utf-8;j\u{fc}rgen@foo.com").unwrap();
    for (content, utf8, wanted) in [
        (
            b"Subject: a\r\n\r\n".as_slice(),
            "",
            "ORCPT=utf-8;j\\x{FC}rgen@foo.com",
        ),
        (
            international.as_slice(),
            "250-SMTPUTF8\r\n",
            "ORCPT=utf-8;j\u{fc}rgen@foo.com",
        ),
    ] {
        let mut c = plain(transaction(&["a@foo.com"], content));
        c.request_notifications(
            MailDsn::default(),
            vec![RcptDsn {
                notify: None,
                orcpt: Some(orcpt.clone()),
            }],
        );
        step(&mut c, "220 foo.com\r\n");
        step(&mut c, &ehlo(utf8));
        assert_eq!(
            step(&mut c, "250 OK\r\n"),
            format!("RCPT TO:<a@foo.com> {wanted}\r\n")
        );
    }
}

/// What a `utf-8` `ORCPT` may hold, and what is made of it (RFC 6533 section 3).
#[test]
fn utf8_original_recipients_are_checked() {
    for bad in [
        "utf-8;",
        "utf-8;a b@x.example",
        "utf-8;a=b@x.example",
        "utf-8;a+40b@x.example",
        "utf-8;a\r\n@x.example",
        "utf-8;a\0@x.example",
        "utf-8;a\u{85}@x.example",
        "utf-8;a\u{2028}@x.example",
        // Other address types stay as RFC 3461 has them.
        "rfc822;j\u{fc}rgen@x.example",
    ] {
        assert_eq!(OriginalRecipient::parse(bad), None, "{bad:?}");
    }
    let long = format!("utf-8;{}@x.example", "\u{fc}".repeat(250));
    assert_eq!(OriginalRecipient::parse(&long), None);

    let address = |written: &str| OriginalRecipient::parse(written).unwrap().address();
    assert_eq!(
        address("UTF-8;j\\x{FC}rgen@x.example"),
        "j\u{fc}rgen@x.example"
    );
    assert_eq!(
        address("utf-8;a\\x{20}b\\x{5C}@x.example"),
        "a b\\@x.example"
    );
    // A control, a surrogate, too great a number or a broken form: kept as written, never decoded.
    for kept in [
        "a\\x{09}b",
        "a\\x{2028}",
        "a\\x{D800}",
        "a\\x{110000}",
        "a\\x{FC",
        "a\\b",
        "a\\x{}",
        "a\\x{0000041}",
    ] {
        assert_eq!(address(&format!("utf-8;{kept}")), kept);
    }
}
