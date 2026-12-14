//! Messages handed over in pieces, on both sides: the pieces give what the whole would have given, however the input
//! is cut, and what is held does not grow with the message.

use smtpkit::{
    Client, ClientConfig, ClientError, ClientEvent, Config, ContentInfo, ContentScan, DataError,
    DataWriter, Domain, Event, MAX_TEXT_LINE, Mailbox, Recipient, Server, TextCheck, TlsPolicy,
    Transaction, write_data,
};

fn domain(name: &str) -> Domain {
    Domain::parse(name).unwrap()
}

fn config() -> Config {
    let mut config = Config::new(domain("foo.com"));
    config.chunking = true;
    config.binary_mime = true;
    config.max_message_size = 4000;
    config.max_text_line = 80;
    config
}

#[derive(Debug, Default, PartialEq)]
struct Run {
    output: String,
    /// The content of each message handed over.
    delivered: Vec<Vec<u8>>,
    /// Messages started and then given up.
    aborted: usize,
}

/// Give `chunks` to a server that accepts everything, and check that the events come in an order that makes sense.
fn run<'a>(config: Config, streaming: bool, chunks: impl Iterator<Item = &'a [u8]>) -> Run {
    let mut server = Server::new(config).unwrap();
    if streaming {
        server.stream_messages();
    }
    let mut run = Run::default();
    let mut open: Option<Vec<u8>> = None;
    for chunk in chunks {
        server.receive(chunk);
        while let Some(event) = server.poll() {
            match event {
                Event::Mail(_) | Event::Recipient(_) => server.accept().unwrap(),
                Event::Message(message) => {
                    assert!(!streaming);
                    run.delivered.push(message.content);
                    server.accept().unwrap();
                }
                Event::MessageStart(incoming) => {
                    assert!(streaming && !incoming.recipients.is_empty());
                    assert!(open.replace(Vec::new()).is_none(), "started twice");
                }
                Event::MessageData(data) => {
                    open.as_mut()
                        .expect("data without a start")
                        .extend_from_slice(&data);
                }
                Event::MessageEnd { size } => {
                    let content = open.take().expect("end without a start");
                    assert_eq!(size, content.len() as u64);
                    run.delivered.push(content);
                    server.accept().unwrap();
                }
                Event::MessageAbort => {
                    open.take().expect("abort without a start");
                    run.aborted += 1;
                }
                other => panic!("{other:?}"),
            }
        }
    }
    if server.is_closed() {
        assert!(
            open.is_none(),
            "closed with a message neither ended nor aborted"
        );
    }
    run.output = String::from_utf8(server.take_output()).unwrap();
    run
}

const HELLO: &str = "EHLO bar.com\r\nMAIL FROM:<a@bar.com>\r\nRCPT TO:<b@foo.com>\r\n";

fn bdat(chunk: &str, last: bool) -> String {
    let last = if last { " LAST" } else { "" };
    format!("BDAT {}{last}\r\n{chunk}", chunk.len())
}

#[allow(clippy::too_many_lines)] // A table.
fn transcripts() -> Vec<(&'static str, Config, String)> {
    let long = "x".repeat(79);
    let many = "0123456789012345678901234567890123456789\r\n".repeat(96);
    let binary = HELLO.replace("<a@bar.com>", "<a@bar.com> BODY=BINARYMIME");
    let two = format!("{HELLO}RCPT TO:<c@foo.com>\r\n");
    let lmtp = |input: &str| input.replace("EHLO", "LHLO");
    let mut lmtp_config = config();
    lmtp_config.lmtp = true;
    let mut cases: Vec<(&'static str, String)> = vec![
        (
            "stuffed dots, two messages",
            format!(
                "{HELLO}DATA\r\n..a\r\n...\r\n\r\n.b\r\nbody\r\n\r\n\r\n.\r\n\
                 MAIL FROM:<a@bar.com>\r\nRCPT TO:<b@foo.com>\r\nDATA\r\n.\r\nQUIT\r\n"
            ),
        ),
        (
            "too large",
            format!("{HELLO}DATA\r\n{many}{many}.\r\nNOOP\r\n"),
        ),
        (
            "line too long",
            format!("{HELLO}DATA\r\nok\r\n{long}\r\nmore\r\n.\r\nNOOP\r\n"),
        ),
        (
            "bare LF",
            format!("{HELLO}DATA\r\nok\r\n\n.\r\nMAIL FROM:<x@y.z>\r\n.\r\n"),
        ),
        ("bare CR", format!("{HELLO}DATA\r\nok\r\n.\rQUIT\r\n.\r\n")),
        ("cut off", format!("{HELLO}DATA\r\nnever ended\r\n")),
        (
            "RSET in the data",
            format!("{HELLO}{}RSET\r\nNOOP\r\n", bdat("one\r\n", false)),
        ),
        (
            "EHLO between chunks",
            format!("{HELLO}{}EHLO bar.com\r\n", bdat("one\r\n", false)),
        ),
        (
            "DATA between chunks",
            format!("{HELLO}{}DATA\r\nRSET\r\n", bdat("one\r\n", false)),
        ),
        (
            "chunks",
            format!(
                "{HELLO}{}{}{}QUIT\r\n",
                bdat("Subject: a\r\n\r\n.x\r", false),
                bdat("\n.\r\nend", false),
                bdat("", true)
            ),
        ),
        (
            "one chunk, no last CRLF",
            format!("{HELLO}{}", bdat("abc", true)),
        ),
        ("one octet", format!("{HELLO}{}", bdat("a", true))),
        (
            "empty message",
            format!("{HELLO}{}NOOP\r\n", bdat("", true)),
        ),
        (
            "bare LF in a chunk",
            format!(
                "{HELLO}{}{}NOOP\r\n",
                bdat("a\n", false),
                bdat("b\r\n", true)
            ),
        ),
        (
            "bare CR at the end",
            format!("{HELLO}{}NOOP\r\n", bdat("a\r", true)),
        ),
        (
            "long line across chunks",
            format!(
                "{HELLO}{}{}",
                bdat(&long[..40], false),
                bdat(&long[..40], true)
            ),
        ),
        (
            "chunks too large together",
            format!("{HELLO}{}{}NOOP\r\n", bdat(&many, false), bdat(&many, true)),
        ),
        (
            "the CRLF that makes it too large",
            format!(
                "{HELLO}{}NOOP\r\n",
                bdat(&"y\r\n".repeat(1333), false) + &bdat("z", true)
            ),
        ),
        (
            "binary body",
            format!(
                "{binary}{}{}",
                bdat("Subject: b\r\n\r\n\n\r", false),
                bdat("\0\n.\r\n", true)
            ),
        ),
        (
            "binary with a bad header",
            format!("{binary}{}NOOP\r\n", bdat("a\nb\r\n\r\n\n", true)),
        ),
        (
            "binary that ends in a CR in the header",
            format!("{binary}{}NOOP\r\n", bdat("a\r", true)),
        ),
    ];
    let mut all: Vec<_> = cases.drain(..).map(|(n, i)| (n, config(), i)).collect();
    all.push((
        "LMTP",
        lmtp_config.clone(),
        lmtp(&format!("{two}DATA\r\nhello\r\n.\r\n")),
    ));
    all.push((
        "LMTP refused",
        lmtp_config.clone(),
        lmtp(&format!("{two}DATA\r\n{long}\r\n.\r\n")),
    ));
    all.push((
        "LMTP chunks",
        lmtp_config,
        lmtp(&format!("{two}{}{}", bdat("a\r\n", false), bdat("b", true))),
    ));
    all
}

#[test]
fn pieces_give_what_the_whole_gives_at_any_split() {
    let mut delivered = 0;
    let mut aborted = 0;
    for (name, config, input) in transcripts() {
        let input = input.as_bytes();
        let whole = run(config.clone(), false, std::iter::once(input));
        delivered += whole.delivered.len();
        for size in [1, 2, 3, 5, 7, 16, 61, input.len()] {
            let other = run(config.clone(), false, input.chunks(size));
            assert_eq!(other, whole, "{name}: whole, {size} at a time");
            let streamed = run(config.clone(), true, input.chunks(size));
            assert_eq!(streamed.output, whole.output, "{name}: {size} at a time");
            assert_eq!(
                streamed.delivered, whole.delivered,
                "{name}: {size} at a time"
            );
            aborted += streamed.aborted;
        }
        for at in 0..input.len() {
            let two = [&input[..at], &input[at..]];
            let streamed = run(config.clone(), true, two.into_iter());
            assert_eq!(streamed.output, whole.output, "{name}: cut at {at}");
            assert_eq!(streamed.delivered, whole.delivered, "{name}: cut at {at}");
        }
    }
    // The cases do what they say.
    assert!(delivered >= 8, "{delivered}");
    assert!(aborted > 0);
}

#[test]
fn a_refused_message_is_aborted_before_its_end_arrives() {
    for (data, code) in [("x".repeat(79), "554"), ("y\r\n".repeat(2000), "552")] {
        let mut server = Server::new(config()).unwrap();
        server.stream_messages();
        server.receive(format!("{HELLO}DATA\r\n{data}\r\n").as_bytes());
        let mut aborted = false;
        while let Some(event) = server.poll() {
            match event {
                Event::Mail(_) | Event::Recipient(_) => server.accept().unwrap(),
                Event::MessageAbort => aborted = true,
                Event::MessageStart(_) | Event::MessageData(_) => {}
                other => panic!("{other:?}"),
            }
        }
        assert!(aborted, "{code}");
        server.receive(b".\r\n");
        assert_eq!(server.poll(), None);
        let out = String::from_utf8(server.take_output()).unwrap();
        assert!(out.lines().last().unwrap().starts_with(code), "{out}");
    }
}

#[test]
fn a_shutdown_aborts_what_has_started() {
    let mut server = Server::new(config()).unwrap();
    server.stream_messages();
    server.receive(format!("{HELLO}DATA\r\nhalf\r\n").as_bytes());
    let mut started = false;
    while let Some(event) = server.poll() {
        match event {
            Event::Mail(_) | Event::Recipient(_) => server.accept().unwrap(),
            Event::MessageStart(_) => started = true,
            _ => {}
        }
    }
    assert!(started);
    server.shutdown();
    assert_eq!(server.poll(), Some(Event::MessageAbort));
    assert_eq!(server.poll(), None);
}

#[test]
fn an_undecided_streamed_message_is_refused_for_now() {
    let mut server = Server::new(config()).unwrap();
    server.stream_messages();
    server.receive(format!("{HELLO}DATA\r\na\r\n.\r\n").as_bytes());
    let mut ended = false;
    while let Some(event) = server.poll() {
        match event {
            Event::Mail(_) | Event::Recipient(_) => server.accept().unwrap(),
            Event::MessageEnd { .. } => ended = true,
            _ => {}
        }
    }
    assert!(ended);
    let out = String::from_utf8(server.take_output()).unwrap();
    assert!(out.ends_with("451 4.3.0 Message not stored\r\n"), "{out}");
}

/// The bound of `smtp.host.stream` at the protocol: a message of 32 MiB, by `DATA` and by `BDAT`, passes through
/// while no more than a few tens of kilobytes of it are held.
#[test]
fn what_is_held_of_a_streamed_message_does_not_grow_with_it() {
    const SIZE: usize = 32 << 20;
    const READ: usize = 16 * 1024;
    let mut config = config();
    config.max_message_size = 2 * SIZE;
    config.max_text_line = MAX_TEXT_LINE;
    let line = "0123456789".repeat(7) + "\r\n";
    let body = line.repeat(SIZE / line.len());
    let inputs = [
        format!("{HELLO}DATA\r\n{body}.\r\n"),
        format!("{HELLO}{}{}", bdat(&body, false), bdat("", true)),
        format!("{HELLO}{}", bdat(&body, true)),
    ];
    for input in &inputs {
        let mut server = Server::new(config.clone()).unwrap();
        server.stream_messages();
        let (mut held, mut piece, mut total) = (0, 0, 0);
        for chunk in input.as_bytes().chunks(READ) {
            server.receive(chunk);
            held = held.max(server.held());
            while let Some(event) = server.poll() {
                match event {
                    Event::Mail(_) | Event::Recipient(_) | Event::MessageEnd { .. } => {
                        server.accept().unwrap();
                    }
                    Event::MessageData(data) => {
                        piece = piece.max(data.len());
                        total += data.len();
                    }
                    _ => {}
                }
                held = held.max(server.held());
            }
        }
        assert_eq!(total, body.len());
        assert!(held <= 2 * READ + 64 * 1024, "held {held}");
        assert!(piece <= 64 * 1024 + 1000, "a piece of {piece}");
    }
}

fn recipients() -> Vec<Recipient> {
    vec![Recipient::Mailbox(Mailbox::parse("b@foo.com").unwrap())]
}

fn client_config() -> ClientConfig {
    ClientConfig {
        name: domain("bar.com"),
        tls: TlsPolicy::Never,
    }
}

fn scan(content: &[u8], piece: usize) -> ContentInfo {
    let mut scan = ContentScan::new(MAX_TEXT_LINE);
    for p in content.chunks(piece) {
        scan.push(p);
    }
    scan.finish()
}

/// Everything a client sends in one transaction with a willing server, fed with `pieces` when it asks.
fn dialogue(mut client: Client, content: &[u8], piece: usize, replies: &[&str]) -> Vec<u8> {
    let mut sent = Vec::new();
    for reply in replies {
        client.receive(reply.as_bytes());
        loop {
            match client.poll().unwrap() {
                Some(ClientEvent::SendContent) => {
                    for p in content.chunks(piece) {
                        client.send_content(p).unwrap();
                        sent.extend(client.take_output());
                    }
                    client.finish_content().unwrap();
                }
                Some(_) => {}
                None => break,
            }
        }
        sent.extend(client.take_output());
    }
    sent
}

#[test]
fn a_streamed_client_sends_what_a_whole_one_sends() {
    let contents: [&[u8]; 8] = [
        b"",
        b"a",
        b".",
        b".a\r\n..\r\n",
        b"Subject: x\r\n\r\n.\r\n.\r\nlast without end",
        b"ends\r\n",
        "Subject: \u{fc}\r\n\r\n\r\n.".as_bytes(),
        b"\r\n",
    ];
    let data = [
        "220 x\r\n",
        "250-x\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 SIZE\r\n",
        "250 ok\r\n",
        "250 ok\r\n",
        "354 go\r\n",
        "250 ok\r\n",
        "221 bye\r\n",
    ];
    let chunked = [
        "220 x\r\n",
        "250-x\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250-CHUNKING\r\n250-BINARYMIME\r\n250 SIZE\r\n",
        "250 ok\r\n",
        "250 ok\r\n",
        "250 ok\r\n",
        "221 bye\r\n",
    ];
    let binary: &[u8] = b"Subject: x\r\n\r\n\0\n.\r.\n\r";
    let from = Some(Mailbox::parse("a@bar.com").unwrap());
    let transaction = |content: &[u8]| Transaction {
        from: from.clone(),
        recipients: recipients(),
        content: content.to_vec(),
    };
    for content in contents.iter().copied().chain([binary]) {
        for (is_binary, chunking, replies) in [
            (false, false, &data[..]),
            (false, true, &chunked[..]),
            (true, false, &chunked[..]),
        ] {
            if content == binary && !is_binary {
                continue;
            }
            let mut whole = if is_binary {
                Client::binary(client_config(), transaction(content)).unwrap()
            } else {
                Client::new(client_config(), transaction(content)).unwrap()
            };
            if chunking {
                whole.use_chunking();
            }
            let expected = dialogue(whole, &[], 1, replies);
            assert!(expected.ends_with(b"QUIT\r\n"));
            for piece in [1, 2, 3, 5, 4096] {
                let info = scan(content, piece);
                let mut streamed =
                    Client::streamed(client_config(), from.clone(), recipients(), info, is_binary)
                        .unwrap();
                if chunking {
                    streamed.use_chunking();
                }
                let sent = dialogue(streamed, content, piece, replies);
                assert_eq!(
                    String::from_utf8_lossy(&sent),
                    String::from_utf8_lossy(&expected),
                    "{is_binary} {chunking} {piece}"
                );
            }
        }
    }
}

#[test]
fn a_streamed_client_writes_no_end_after_bad_or_wrong_content() {
    let info = scan(b"ab\r\n", 4);
    let start = |binary: bool| {
        let mut client =
            Client::streamed(client_config(), None, recipients(), info, binary).unwrap();
        let replies = [
            "220 x\r\n",
            "250-x\r\n250-CHUNKING\r\n250 BINARYMIME\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
        ];
        for reply in replies {
            client.receive(reply.as_bytes());
            while client.poll().unwrap().is_some() {}
        }
        if !binary {
            client.receive(b"354 go\r\n");
            assert_eq!(client.poll(), Ok(Some(ClientEvent::SendContent)));
        }
        let _ = client.take_output();
        client
    };
    let mut client = start(false);
    assert!(matches!(
        client.send_content(b"a\n"),
        Err(ClientError::Content(DataError::Framing(_)))
    ));
    assert_eq!(client.finish_content(), Err(ClientError::State));
    assert_eq!(client.take_output(), [] as [u8; 0]);

    // More than was said, then less.
    let mut client = start(true);
    assert_eq!(client.send_content(b"ab\r\nc"), Err(ClientError::State));
    assert_eq!(client.take_output(), [] as [u8; 0]);
    let mut client = start(true);
    client.send_content(b"ab").unwrap();
    assert_eq!(client.finish_content(), Err(ClientError::State));
    assert_eq!(
        client.take_output(),
        [] as [u8; 0],
        "no QUIT inside the chunk"
    );

    // An answer before the content is complete ends the transaction without another octet.
    let mut client = start(false);
    client.send_content(b"ab").unwrap();
    let _ = client.take_output();
    client.receive(b"554 no\r\n");
    assert!(matches!(client.poll(), Err(ClientError::Refused(..))));
    assert_eq!(client.take_output(), [] as [u8; 0]);

    assert!(matches!(
        Client::streamed(client_config(), None, recipients(), scan(b"a\n", 2), false),
        Err(ClientError::Content(_))
    ));
}

/// The rules as they are stated for a whole message.
fn reference(content: &[u8], header_only: bool, max_line: usize) -> bool {
    let text = if !header_only {
        content
    } else if content.starts_with(b"\r\n") {
        &[]
    } else {
        let end = content.windows(4).position(|w| w == b"\r\n\r\n");
        end.map_or(content, |at| &content[..at + 2])
    };
    !text.split_inclusive(|&b| b == b'\n').any(|line| {
        let body = line.strip_suffix(b"\r\n").unwrap_or(line);
        body.contains(&b'\r') || body.contains(&b'\n') || body.len() + 2 > max_line
    })
}

#[test]
fn checks_in_pieces_agree_with_checks_of_the_whole() {
    let alphabet = *b"a.\r\n";
    for length in 0..=8u32 {
        for n in 0..4usize.pow(length) {
            let content: Vec<u8> = (0..length)
                .map(|i| alphabet[n / 4usize.pow(i) % 4])
                .collect();
            let mut whole = Vec::new();
            let written = write_data(&content, 6, &mut whole);
            for piece in [1, 2, 3, 8] {
                for header_only in [false, true] {
                    let mut check = if header_only {
                        TextCheck::header_section(6)
                    } else {
                        TextCheck::new(6)
                    };
                    for p in content.chunks(piece) {
                        let _ = check.push(p);
                    }
                    assert_eq!(
                        check.finish().is_ok(),
                        reference(&content, header_only, 6),
                        "{content:?} in {piece}, header only {header_only}"
                    );
                }
                let mut writer = DataWriter::new(6);
                let mut out = Vec::new();
                let result = content
                    .chunks(piece)
                    .try_for_each(|p| writer.push(p, &mut out))
                    .and_then(|()| writer.finish(&mut out));
                assert_eq!(result.is_ok(), written.is_ok(), "{content:?} in {piece}");
                if written.is_ok() {
                    assert_eq!(out, whole, "{content:?} in {piece}");
                } else {
                    assert!(
                        !out.ends_with(b".\r\n") || !out.ends_with(b"\r\n.\r\n"),
                        "{content:?}"
                    );
                }
            }
        }
    }
}

/// Whether a header section is internationalised does not depend on where the pieces are cut.
#[test]
fn a_utf8_header_is_found_in_any_pieces() {
    let cases: [(&[u8], bool); 10] = [
        (b"Subject: \xc3\xa9\r\n\r\nbody", true),
        (b"Subject: \xf0\x9f\x98\x80\r\n", true),
        (b"A: a\r\nB: \xe2\x82\xac\r\n\r\n", true),
        (b"Subject: a\r\n\r\n\xc3\xa9", false),
        (b"\r\n\xc3\xa9: a\r\n", false),
        // Not UTF-8: a lone octet, one cut off by the end, one broken by ASCII, a surrogate.
        (b"Subject: \xe9\r\nB: \xc3\xa9\r\n\r\n", false),
        (b"Subject: \xc3", false),
        (b"Subject: \xe2\x82a\r\n\r\n", false),
        (b"Subject: \xed\xa0\x80\r\n\r\n", false),
        (b"Subject: plain\r\n\r\n", false),
    ];
    for (content, wanted) in cases {
        for piece in 1..=content.len() {
            assert_eq!(
                scan(content, piece).utf8_header,
                wanted,
                "{content:?} in pieces of {piece}"
            );
        }
    }
}
