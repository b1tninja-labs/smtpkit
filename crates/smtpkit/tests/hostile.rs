//! A small deterministic sweep of garbage through every parser and both state machines: no panic.

use mxkit_core::LineBuffer;
use smtpkit::{
    Client, ClientConfig, Command, Config, DataReader, Domain, Event, Extensions, Mailbox,
    Recipient, ReplyParser, Server, TlsPolicy, Transaction, xtext_decode,
};

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }

    /// Fragments that reach deep into the parsers, mixed with raw octets.
    fn junk(&mut self) -> Vec<u8> {
        const PARTS: &[&str] = &[
            "EHLO ",
            "MAIL FROM:",
            "RCPT TO:",
            "DATA",
            "BDAT ",
            " LAST\r\n",
            "3\r\n",
            "18446744073709551615",
            "BODY=BINARYMIME",
            "AUTH PLAIN",
            "STARTTLS",
            "RSET",
            "<",
            ">",
            "@",
            ":",
            "[",
            "]",
            "IPv6:",
            "\"",
            "\\",
            ",",
            ".",
            "=",
            " ",
            "+",
            "*",
            "a",
            "foo.com",
            "postmaster",
            "SIZE=",
            " NOTIFY=",
            " ORCPT=rfc822;",
            " ENVID=",
            " RET=",
            "NEVER",
            "9999999999",
            "\r\n",
            "\r\n",
            "\r\n",
            "\r",
            "\n",
            "\r\n.\r\n",
            "220 ",
            "250-",
            "250 ",
            "354 ",
            "2.0.0 ",
            "\u{e9}",
            "AAAA",
        ];
        let mut out = Vec::new();
        for _ in 0..self.below(30) {
            if self.below(10) == 0 {
                out.push(self.below(256).to_le_bytes()[0]);
            } else {
                out.extend_from_slice(PARTS[self.below(PARTS.len())].as_bytes());
            }
        }
        out
    }
}

#[test]
fn garbage_never_panics() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut config = Config::submission(Domain::parse("foo.com").unwrap(), &["PLAIN"]);
    config.require_auth = false;
    config.require_tls = false;
    config.allow_plaintext_auth = true;
    config.smtputf8 = true;
    config.dsn = true;
    config.chunking = true;
    config.binary_mime = true;
    config.max_message_size = 64;
    for _ in 0..20_000 {
        let junk = rng.junk();
        let utf8 = rng.below(2) == 0;
        let _ = Command::parse(&junk, utf8);
        let text = String::from_utf8_lossy(&junk);
        let _ = Mailbox::parse_with(&text, utf8);
        let _ = Domain::parse_with(&text, utf8);
        let _ = xtext_decode(&text);
        let mut replies = ReplyParser::new();
        replies.push(&junk);
        while let Ok(Some(r)) = replies.next_reply() {
            let _ = Extensions::from_reply(&r);
        }
        let mut input = LineBuffer::new();
        input.push(&junk);
        let _ = DataReader::new(16, 32).read(&mut input);
    }
    for round in 0..3_000 {
        config.lmtp = round % 4 == 3;
        let mut s = Server::new(config.clone()).unwrap();
        s.receive(b"EHLO bar.com\r\nLHLO bar.com\r\n");
        for _ in 0..8 {
            s.receive(&rng.junk());
            while let Some(event) = s.poll() {
                match (event, rng.below(3)) {
                    (Event::StartTls, _) => s.tls_started().unwrap(),
                    (Event::Auth { .. } | Event::AuthResponse(_), 0) => {
                        s.auth_challenge(b"x").unwrap();
                    }
                    (_, 1) => s.accept().unwrap(),
                    _ => {}
                }
            }
            let _ = s.take_output();
        }

        let mailbox = Mailbox::parse("a@foo.com").unwrap();
        let transaction = Transaction {
            from: None,
            recipients: vec![Recipient::Mailbox(mailbox); 2],
            content: b".x\r\n".to_vec(),
        };
        let tls = [TlsPolicy::Opportunistic, TlsPolicy::Never][round % 2];
        let name = Domain::parse("bar.com").unwrap();
        let mut c = Client::new(ClientConfig { name, tls }, transaction).unwrap();
        for _ in 0..12 {
            let reply = [
                &b"220 x\r\n"[..],
                b"250 x\r\n",
                b"250-x\r\n250 STARTTLS\r\n",
                b"250-x\r\n250 PIPELINING\r\n",
                b"250 x\r\n250 x\r\n354 x\r\n",
                b"354 x\r\n",
                b"550 x\r\n",
            ];
            if rng.below(5) == 0 {
                c.receive(&rng.junk());
            } else {
                c.receive(reply[rng.below(reply.len())]);
            }
            if c.poll().is_err() {
                break;
            }
            let _ = c.tls_started();
            let _ = c.take_output();
        }
    }
}
