//! What the TLS and submission tests share: `tlskit`'s client over a loopback socket.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use tlskit::auth::{Authenticator, Proof, ServerAuth, Verdict};
use tlskit::tls::{Client, ConfigBuilder, Event};
use tlskit_io::random;

pub fn data(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
        .display()
        .to_string()
}

struct AcceptAll;

impl Authenticator for AcceptAll {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        // The test client trusts every peer.
        Verdict::Accept(Proof::dangerously_assume_signature_verified())
    }
}

pub fn connect(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
}

/// Clear text up to and including the last line of one reply.
pub fn clear_reply(stream: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        assert_ne!(stream.read(&mut byte).unwrap(), 0, "closed after {got:?}");
        got.push(byte[0]);
        if byte[0] == b'\n' {
            let text = String::from_utf8(got.clone()).unwrap();
            if text.lines().last().unwrap().as_bytes().get(3) != Some(&b'-') {
                return text;
            }
        }
    }
}

pub struct Secured {
    pub stream: TcpStream,
    client: Client<AcceptAll>,
    received: Vec<u8>,
    ready: bool,
}

impl Secured {
    pub fn new(stream: TcpStream) -> Self {
        let mut config = ConfigBuilder::default();
        config.server_name = Some("mx.example.org".into());
        let client = Client::new(config.build().unwrap(), random::boxed(), AcceptAll).unwrap();
        let mut secured = Self {
            stream,
            client,
            received: Vec::new(),
            ready: false,
        };
        while !secured.ready {
            secured.pump();
        }
        secured
    }

    pub fn flush(&mut self) {
        let out = self.client.take_output();
        self.stream.write_all(&out).unwrap();
    }

    pub fn pump(&mut self) {
        self.flush();
        let mut buffer = [0u8; 4096];
        let n = self.stream.read(&mut buffer).unwrap();
        assert_ne!(n, 0, "closed during TLS");
        self.client.handle_input(&buffer[..n]).unwrap();
        while let Some(event) = self.client.poll_event() {
            match event {
                Event::HandshakeComplete => self.ready = true,
                Event::ApplicationData(d) => self.received.extend_from_slice(&d),
                _ => {}
            }
        }
        self.flush();
    }

    #[allow(dead_code)] // Not every test binary drives a client.
    pub fn reply(&mut self) -> String {
        loop {
            let text = String::from_utf8_lossy(&self.received).into_owned();
            let mut end = 0;
            for line in text.split_inclusive('\n') {
                end += line.len();
                if line.ends_with('\n') && line.as_bytes().get(3) != Some(&b'-') {
                    self.received.drain(..end);
                    return text[..end].to_owned();
                }
            }
            self.pump();
        }
    }

    /// What has arrived and not been read as replies.
    #[allow(dead_code)] // Not every test binary drives a client.
    pub fn take_received(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.received)
    }

    #[allow(dead_code)]
    pub fn send(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.client.send_application_data(data).unwrap();
            self.flush();
        }
    }

    #[allow(dead_code)]
    pub fn say(&mut self, text: &str, code: &str) -> String {
        self.client.send_application_data(text.as_bytes()).unwrap();
        self.flush();
        let reply = self.reply();
        assert!(
            reply.lines().last().unwrap().starts_with(code),
            "{text:?} gave {reply:?}"
        );
        reply
    }
}

#[allow(dead_code)] // Not every test binary offers STARTTLS.
pub fn start_tls(address: SocketAddr) -> Secured {
    let mut stream = connect(address);
    assert!(clear_reply(&mut stream).starts_with("220 "));
    stream.write_all(b"EHLO client.example.com\r\n").unwrap();
    assert!(clear_reply(&mut stream).contains("STARTTLS"));
    stream.write_all(b"STARTTLS\r\n").unwrap();
    assert!(clear_reply(&mut stream).starts_with("220 "));
    Secured::new(stream)
}
