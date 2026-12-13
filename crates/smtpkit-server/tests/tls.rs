//! TLS on the socket driver, over loopback, with `tlskit`'s own client. The certificate and key in `data/` are a
//! throwaway pair for these tests.

mod common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::Settings;
use smtpkit_server::store::DirStore;

use common::{Secured, clear_reply, connect, data, start_tls};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "smtpkit-tls-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn delivered(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.0.join("example.org/alice/new")) else {
            return Vec::new();
        };
        entries
            .map(|e| String::from_utf8(std::fs::read(e.unwrap().path()).unwrap()).unwrap())
            .collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn base(store: &Path) -> String {
    format!(
        "hostname mx.example.org\nlisten 127.0.0.1:0\nstore {}\ndomain example.org\n\
         mailbox alice@example.org\npostmaster alice@example.org\n",
        store.display()
    )
}

fn tls_lines() -> String {
    format!(
        "tls-certificate {}\ntls-key {}\n",
        data("test-only-cert.pem"),
        data("test-only-key.pem")
    )
}

struct Running {
    plain: SocketAddr,
    implicit: Option<SocketAddr>,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start(scratch: &Scratch, extra: &str) -> Self {
        let text = format!("{}{extra}", base(&scratch.0));
        let settings = Settings::parse(&text).unwrap();
        let store = Arc::new(DirStore::open(scratch.0.clone()).unwrap());
        let host = Host::bind(settings, store).unwrap();
        let addresses = host.local_addrs().unwrap();
        let stop = host.stop_handle();
        Self {
            plain: addresses[0],
            implicit: addresses.get(1).copied(),
            stop,
            thread: Some(thread::spawn(move || host.run())),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

fn deliver(peer: &mut Secured) {
    peer.say("MAIL FROM:<sender@example.com>\r\n", "250");
    peer.say("RCPT TO:<alice@example.org>\r\n", "250");
    peer.say("DATA\r\n", "354");
    peer.say("Subject: secret\r\n\r\nbody\r\n.\r\n", "250");
}

#[test]
fn starttls_delivers_and_the_trace_names_the_suite() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, &tls_lines());
    let mut peer = start_tls(server.plain);
    // RFC 3207 section 4.2: the session starts over, and STARTTLS is not offered again.
    peer.say("MAIL FROM:<sender@example.com>\r\n", "503");
    let ehlo = peer.say("EHLO client.example.com\r\n", "250");
    assert!(!ehlo.contains("STARTTLS"), "{ehlo}");
    deliver(&mut peer);
    peer.say("QUIT\r\n", "221");
    let got = scratch.delivered();
    assert_eq!(got.len(), 1);
    assert!(got[0].contains("with ESMTPS"), "{}", got[0]);
    assert!(got[0].contains("tls TLS_"), "{}", got[0]);
}

#[test]
fn a_tls_port_greets_inside_tls_and_delivers() {
    let scratch = Scratch::new();
    let server = Running::start(
        &scratch,
        &format!("listen-tls 127.0.0.1:0\n{}", tls_lines()),
    );
    let mut peer = Secured::new(connect(server.implicit.unwrap()));
    assert!(peer.reply().starts_with("220 mx.example.org "));
    let ehlo = peer.say("EHLO client.example.com\r\n", "250");
    assert!(!ehlo.contains("STARTTLS"), "{ehlo}");
    deliver(&mut peer);
    assert!(scratch.delivered()[0].contains("with ESMTPS"));
}

#[test]
fn clear_text_sent_behind_starttls_is_not_trusted() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, &tls_lines());
    let mut stream = connect(server.plain);
    clear_reply(&mut stream);
    stream.write_all(b"EHLO client.example.com\r\n").unwrap();
    clear_reply(&mut stream);
    stream
        .write_all(b"STARTTLS\r\nMAIL FROM:<injected@example.com>\r\n")
        .unwrap();
    assert!(clear_reply(&mut stream).starts_with("554 "));
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    assert_eq!(rest, b"");
}

#[test]
fn clear_text_where_a_handshake_belongs_ends_the_connection() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, &tls_lines());
    let mut stream = connect(server.plain);
    clear_reply(&mut stream);
    stream.write_all(b"EHLO client.example.com\r\n").unwrap();
    clear_reply(&mut stream);
    stream.write_all(b"STARTTLS\r\n").unwrap();
    clear_reply(&mut stream);
    stream.write_all(b"EHLO client.example.com\r\n").unwrap();
    // At most a TLS alert comes back, never an SMTP reply, and the connection closes.
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).unwrap();
    assert!(!rest.starts_with(b"250"), "{rest:?}");
}

#[test]
fn a_handshake_that_never_finishes_is_dropped() {
    let scratch = Scratch::new();
    let server = Running::start(
        &scratch,
        &format!("command-timeout 1\nlisten-tls 127.0.0.1:0\n{}", tls_lines()),
    );
    let mut stream = connect(server.implicit.unwrap());
    stream.write_all(&[0x16, 0x03, 0x01]).unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"");
}

#[test]
fn without_a_certificate_there_is_no_starttls() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut stream = connect(server.plain);
    clear_reply(&mut stream);
    stream.write_all(b"EHLO client.example.com\r\n").unwrap();
    assert!(!clear_reply(&mut stream).contains("STARTTLS"));
    stream.write_all(b"STARTTLS\r\n").unwrap();
    assert!(clear_reply(&mut stream).starts_with("502 "));
}

#[test]
fn half_a_tls_setting_is_refused() {
    let scratch = Scratch::new();
    let base = base(&scratch.0);
    let certificate = format!("tls-certificate {}\n", data("test-only-cert.pem"));
    for extra in [
        certificate.as_str(),
        "tls-key k.pem\n",
        "listen-tls 127.0.0.1:0\n",
    ] {
        assert!(
            Settings::parse(&format!("{base}{extra}")).is_err(),
            "{extra}"
        );
    }
    // A key file that is not a key stops the server from starting.
    let bad = format!(
        "{base}{certificate}tls-key {}\n",
        data("test-only-cert.pem")
    );
    let store = Arc::new(DirStore::open(scratch.0.clone()).unwrap());
    let error = Host::bind(Settings::parse(&bad).unwrap(), store)
        .err()
        .unwrap();
    assert!(error.to_string().starts_with("cannot use TLS"), "{error}");
}
