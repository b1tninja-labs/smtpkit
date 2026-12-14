//! A message is written down as it arrives. When it is refused late, nothing of it is delivered or left behind.
//! Over loopback only.

use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::Settings;
use smtpkit_server::store::DirStore;

/// More than the server keeps in memory, so that the rest of it is in a file when it is refused.
const LONG: usize = 2 << 20;
const HEADER: &str = "Subject: long\r\nFrom: <a@client.example>\r\n\r\n";

struct Running {
    store: PathBuf,
    addresses: Vec<SocketAddr>,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let store = std::env::temp_dir().join(format!(
            "smtpkit-stream-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&store);
        std::fs::create_dir_all(&store).unwrap();
        let text = format!(
            "hostname mx.example.org\nlisten 127.0.0.1:0\nlisten-lmtp 127.0.0.1:0\nstore {}\n\
             domain example.org\nmailbox alice@example.org\nmailbox bob@example.org\n\
             postmaster alice@example.org\nbinarymime on\nmax-message-size {}\n",
            store.display(),
            3 * LONG,
        );
        let delivery = Arc::new(DirStore::open(store.clone()).unwrap());
        let host = Host::bind(Settings::parse(&text).unwrap(), delivery).unwrap();
        Self {
            store,
            addresses: host.local_addrs().unwrap(),
            stop: host.stop_handle(),
            thread: Some(thread::spawn(move || host.run())),
        }
    }

    /// The files anywhere in the store.
    fn files(&self) -> Vec<PathBuf> {
        fn walk(directory: &Path, found: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(directory).into_iter().flatten() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                } else {
                    found.push(path);
                }
            }
        }
        let mut found = Vec::new();
        walk(&self.store, &mut found);
        found
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(&self.store);
    }
}

struct Peer {
    write: TcpStream,
    read: BufReader<TcpStream>,
}

impl Peer {
    /// Connected, greeted and at the start of a transaction for `recipients`.
    fn start(address: SocketAddr, hello: &str, mail: &str, recipients: &[&str]) -> Self {
        let write = TcpStream::connect(address).unwrap();
        write
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let read = BufReader::new(write.try_clone().unwrap());
        let mut peer = Self { write, read };
        peer.expect("220");
        peer.say(&format!("{hello} client.example\r\n"), "250");
        peer.say(&format!("MAIL FROM:<a@client.example>{mail}\r\n"), "250");
        for to in recipients {
            peer.say(&format!("RCPT TO:<{to}>\r\n"), "250");
        }
        peer
    }

    fn expect(&mut self, code: &str) {
        loop {
            let mut line = String::new();
            assert_ne!(self.read.read_line(&mut line).unwrap(), 0, "closed");
            if line.as_bytes().get(3) != Some(&b'-') {
                assert!(line.starts_with(code), "{code} expected: {line}");
                return;
            }
        }
    }

    fn say(&mut self, text: &str, code: &str) {
        self.write.write_all(text.as_bytes()).unwrap();
        self.expect(code);
    }

    fn put(&mut self, data: &[u8]) {
        self.write.write_all(data).unwrap();
    }
}

fn lines(octets: usize) -> String {
    ("z".repeat(78) + "\r\n").repeat(octets / 80 + 1)
}

fn alice(address: SocketAddr, hello: &str) -> Peer {
    Peer::start(address, hello, "", &["alice@example.org"])
}

#[test]
fn a_long_message_is_stored_whole() {
    let server = Running::start();
    let message = format!("{HEADER}{}", lines(LONG));
    let mut peer = alice(server.addresses[0], "EHLO");
    peer.say("DATA\r\n", "354");
    peer.put(message.as_bytes());
    peer.say(".\r\n", "250");
    let files = server.files();
    assert_eq!(files.len(), 1, "{files:?}");
    let stored = std::fs::read_to_string(&files[0]).unwrap();
    assert!(stored.ends_with(&message) && stored.len() < message.len() + 1000);
}

#[test]
fn a_late_refusal_delivers_and_leaves_nothing() {
    let server = Running::start();
    // A bare LF, then more than the server takes: both found long after the message began to be written down.
    for (tail, code) in [("bare\nLF\r\n".to_owned(), "421"), (lines(3 * LONG), "552")] {
        let mut peer = alice(server.addresses[0], "EHLO");
        peer.say("DATA\r\n", "354");
        peer.put(format!("{HEADER}{}", lines(LONG)).as_bytes());
        peer.put(tail.as_bytes());
        peer.say(".\r\n", code);
        assert_eq!(server.files(), Vec::<PathBuf>::new());
    }
    // The same in chunks.
    let body = format!("{HEADER}{}", lines(LONG));
    let mut peer = alice(server.addresses[0], "EHLO");
    peer.put(format!("BDAT {}\r\n{body}", body.len()).as_bytes());
    peer.expect("250");
    peer.say("BDAT 5 LAST\r\nab\ncd", "554");
    assert_eq!(server.files(), Vec::<PathBuf>::new());
    // Given up between chunks.
    let mut peer = alice(server.addresses[0], "EHLO");
    peer.put(format!("BDAT {}\r\n{body}", body.len()).as_bytes());
    peer.expect("250");
    peer.say("RSET\r\n", "250");
    assert_eq!(server.files(), Vec::<PathBuf>::new());
}

#[test]
fn a_connection_lost_in_the_data_leaves_nothing() {
    let server = Running::start();
    let mut peer = alice(server.addresses[0], "EHLO");
    peer.say("DATA\r\n", "354");
    peer.put(format!("{HEADER}{}", lines(LONG)).as_bytes());
    peer.write.shutdown(Shutdown::Both).unwrap();
    drop(peer);
    // The connection's thread ends on its own time.
    let started = Instant::now();
    while !server.files().is_empty() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{:?}",
            server.files()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_message_that_cannot_be_written_down_is_refused_for_now() {
    let server = Running::start();
    // A file where the directory for long messages goes: what a full disk does, at the same place.
    std::fs::write(server.store.join(".spool"), b"in the way").unwrap();
    for (address, hello) in [(server.addresses[0], "EHLO"), (server.addresses[1], "LHLO")] {
        let mut peer = Peer::start(
            address,
            hello,
            "",
            &["alice@example.org", "bob@example.org"],
        );
        peer.say("DATA\r\n", "354");
        peer.put(format!("{HEADER}{}", lines(LONG)).as_bytes());
        peer.say(".\r\n", "451");
        if hello == "LHLO" {
            // One answer for each recipient.
            peer.expect("451");
        }
        // The connection goes on, and a message that needs no file is taken.
        peer.say("MAIL FROM:<a@client.example>\r\n", "250");
    }
    assert_eq!(server.files(), [server.store.join(".spool")]);
    let mut peer = alice(server.addresses[0], "EHLO");
    peer.say("DATA\r\n", "354");
    peer.say(&format!("{HEADER}short\r\n.\r\n"), "250");
    assert_eq!(server.files().len(), 2);
}

#[test]
fn a_header_section_over_a_mebibyte_is_refused() {
    let server = Running::start();
    let field = format!("X-Long: {}\r\n", "h".repeat(900));
    let header = field.repeat((1 << 20) / field.len() + 1);
    let mut peer = alice(server.addresses[0], "EHLO");
    peer.say("DATA\r\n", "354");
    peer.put(header.as_bytes());
    peer.say("\r\nbody\r\n.\r\n", "554");
    assert_eq!(server.files(), Vec::<PathBuf>::new());
}
