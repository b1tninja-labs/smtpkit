//! The socket driver and the binary, over loopback only. No mail leaves this machine.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use smtpkit_server::Account;
use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::Settings;
use smtpkit_server::store::{Delivery, DirStore, StoreError};

/// A directory of its own under the system's temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "smtpkit-driver-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// Every delivered message, as text.
    fn delivered(&self, local: &str) -> Vec<String> {
        let new = self.0.join("example.org").join(local).join("new");
        let Ok(entries) = std::fs::read_dir(new) else {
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

fn settings_text(store: &Path, extra: &str) -> String {
    format!(
        "hostname mx.example.org\nlisten 127.0.0.1:0\nstore {}\ndomain example.org\n\
         mailbox alice@example.org\nmailbox bob@example.org\npostmaster alice@example.org\n{extra}",
        store.display()
    )
}

struct Running {
    address: SocketAddr,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start(scratch: &Scratch, extra: &str, delivery: Option<Arc<dyn Delivery>>) -> Self {
        let settings = Settings::parse(&settings_text(&scratch.0, extra)).unwrap();
        let delivery =
            delivery.unwrap_or_else(|| Arc::new(DirStore::open(scratch.0.clone()).unwrap()));
        let host = Host::bind(settings, delivery).unwrap();
        let address = host.local_addrs().unwrap()[0];
        let stop = host.stop_handle();
        let thread = Some(thread::spawn(move || host.run()));
        Self {
            address,
            stop,
            thread,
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

struct Peer {
    write: TcpStream,
    read: BufReader<TcpStream>,
}

impl Peer {
    fn connect(address: SocketAddr) -> Self {
        let write = TcpStream::connect(address).unwrap();
        write
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let read = BufReader::new(write.try_clone().unwrap());
        Self { write, read }
    }

    /// The last line of the next reply.
    fn reply(&mut self) -> String {
        loop {
            let mut line = String::new();
            assert_ne!(self.read.read_line(&mut line).unwrap(), 0, "closed");
            if line.as_bytes().get(3) != Some(&b'-') {
                return line;
            }
        }
    }

    fn say(&mut self, text: &str) -> String {
        self.write.write_all(text.as_bytes()).unwrap();
        self.reply()
    }

    fn expect(&mut self, text: &str, code: &str) {
        let reply = self.say(text);
        assert!(reply.starts_with(code), "{text:?} gave {reply:?}");
    }

    fn closed(&mut self) -> bool {
        let mut rest = Vec::new();
        self.read.read_to_end(&mut rest).is_ok() && rest.is_empty()
    }

    /// Greet and get as far as the 354.
    fn start_message(address: SocketAddr) -> Self {
        let mut peer = Self::connect(address);
        assert!(peer.reply().starts_with("220 "));
        peer.expect("EHLO client.example.com\r\n", "250");
        peer.expect("MAIL FROM:<sender@example.com>\r\n", "250");
        peer.expect("RCPT TO:<alice@example.org>\r\n", "250");
        peer.expect("DATA\r\n", "354");
        peer
    }
}

const MESSAGE: &str = "Subject: hi\r\n\r\n..dot\r\nbody\r\n.\r\n";

#[test]
fn a_message_reaches_each_mailbox_with_trace_fields() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "", None);
    let mut peer = Peer::connect(server.address);
    assert!(peer.reply().starts_with("220 mx.example.org "));
    peer.expect("EHLO client.example.com\r\n", "250");
    peer.expect("MAIL FROM:<sender@example.com>\r\n", "250");
    peer.expect("RCPT TO:<alice@example.org>\r\n", "250");
    peer.expect("RCPT TO:<BOB@Example.ORG>\r\n", "250");
    peer.expect("RCPT TO:<Postmaster>\r\n", "250");
    peer.expect("DATA\r\n", "354");
    peer.expect(MESSAGE, "250");
    peer.expect("QUIT\r\n", "221");
    for local in ["alice", "bob"] {
        // The identifier of the log line is in the trace field.
        // The field may be folded before the clause.
        let unfolded = scratch.delivered(local)[0].replace("\r\n\t", " ");
        assert!(unfolded.contains(" id "), "{unfolded}");
    }
    // Alice was named twice (herself and as postmaster) and gets one copy.
    for local in ["alice", "bob"] {
        let got = scratch.delivered(local);
        assert_eq!(got.len(), 1, "{local}");
        assert!(
            got[0].starts_with(
                "Return-Path: <sender@example.com>\r\nReceived: from client.example.com"
            )
        );
        assert!(
            got[0].ends_with("\r\nSubject: hi\r\n\r\n.dot\r\nbody\r\n"),
            "{}",
            got[0]
        );
    }
}

#[test]
fn the_null_path_is_kept() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "", None);
    let mut peer = Peer::connect(server.address);
    peer.reply();
    peer.expect("EHLO client.example.com\r\n", "250");
    peer.expect("MAIL FROM:<>\r\n", "250");
    peer.expect("RCPT TO:<alice@example.org>\r\n", "250");
    peer.expect("DATA\r\n", "354");
    peer.expect(MESSAGE, "250");
    assert!(scratch.delivered("alice")[0].starts_with("Return-Path: <>\r\n"));
}

#[test]
fn nothing_is_relayed_and_unknown_mailboxes_are_refused() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "", None);
    let mut peer = Peer::connect(server.address);
    peer.reply();
    peer.expect("EHLO client.example.com\r\n", "250");
    peer.expect("MAIL FROM:<sender@example.com>\r\n", "250");
    peer.expect("RCPT TO:<someone@elsewhere.example>\r\n", "550");
    peer.expect("RCPT TO:<carol@example.org>\r\n", "550");
    peer.expect("DATA\r\n", "554");
}

/// A store that waits to be told what to answer.
struct Held {
    asked: Mutex<mpsc::Sender<()>>,
    answer: Mutex<mpsc::Receiver<bool>>,
}

impl Delivery for Held {
    fn deliver(&self, _: &[Account], _: &[&[u8]], _: SystemTime) -> Result<String, StoreError> {
        self.asked.lock().unwrap().send(()).unwrap();
        if self.answer.lock().unwrap().recv().unwrap() {
            Ok("stored".into())
        } else {
            Err(StoreError::Io(std::io::ErrorKind::StorageFull))
        }
    }
}

#[test]
fn success_is_said_only_after_the_store_succeeds_and_failure_is_temporary() {
    let scratch = Scratch::new();
    let (asked_tx, asked) = mpsc::channel();
    let (answer, answer_rx) = mpsc::channel();
    let held = Held {
        asked: Mutex::new(asked_tx),
        answer: Mutex::new(answer_rx),
    };
    let server = Running::start(&scratch, "", Some(Arc::new(held)));
    for (stored, code) in [(true, "250"), (false, "451")] {
        let mut peer = Peer::start_message(server.address);
        peer.write.write_all(MESSAGE.as_bytes()).unwrap();
        asked.recv_timeout(Duration::from_secs(10)).unwrap();
        peer.write
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let early = peer.read.fill_buf().map(<[u8]>::to_vec);
        assert!(early.is_err(), "replied before the store did: {early:?}");
        peer.write
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        answer.send(stored).unwrap();
        let reply = peer.reply();
        assert!(reply.starts_with(code), "{reply}");
    }
}

#[test]
fn a_looping_message_is_refused_and_not_stored() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "", None);
    let mut peer = Peer::start_message(server.address);
    let hops = "Received: from a by b; Sat, 12 Dec 2026 00:00:00 +0000\r\n".repeat(100);
    peer.expect(&format!("{hops}{MESSAGE}"), "554");
    assert_eq!(scratch.delivered("alice").len(), 0);
}

#[test]
fn a_peer_over_its_message_budget_is_told_to_come_back() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "messages-per-window 1\n", None);
    let mut first = Peer::start_message(server.address);
    first.expect(MESSAGE, "250");
    let mut second = Peer::start_message(server.address);
    second.expect(MESSAGE, "451");
    assert_eq!(scratch.delivered("alice").len(), 1);
}

#[test]
fn an_idle_peer_is_told_421_and_dropped() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "command-timeout 1\n", None);
    let mut peer = Peer::connect(server.address);
    peer.reply();
    // Octets that never finish a command do not extend the wait.
    peer.write.write_all(b"NOO").unwrap();
    assert!(peer.reply().starts_with("421 "));
    assert!(peer.closed());
}

#[test]
fn stalled_message_data_times_out() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "data-timeout 1\n", None);
    let mut peer = Peer::start_message(server.address);
    peer.write.write_all(b"Subject: half\r\n").unwrap();
    assert!(peer.reply().starts_with("421 "));
    assert_eq!(scratch.delivered("alice").len(), 0);
}

#[test]
fn a_message_left_between_chunks_times_out_as_data_does() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "data-timeout 1\n", None);
    let mut peer = Peer::connect(server.address);
    assert!(peer.reply().starts_with("220 "));
    peer.expect("EHLO client.example.com\r\n", "250");
    peer.expect("MAIL FROM:<sender@example.com>\r\n", "250");
    peer.expect("RCPT TO:<alice@example.org>\r\n", "250");
    peer.expect("BDAT 15\r\nSubject: half\r\n", "250");
    assert!(peer.reply().starts_with("421 "));
    assert_eq!(scratch.delivered("alice").len(), 0);
}

#[test]
fn message_data_below_the_rate_floor_is_dropped() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "min-data-rate 1000\ndata-grace 1\n", None);
    let mut peer = Peer::start_message(server.address);
    let mut trickle = peer.write.try_clone().unwrap();
    let writer = thread::spawn(move || {
        for _ in 0..80 {
            if trickle.write_all(b"x\r\n").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    assert!(peer.reply().starts_with("421 "));
    writer.join().unwrap();
}

#[test]
fn too_many_connections_and_commands_are_answered_421() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "max-per-peer 1\ncommands-per-window 3\n", None);
    let mut first = Peer::connect(server.address);
    assert!(first.reply().starts_with("220 "));
    let mut second = Peer::connect(server.address);
    assert!(second.reply().starts_with("421 "));
    assert!(second.closed());
    for _ in 0..3 {
        first.expect("NOOP\r\n", "250");
    }
    // The fourth is answered and then the connection is shut.
    first.expect("NOOP\r\n", "250");
    assert!(first.reply().starts_with("421 "));
}

#[test]
fn stopping_tells_open_connections_421() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "", None);
    let mut peer = Peer::connect(server.address);
    peer.reply();
    server.stop.stop();
    assert!(peer.reply().starts_with("421 "));
    drop(server);
}

#[test]
fn the_binary_reads_its_settings_and_stores_mail() {
    let scratch = Scratch::new();
    let file = scratch.0.join("server.conf");
    std::fs::write(&file, settings_text(&scratch.0.join("mail"), "")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_smtpkit-server"))
        .arg(&file)
        .arg("--stop-on-stdin-eof")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let address: SocketAddr = line
        .trim()
        .strip_prefix("listening on ")
        .unwrap()
        .parse()
        .unwrap();
    let mut peer = Peer::start_message(address);
    peer.expect(MESSAGE, "250");
    drop(child.stdin.take());
    assert!(peer.reply().starts_with("421 "));
    assert!(child.wait().unwrap().success());
    let new = scratch.0.join("mail/example.org/alice/new");
    assert_eq!(std::fs::read_dir(new).unwrap().count(), 1);
}

/// A store that cannot take bob's mail.
struct NoBob(DirStore);

impl Delivery for NoBob {
    fn deliver(
        &self,
        to: &[Account],
        parts: &[&[u8]],
        now: SystemTime,
    ) -> Result<String, StoreError> {
        if to.iter().any(|a| a.local() == "bob") {
            return Err(StoreError::Io(std::io::ErrorKind::StorageFull));
        }
        self.0.deliver(to, parts, now)
    }
}

#[test]
fn an_lmtp_listener_answers_for_each_recipient_as_stored() {
    let scratch = Scratch::new();
    // Limits that a front mail server would pass at once.
    let settings = settings_text(
        &scratch.0,
        "listen-lmtp 127.0.0.1:0\nmessages-per-window 1\ncommands-per-window 5\n",
    );
    let store = NoBob(DirStore::open(scratch.0.clone()).unwrap());
    let host = Host::bind(Settings::parse(&settings).unwrap(), Arc::new(store)).unwrap();
    let address = host.local_addrs().unwrap()[1];
    assert!(host.roles()[1].lmtp && !host.roles()[0].lmtp);
    let stop = host.stop_handle();
    let thread = thread::spawn(move || host.run());

    let mut peer = Peer::connect(address);
    assert!(peer.reply().starts_with("220 mx.example.org LMTP"));
    peer.expect("EHLO front.example.org\r\n", "500");
    peer.expect("LHLO front.example.org\r\n", "250");
    let message =
        "Authentication-Results: example.org; dmarc=pass\r\nSubject: hi\r\n\r\nbody\r\n.\r\n";
    for _ in 0..2 {
        peer.expect("MAIL FROM:<sender@example.com>\r\n", "250");
        peer.expect("RCPT TO:<bob@example.org>\r\n", "250");
        peer.expect("RCPT TO:<nobody@example.org>\r\n", "550");
        peer.expect("RCPT TO:<carol@elsewhere.example>\r\n", "550");
        peer.expect("RCPT TO:<alice@example.org>\r\n", "250");
        peer.expect("RCPT TO:<Postmaster>\r\n", "250");
        peer.expect("DATA\r\n", "354");
        peer.expect(message, "451 4.3.0");
        assert!(peer.reply().starts_with("250 2.0.0"));
        assert!(peer.reply().starts_with("250 2.0.0"));
    }
    peer.expect("QUIT\r\n", "221");
    stop.stop();
    thread.join().unwrap();

    // Alice and the postmaster are one account: one copy of each message, and nothing for bob.
    let got = scratch.delivered("alice");
    assert_eq!((got.len(), scratch.delivered("bob").len()), (2, 0));
    let unfolded = got[0].replace("\r\n\t", " ");
    assert!(
        unfolded.starts_with("Return-Path: <sender@example.com>\r\n"),
        "{unfolded}"
    );
    assert!(unfolded.contains(" with LMTP "), "{unfolded}");
    // What the front server found stays.
    assert!(unfolded.contains("dmarc=pass"), "{unfolded}");
}
