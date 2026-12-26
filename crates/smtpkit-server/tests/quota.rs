//! `smtp.host.quota`: the byte quota of a mailbox, in the store and over SMTP and LMTP on loopback.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use smtpkit_server::Account;
use smtpkit_server::directory::{Directory, Resolution, SendAs};
use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::{Problem, Settings};
use smtpkit_server::store::{Delivery, DirStore, Quota, Source, StoreError};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "smtpkit-quota-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn mailbox(&self, local: &str) -> PathBuf {
        self.0.join("example.org").join(local)
    }

    /// How many files `tmp` or `new` of a mailbox holds.
    fn count(&self, local: &str, directory: &str) -> usize {
        std::fs::read_dir(self.mailbox(local).join(directory)).map_or(0, Iterator::count)
    }

    /// A file of `size` octets in `directory` of a mailbox, as another writer of the store would leave it.
    fn put(&self, local: &str, directory: &str, name: &str, size: usize) {
        let directory = self.mailbox(local).join(directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(name), vec![b'x'; size]).unwrap();
    }

    /// A delivered message of `size` octets.
    fn fill(&self, local: &str, size: usize) {
        self.put(local, "new", "000000000001.000000000.1.1", size);
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn account(local: &str) -> Account {
    Account::new(local, "example.org").unwrap()
}

fn store(scratch: &Scratch, quota: u64) -> DirStore {
    DirStore::open(scratch.0.clone())
        .unwrap()
        .with_byte_quota(quota)
}

fn put(store: &DirStore, to: &[&str], size: usize) -> Result<String, StoreError> {
    let to: Vec<Account> = to.iter().map(|l| account(l)).collect();
    store.deliver(&to, &[&vec![b'm'; size]], SystemTime::now())
}

#[test]
fn a_delivery_may_reach_the_quota_and_not_pass_it() {
    let scratch = Scratch::new();
    let store = store(&scratch, 100);
    put(&store, &["alice"], 60).unwrap();
    assert_eq!(put(&store, &["alice"], 41), Err(StoreError::OverQuota));
    put(&store, &["alice"], 40).unwrap();
    assert_eq!(put(&store, &["alice"], 1), Err(StoreError::OverQuota));
    // Larger than the whole quota is another answer, whatever the mailbox holds.
    assert_eq!(
        put(&store, &["alice"], 101),
        Err(StoreError::LargerThanQuota)
    );
    assert_eq!(put(&store, &["bob"], 101), Err(StoreError::LargerThanQuota));
    assert_eq!(scratch.count("alice", "new"), 2);
    assert_eq!(scratch.count("alice", "tmp"), 0);
    assert_eq!(scratch.count("bob", "new"), 0);
    assert_eq!(scratch.count("bob", "tmp"), 0);
    assert_eq!(
        store.quota(&account("alice")),
        Ok(Some(Quota {
            limit: 100,
            used: 100
        }))
    );
}

#[test]
fn a_full_mailbox_keeps_the_others_of_its_delivery_from_getting_a_copy() {
    let scratch = Scratch::new();
    scratch.fill("bob", 90);
    let store = store(&scratch, 100);
    assert_eq!(
        put(&store, &["alice", "bob"], 20),
        Err(StoreError::OverQuota)
    );
    for local in ["alice", "bob"] {
        assert_eq!(scratch.count(local, "tmp"), 0, "{local}");
    }
    assert_eq!(scratch.count("alice", "new"), 0);
    assert_eq!(scratch.count("bob", "new"), 1);
}

#[test]
fn what_is_counted_is_every_message_of_new_and_nothing_else() {
    let scratch = Scratch::new();
    scratch.put("alice", "new", "000000000001.000000000.1.1", 7);
    // Another writer of the store: the counter it marks its own with is large.
    scratch.put(
        "alice",
        "new",
        "000000000002.000000000.9.9223372036854775808",
        11,
    );
    scratch.put("alice", "new", "~append.1.tmp", 1000);
    scratch.put("alice", "new", "notes", 1000);
    scratch.put("alice", "tmp", "000000000003.000000000.1.1", 1000);
    let store = store(&scratch, 100);
    let used = |local| store.quota(&account(local)).unwrap().unwrap().used;
    assert_eq!(used("alice"), 18);
    assert_eq!(used("nobody"), 0);
    // What this store writes is counted by the name it gives.
    put(&store, &["alice"], 5).unwrap();
    assert_eq!(used("alice"), 23);
}

struct Notice;

impl Source for Notice {
    fn write_to(&self, out: &mut dyn Write) -> std::io::Result<()> {
        out.write_all(b"a notice")
    }
}

#[test]
fn without_a_quota_nothing_is_refused_and_a_notice_is_not_held_to_one() {
    let scratch = Scratch::new();
    scratch.fill("alice", 1000);
    let open = DirStore::open(scratch.0.clone()).unwrap();
    assert_eq!(open.quota(&account("alice")), Ok(None));
    put(&open, &["alice"], 1000).unwrap();
    assert_eq!(store(&scratch, u64::MAX).quota(&account("alice")), Ok(None));

    let limited = store(&scratch, 1);
    let to = [account("alice")];
    let now = SystemTime::now();
    assert_eq!(
        limited.deliver_from(&to, &Notice, now),
        Err(StoreError::LargerThanQuota)
    );
    limited.deliver_notice_from(&to, &Notice, now).unwrap();
    assert_eq!(scratch.count("alice", "new"), 3);
}

/// Sixty octets, not given to the store until both deliveries have staged theirs.
struct Together(Arc<Barrier>);

impl Source for Together {
    fn write_to(&self, out: &mut dyn Write) -> std::io::Result<()> {
        out.write_all(&[b'm'; 60])?;
        self.0.wait();
        Ok(())
    }
}

#[test]
fn two_deliveries_cannot_jointly_pass_the_quota() {
    let scratch = Scratch::new();
    for round in 0..40 {
        let local = format!("user{round}");
        let barrier = Arc::new(Barrier::new(2));
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let (store, barrier) = (store(&scratch, 100), Arc::clone(&barrier));
                let to = [account(&local)];
                thread::spawn(move || {
                    store.deliver_from(&to, &Together(barrier), SystemTime::now())
                })
            })
            .collect();
        let mut stored = 0;
        for thread in threads {
            stored += usize::from(thread.join().unwrap().is_ok());
        }
        assert_eq!(stored, 1, "round {round}");
    }
}

fn settings_text(store: &Path, extra: &str) -> String {
    format!(
        "hostname mx.example.org\nlisten 127.0.0.1:0\nstore {}\ndomain example.org\n\
         mailbox alice@example.org\nmailbox bob@example.org\npostmaster bob@example.org\n{extra}",
        store.display()
    )
}

struct Running {
    addresses: Vec<SocketAddr>,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    /// An SMTP listener and then an LMTP one, over a store with `quota`.
    fn start(scratch: &Scratch, quota: u64) -> Self {
        let text = settings_text(&scratch.0, "listen-lmtp 127.0.0.1:0\n");
        let settings = Settings::parse(&text).unwrap();
        Self::serve(Host::bind(settings, Arc::new(store(scratch, quota))).unwrap())
    }

    fn serve(host: Host) -> Self {
        Self {
            addresses: host.local_addrs().unwrap(),
            stop: host.stop_handle(),
            thread: Some(thread::spawn(move || host.run())),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

struct Peer {
    write: TcpStream,
    read: BufReader<TcpStream>,
}

impl Peer {
    fn greeted(address: SocketAddr, hello: &str) -> Self {
        let write = TcpStream::connect(address).unwrap();
        write
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let read = BufReader::new(write.try_clone().unwrap());
        let mut peer = Self { write, read };
        assert!(peer.reply().starts_with("220 "));
        peer.expect(&format!("{hello} client.example.com\r\n"), "250");
        peer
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

    fn expect(&mut self, text: &str, start: &str) {
        self.write.write_all(text.as_bytes()).unwrap();
        let reply = self.reply();
        assert!(reply.starts_with(start), "{text:?} gave {reply:?}");
    }

    fn mail(&mut self, parameters: &str) {
        self.expect(
            &format!("MAIL FROM:<sender@example.com>{parameters}\r\n"),
            "250",
        );
    }

    fn rcpt(&mut self, local: &str, start: &str) {
        self.expect(&format!("RCPT TO:<{local}@example.org>\r\n"), start);
    }

    /// `DATA` with a body of about `size` octets, up to the first reply to it.
    fn data(&mut self, size: usize, start: &str) {
        self.expect("DATA\r\n", "354");
        let mut message = String::from("Subject: x\r\n\r\n");
        for _ in 0..size / 100 {
            message.push_str(&"b".repeat(98));
            message.push_str("\r\n");
        }
        message.push_str(".\r\n");
        self.expect(&message, start);
    }
}

const FULL: &str = "452 4.2.2 ";
const TOO_LARGE: &str = "552 5.2.3 ";

#[test]
fn a_full_mailbox_is_refused_at_rcpt_and_the_others_are_taken() {
    let scratch = Scratch::new();
    scratch.fill("alice", 2000);
    let server = Running::start(&scratch, 2000);
    let mut peer = Peer::greeted(server.addresses[0], "EHLO");
    peer.mail("");
    peer.rcpt("alice", FULL);
    peer.rcpt("bob", "250");
    peer.data(100, "250");
    assert_eq!(scratch.count("alice", "new"), 1);
    assert_eq!(scratch.count("bob", "new"), 1);
}

#[test]
fn a_declared_size_is_judged_at_rcpt() {
    let scratch = Scratch::new();
    scratch.fill("alice", 1500);
    let server = Running::start(&scratch, 2000);
    let mut peer = Peer::greeted(server.addresses[0], "EHLO");
    // Fits neither mailbox, ever.
    peer.mail(" SIZE=2001");
    peer.rcpt("alice", TOO_LARGE);
    peer.rcpt("bob", TOO_LARGE);
    peer.expect("RSET\r\n", "250");
    // Fits an empty mailbox, and not what is left of this one.
    peer.mail(" SIZE=501");
    peer.rcpt("alice", FULL);
    peer.rcpt("bob", "250");
    peer.expect("RSET\r\n", "250");
    peer.mail(" SIZE=500");
    peer.rcpt("alice", "250");
    // The size of one transaction is not the next one's.
    peer.expect("RSET\r\n", "250");
    peer.mail("");
    peer.rcpt("alice", "250");
}

#[test]
fn what_is_only_known_at_the_end_of_the_data_is_answered_there() {
    let scratch = Scratch::new();
    scratch.fill("alice", 1000);
    let server = Running::start(&scratch, 2000);
    let mut peer = Peer::greeted(server.addresses[0], "EHLO");
    peer.mail("");
    peer.rcpt("alice", "250");
    peer.rcpt("bob", "250");
    peer.data(1200, FULL);
    peer.mail("");
    peer.rcpt("alice", "250");
    peer.data(2200, TOO_LARGE);
    // With BDAT the answer is the same.
    peer.mail("");
    peer.rcpt("alice", "250");
    let chunk = format!("{}\r\n", "b".repeat(98)).repeat(12);
    peer.expect(&format!("BDAT 1200 LAST\r\n{chunk}"), FULL);
    assert_eq!(scratch.count("alice", "new"), 1);
    assert_eq!(scratch.count("alice", "tmp"), 0);
    assert_eq!(scratch.count("bob", "new"), 0);
}

#[test]
fn over_lmtp_each_recipient_is_answered_alone() {
    let scratch = Scratch::new();
    scratch.fill("alice", 1000);
    let server = Running::start(&scratch, 2000);
    let mut peer = Peer::greeted(server.addresses[1], "LHLO");
    peer.mail("");
    peer.rcpt("alice", "250");
    peer.rcpt("bob", "250");
    peer.data(1200, FULL);
    let second = peer.reply();
    assert!(second.starts_with("250 2.0.0 "), "{second}");
    assert_eq!(scratch.count("alice", "new"), 1);
    assert_eq!(scratch.count("bob", "new"), 1);

    peer.mail("");
    peer.rcpt("alice", "250");
    peer.rcpt("bob", "250");
    peer.expect("RSET\r\n", "250");

    scratch.fill("alice", 2000);
    peer.mail("");
    peer.rcpt("alice", FULL);
}

/// `team` is both of the mailboxes; every other name is its own.
struct Team;

impl Directory for Team {
    fn resolve(&self, local: &str, _: &str) -> Resolution {
        Resolution::Deliver(match local {
            "team" => vec![account("alice"), account("bob")],
            other => vec![account(other)],
        })
    }

    fn may_send_as(&self, _: &Account, _: &str, _: &str) -> SendAs {
        SendAs::Refused
    }
}

#[test]
fn a_group_with_a_full_mailbox_does_not_answer_for_a_member_named_by_itself() {
    let scratch = Scratch::new();
    scratch.fill("alice", 1000);
    let text = settings_text(&scratch.0, "listen-lmtp 127.0.0.1:0\n");
    let settings = Settings::parse(&text).unwrap();
    let delivery = Arc::new(store(&scratch, 2000));
    let host = Host::bind_with_directory(settings, delivery, None, Arc::new(Team)).unwrap();
    let server = Running::serve(host);
    let mut peer = Peer::greeted(server.addresses[1], "LHLO");
    peer.mail("");
    peer.rcpt("team", "250");
    peer.rcpt("bob", "250");
    peer.data(1200, FULL);
    let second = peer.reply();
    assert!(second.starts_with("250 "), "{second}");
    assert_eq!(scratch.count("alice", "new"), 1);
    assert_eq!(scratch.count("bob", "new"), 1);

    // With no room at all for one of them, the group is refused before the data.
    scratch.fill("alice", 2000);
    peer.mail("");
    peer.rcpt("team", FULL);
    peer.rcpt("bob", "250");
}

#[test]
fn the_setting_is_off_by_default_and_is_a_count_of_octets() {
    let parse = |extra: &str| Settings::parse(&settings_text(Path::new("s"), extra));
    assert_eq!(parse("").unwrap().max_account_bytes, None);
    assert_eq!(
        parse("max-account-bytes 1\n").unwrap().max_account_bytes,
        Some(1)
    );
    let most = format!("max-account-bytes {}\n", 1_u64 << 60);
    assert_eq!(parse(&most).unwrap().max_account_bytes, Some(1 << 60));
    let over = format!("max-account-bytes {}\n", (1_u64 << 60) + 1);
    for bad in [
        over.as_str(),
        "max-account-bytes 0\n",
        "max-account-bytes 1k\n",
    ] {
        assert_eq!(parse(bad).unwrap_err().problem, Problem::BadValue, "{bad}");
    }
    assert_eq!(
        parse("max-account-bytes 1\nmax-account-bytes 1\n")
            .unwrap_err()
            .problem,
        Problem::Repeated
    );
}

#[test]
fn the_binary_applies_the_quota_it_is_given() {
    let scratch = Scratch::new();
    let file = scratch.0.join("server.conf");
    let mail = scratch.0.join("mail");
    std::fs::write(&file, settings_text(&mail, "max-account-bytes 10\n")).unwrap();
    let new = mail.join("example.org").join("alice").join("new");
    std::fs::create_dir_all(&new).unwrap();
    std::fs::write(new.join("000000000001.000000000.1.1"), [b'x'; 10]).unwrap();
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
    let address = line.trim().strip_prefix("listening on ").unwrap();
    let mut peer = Peer::greeted(address.parse().unwrap(), "EHLO");
    peer.mail("");
    peer.rcpt("alice", FULL);
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}
