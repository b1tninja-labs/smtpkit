//! `smtp.host.stream`: what the server uses for a message does not grow with the message. The servers run in this
//! process, over loopback, and the measure is the process's peak resident memory, as the system counts it: after
//! every path has carried a message of a few megabytes, messages many times that size pass and the peak barely
//! moves. The client here holds one block of a message at a time, so that it adds nothing that grows either.
//!
//! One test, in a binary of its own, so that nothing else allocates while it measures.

#![cfg(any(target_os = "linux", windows))]

mod common;
#[path = "../../smtpkit-resolver/tests/common/mod.rs"]
mod dns;

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use common::{Secured, data, start_tls};
use cryptokit::rsa::RsaPrivateKey;
use dnskit::wire::{Rdata, Record};
use smtpkit::base64_encode;
use smtpkit_dkim::{SignOptions, Signer};
use smtpkit_server::Account;
use smtpkit_server::auth::users_line;
use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::Settings;
use smtpkit_server::store::DirStore;

const MIB: usize = 1 << 20;
/// A block of body lines: the client sends a message as this, again and again.
const BLOCK: usize = 840 * 78;
/// Blocks of the message that teaches the allocator what a message costs, of the large one, and of the one a failure
/// report returns whole, which must stay under the 10 MiB a report returns.
const SMALL: usize = 40;
const LARGE: usize = 512;
const RETURNED: usize = 150;
/// How far the peak may rise while the large messages pass. Holding one of them once would be 32 MiB.
const ALLOWED: u64 = 12 * MIB as u64;
/// The same while a report returns a message of 9.4 MiB.
const ALLOWED_RETURNING: u64 = 5 * MIB as u64;
const PASSWORD: &str = "alice test password";
const KEY: &str = include_str!("../../smtpkit-dkim/tests/data/throwaway-rsa2048.txt");
const HEADER: &str = "Subject: large\r\nFrom: <a@lab.test>\r\nTo: <alice@example.org>\r\n\r\n";
const OWN_HEADER: &str =
    "Subject: large\r\nFrom: <alice@example.org>\r\nTo: <carol@remote.example>\r\n\r\n";

#[cfg(target_os = "linux")]
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let kib: u64 = line
        .unwrap()
        .trim()
        .trim_end_matches(" kB")
        .parse()
        .unwrap();
    kib * 1024
}

#[cfg(windows)]
fn peak() -> u64 {
    let command = format!("(Get-Process -Id {}).PeakWorkingSet64", std::process::id());
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &command])
        .output()
        .unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// 840 lines of 78 octets, every tenth starting with a dot, which `DATA` has to stuff.
fn block() -> Vec<u8> {
    let mut block = Vec::with_capacity(BLOCK);
    for i in 0..840 {
        let first = if i % 10 == 0 { b'.' } else { b'x' };
        block.push(first);
        block.extend_from_slice(&[b'y'; 75]);
        block.extend_from_slice(b"\r\n");
    }
    assert_eq!(block.len(), BLOCK);
    block
}

fn stuffed(block: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in block.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(line);
    }
    out
}

fn value(name: &str) -> Vec<u8> {
    let text = KEY
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The `DKIM-Signature` of `lab.test` for [`HEADER`] and `blocks` blocks, made without holding them.
fn signature(blocks: usize) -> String {
    let key = RsaPrivateKey::from_be_bytes(&value("n"), &value("e"), &value("d")).unwrap();
    let mut signer = Signer::new(&key, SignOptions::new("lab.test", "sel")).unwrap();
    signer.update(HEADER.as_bytes());
    let block = block();
    for _ in 0..blocks {
        signer.update(&block);
    }
    signer.finish().unwrap()
}

fn txt(owner: &str, text: &str) -> Record {
    let strings = text.as_bytes().chunks(255).map(<[u8]>::to_vec).collect();
    dns::record(owner, Rdata::Txt(strings))
}

fn zones() -> dns::Server {
    let spki = KEY.lines().find_map(|l| l.strip_prefix("spki=")).unwrap();
    let forward = dns::zone(
        "test",
        &[
            dns::record("mail.lab.test", Rdata::A(Ipv4Addr::LOCALHOST)),
            txt("lab.test", "v=spf1 ip4:127.0.0.1 -all"),
            txt(
                "sel._domainkey.lab.test",
                &format!("v=DKIM1; k=rsa; p={spki}"),
            ),
            txt("_dmarc.lab.test", "v=DMARC1; p=reject"),
        ],
    );
    dns::Server::zones(vec![forward])
}

struct Running {
    store: PathBuf,
    addresses: Vec<SocketAddr>,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start(name: &str, domain: &str, local: &str, extra: &str) -> Self {
        let store =
            std::env::temp_dir().join(format!("smtpkit-memory-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&store);
        std::fs::create_dir_all(&store).unwrap();
        let alice = Account::new("alice", "example.org").unwrap();
        let line = users_line(&alice, PASSWORD, b"salt-for-alice", 4096).unwrap();
        std::fs::write(store.join("users"), format!("{line}\n")).unwrap();
        let text = format!(
            "hostname mx.example.org\nlisten 127.0.0.1:0\nstore {}\ndomain {domain}\n\
             mailbox {local}@{domain}\npostmaster {local}@{domain}\nmax-message-size {}\n\
             octets-per-window 100000000000\ndata-timeout 600\ncommand-timeout 600\n{extra}",
            store.display(),
            128 * MIB,
        );
        let text = text.replace("{store}", &store.display().to_string());
        let settings = Settings::parse(&text).unwrap();
        let delivery = Arc::new(DirStore::open(store.clone()).unwrap());
        let host = Host::bind(settings, delivery).unwrap();
        Self {
            store,
            addresses: host.local_addrs().unwrap(),
            stop: host.stop_handle(),
            thread: Some(thread::spawn(move || host.run())),
        }
    }

    fn mailbox(&self, domain: &str, local: &str) -> PathBuf {
        self.store.join(domain).join(local).join("new")
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_dir_all(&self.store);
    }
}

/// How a message is put on the wire.
#[derive(Clone, Copy, PartialEq)]
enum By {
    Data,
    Bdat,
}

/// The octets of one message, given to `send` a block at a time.
fn transfer(by: By, header: &str, blocks: usize, mut send: impl FnMut(&[u8])) {
    let block = block();
    match by {
        By::Data => {
            send(header.as_bytes());
            let stuffed = stuffed(&block);
            for _ in 0..blocks {
                send(&stuffed);
            }
            send(b".\r\n");
        }
        By::Bdat => {
            let size = header.len() + blocks * block.len();
            send(format!("BDAT {size} LAST\r\n").as_bytes());
            send(header.as_bytes());
            for _ in 0..blocks {
                send(&block);
            }
        }
    }
}

/// Send over a clear connection, `EHLO` or `LHLO`, and check that it is taken.
fn send(address: SocketAddr, hello: &str, by: By, header: &str, blocks: usize) {
    let mut write = TcpStream::connect(address).unwrap();
    write
        .set_read_timeout(Some(Duration::from_secs(600)))
        .unwrap();
    let mut read = BufReader::new(write.try_clone().unwrap());
    let mut expect = |code: &str| loop {
        let mut line = String::new();
        assert_ne!(read.read_line(&mut line).unwrap(), 0, "closed");
        if line.as_bytes().get(3) != Some(&b'-') {
            assert!(line.starts_with(code), "{line}");
            break;
        }
    };
    expect("220");
    let body = if by == By::Bdat {
        " BODY=BINARYMIME"
    } else {
        ""
    };
    for (command, code) in [
        (format!("{hello} mail.lab.test"), "250"),
        (format!("MAIL FROM:<a@lab.test>{body}"), "250"),
        ("RCPT TO:<alice@example.org>".to_owned(), "250"),
    ] {
        write
            .write_all(format!("{command}\r\n").as_bytes())
            .unwrap();
        expect(code);
    }
    if by == By::Data {
        write.write_all(b"DATA\r\n").unwrap();
        expect("354");
    }
    transfer(by, header, blocks, |piece| write.write_all(piece).unwrap());
    expect("250");
}

/// Submit over TLS to `recipient`, with parameters on `MAIL`.
fn submit(address: SocketAddr, parameters: &str, recipient: &str, by: By, blocks: usize) {
    let mut session: Secured = start_tls(address);
    session
        .stream
        .set_read_timeout(Some(Duration::from_secs(600)))
        .unwrap();
    session.say("EHLO client.example.com\r\n", "250");
    let response = base64_encode(format!("\0alice@example.org\0{PASSWORD}").as_bytes());
    session.say(&format!("AUTH PLAIN {response}\r\n"), "235");
    session.say(
        &format!("MAIL FROM:<alice@example.org>{parameters}\r\n"),
        "250",
    );
    session.say(&format!("RCPT TO:<{recipient}>\r\n"), "250");
    if by == By::Data {
        session.say("DATA\r\n", "354");
    }
    transfer(by, OWN_HEADER, blocks, |piece| session.send(piece));
    let reply = session.reply();
    assert!(reply.starts_with("250"), "{reply}");
}

/// Wait for the one message in `mailbox`, check that the body in it is `blocks` blocks followed by `after`, give its
/// header section and remove it.
fn arrived(mailbox: &Path, blocks: usize, after: usize) -> String {
    let started = Instant::now();
    let path = loop {
        let found = std::fs::read_dir(mailbox)
            .ok()
            .and_then(|mut entries| entries.next());
        if let Some(entry) = found {
            break entry.unwrap().path();
        }
        assert!(started.elapsed() < Duration::from_secs(600), "nothing");
        thread::sleep(Duration::from_millis(50));
    };
    let mut file = File::open(&path).unwrap();
    let body = (blocks * BLOCK) as u64;
    let length = file.metadata().unwrap().len();
    let start = length - body - after as u64;
    let mut header = vec![0; usize::try_from(start).unwrap()];
    file.read_exact(&mut header).unwrap();
    let block = block();
    let mut got = vec![0; BLOCK];
    file.seek(SeekFrom::Start(start)).unwrap();
    for i in 0..blocks {
        file.read_exact(&mut got).unwrap();
        assert!(got == block, "block {i} of {} differs", path.display());
    }
    drop(file);
    std::fs::remove_file(&path).unwrap();
    String::from_utf8(header).unwrap()
}

struct Lab {
    inbound: Running,
    sender: Running,
    smarthost: Running,
    _dns: dns::Server,
}

impl Lab {
    fn start() -> Self {
        let dns = zones();
        let inbound = Running::start(
            "inbound",
            "example.org",
            "alice",
            &format!(
                "listen-lmtp 127.0.0.1:0\nbinarymime on\nresolver {}\ndmarc reject\n",
                dns.address
            ),
        );
        let smarthost = Running::start(
            "smarthost",
            "remote.example",
            "carol",
            &format!(
                "listen-tls 127.0.0.1:0\ntls-certificate {}\ntls-key {}\n",
                data("relay-test-only-cert.pem"),
                data("relay-test-only-key.pem")
            ),
        );
        let sender = Running::start(
            "sender",
            "example.org",
            "alice",
            &format!(
                "listen-submission 127.0.0.1:0\ntls-certificate {}\ntls-key {}\nusers {{store}}/users\n\
                 queue {{store}}/queue\nrelay-host 127.0.0.1\nrelay-port {}\nrelay-tls implicit\n\
                 relay-ca {}\nrelay-retry 1\nrelay-revocation off\ndkim example.org sel {}\n",
                data("test-only-cert.pem"),
                data("test-only-key.pem"),
                smarthost.addresses[1].port(),
                data("relay-test-only-ca.pem"),
                data("throwaway-dkim-key.pem"),
            ),
        );
        Self {
            inbound,
            sender,
            smarthost,
            _dns: dns,
        }
    }

    /// Port 25 with every check, by `DATA` and by `BDAT`; LMTP; submission with signing, to a local mailbox and on
    /// through the smarthost.
    fn every_path(&self, blocks: usize) {
        let local = self.inbound.mailbox("example.org", "alice");
        let header = signature(blocks) + HEADER;
        for by in [By::Data, By::Bdat] {
            send(self.inbound.addresses[0], "EHLO", by, &header, blocks);
            let stored = arrived(&local, blocks, 0);
            // The signature was verified over every octet of the body.
            assert!(stored.contains("dkim=pass"), "{stored}");
        }
        send(self.inbound.addresses[1], "LHLO", By::Data, &header, blocks);
        arrived(&local, blocks, 0);

        let submission = self.sender.addresses[1];
        let far = self.smarthost.mailbox("remote.example", "carol");
        for by in [By::Data, By::Bdat] {
            submit(submission, "", "carol@remote.example", by, blocks);
            let sent = arrived(&far, blocks, 0);
            assert!(sent.contains("DKIM-Signature:"), "{sent}");
        }
        submit(submission, "", "alice@example.org", By::Data, blocks);
        arrived(&self.sender.mailbox("example.org", "alice"), blocks, 0);
    }

    /// A message the smarthost refuses, which the report returns whole.
    fn returned(&self, blocks: usize) {
        submit(
            self.sender.addresses[1],
            " RET=FULL",
            "nobody@remote.example",
            By::Data,
            blocks,
        );
        let mailbox = self.sender.mailbox("example.org", "alice");
        // The line that closes the report follows the message.
        let started = Instant::now();
        while std::fs::read_dir(&mailbox).map_or(0, Iterator::count) == 0 {
            assert!(started.elapsed() < Duration::from_secs(600), "no report");
            thread::sleep(Duration::from_millis(50));
        }
        let path = std::fs::read_dir(&mailbox)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let mut file = File::open(path.path()).unwrap();
        let mut start = vec![0; 4096];
        file.read_exact(&mut start).unwrap();
        let start = String::from_utf8_lossy(&start).into_owned();
        let id = start.split("boundary=\"").nth(1).unwrap();
        let end = format!("\r\n--{}--\r\n", id.split('"').next().unwrap());
        drop(file);
        let report = arrived(&mailbox, blocks, end.len());
        assert!(report.contains("Content-Type: message/rfc822"), "{report}");
    }
}

#[test]
fn memory_for_a_message_does_not_grow_with_the_message() {
    let lab = Lab::start();
    lab.every_path(SMALL);
    lab.returned(SMALL);
    let warm = peak();

    lab.returned(RETURNED);
    let returning = peak();
    lab.every_path(LARGE);
    let large = peak();

    let kib = |octets: u64| octets / 1024;
    println!(
        "peak {} KiB after messages of {} KiB; +{} KiB returning one of {} KiB; +{} KiB more for messages of {} KiB",
        kib(warm),
        kib((SMALL * BLOCK) as u64),
        kib(returning - warm),
        kib((RETURNED * BLOCK) as u64),
        kib(large - returning),
        kib((LARGE * BLOCK) as u64),
    );
    assert!(
        returning - warm < ALLOWED_RETURNING,
        "a report that returns a message holds it: +{} octets",
        returning - warm
    );
    assert!(
        large - returning < ALLOWED,
        "memory grows with the message: +{} octets",
        large - returning
    );
}
