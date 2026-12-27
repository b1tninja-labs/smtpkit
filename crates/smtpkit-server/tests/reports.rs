//! What the server does about its users' mail once it has left, over loopback: a sending server, a second one as its
//! smarthost, and where needed a DNS server made with dnskit. No mail leaves this machine.

mod common;
#[path = "../../smtpkit-resolver/tests/common/mod.rs"]
mod dns;
mod inflate;

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{Secured, clear_reply, connect, data, start_tls};
use cryptokit::rsa::RsaPrivateKey;
use dnskit::wire::{Rdata, Record};
use smtpkit::{base64_decode, base64_encode};
use smtpkit_dkim::{SignOptions, VerifyOptions, sign, verify};
use smtpkit_lookup::MemoryLookup;
use smtpkit_server::Account;
use smtpkit_server::auth::{Users, users_line};
use smtpkit_server::directory::{Directory, Resolution, SendAs};
use smtpkit_server::driver::{Host, StartError, StopHandle};
use smtpkit_server::policy::{Policy, Problem, Settings};
use smtpkit_server::queue::Queue;
use smtpkit_server::store::DirStore;
use smtpkit_server::unsubscribe_address;

/// The lowest iteration count allowed, so that an unoptimised test build is quick.
const ITERATIONS: u32 = 4096;
const PASSWORD: &str = "alice test password";
/// The public half of `data/throwaway-dkim-key.pem`.
const PUBLIC: &str = include_str!("data/throwaway-dkim-key.pub");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "smtpkit-reports-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let alice = Account::new("alice", "example.org").unwrap();
        let line = users_line(&alice, PASSWORD, b"salt-for-alice", ITERATIONS).unwrap();
        std::fs::write(path.join("users"), format!("{line}\n")).unwrap();
        std::fs::write(path.join("seal-key"), format!("{}\n", "5a".repeat(32))).unwrap();
        Self(path)
    }

    fn delivered(&self, domain: &str, local: &str) -> Vec<String> {
        let new = self.0.join(domain).join(local).join("new");
        let Ok(entries) = std::fs::read_dir(new) else {
            return Vec::new();
        };
        entries
            .map(|e| String::from_utf8(std::fs::read(e.unwrap().path()).unwrap()).unwrap())
            .collect()
    }

    fn queued(&self) -> Vec<String> {
        Queue::open(self.0.join("queue")).unwrap().ids().unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Running {
    addresses: Vec<SocketAddr>,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start(text: &str, store: &Path) -> Self {
        let settings = Settings::parse(text).unwrap();
        let host = Host::bind(settings, Arc::new(DirStore::open(store).unwrap())).unwrap();
        Self::run(host)
    }

    fn run(host: Host) -> Self {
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
            let _ = thread.join();
        }
    }
}

fn text(store: &Path, extra: &str) -> String {
    format!(
        "hostname mx.example.org\nlisten 127.0.0.1:0\nstore {}\ndomain example.org\n\
         mailbox alice@example.org\npostmaster alice@example.org\nusers {}\n{extra}",
        store.display(),
        store.join("users").display(),
    )
}

/// The smarthost: it takes mail for `remote.example` on a TLS port.
fn smarthost(store: &Path) -> Running {
    let extra = format!(
        "listen-tls 127.0.0.1:0\ndomain remote.example\nmailbox carol@remote.example\n\
         mailbox dan@remote.example\ntls-certificate {}\ntls-key {}\n",
        data("relay-test-only-cert.pem"),
        data("relay-test-only-key.pem")
    );
    Running::start(&text(store, &extra), store)
}

/// The settings of the sending server, with its smarthost at `port`. Addresses: port 25, then submission.
fn sender_text(store: &Path, port: u16, extra: &str) -> String {
    let all = format!(
        "listen-submission 127.0.0.1:0\ntls-certificate {}\ntls-key {}\nqueue {}\n\
         relay-host 127.0.0.1\nrelay-port {port}\nrelay-tls implicit\nrelay-ca {}\nrelay-retry 1\nrelay-revocation off\n\
         dkim example.org sel {}\nalias news@example.org alice@example.org\n{extra}",
        data("test-only-cert.pem"),
        data("test-only-key.pem"),
        store.join("queue").display(),
        data("relay-test-only-ca.pem"),
        data("throwaway-dkim-key.pem"),
    );
    text(store, &all)
}

fn authenticated(submission: SocketAddr) -> Secured {
    let mut session = start_tls(submission);
    session.say("EHLO client.example.com\r\n", "250");
    let response = base64_encode(format!("\0alice@example.org\0{PASSWORD}").as_bytes());
    session.say(&format!("AUTH PLAIN {response}\r\n"), "235");
    session
}

/// Submit `content` to `recipients` and check how the reply to it begins.
fn submit(submission: SocketAddr, recipients: &[&str], content: &str, reply: &str) {
    let mut session = authenticated(submission);
    session.say("MAIL FROM:<alice@example.org>\r\n", "250");
    for to in recipients {
        session.say(&format!("RCPT TO:<{to}>\r\n"), "250");
    }
    session.say("DATA\r\n", "354");
    session.say(&format!("{content}.\r\n"), reply);
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(60), "no {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// The domains whose DKIM signatures of `message` verify with the test key, and what each covers.
fn signatures(message: &str) -> Vec<(String, Vec<String>)> {
    let mut dns = MemoryLookup::default();
    dns.add_txt(
        "sel._domainkey.example.org",
        format!("v=DKIM1; k=rsa; p={}", PUBLIC.trim()),
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let report = verify(message.as_bytes(), now, &VerifyOptions::default(), &mut dns).unwrap();
    report
        .signatures
        .iter()
        .filter(|s| s.verdict == smtpkit_dkim::Verdict::Pass)
        .map(|s| (s.domain.clone().unwrap(), s.signed_fields.clone()))
        .collect()
}

/// The value of the only field `name` of the header section.
fn field(message: &str, name: &str) -> String {
    let header = message.split("\r\n\r\n").next().unwrap();
    let values: Vec<&str> = header
        .split("\r\n")
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .collect();
    assert_eq!(values.len(), 1, "{name} in {message}");
    values[0].trim().to_owned()
}

const NEWS: &str = "From: News <news@example.org>\r\nSubject: news\r\n\r\nnews of the day\r\n";

#[test]
fn list_mail_carries_a_signed_one_click_unsubscription_of_its_own() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0);
    let extra = format!(
        "seal-key {}\nunsubscribe news@example.org https://lists.example.org/u/\n",
        near.0.join("seal-key").display()
    );
    let text = sender_text(&near.0, other.addresses[1].port(), &extra);
    let settings = Settings::parse(&text).unwrap();
    let sender = Running::start(&text, &near.0);

    submit(sender.addresses[1], &["carol@remote.example"], NEWS, "250");
    submit(sender.addresses[1], &["dan@remote.example"], NEWS, "250");
    until("delivery", || {
        !far.delivered("remote.example", "carol").is_empty()
            && !far.delivered("remote.example", "dan").is_empty()
    });

    let mut tokens = Vec::new();
    for who in ["carol", "dan"] {
        let arrived = &far.delivered("remote.example", who)[0];
        assert_eq!(
            field(arrived, "List-Unsubscribe-Post"),
            "List-Unsubscribe=One-Click"
        );
        let uri = field(arrived, "List-Unsubscribe");
        let uri = uri.strip_prefix('<').unwrap().strip_suffix('>').unwrap();
        assert!(uri.starts_with("https://lists.example.org/u/"), "{uri}");
        assert!(!uri.contains(who), "{uri}");
        assert_eq!(
            unsubscribe_address(&settings, uri).unwrap(),
            ("news@example.org".into(), format!("{who}@remote.example"))
        );
        tokens.push(uri.to_owned());
        // RFC 8058 section 4: both fields are covered by a signature that verifies.
        let [(domain, covered)] = &signatures(arrived)[..] else {
            panic!("one signature: {arrived}");
        };
        assert_eq!(domain, "example.org");
        for name in ["List-Unsubscribe", "List-Unsubscribe-Post"] {
            // Named once more than it occurs, so that none can be added.
            let times = covered
                .iter()
                .filter(|c| c.eq_ignore_ascii_case(name))
                .count();
            assert_eq!(times, 2, "{name} in {covered:?}");
        }
    }
    assert_ne!(tokens[0], tokens[1]);
    let forged = format!("{}x", tokens[0]);
    assert!(unsubscribe_address(&settings, &forged).is_err());
}

#[test]
fn list_mail_that_cannot_be_given_the_fields_is_refused_and_other_mail_is_untouched() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0);
    let extra = format!(
        "seal-key {}\nunsubscribe news@example.org https://lists.example.org/u/\n",
        near.0.join("seal-key").display()
    );
    let port = other.addresses[1].port();
    let sender = Running::start(&sender_text(&near.0, port, &extra), &near.0);

    let two = ["carol@remote.example", "dan@remote.example"];
    submit(sender.addresses[1], &two, NEWS, "554 5.5.3");
    let own = format!("List-Unsubscribe: <mailto:x@example.org>\r\n{NEWS}");
    submit(sender.addresses[1], &two[..1], &own, "554 5.6.0");
    // A second author means no signature, so no list mail.
    let shared = NEWS.replace("From: News <", "From: a@example.net, News <");
    submit(sender.addresses[1], &two[..1], &shared, "554 5.7.0");
    assert_eq!(near.queued(), Vec::<String>::new());

    let plain = NEWS.replace("news@example.org", "alice@example.org");
    submit(sender.addresses[1], &two, &plain, "250");
    until("delivery", || {
        !far.delivered("remote.example", "dan").is_empty()
    });
    let arrived = &far.delivered("remote.example", "dan")[0];
    assert!(!arrived.contains("List-Unsubscribe:"), "{arrived}");
}

#[test]
fn unsubscribe_settings() {
    let store = std::env::temp_dir();
    let key = "seal-key k\n";
    let good = "unsubscribe news@example.org https://example.org/u/\n";
    let parse = |extra: &str| Settings::parse(&sender_text(&store, 1, extra));
    assert!(parse(&format!("{key}{good}")).is_ok());
    let problem = |extra: &str| parse(extra).unwrap_err().problem;
    assert_eq!(problem(good), Problem::Missing("seal-key"));
    for bad in [
        "unsubscribe news@example.org http://example.org/u/\n",
        "unsubscribe news@example.org https://\n",
        "unsubscribe news@example.org https:///path\n",
        "unsubscribe news@example.org https://example.org/u>/\n",
        "unsubscribe news@example.org https://example.org/a,b\n",
        "unsubscribe news@example.org https://example.org/a b\n",
        "unsubscribe news@example.org\n",
    ] {
        assert_eq!(problem(&format!("{key}{bad}")), Problem::BadValue, "{bad}");
    }
    let long = format!(
        "{key}unsubscribe news@example.org https://example.org/{}\n",
        "p".repeat(200)
    );
    assert_eq!(problem(&long), Problem::BadValue);
    assert_eq!(problem(&format!("{key}{good}{good}")), Problem::Repeated);
    assert_eq!(problem(&format!("{key}{key}")), Problem::Repeated);
    assert_eq!(
        problem(&format!(
            "{key}unsubscribe nobody@example.org https://e.org/\n"
        )),
        Problem::UnknownTarget
    );
    // List mail has to be signed (RFC 8058 section 4).
    let unsigned = text(
        &store,
        &format!("{key}unsubscribe alice@example.org https://e.org/\n"),
    );
    assert_eq!(
        Settings::parse(&unsigned).unwrap_err().problem,
        Problem::Missing("dkim")
    );
    // A key file that is not one stops the start, and nothing of it is quoted.
    let near = Scratch::new();
    std::fs::write(near.0.join("seal-key"), "not a key, but a secret").unwrap();
    let extra = format!("seal-key {}\n{good}", near.0.join("seal-key").display());
    let settings = Settings::parse(&sender_text(&near.0, 1, &extra)).unwrap();
    let delivery = Arc::new(DirStore::open(near.0.clone()).unwrap());
    let Err(error @ StartError::SealKey(_)) = Host::bind(settings, delivery) else {
        panic!("a bad key was taken");
    };
    assert!(!error.to_string().contains("secret"), "{error}");
}

/// The key of `smtpkit-dkim`'s tests, with which the other side signs, and its record.
fn their_key() -> (RsaPrivateKey, String) {
    let file = include_str!("../../smtpkit-dkim/tests/data/throwaway-rsa2048.txt");
    let value = |name: &str| {
        file.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .expect("value in the key file")
    };
    let number = |name: &str| -> Vec<u8> {
        let text = value(name);
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    };
    let key = RsaPrivateKey::from_be_bytes(&number("n"), &number("e"), &number("d")).unwrap();
    (key, format!("v=DKIM1; k=rsa; p={}", value("spki")))
}

fn txt(owner: &str, value: &str) -> Record {
    let strings = value.as_bytes().chunks(255).map(<[u8]>::to_vec).collect();
    dns::record(owner, Rdata::Txt(strings))
}

/// `message` signed as `domain` would.
fn signed_by(domain: &str, message: &str) -> String {
    let (key, _) = their_key();
    let field = sign(message.as_bytes(), &key, &SignOptions::new(domain, "sel")).unwrap();
    format!("{field}{message}")
}

/// Hand `message` to the server on its port 25, as a stranger does, and check that it is taken.
fn send_in_clear(address: SocketAddr, from: &str, to: &str, message: &str, reply: &str) {
    let mut stream = connect(address);
    assert!(clear_reply(&mut stream).starts_with("220"));
    for (command, expected) in [
        ("EHLO mail.remote.example\r\n".to_owned(), "250"),
        (format!("MAIL FROM:<{from}>\r\n"), "250"),
        (format!("RCPT TO:<{to}>\r\n"), "250"),
        ("DATA\r\n".to_owned(), "354"),
        (format!("{message}.\r\n"), reply),
    ] {
        stream.write_all(command.as_bytes()).unwrap();
        let reply = clear_reply(&mut stream);
        assert!(reply.starts_with(expected), "{command:?} gave {reply:?}");
    }
}

/// The server as the program it is, so that what it says can be read.
struct Program {
    addresses: Vec<SocketAddr>,
    said: Arc<Mutex<Vec<String>>>,
    child: Child,
}

impl Program {
    /// `listeners` is how many addresses `text` has it listen on.
    fn start(text: &str, directory: &Path, listeners: usize) -> Self {
        let settings = directory.join("server.conf");
        std::fs::write(&settings, text).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_smtpkit-server"))
            .arg(&settings)
            .arg("--stop-on-stdin-eof")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let said = Arc::new(Mutex::new(Vec::new()));
        let errors = BufReader::new(child.stderr.take().unwrap());
        let log = Arc::clone(&said);
        thread::spawn(move || {
            for line in errors.lines().map_while(Result::ok) {
                log.lock().unwrap().push(line);
            }
        });
        let output = BufReader::new(child.stdout.take().unwrap());
        let addresses = output
            .lines()
            .take(listeners)
            .map(|line| {
                let line = line.unwrap();
                let address = line.strip_prefix("listening on ").unwrap();
                address.split(' ').next().unwrap().parse().unwrap()
            })
            .collect();
        Self {
            addresses,
            said,
            child,
        }
    }

    /// Wait for a line of the log that holds `what`.
    fn says(&self, what: &str) -> String {
        let mut found = None;
        until(what, || {
            let said = self.said.lock().unwrap();
            found = said.iter().find(|line| line.contains(what)).cloned();
            found.is_some()
        });
        found.unwrap()
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        // Closing its input stops it.
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn complaint(original: &str) -> String {
    format!(
        "From: <fbl@remote.example>\r\nTo: <abuse@example.org>\r\nSubject: complaint\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=feedback-report; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nSomebody did not want this.\r\n\
         --b\r\nContent-Type: message/feedback-report\r\n\r\n\
         Feedback-Type: abuse\r\nUser-Agent: test/1\r\nVersion: 1\r\n\r\n\
         --b\r\nContent-Type: message/rfc822\r\n\r\n{original}\r\n--b--\r\n"
    )
}

#[test]
fn a_feedback_report_about_mail_sent_on_is_checked_and_said() {
    let (_, record) = their_key();
    let zone = dns::zone("example", &[txt("sel._domainkey.remote.example", &record)]);
    let dns = dns::Server::zones(vec![zone]);
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0);
    let extra = format!(
        "seal-key {}\nresolver {}\nalias abuse@example.org alice@example.org\n\
         feedback abuse@example.org\nfeedback-reporter remote.example\n",
        near.0.join("seal-key").display(),
        dns.address
    );
    let text = sender_text(&near.0, other.addresses[1].port(), &extra);
    let server = Program::start(&text, &near.0, 2);
    let content = "From: <alice@example.org>\r\nSubject: offer\r\n\r\nthe body, kept private\r\n";
    submit(
        server.addresses[1],
        &["carol@remote.example"],
        content,
        "250",
    );
    until("delivery", || {
        !far.delivered("remote.example", "carol").is_empty()
    });
    let arrived = far.delivered("remote.example", "carol").remove(0);
    let origin = field(&arrived, "Smtpkit-Origin");
    assert!(!origin.contains("alice"), "{origin}");

    let port25 = server.addresses[0];
    let report = complaint(&arrived);
    let from = "fbl@remote.example";
    send_in_clear(port25, from, "abuse@example.org", &report, "250");
    let line = server.says("set aside: no listed reporter signed it");
    assert!(!line.contains("kept private"), "{line}");
    send_in_clear(
        port25,
        from,
        "abuse@example.org",
        &signed_by("remote.example", &report),
        "250",
    );
    let line = server.says("feedback report from remote.example: Abuse, 1 incident(s)");
    assert!(line.contains("submitted by alice@example.org"), "{line}");
    let made_up = complaint("Subject: never sent\r\n");
    send_in_clear(
        port25,
        from,
        "abuse@example.org",
        &signed_by("remote.example", &made_up),
        "250",
    );
    server.says("set aside: the reported message is not shown to be from here");
    // Each is in the mailbox like any other mail, and nothing was sent about any of them.
    assert_eq!(near.delivered("example.org", "alice").len(), 3);
    assert_eq!(near.queued(), Vec::<String>::new());
}

/// What the gzip attachment of a report message holds.
fn attached(message: &str) -> String {
    let (_, part) = message
        .split_once("Content-Type: application/gzip")
        .unwrap_or_else(|| panic!("no attachment: {message}"));
    let (_, body) = part.split_once("\r\n\r\n").unwrap();
    let encoded: String = body
        .split("\r\n")
        .take_while(|line| !line.starts_with("--"))
        .collect();
    let packed = base64_decode(encoded.as_bytes()).unwrap();
    String::from_utf8(inflate::gunzip(&packed)).unwrap()
}

#[test]
fn what_arrives_is_reported_to_the_domains_that_ask() {
    let (_, record) = their_key();
    let asks = "v=DMARC1; p=reject; rua=mailto:carol@remote.example,mailto:alice@example.org";
    let dns = dns::Server::zones(vec![
        dns::zone(
            "test",
            &[
                txt("_dmarc.lab.test", asks),
                txt("sel._domainkey.lab.test", &record),
                // It names a destination that has not agreed to it.
                txt(
                    "_dmarc.other.test",
                    "v=DMARC1; p=none; rua=mailto:dan@remote.example",
                ),
            ],
        ),
        dns::zone(
            "example",
            &[txt("lab.test._report._dmarc.remote.example", "v=DMARC1")],
        ),
        dns::zone(
            "org",
            &[txt("lab.test._report._dmarc.example.org", "v=DMARC1")],
        ),
    ]);
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0);
    let extra = format!(
        "resolver {}\ndmarc reject\nalias dmarc@example.org alice@example.org\ndmarc-report dmarc@example.org\n",
        dns.address
    );
    let text = sender_text(&near.0, other.addresses[1].port(), &extra);
    let settings = Settings::parse(&text).unwrap();
    let host = Host::bind(settings, Arc::new(DirStore::open(near.0.clone()).unwrap())).unwrap();
    let reports = host.report_handle().unwrap();
    let sender = Running::run(host);

    let port25 = sender.addresses[0];
    let message = |from: &str| format!("From: <{from}>\r\nSubject: s\r\n\r\nkept private\r\n");
    let to = "alice@example.org";
    let refused = message("x@lab.test");
    send_in_clear(port25, "x@lab.test", to, &refused, "550");
    let good = signed_by("lab.test", &message("y@lab.test"));
    send_in_clear(port25, "y@lab.test", to, &good, "250");
    let unasked = message("z@other.test");
    send_in_clear(port25, "z@other.test", to, &unasked, "250");
    let delivered = near.delivered("example.org", "alice").len();
    assert_eq!(delivered, 2);

    reports.send_now();
    // The smarthost has the report before this server has read its reply: stopped in between, the report would stay
    // queued, to be sent again, and be counted twice below.
    until("report", || {
        !far.delivered("remote.example", "carol").is_empty()
            && near.delivered("example.org", "alice").len() > delivered
            && near.queued().is_empty()
    });
    let arrived = &far.delivered("remote.example", "carol")[0];
    assert!(
        field(arrived, "Subject").starts_with("Report Domain: lab.test Submitter: mx.example.org"),
        "{arrived}"
    );
    assert_eq!(field(arrived, "Auto-Submitted"), "auto-generated");
    assert_eq!(field(arrived, "From"), "dmarc@example.org");
    let [(domain, _)] = &signatures(arrived)[..] else {
        panic!("one signature: {arrived}");
    };
    assert_eq!(domain, "example.org");
    let xml = attached(arrived);
    for held in [
        "<source_ip>127.0.0.1</source_ip>",
        "<disposition>reject</disposition>",
        "<disposition>pass</disposition>",
        "<header_from>lab.test</header_from>",
    ] {
        assert!(xml.contains(held), "{held} in {xml}");
    }
    for left_out in ["x@lab.test", "y@lab.test", "alice@", "kept private"] {
        assert!(!xml.contains(left_out), "{left_out} in {xml}");
    }
    // The destination here has it too; the one that did not agree has nothing.
    let here = near.delivered("example.org", "alice");
    assert_eq!(
        here.iter()
            .filter(|m| m.contains("Subject: Report Domain: lab.test"))
            .count(),
        1
    );
    assert_eq!(far.delivered("remote.example", "dan"), Vec::<String>::new());

    // What is counted when the server is stopped is still reported.
    send_in_clear(port25, "x@lab.test", to, &refused, "550");
    drop(sender);
    let sent = far.delivered("remote.example", "carol").len() - 1;
    assert_eq!(sent + near.queued().len(), 1);
    assert_eq!(far.delivered("remote.example", "dan"), Vec::<String>::new());
}

/// The configuration file's table, except that `reports@` cannot be looked up.
struct ReportsDown(Policy);

impl Directory for ReportsDown {
    fn resolve(&self, local: &str, domain: &str) -> Resolution {
        if local == "reports" {
            return Resolution::TryLater;
        }
        Directory::resolve(&self.0, local, domain)
    }

    fn may_send_as(&self, user: &Account, local: &str, domain: &str) -> SendAs {
        self.0.may_send_as(user, local, domain)
    }
}

#[test]
fn a_report_for_an_address_here_that_cannot_be_looked_up_goes_to_the_postmaster() {
    let dns = dns::Server::zones(vec![
        dns::zone(
            "test",
            &[txt(
                "_dmarc.lab.test",
                "v=DMARC1; p=none; rua=mailto:reports@example.org",
            )],
        ),
        dns::zone(
            "org",
            &[txt("lab.test._report._dmarc.example.org", "v=DMARC1")],
        ),
    ]);
    let near = Scratch::new();
    // No report leaves: nothing has to listen where the smarthost would be.
    let extra = format!(
        "resolver {}
dmarc-report news@example.org
",
        dns.address
    );
    let settings = Settings::parse(&sender_text(&near.0, 1, &extra)).unwrap();
    let users = std::fs::read_to_string(near.0.join("users")).unwrap();
    let directory = Arc::new(ReportsDown(settings.policy.clone()));
    let host = Host::bind_with_directory(
        settings,
        Arc::new(DirStore::open(near.0.clone()).unwrap()),
        Some(Arc::new(Users::parse(&users).unwrap())),
        directory,
    )
    .unwrap();
    let reports = host.report_handle().unwrap();
    let server = Running::run(host);

    let message = "From: <x@lab.test>\r\nSubject: s\r\n\r\nbody\r\n";
    send_in_clear(
        server.addresses[0],
        "x@lab.test",
        "alice@example.org",
        message,
        "250",
    );
    reports.send_now();
    until("report", || {
        near.delivered("example.org", "alice")
            .iter()
            .any(|m| m.contains("Subject: Report Domain: lab.test"))
    });
}

#[test]
fn dmarc_report_settings() {
    let store = std::env::temp_dir();
    let parse = |extra: &str| Settings::parse(&sender_text(&store, 1, extra));
    let resolver = "resolver 127.0.0.1:53\n";
    let from = "dmarc-report news@example.org\n";
    assert!(parse(&format!("{resolver}{from}")).is_ok());
    let problem = |extra: &str| parse(extra).unwrap_err().problem;
    assert_eq!(problem(from), Problem::Missing("resolver"));
    let nobody = format!("{resolver}dmarc-report nobody@example.org\n");
    assert_eq!(problem(&nobody), Problem::UnknownTarget);
    assert_eq!(
        problem(&format!("{resolver}{from}{from}")),
        Problem::Repeated
    );
    // Without a smarthost there is no way out.
    let alone = text(
        &store,
        &format!("{resolver}dmarc-report alice@example.org\n"),
    );
    assert_eq!(
        Settings::parse(&alone).unwrap_err().problem,
        Problem::Missing("relay-host")
    );
    // Without a key the report would fail its own domain's check.
    let other = format!(
        "{resolver}domain second.example\nalias d@second.example alice@example.org\n\
         dmarc-report d@second.example\n"
    );
    assert_eq!(problem(&other), Problem::Missing("dkim"));
}

#[test]
fn feedback_settings() {
    let store = std::env::temp_dir();
    let parse = |extra: &str| Settings::parse(&sender_text(&store, 1, extra));
    let parts = [
        "seal-key k\n",
        "resolver 127.0.0.1:53\n",
        "feedback alice@example.org\n",
        "feedback-reporter isp.test\n",
    ];
    assert!(parse(&parts.concat()).is_ok());
    for (left_out, missing) in [
        (0, "seal-key"),
        (1, "resolver"),
        (2, "feedback"),
        (3, "feedback-reporter"),
    ] {
        let mut some = parts.to_vec();
        some.remove(left_out);
        assert_eq!(
            parse(&some.concat()).unwrap_err().problem,
            Problem::Missing(missing)
        );
    }
    // Without a smarthost nothing leaves that could be reported.
    let alone = text(&store, &parts.concat());
    assert_eq!(
        Settings::parse(&alone).unwrap_err().problem,
        Problem::Missing("relay-host")
    );
    let problem = |extra: &str| {
        parse(&format!("{}{extra}", parts.concat()))
            .unwrap_err()
            .problem
    };
    assert_eq!(problem("feedback alice@example.org\n"), Problem::Repeated);
    assert_eq!(problem("feedback-reporter ISP.test\n"), Problem::Repeated);
    assert_eq!(
        problem("feedback-reporter not a domain\n"),
        Problem::BadValue
    );
}
