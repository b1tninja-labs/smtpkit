//! What the server does about its users' mail once it has left, over loopback: a sending server, a second one as its
//! smarthost, and where needed a DNS server made with dnskit. No mail leaves this machine.

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{Secured, data, start_tls};
use smtpkit::base64_encode;
use smtpkit_dkim::{VerifyOptions, verify};
use smtpkit_lookup::MemoryLookup;
use smtpkit_server::Account;
use smtpkit_server::auth::users_line;
use smtpkit_server::driver::{Host, StartError, StopHandle};
use smtpkit_server::policy::{Problem, Settings};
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
         relay-host 127.0.0.1\nrelay-port {port}\nrelay-tls implicit\nrelay-ca {}\nrelay-retry 1\n\
         dkim example.org sel {}\nalias news@example.org alice@example.org\n{extra}",
        data("test-only-cert.pem"),
        data("test-only-key.pem"),
        store.join("queue").display(),
        data("relay-test-only-ca.pem"),
        data("throwaway-dkim-key.pem"),
    );
    text(store, &all)
}

fn authenticated(sender: &Running) -> Secured {
    let mut session = start_tls(sender.addresses[1]);
    session.say("EHLO client.example.com\r\n", "250");
    let response = base64_encode(format!("\0alice@example.org\0{PASSWORD}").as_bytes());
    session.say(&format!("AUTH PLAIN {response}\r\n"), "235");
    session
}

/// Submit `content` to `recipients` and check how the reply to it begins.
fn submit(sender: &Running, recipients: &[&str], content: &str, reply: &str) {
    let mut session = authenticated(sender);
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

    submit(&sender, &["carol@remote.example"], NEWS, "250");
    submit(&sender, &["dan@remote.example"], NEWS, "250");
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
    submit(&sender, &two, NEWS, "554 5.5.3");
    let own = format!("List-Unsubscribe: <mailto:x@example.org>\r\n{NEWS}");
    submit(&sender, &two[..1], &own, "554 5.6.0");
    // A second author means no signature, so no list mail.
    let shared = NEWS.replace("From: News <", "From: a@example.net, News <");
    submit(&sender, &two[..1], &shared, "554 5.7.0");
    assert_eq!(near.queued(), Vec::<String>::new());

    let plain = NEWS.replace("news@example.org", "alice@example.org");
    submit(&sender, &two, &plain, "250");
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
