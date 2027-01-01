//! Sending submitted mail on through a smarthost. The smarthost is a second server of this crate on loopback; no
//! mail leaves this machine.

mod common;
mod pki;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{Secured, data, start_tls};
use smtpkit::dkim::{VerifyOptions, verify};
use smtpkit::lookup::MemoryLookup;
use smtpkit::{Config, Domain, MailFrom, Notify, Return, Server, base64_encode};
use smtpkit_server::Account;
use smtpkit_server::auth::users_line;
use smtpkit_server::driver::{Host, StartError, StopHandle};
use smtpkit_server::policy::{Problem, Revocation, Settings};
use smtpkit_server::queue::Queue;
use smtpkit_server::store::DirStore;
use smtpkit_server::tls::Identity;

/// The lowest iteration count allowed, so that an unoptimised test build is quick.
const ITERATIONS: u32 = 4096;
const PASSWORD: &str = "alice test password";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "smtpkit-relay-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let alice = Account::new("alice", "example.org").unwrap();
        let line = users_line(&alice, PASSWORD, b"salt-for-alice", ITERATIONS).unwrap();
        std::fs::write(path.join("users"), format!("{line}\n")).unwrap();
        std::fs::write(
            path.join("login"),
            format!("alice@example.org\n{PASSWORD}\n"),
        )
        .unwrap();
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
        Self::start_with_quota(text, store, u64::MAX)
    }

    fn start_with_quota(text: &str, store: &Path, quota: u64) -> Self {
        let settings = Settings::parse(text).unwrap();
        let delivery = DirStore::open(store).unwrap().with_byte_quota(quota);
        let host = Host::bind(settings, Arc::new(delivery)).unwrap();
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

/// The smarthost: it takes mail for `remote.example` on a TLS port, or submissions after `STARTTLS`.
fn smarthost(store: &Path, listener: &str) -> Running {
    let extra = format!(
        "{listener} 127.0.0.1:0\ndomain remote.example\nmailbox carol@remote.example\n\
         tls-certificate {}\ntls-key {}\n",
        data("relay-test-only-cert.pem"),
        data("relay-test-only-key.pem")
    );
    Running::start(&text(store, &extra), store)
}

/// The settings of the sending server, with its smarthost at `port`.
fn sender_text(store: &Path, port: u16, extra: &str) -> String {
    let mut all = format!(
        "listen-submission 127.0.0.1:0\ntls-certificate {}\ntls-key {}\nqueue {}\nrelay-port {port}\n{extra}",
        data("test-only-cert.pem"),
        data("test-only-key.pem"),
        store.join("queue").display(),
    );
    for (key, value) in [
        ("relay-host", "127.0.0.1".to_owned()),
        ("relay-ca", data("relay-test-only-ca.pem")),
        ("relay-retry", "1".to_owned()),
        // The test certificates name no CRL or responder; the revocation tests make their own.
        ("relay-revocation", "off".to_owned()),
    ] {
        if !extra.lines().any(|l| l.split(' ').next() == Some(key)) {
            let _ = writeln!(all, "{key} {value}");
        }
    }
    text(store, &all)
}

fn authenticated(sender: &Running) -> Secured {
    let mut session = start_tls(sender.addresses[1]);
    session.say("EHLO client.example.com\r\n", "250");
    let response = base64_encode(format!("\0alice@example.org\0{PASSWORD}").as_bytes());
    session.say(&format!("AUTH PLAIN {response}\r\n"), "235");
    session
}

/// Submit one message from `from` (empty for `<>`) to `recipients`.
fn submit(sender: &Running, from: &str, recipients: &[&str]) {
    let recipients: Vec<_> = recipients.iter().map(|&to| (to, "")).collect();
    submit_asking(sender, from, "", &recipients);
}

/// As [`submit`], with parameters on `MAIL` and on each `RCPT`.
fn submit_asking(sender: &Running, from: &str, mail: &str, recipients: &[(&str, &str)]) {
    let message = "Subject: a test\r\nFrom: alice@example.org\r\n\r\nthe body, kept private\r\n";
    submit_message(sender, from, mail, recipients, message);
}

/// As [`submit_asking`], with the message given.
fn submit_message(
    sender: &Running,
    from: &str,
    mail: &str,
    recipients: &[(&str, &str)],
    message: &str,
) {
    let mut session = authenticated(sender);
    session.say(&format!("MAIL FROM:<{from}>{mail}\r\n"), "250");
    for (to, parameters) in recipients {
        session.say(&format!("RCPT TO:<{to}>{parameters}\r\n"), "250");
    }
    session.say("DATA\r\n", "354");
    session.say(&format!("{message}.\r\n"), "250");
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(60), "no {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn mail_for_elsewhere_goes_through_the_smarthost_inside_tls() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let extra = format!(
        "relay-tls implicit\ndkim example.org sel {}\n",
        data("throwaway-dkim-key.pem")
    );
    let sender = Running::start(&sender_text(&near.0, port, &extra), &near.0);

    submit(
        &sender,
        "alice@example.org",
        &["carol@remote.example", "alice@example.org"],
    );
    until("delivery", || {
        !far.delivered("remote.example", "carol").is_empty()
    });
    until("empty queue", || near.queued().is_empty());

    let arrived = &far.delivered("remote.example", "carol")[0];
    assert!(arrived.starts_with("Return-Path: <alice@example.org>\r\n"));
    assert_eq!(arrived.matches("Return-Path:").count(), 1, "{arrived}");
    assert_eq!(arrived.matches("Received:").count(), 2, "{arrived}");
    assert!(arrived.contains("ESMTPSA"), "{arrived}");
    assert!(arrived.ends_with("the body, kept private\r\n"));
    // What was sent on carries a signature that still verifies after the smarthost.
    let mut dns = MemoryLookup::default();
    let key = include_str!("data/throwaway-dkim-key.pub").trim();
    dns.add_txt(
        "sel._domainkey.example.org",
        format!("v=DKIM1; k=rsa; p={key}"),
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let report = verify(arrived.as_bytes(), now, &VerifyOptions::default(), &mut dns).unwrap();
    assert_eq!(
        report.passing_domains().collect::<Vec<_>>(),
        ["example.org"]
    );
    // The local recipient was delivered here, once, and nothing was reported.
    assert_eq!(near.delivered("example.org", "alice").len(), 1);
}

#[test]
fn the_smarthost_is_given_the_password_after_starttls() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-submission");
    let port = other.addresses[1].port();
    let extra = format!("relay-credentials {}\n", near.0.join("login").display());
    let sender = Running::start(&sender_text(&near.0, port, &extra), &near.0);

    submit(&sender, "alice@example.org", &["carol@remote.example"]);
    until("delivery", || {
        !far.delivered("remote.example", "carol").is_empty()
    });
    until("empty queue", || near.queued().is_empty());
    assert_eq!(near.delivered("example.org", "alice").len(), 0);
}

#[test]
fn a_refused_recipient_is_reported_to_the_submitter() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);

    submit(
        &sender,
        "alice@example.org",
        &["carol@remote.example", "nobody@remote.example"],
    );
    until("report", || {
        !near.delivered("example.org", "alice").is_empty()
    });
    until("empty queue", || near.queued().is_empty());

    assert_eq!(far.delivered("remote.example", "carol").len(), 1);
    let report = &near.delivered("example.org", "alice")[0];
    for wanted in [
        "Return-Path: <>\r\n",
        "To: <alice@example.org>\r\n",
        "Auto-Submitted: auto-replied\r\n",
        "report-type=delivery-status",
        "Reporting-MTA: dns; mx.example.org\r\n",
        "Final-Recipient: rfc822; nobody@remote.example\r\n",
        "Action: failed\r\n",
        "Status: 5.1.1\r\n",
        "Diagnostic-Code: smtp; 550",
        "Subject: a test\r\n",
    ] {
        assert!(report.contains(wanted), "{wanted:?} not in {report}");
    }
    assert!(!report.contains("carol@"), "{report}");
    assert!(!report.contains("kept private"), "{report}");
}

#[test]
fn a_full_mailbox_still_gets_the_report_of_its_own_mail() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let text = sender_text(&near.0, port, "relay-tls implicit\n");
    // No report fits one octet.
    let sender = Running::start_with_quota(&text, &near.0, 1);

    submit(&sender, "alice@example.org", &["nobody@remote.example"]);
    until("report", || {
        !near.delivered("example.org", "alice").is_empty()
    });
    until("empty queue", || near.queued().is_empty());
}

#[test]
fn a_report_is_never_reported_on() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);

    submit(&sender, "", &["nobody@remote.example"]);
    until("empty queue", || near.queued().is_empty());
    assert_eq!(near.delivered("example.org", "alice").len(), 0);
}

/// A smarthost that cannot be verified is sent nothing, and the message is reported once it expires.
fn nothing_is_sent(extra: &str) {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let extra = format!("relay-tls implicit\nrelay-expire 3\n{extra}");
    let sender = Running::start(&sender_text(&near.0, port, &extra), &near.0);

    submit(&sender, "alice@example.org", &["carol@remote.example"]);
    until("report", || {
        !near.delivered("example.org", "alice").is_empty()
    });
    until("empty queue", || near.queued().is_empty());

    assert_eq!(far.delivered("remote.example", "carol").len(), 0);
    let report = &near.delivered("example.org", "alice")[0];
    assert!(report.contains("Status: 4.4.7\r\n"), "{report}");
}

#[test]
fn a_certificate_from_another_authority_is_refused() {
    nothing_is_sent(&format!("relay-ca {}\n", data("test-only-cert.pem")));
}

#[test]
fn a_certificate_for_another_name_is_refused() {
    nothing_is_sent("relay-host localhost\n");
}

#[test]
fn queued_mail_survives_a_restart() {
    let (far, near) = (Scratch::new(), Scratch::new());
    // A port nothing listens on: bound, then released.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
    submit(&sender, "alice@example.org", &["carol@remote.example"]);
    drop(sender);
    assert_eq!(near.queued().len(), 1);

    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let _sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
    until("delivery", || {
        !far.delivered("remote.example", "carol").is_empty()
    });
}

#[test]
fn an_unreachable_smarthost_is_not_tried_for_every_message() {
    let near = Scratch::new();
    // A peer that hangs up at once, and counts how often it is called.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    thread::spawn(move || {
        for stream in listener.incoming() {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let extra = "relay-tls implicit\nrelay-retry 600\n";
    let sender = Running::start(&sender_text(&near.0, port, extra), &near.0);

    submit(&sender, "alice@example.org", &["carol@remote.example"]);
    submit(&sender, "alice@example.org", &["dave@remote.example"]);
    let queue = Queue::open(near.0.join("queue")).unwrap();
    until("both waiting", || {
        let ids = near.queued();
        ids.len() == 2
            && ids
                .iter()
                .all(|id| queue.envelope(id).unwrap().attempts > 0)
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A port nothing listens on: bound, then released.
fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Wait until every queued message has been tried at least `attempts` times.
fn tried(scratch: &Scratch, attempts: u32) {
    let queue = Queue::open(scratch.0.join("queue")).unwrap();
    until("attempts", || {
        let ids = scratch.queued();
        !ids.is_empty()
            && ids
                .iter()
                .all(|id| queue.envelope(id).is_ok_and(|e| e.attempts >= attempts))
    });
}

#[test]
fn a_waiting_message_is_reported_to_the_submitter_once() {
    let near = Scratch::new();
    let port = closed_port();
    let extra = "relay-tls implicit\nrelay-delay-notice 1\nrelay-expire 600\n";
    let sender = Running::start(&sender_text(&near.0, port, extra), &near.0);
    // The return path is an alias of nobody else: the report stays on this host, in the submitter's mailbox.
    submit(&sender, "alice@example.org", &["carol@remote.example"]);
    until("notice", || {
        !near.delivered("example.org", "alice").is_empty()
    });
    let notice = near.delivered("example.org", "alice").remove(0);
    for wanted in [
        "Return-Path: <>\r\n",
        "To: <alice@example.org>\r\n",
        "Subject: Your message is still waiting to be delivered\r\n",
        "Auto-Submitted: auto-replied\r\n",
        "Final-Recipient: rfc822; carol@remote.example\r\n",
        "Action: delayed\r\n",
        "Status: 4.0.0\r\n",
        "Will-Retry-Until: ",
        "Subject: a test\r\n",
    ] {
        assert!(notice.contains(wanted), "{wanted:?} not in {notice}");
    }
    assert!(!notice.contains("kept private"), "{notice}");
    // No reply came from a server, so there is no diagnostic code to quote.
    assert!(!notice.contains("Diagnostic-Code"), "{notice}");

    // Tried again, and still one notice; the message is still waiting.
    tried(&near, 3);
    drop(sender);
    let before = Queue::open(near.0.join("queue")).unwrap();
    let attempts = before.envelope(&near.queued()[0]).unwrap().attempts;
    let _sender = Running::start(&sender_text(&near.0, port, extra), &near.0);
    tried(&near, attempts + 1);
    assert_eq!(near.delivered("example.org", "alice").len(), 1);
    assert_eq!(near.queued().len(), 1);
}

#[test]
fn no_delay_is_reported_for_the_null_path_or_when_switched_off() {
    for (from, notice) in [("", "1"), ("alice@example.org", "0")] {
        let near = Scratch::new();
        let extra = format!("relay-tls implicit\nrelay-delay-notice {notice}\nrelay-expire 600\n");
        let sender = Running::start(&sender_text(&near.0, closed_port(), &extra), &near.0);
        submit(&sender, from, &["carol@remote.example"]);
        tried(&near, 3);
        assert_eq!(near.delivered("example.org", "alice").len(), 0, "{from:?}");
    }
}

#[test]
fn only_an_authenticated_submitter_has_mail_sent_on() {
    let near = Scratch::new();
    let sender = Running::start(&sender_text(&near.0, 1, ""), &near.0);

    // The port for arriving mail takes nothing for elsewhere.
    let mut stream = common::connect(sender.addresses[0]);
    let mut say = |text: &str| {
        use std::io::Write;
        stream.write_all(text.as_bytes()).unwrap();
        common::clear_reply(&mut stream)
    };
    say("");
    say("EHLO client.example.com\r\n");
    assert!(say("MAIL FROM:<alice@example.org>\r\n").starts_with("250"));
    assert!(say("RCPT TO:<carol@remote.example>\r\n").starts_with("550 5.1.1"));

    // A submitter may not have mail sent to an address literal, or to a mailbox this host does not have.
    let mut session = authenticated(&sender);
    session.say("MAIL FROM:<alice@example.org>\r\n", "250");
    session.say("RCPT TO:<carol@[192.0.2.1]>\r\n", "550");
    session.say("RCPT TO:<nobody@EXAMPLE.org>\r\n", "550 5.1.1");
    assert_eq!(near.queued().len(), 0);
}

#[test]
fn relay_settings_must_be_whole() {
    let near = Scratch::new();
    let problem = |text: &str| Settings::parse(text).unwrap_err().problem;
    let whole = sender_text(&near.0, 587, "");
    Settings::parse(&whole).unwrap();
    // RFC 5321 section 4.5.4.1: at least 30 minutes between attempts, and days before giving up.
    let defaulted = whole.replace("relay-retry 1\n", "");
    let relay = Settings::parse(&defaulted).unwrap().relay.unwrap();
    assert_eq!(relay.retry, Duration::from_secs(30 * 60));
    assert_eq!(relay.expire, Duration::from_secs(5 * 86_400));
    assert_eq!(relay.delay_notice, Duration::from_secs(4 * 3600));
    assert_eq!(
        problem(&format!("{whole}relay-delay-notice soon\n")),
        Problem::BadValue
    );
    let without = |key: &str| {
        whole
            .lines()
            .filter(|l| l.split(' ').next() != Some(key))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(problem(&without("relay-ca")), Problem::Missing("relay-ca"));
    assert_eq!(problem(&without("queue")), Problem::Missing("queue"));
    assert_eq!(
        problem(&without("relay-host")),
        Problem::Missing("relay-host")
    );
    assert_eq!(
        problem(&without("listen-submission")),
        Problem::Missing("listen-submission")
    );
    // There is no way to ask for an unprotected connection.
    assert_eq!(
        problem(&format!("{whole}relay-tls none\n")),
        Problem::BadValue
    );

    let unreadable = sender_text(&near.0, 587, "relay-ca no-such-file\n");
    let settings = Settings::parse(&unreadable).unwrap();
    let bound = Host::bind(settings, Arc::new(DirStore::open(&near.0).unwrap()));
    assert!(matches!(bound, Err(StartError::Relay(_))));
}

#[test]
fn a_queue_entry_exists_only_once_committed() {
    let near = Scratch::new();
    let queue = Queue::open(near.0.join("queue")).unwrap();
    let staged = queue.stage("abandoned-1", &[b"message"]).unwrap();
    assert_eq!(near.queued().len(), 0);
    drop(staged);
    assert_eq!(std::fs::read_dir(near.0.join("queue")).unwrap().count(), 0);
    // A name that would leave the directory is refused.
    assert!(queue.stage("../escape", &[b"message"]).is_err());

    // What a crash leaves is cleared at the next start.
    for name in ["cut-1.msg", "cut-2.tmp"] {
        std::fs::write(near.0.join("queue").join(name), b"half").unwrap();
    }
    queue.sweep().unwrap();
    assert_eq!(std::fs::read_dir(near.0.join("queue")).unwrap().count(), 0);
}

/// What the one report in alice's mailbox says, once it is there.
fn report_in(scratch: &Scratch) -> String {
    until("report", || {
        !scratch.delivered("example.org", "alice").is_empty()
    });
    let mut all = scratch.delivered("example.org", "alice");
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

fn holds_all(report: &str, wanted: &[&str]) {
    for wanted in wanted {
        assert!(report.contains(wanted), "{wanted:?} not in {report}");
    }
}

#[test]
fn delivery_status_requests_are_stored_and_sent_on() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let extra = format!("relay-credentials {}\n", near.0.join("login").display());
    let sender = Running::start(&sender_text(&near.0, closed_port(), &extra), &near.0);
    submit_asking(
        &sender,
        "alice@example.org",
        " RET=FULL ENVID=id+3D1",
        &[(
            "carol@remote.example",
            " NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;Carol@Remote.Example",
        )],
    );
    drop(sender);

    // Stored with the message, as written.
    let queue = Queue::open(near.0.join("queue")).unwrap();
    let envelope = queue.envelope(&near.queued()[0]).unwrap();
    assert_eq!(envelope.dsn.ret, Some(Return::Full));
    assert_eq!(envelope.dsn.envid.unwrap().as_str(), "id+3D1");
    let asked = &envelope.recipients[0].dsn;
    assert_eq!(asked.notify, Notify::parse("SUCCESS,FAILURE"));
    assert_eq!(
        asked.orcpt.as_ref().unwrap().as_str(),
        "rfc822;Carol@Remote.Example"
    );

    // Sent on to a smarthost that offers DSN: it is the one that reports the delivery, to the sender it knows.
    let other = smarthost(&far.0, "listen-submission");
    let port = other.addresses[1].port();
    let _sender = Running::start(&sender_text(&near.0, port, &extra), &near.0);
    let report = report_in(&far);
    holds_all(
        &report,
        &[
            "Original-Envelope-Id: id=1\r\n",
            "Original-Recipient: rfc822; Carol@Remote.Example\r\n",
            "Final-Recipient: rfc822; carol@remote.example\r\n",
            "Action: delivered\r\n",
            "Status: 2.0.0\r\n",
        ],
    );
    // RET applies to failures only, and nothing is reported twice.
    assert!(!report.contains("kept private"), "{report}");
    until("empty queue", || near.queued().is_empty());
    assert_eq!(near.delivered("example.org", "alice").len(), 0);
}

#[test]
fn success_through_a_smarthost_without_dsn_is_reported_as_relayed() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
    submit_asking(
        &sender,
        "alice@example.org",
        " ENVID=seven",
        &[
            ("carol@remote.example", " NOTIFY=SUCCESS"),
            ("dave@remote.example", " NOTIFY=NEVER"),
        ],
    );
    let report = report_in(&near);
    holds_all(
        &report,
        &[
            "Original-Envelope-Id: seven\r\n",
            "Final-Recipient: rfc822; carol@remote.example\r\n",
            "Action: relayed\r\n",
            "Remote-MTA: dns; 127.0.0.1\r\n",
            "Diagnostic-Code: smtp; 250",
        ],
    );
    // Dave is refused there, and asked to hear nothing.
    assert!(!report.contains("dave@"), "{report}");
    until("empty queue", || near.queued().is_empty());
    assert_eq!(near.delivered("example.org", "alice").len(), 1);
}

#[test]
fn notify_decides_which_failures_are_reported() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
    submit_asking(
        &sender,
        "alice@example.org",
        " RET=FULL",
        &[
            ("never@remote.example", " NOTIFY=NEVER"),
            ("success@remote.example", " NOTIFY=SUCCESS"),
            ("plain@remote.example", ""),
        ],
    );
    let report = report_in(&near);
    holds_all(
        &report,
        &[
            "Final-Recipient: rfc822; plain@remote.example\r\n",
            "Action: failed\r\n",
            "Content-Type: message/rfc822\r\n",
            "the body, kept private\r\n",
        ],
    );
    assert!(!report.contains("never@"), "{report}");
    assert!(!report.contains("success@"), "{report}");
    until("empty queue", || near.queued().is_empty());
}

#[test]
fn local_delivery_is_reported_only_to_a_submitter() {
    let near = Scratch::new();
    let sender = Running::start(&sender_text(&near.0, closed_port(), ""), &near.0);

    // The port for arriving mail offers no DSN, so a forged return path cannot ask for a report.
    let mut stream = common::connect(sender.addresses[0]);
    let mut say = |text: &str| {
        use std::io::Write;
        stream.write_all(text.as_bytes()).unwrap();
        common::clear_reply(&mut stream)
    };
    say("");
    assert!(!say("EHLO client.example.com\r\n").contains("DSN"));
    assert!(say("MAIL FROM:<victim@remote.example> ENVID=x\r\n").starts_with("555 "));
    assert!(say("MAIL FROM:<victim@remote.example>\r\n").starts_with("250"));
    assert!(say("RCPT TO:<alice@example.org> NOTIFY=SUCCESS\r\n").starts_with("555 "));

    // From the null path nothing is reported, whatever is asked.
    let asked = [("alice@example.org", " NOTIFY=SUCCESS")];
    submit_asking(&sender, "", "", &asked);
    assert_eq!(near.delivered("example.org", "alice").len(), 1);

    submit_asking(&sender, "alice@example.org", "", &asked);
    let all = near.delivered("example.org", "alice");
    assert_eq!(all.len(), 3, "{all:?}");
    let report = all
        .iter()
        .find(|m| m.contains("report-type=delivery-status"))
        .unwrap();
    holds_all(
        report,
        &[
            "Return-Path: <>\r\n",
            "To: <alice@example.org>\r\n",
            "Action: delivered\r\n",
        ],
    );
    assert!(!report.contains("kept private"), "{report}");
    assert!(!report.contains("Remote-MTA"), "{report}");
}

#[test]
fn no_delay_is_reported_to_one_who_did_not_ask_for_it() {
    let near = Scratch::new();
    let extra = "relay-tls implicit\nrelay-delay-notice 1\nrelay-expire 600\n";
    let sender = Running::start(&sender_text(&near.0, closed_port(), extra), &near.0);
    let asked = [("carol@remote.example", " NOTIFY=FAILURE")];
    submit_asking(&sender, "alice@example.org", "", &asked);
    tried(&near, 3);
    assert_eq!(near.delivered("example.org", "alice").len(), 0);
}

#[test]
fn a_queue_entry_with_a_bad_request_is_not_read() {
    let near = Scratch::new();
    let queue = Queue::open(near.0.join("queue")).unwrap();
    let head =
        "smtpkit-queue 1\nfrom a@example.org\nowner a@example.org\nqueued 1\nattempts 0\nnext 1\n";
    let file = near.0.join("queue").join("x.env");
    std::fs::write(&file, format!("{head}rcpt b@example.net\n")).unwrap();
    assert_eq!(queue.envelope("x").unwrap().recipients.len(), 1);
    for tail in [
        "ret ALL\nrcpt b@example.net\n",
        "envid a b\nrcpt b@example.net\n",
        "rcpt b@example.net\nnotify SOMETIMES\n",
        "rcpt b@example.net\norcpt rfc822;+0D+0A\n",
        "rcpt b@example.net\nnotify NEVER\nnotify NEVER\n",
    ] {
        std::fs::write(&file, format!("{head}{tail}")).unwrap();
        let error = queue.envelope("x").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{tail}");
    }
}

/// A smarthost on a TLS port that records what `MAIL` carried of each message it took, offering `REQUIRETLS` or not.
fn recording_smarthost(requiretls: bool) -> (u16, Arc<Mutex<Vec<MailFrom>>>) {
    let identity = Identity::load(
        Path::new(&data("relay-test-only-cert.pem")),
        Path::new(&data("relay-test-only-key.pem")),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let taken = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&taken);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut session = identity.session().unwrap();
            let mut config = Config::new(Domain::parse("smarthost.example").unwrap());
            config.implicit_tls = true;
            config.requiretls = requiretls;
            let mut server = Server::new(config).unwrap();
            let mut greeted = false;
            let mut buffer = [0u8; 4096];
            while let Ok(n @ 1..) = stream.read(&mut buffer) {
                let received = session.receive(&buffer[..n]);
                server.receive(&received.plaintext);
                while let Some(event) = server.poll() {
                    if let smtpkit::Event::Message(message) = event {
                        record.lock().unwrap().push(message.mail);
                    }
                    server.accept().unwrap();
                }
                if session.is_established() {
                    let output = server.take_output();
                    greeted |= !output.is_empty();
                    if greeted && !output.is_empty() {
                        assert!(session.send(&output));
                    }
                }
                if stream.write_all(&session.take_output()).is_err() || received.closed {
                    break;
                }
            }
        }
    });
    (port, taken)
}

#[test]
fn a_requiretls_message_goes_only_to_a_server_that_offers_it() {
    let body = |report: &str| report.contains("kept private");

    // Offered: the parameter goes on with the message.
    let near = Scratch::new();
    let (port, taken) = recording_smarthost(true);
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
    submit_asking(
        &sender,
        "alice@example.org",
        " REQUIRETLS",
        &[("carol@remote.example", "")],
    );
    submit(&sender, "alice@example.org", &["carol@remote.example"]);
    until("delivery", || taken.lock().unwrap().len() == 2);
    until("empty queue", || near.queued().is_empty());
    let mut tags: Vec<bool> = taken.lock().unwrap().iter().map(|m| m.requiretls).collect();
    tags.sort_unstable();
    assert_eq!(tags, [false, true]);
    drop(sender);

    // Not offered: nothing is sent, and the report says so without returning the body, whatever `RET` asked.
    let near = Scratch::new();
    let (port, taken) = recording_smarthost(false);
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
    submit_asking(
        &sender,
        "alice@example.org",
        " REQUIRETLS RET=FULL",
        &[("carol@remote.example", "")],
    );
    until("report", || {
        !near.delivered("example.org", "alice").is_empty()
    });
    until("empty queue", || near.queued().is_empty());
    assert_eq!(taken.lock().unwrap().len(), 0);
    let report = &near.delivered("example.org", "alice")[0];
    assert!(report.contains("Status: 5.7.30\r\n"), "{report}");
    assert!(report.contains("Subject: a test\r\n"), "{report}");
    assert!(!body(report), "{report}");
}

/// TLS that cannot be had ends a `REQUIRETLS` message at once, long before it would expire.
#[test]
fn a_requiretls_message_is_given_up_when_tls_cannot_be_had() {
    for (listener, relay) in [
        // A certificate from an authority that is not trusted.
        ("listen-tls", "relay-tls implicit\nrelay-ca"),
        // No `STARTTLS` on offer.
        ("listen", ""),
    ] {
        let (far, near) = (Scratch::new(), Scratch::new());
        let other = if listener == "listen" {
            Running::start(
                &text(
                    &far.0,
                    "domain remote.example\nmailbox carol@remote.example\n",
                ),
                &far.0,
            )
        } else {
            smarthost(&far.0, listener)
        };
        let port = other.addresses.last().unwrap().port();
        let extra = if relay.is_empty() {
            String::new()
        } else {
            format!("{relay} {}\n", data("test-only-cert.pem"))
        };
        let sender = Running::start(&sender_text(&near.0, port, &extra), &near.0);
        submit_asking(
            &sender,
            "alice@example.org",
            " REQUIRETLS",
            &[("carol@remote.example", "")],
        );
        until("report", || {
            !near.delivered("example.org", "alice").is_empty()
        });
        until("empty queue", || near.queued().is_empty());
        let report = &near.delivered("example.org", "alice")[0];
        assert!(report.contains("Status: 5.7.10\r\n"), "{report}");
        assert_eq!(far.delivered("remote.example", "carol").len(), 0);
    }
}

/// A message whose body is not text goes in by `BDAT`, is queued, and goes on by `BDAT` with every octet, to a
/// smarthost that takes binary mail and to no other.
#[test]
fn binary_mail_travels_by_bdat_octet_for_octet() {
    const BODY: &[u8] =
        b"From: alice@example.org\r\nSubject: a test\r\n\r\n\0 kept\n.\r private\r\n.\r\nno end";
    for takes_binary in [true, false] {
        let (far, near) = (Scratch::new(), Scratch::new());
        let extra = format!(
            "listen-tls 127.0.0.1:0\ndomain remote.example\nmailbox carol@remote.example\n\
             tls-certificate {}\ntls-key {}\nbinarymime {}\n",
            data("relay-test-only-cert.pem"),
            data("relay-test-only-key.pem"),
            if takes_binary { "on" } else { "off" },
        );
        let other = Running::start(&text(&far.0, &extra), &far.0);
        let port = other.addresses[1].port();
        let extra = "relay-tls implicit\nbinarymime on\n";
        let sender = Running::start(&sender_text(&near.0, port, extra), &near.0);

        let mut session = authenticated(&sender);
        session.say(
            "MAIL FROM:<alice@example.org> BODY=BINARYMIME RET=FULL\r\n",
            "250",
        );
        session.say("RCPT TO:<carol@remote.example>\r\n", "250");
        session.send(format!("BDAT {}\r\n", 10).as_bytes());
        session.send(&BODY[..10]);
        assert!(session.reply().starts_with("250 "));
        session.send(format!("BDAT {} LAST\r\n", BODY.len() - 10).as_bytes());
        session.send(&BODY[10..]);
        let reply = session.reply();
        assert!(reply.starts_with("250 "), "{reply}");

        let new = far.0.join("remote.example").join("carol").join("new");
        let arrived = || -> Vec<Vec<u8>> {
            let entries = std::fs::read_dir(&new).into_iter().flatten();
            entries
                .map(|e| std::fs::read(e.unwrap().path()).unwrap())
                .collect()
        };
        if takes_binary {
            until("delivery", || !arrived().is_empty());
            until("empty queue", || near.queued().is_empty());
            let got = &arrived()[0];
            // Trace fields, a `Message-ID`, then the message as it was.
            let body = &BODY[BODY.windows(4).position(|w| w == b"\r\n\r\n").unwrap()..];
            assert!(got.ends_with(body), "{:?}", String::from_utf8_lossy(got));
        } else {
            until("report", || {
                !near.delivered("example.org", "alice").is_empty()
            });
            until("empty queue", || near.queued().is_empty());
            assert_eq!(arrived(), Vec::<Vec<u8>>::new());
            let report = &near.delivered("example.org", "alice")[0];
            assert!(report.contains("Status: 5.6.3\r\n"), "{report}");
            assert!(!report.contains("private"), "{report}");
        }
    }
}

/// A message whose header section is UTF-8.
const UTF8_MESSAGE: &str =
    "Subject: Gr\u{fc}\u{df}e\r\nFrom: alice@example.org\r\n\r\nthe body, kept private\r\n";

#[test]
fn internationalized_mail_goes_on_with_smtputf8() {
    let (far, near) = (Scratch::new(), Scratch::new());
    // The smarthost serves the A-label form of the domain, and reports the delivery it is asked about.
    let extra = format!(
        "listen-submission 127.0.0.1:0\ndomain xn--bcher-kva.example\nmailbox carol@xn--bcher-kva.example\n\
         tls-certificate {}\ntls-key {}\n",
        data("relay-test-only-cert.pem"),
        data("relay-test-only-key.pem")
    );
    let other = Running::start(&text(&far.0, &extra), &far.0);
    let port = other.addresses[1].port();
    let extra = format!("relay-credentials {}\n", near.0.join("login").display());
    let sender = Running::start(&sender_text(&near.0, port, &extra), &near.0);

    let mut session = start_tls(sender.addresses[1]);
    let ehlo = session.say("EHLO client.example.com\r\n", "250");
    for keyword in ["SMTPUTF8", "8BITMIME", "DSN"] {
        assert!(ehlo.contains(keyword), "{ehlo}");
    }
    submit_message(
        &sender,
        "alice@example.org",
        " SMTPUTF8 BODY=8BITMIME",
        &[(
            "carol@b\u{fc}cher.example",
            " NOTIFY=SUCCESS ORCPT=utf-8;j\u{fc}rgen@B\u{fc}cher.example",
        )],
        UTF8_MESSAGE,
    );
    until("delivery", || {
        !far.delivered("xn--bcher-kva.example", "carol").is_empty()
    });
    until("empty queue", || near.queued().is_empty());

    let arrived = &far.delivered("xn--bcher-kva.example", "carol")[0];
    holds_all(
        arrived,
        &[
            "Return-Path: <alice@example.org>\r\n",
            "for <carol@b\u{fc}cher.example>",
            "Subject: Gr\u{fc}\u{df}e\r\n",
        ],
    );
    // One from the server that took the submission, one from the smarthost.
    let unfolded = arrived.replace("\r\n\t", " ");
    assert_eq!(
        unfolded.matches(" with UTF8SMTPSA ").count(),
        2,
        "{arrived}"
    );

    // The smarthost reports to the sender it was given, in the forms of RFC 6533.
    let report = report_in(&far);
    holds_all(
        &report,
        &[
            "Content-Type: message/global-delivery-status\r\nContent-Transfer-Encoding: 8bit\r\n",
            "Original-Recipient: utf-8; j\u{fc}rgen@B\u{fc}cher.example\r\n",
            "Final-Recipient: utf-8; carol@b\u{fc}cher.example\r\n",
            "Content-Type: message/global-headers\r\nContent-Transfer-Encoding: 8bit\r\n",
            "Subject: Gr\u{fc}\u{df}e\r\n",
        ],
    );
}

#[test]
fn internationalized_mail_is_not_given_to_a_server_without_smtputf8() {
    // The header fields need the extension; then an address does.
    for (to, message, status, wanted) in [
        (
            "carol@remote.example",
            UTF8_MESSAGE,
            "Status: 5.6.9\r\n",
            "Content-Type: message/global-headers\r\n",
        ),
        (
            "j\u{fc}rgen@remote.example",
            "Subject: a test\r\nFrom: alice@example.org\r\n\r\nthe body, kept private\r\n",
            "Status: 5.6.7\r\n",
            "Final-Recipient: utf-8; j\u{fc}rgen@remote.example\r\n",
        ),
    ] {
        let near = Scratch::new();
        let (port, taken) = recording_smarthost(false);
        let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
        submit_message(
            &sender,
            "alice@example.org",
            " SMTPUTF8",
            &[(to, "")],
            message,
        );
        until("report", || {
            !near.delivered("example.org", "alice").is_empty()
        });
        until("empty queue", || near.queued().is_empty());
        assert_eq!(taken.lock().unwrap().len(), 0);
        let report = &near.delivered("example.org", "alice")[0];
        holds_all(report, &[status, wanted, "Action: failed\r\n"]);
        assert!(!report.contains("kept private"), "{report}");
    }

    // Nothing of an ASCII message needs it, whatever its sender said on `MAIL`.
    let near = Scratch::new();
    let (port, taken) = recording_smarthost(false);
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
    submit_asking(
        &sender,
        "alice@example.org",
        " SMTPUTF8",
        &[(
            "carol@remote.example",
            " ORCPT=utf-8;j\u{fc}rgen@remote.example",
        )],
    );
    until("delivery", || taken.lock().unwrap().len() == 1);
    assert!(!taken.lock().unwrap()[0].smtputf8);
}

#[test]
fn a_whole_internationalized_message_comes_back_as_message_global() {
    let (far, near) = (Scratch::new(), Scratch::new());
    let other = smarthost(&far.0, "listen-tls");
    let port = other.addresses[1].port();
    let sender = Running::start(&sender_text(&near.0, port, "relay-tls implicit\n"), &near.0);
    submit_message(
        &sender,
        "alice@example.org",
        " SMTPUTF8 RET=FULL",
        &[("nobody@remote.example", "")],
        UTF8_MESSAGE,
    );
    let report = report_in(&near);
    holds_all(
        &report,
        &[
            "boundary=",
            "\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
            // The status part holds nothing but ASCII, so it stays as it was.
            "Content-Type: message/delivery-status\r\n\r\n",
            "Final-Recipient: rfc822; nobody@remote.example\r\n",
            "Content-Type: message/global\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
            "the body, kept private\r\n",
        ],
    );
}

/// A smarthost with a certificate of a fresh authority, and a sender that trusts it. `revocation` is what the sender's
/// configuration says of it.
struct Revocable {
    far: Scratch,
    near: Scratch,
    authority: pki::Authority,
    _smarthost: Running,
    sender: Running,
}

impl Revocable {
    fn start(crl_says_revoked: Option<bool>, revocation: &str) -> Self {
        let (far, near) = (Scratch::new(), Scratch::new());
        let authority = pki::Authority::start(crl_says_revoked);
        std::fs::write(far.0.join("certificate.pem"), &authority.certificate).unwrap();
        std::fs::write(near.0.join("authority.pem"), &authority.anchor).unwrap();
        let extra = format!(
            "listen-tls 127.0.0.1:0\ndomain remote.example\nmailbox carol@remote.example\n\
             tls-certificate {}\ntls-key {}\n",
            far.0.join("certificate.pem").display(),
            data("relay-test-only-key.pem")
        );
        let smarthost = Running::start(&text(&far.0, &extra), &far.0);
        let port = smarthost.addresses[1].port();
        let expire = if revocation.contains("relay-expire") {
            ""
        } else {
            "relay-expire 3\n"
        };
        let extra = format!(
            "relay-tls implicit\n{expire}relay-ca {}\n{revocation}",
            near.0.join("authority.pem").display()
        );
        let sender = Running::start(&sender_text(&near.0, port, &extra), &near.0);
        Self {
            far,
            near,
            authority,
            _smarthost: smarthost,
            sender,
        }
    }

    fn arrives(&self) {
        submit(&self.sender, "alice@example.org", &["carol@remote.example"]);
        until("delivery", || {
            !self.far.delivered("remote.example", "carol").is_empty()
        });
        until("empty queue", || self.near.queued().is_empty());
    }

    /// The message is given up on without the smarthost having had it; the report's status is `status`.
    fn is_refused(&self, mail: &str, status: &str) {
        submit_asking(
            &self.sender,
            "alice@example.org",
            mail,
            &[("carol@remote.example", "")],
        );
        until("report", || {
            !self.near.delivered("example.org", "alice").is_empty()
        });
        until("empty queue", || self.near.queued().is_empty());
        assert_eq!(self.far.delivered("remote.example", "carol").len(), 0);
        let report = &self.near.delivered("example.org", "alice")[0];
        assert!(
            report.contains(&format!("Status: {status}\r\n")),
            "{report}"
        );
    }

    fn asked(&self) -> usize {
        self.authority.asked.load(Ordering::SeqCst)
    }
}

const REQUIRE: &str = "relay-revocation require\n";
const PRIVATE: &str = "relay-revocation-private on\n";

#[test]
fn a_certificate_its_authority_has_not_revoked_is_used() {
    let case = Revocable::start(Some(false), &format!("{REQUIRE}{PRIVATE}"));
    case.arrives();
    assert_eq!(case.asked(), 1);
}

#[test]
fn a_revoked_certificate_is_refused() {
    for revocation in [
        "relay-revocation require\n",
        "relay-revocation if-available\n",
    ] {
        let case = Revocable::start(Some(true), &format!("{revocation}{PRIVATE}"));
        case.is_refused("", "4.4.7");
        assert!(case.asked() > 0);
    }
    // Known to be revoked: a message that requires TLS is not kept waiting.
    let case = Revocable::start(Some(true), &format!("{REQUIRE}{PRIVATE}"));
    case.is_refused(" REQUIRETLS", "5.7.10");
}

#[test]
fn a_status_that_cannot_be_had_stops_the_mail_unless_told_otherwise() {
    // Required: nothing is sent, and the message is tried until it expires.
    let case = Revocable::start(None, &format!("{REQUIRE}{PRIVATE}"));
    case.is_refused("", "4.4.7");
    assert!(case.asked() > 0);

    let case = Revocable::start(None, &format!("relay-revocation if-available\n{PRIVATE}"));
    case.arrives();
    assert!(case.asked() > 0);

    // Not being able to ask is no reason to give up a message that requires TLS: it waits.
    let case = Revocable::start(None, &format!("relay-expire 600\n{REQUIRE}{PRIVATE}"));
    submit_asking(
        &case.sender,
        "alice@example.org",
        " REQUIRETLS",
        &[("carol@remote.example", "")],
    );
    tried(&case.near, 2);
    assert_eq!(case.near.delivered("example.org", "alice").len(), 0);
    assert_eq!(case.far.delivered("remote.example", "carol").len(), 0);
}

#[test]
fn an_address_that_is_not_public_is_not_fetched_from_unless_allowed() {
    let case = Revocable::start(Some(false), REQUIRE);
    case.is_refused("", "4.4.7");
    assert_eq!(case.asked(), 0);
}

#[test]
fn a_certificate_that_points_at_no_status_is_refused_by_default() {
    nothing_is_sent("relay-revocation require\n");
}

#[test]
fn revocation_settings_have_a_safe_default_and_refuse_other_words() {
    let scratch = Scratch::new();
    let base = "listen-submission 127.0.0.1:0\ntls-certificate c\ntls-key k\nqueue q\n\
                relay-host smarthost.test\nrelay-ca ca\n";
    let relay = |extra: &str| Settings::parse(&text(&scratch.0, &format!("{base}{extra}")));
    let settings = relay("").unwrap().relay.unwrap();
    assert_eq!(settings.revocation, Revocation::Require);
    assert!(!settings.revocation_private);
    for bad in [
        "relay-revocation yes\n",
        "relay-revocation Require\n",
        "relay-revocation-private 1\n",
    ] {
        let error = relay(bad).unwrap_err();
        assert_eq!(error.problem, Problem::BadValue, "{bad}");
    }
}
