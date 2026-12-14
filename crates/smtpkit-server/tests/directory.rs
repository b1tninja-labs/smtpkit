//! A program's own [`Directory`], and what the server keeps for itself around it. Loopback only; the directory and the
//! store are in memory. No mail leaves this machine.

mod common;

use std::collections::HashSet;
use std::io::{ErrorKind, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use common::{Secured, clear_reply, connect, data};
use smtpkit::base64_encode;
use smtpkit_server::Account;
use smtpkit_server::auth::{Credentials, Verdict};
use smtpkit_server::directory::{Directory, MAX_ACCOUNTS, Resolution, SendAs};
use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::Settings;
use smtpkit_server::store::{Delivery, StoreError};

fn account(local: &str) -> Account {
    Account::new(local, "example.org").unwrap()
}

fn deliver_to(locals: &[&str]) -> Resolution {
    Resolution::Deliver(locals.iter().map(|l| account(l)).collect())
}

type Resolve = dyn Fn(&str) -> Resolution + Send + Sync;

/// Answers [`Directory::resolve`] from a function of the local part, and `may_send_as` from the local part's name.
/// Every question is written down.
struct Fake {
    resolve: Box<Resolve>,
    asked: Mutex<Vec<(String, String)>>,
}

impl Fake {
    fn new(resolve: impl Fn(&str) -> Resolution + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            resolve: Box::new(resolve),
            asked: Mutex::new(Vec::new()),
        })
    }

    /// Every local part is an account of its own name, the first time it is asked about, and after that it cannot be
    /// said: what is asked twice shows.
    fn once() -> Arc<Self> {
        let seen = Mutex::new(HashSet::new());
        Self::new(move |local| {
            if !seen.lock().unwrap().insert(local.to_owned()) {
                return Resolution::TryLater;
            }
            match local {
                "team" => deliver_to(&["alice", "bob"]),
                "half" => deliver_to(&["alice", "full"]),
                _ => deliver_to(&[local]),
            }
        })
    }

    fn asked(&self) -> Vec<(String, String)> {
        self.asked.lock().unwrap().clone()
    }
}

impl Directory for Fake {
    fn resolve(&self, local: &str, domain: &str) -> Resolution {
        let asked = (local.to_owned(), domain.to_owned());
        self.asked.lock().unwrap().push(asked);
        (self.resolve)(local)
    }

    fn may_send_as(&self, _: &Account, local: &str, domain: &str) -> SendAs {
        let asked = (local.to_owned(), domain.to_owned());
        self.asked.lock().unwrap().push(asked);
        match local {
            "alice" | "yes" => SendAs::Allowed,
            "later" => SendAs::TryLater,
            _ => SendAs::Refused,
        }
    }
}

/// What was delivered: the accounts of each delivery and the message. It refuses the account `full`.
#[derive(Default)]
struct Kept(Mutex<Vec<(Vec<String>, String)>>);

impl Kept {
    /// How many copies the account `local` has.
    fn copies(&self, local: &str) -> usize {
        let name = account(local).to_string();
        let kept = self.0.lock().unwrap();
        kept.iter()
            .flat_map(|(to, _)| to)
            .filter(|to| **to == name)
            .count()
    }

    fn messages(&self) -> Vec<(Vec<String>, String)> {
        self.0.lock().unwrap().clone()
    }
}

impl Delivery for Kept {
    fn deliver(
        &self,
        to: &[Account],
        parts: &[&[u8]],
        _: SystemTime,
    ) -> Result<String, StoreError> {
        if to.iter().any(|a| a.local() == "full") {
            return Err(StoreError::Io(ErrorKind::StorageFull));
        }
        let to = to.iter().map(ToString::to_string).collect();
        let message = String::from_utf8_lossy(&parts.concat()).into_owned();
        self.0.lock().unwrap().push((to, message));
        Ok("name".into())
    }
}

/// Lets `alice@example.org` in with any password.
struct Alice;

impl Credentials for Alice {
    fn check(&self, username: &str, _: &[u8]) -> Verdict {
        if username == "alice@example.org" {
            Verdict::Accepted(account("alice"))
        } else {
            Verdict::Refused
        }
    }
}

struct Running {
    incoming: SocketAddr,
    submissions: SocketAddr,
    lmtp: SocketAddr,
    kept: Arc<Kept>,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start(directory: Arc<Fake>) -> Self {
        let text = format!(
            "hostname mx.example.org\nlisten 127.0.0.1:0\nlisten-submissions 127.0.0.1:0\n\
             listen-lmtp 127.0.0.1:0\nstore {}\ndomain example.org\ndomain xn--bcher-kva.example\n\
             mailbox alice@example.org\npostmaster alice@example.org\nusers not-read\n\
             tls-certificate {}\ntls-key {}\ndkim example.org sel {}\nmax-per-peer 50\n",
            std::env::temp_dir().display(),
            data("test-only-cert.pem"),
            data("test-only-key.pem"),
            data("throwaway-dkim-key.pem"),
        );
        let kept = Arc::new(Kept::default());
        let host = Host::bind_with_directory(
            Settings::parse(&text).unwrap(),
            Arc::clone(&kept) as Arc<dyn Delivery>,
            Some(Arc::new(Alice)),
            directory,
        )
        .unwrap();
        let addresses = host.local_addrs().unwrap();
        Self {
            incoming: addresses[0],
            submissions: addresses[1],
            lmtp: addresses[2],
            kept,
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

/// A clear text session, greeted.
struct Clear(TcpStream);

impl Clear {
    fn connect(address: SocketAddr, greeting: &str) -> Self {
        let mut clear = Self(connect(address));
        assert!(clear_reply(&mut clear.0).starts_with("220 "));
        clear.say(&format!("{greeting} client.example.com\r\n"), "250");
        clear
    }

    fn say(&mut self, text: &str, code: &str) {
        self.0.write_all(text.as_bytes()).unwrap();
        self.expect(text, code);
    }

    fn expect(&mut self, after: &str, code: &str) {
        let reply = clear_reply(&mut self.0);
        let last = reply.lines().last().unwrap();
        assert!(last.starts_with(code), "{after:?} gave {reply:?}");
    }

    fn rcpt(&mut self, to: &str, code: &str) {
        self.say(&format!("RCPT TO:<{to}>\r\n"), code);
    }

    fn mail(&mut self) {
        self.say("MAIL FROM:<sender@example.com>\r\n", "250");
    }

    fn message(&mut self, code: &str) {
        self.say("DATA\r\n", "354");
        self.say("Subject: s\r\n\r\nbody\r\n.\r\n", code);
    }
}

fn submitter(server: &Running) -> Secured {
    let mut peer = Secured::new(connect(server.submissions));
    assert!(peer.reply().starts_with("220 "));
    peer.say("EHLO laptop.example.org\r\n", "250");
    let response = base64_encode(b"\0alice@example.org\0test password");
    peer.say(&format!("AUTH PLAIN {response}\r\n"), "235");
    peer
}

#[test]
fn a_group_reaches_each_of_its_mailboxes_once() {
    let directory = Fake::new(|local| match local {
        // A directory that repeats itself.
        "team" => deliver_to(&["alice", "bob", "alice"]),
        "alice" => deliver_to(&["alice"]),
        _ => Resolution::Unknown,
    });
    let server = Running::start(directory);
    let mut peer = Clear::connect(server.incoming, "EHLO");
    peer.mail();
    peer.rcpt("team@example.org", "250");
    peer.rcpt("alice@example.org", "250");
    peer.message("250");
    let messages = server.kept.messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].0, ["alice@example.org", "bob@example.org"]);
}

#[test]
fn an_address_that_cannot_be_looked_up_is_tried_again_and_never_unknown() {
    let directory = Fake::new(|local| match local {
        "down" => Resolution::TryLater,
        "empty" => Resolution::Deliver(Vec::new()),
        _ => Resolution::Unknown,
    });
    let server = Running::start(directory);
    let mut peer = Clear::connect(server.incoming, "EHLO");
    peer.mail();
    peer.rcpt("down@example.org", "451 4.4.3");
    peer.rcpt("empty@example.org", "451 4.4.3");
    peer.rcpt("nobody@example.org", "550 5.1.1");
    peer.say("DATA\r\n", "554");
    let mut peer = submitter(&server);
    peer.say("MAIL FROM:<alice@example.org>\r\n", "250");
    peer.say("RCPT TO:<down@example.org>\r\n", "451 4.4.3");
    peer.say("RCPT TO:<nobody@example.org>\r\n", "550 5.1.1");
    let mut peer = Clear::connect(server.lmtp, "LHLO");
    peer.mail();
    peer.rcpt("down@example.org", "451 4.4.3");
    assert_eq!(server.kept.messages().len(), 0);
}

#[test]
fn an_address_gets_a_bounded_number_of_mailboxes() {
    let directory = Fake::new(|local| {
        let count = if local == "full-group" {
            MAX_ACCOUNTS
        } else {
            MAX_ACCOUNTS + 1
        };
        Resolution::Deliver((0..count).map(|n| account(&format!("u{n}"))).collect())
    });
    let server = Running::start(directory);
    let mut peer = Clear::connect(server.incoming, "EHLO");
    peer.mail();
    peer.rcpt("too-large@example.org", "451 4.4.3");
    peer.rcpt("full-group@example.org", "250");
    peer.message("250");
    assert_eq!(server.kept.messages()[0].0.len(), MAX_ACCOUNTS);
}

#[test]
fn a_transaction_takes_no_more_mailboxes_than_one_delivery() {
    // Each group is MAX_ACCOUNTS mailboxes of its own; `one` is a single further mailbox.
    let directory = Fake::new(|local| match local.strip_prefix('g') {
        Some(group) => Resolution::Deliver(
            (0..MAX_ACCOUNTS)
                .map(|n| account(&format!("u{group}-{n}")))
                .collect(),
        ),
        None => deliver_to(&[local]),
    });
    let server = Running::start(directory);
    let mut peer = Clear::connect(server.incoming, "EHLO");
    peer.mail();
    let fit = smtpkit_server::store::MAX_RECIPIENTS / MAX_ACCOUNTS;
    for group in 0..fit {
        peer.rcpt(&format!("g{group}@example.org"), "250");
    }
    peer.rcpt(&format!("g{fit}@example.org"), "452 4.5.3");
    peer.rcpt("one@example.org", "452 4.5.3");
    // Mailboxes that are already in cost nothing.
    peer.rcpt("g0@example.org", "250");
    peer.message("250");
    assert_eq!(
        server.kept.messages()[0].0.len(),
        smtpkit_server::store::MAX_RECIPIENTS
    );
}

#[test]
fn no_directory_can_drop_the_postmaster() {
    for answer in [
        Resolution::Unknown,
        Resolution::TryLater,
        Resolution::Deliver(Vec::new()),
    ] {
        let says = answer.clone();
        let server = Running::start(Fake::new(move |_| says.clone()));
        let mut peer = Clear::connect(server.incoming, "EHLO");
        for to in [
            "Postmaster",
            "postmaster@example.org",
            "\"PostMaster\"@EXAMPLE.org",
        ] {
            peer.mail();
            peer.rcpt(to, "250");
            peer.message("250");
        }
        // Not of a domain that is not served.
        peer.mail();
        peer.rcpt("postmaster@elsewhere.example", "550 5.1.1");
        assert_eq!(server.kept.copies("alice"), 3, "{answer:?}");
    }
}

#[test]
fn a_directory_may_name_who_reads_the_postmasters_mail_of_a_domain() {
    let directory = Fake::new(|_| deliver_to(&["bob"]));
    let server = Running::start(Arc::clone(&directory));
    let mut peer = Clear::connect(server.incoming, "EHLO");
    peer.mail();
    peer.rcpt("postmaster@example.org", "250");
    peer.message("250");
    // `<Postmaster>` is the configured one, and the directory is not asked.
    peer.mail();
    peer.rcpt("Postmaster", "250");
    peer.message("250");
    assert_eq!(
        (server.kept.copies("bob"), server.kept.copies("alice")),
        (1, 1)
    );
    assert_eq!(directory.asked().len(), 1);
}

#[test]
fn a_directory_is_asked_only_about_local_domains_in_one_form() {
    let directory = Fake::new(|_| deliver_to(&["alice"]));
    let server = Running::start(Arc::clone(&directory));
    let mut peer = Clear::connect(server.incoming, "EHLO");
    peer.say("MAIL FROM:<sender@example.com> SMTPUTF8\r\n", "250");
    peer.rcpt("someone@elsewhere.example", "550 5.1.1");
    peer.rcpt("someone@[192.0.2.1]", "550 5.1.1");
    peer.rcpt("\"A b\"@Example.ORG", "250");
    peer.rcpt("x@B\u{fc}cher.example", "250");
    let of = |local: &str, domain: &str| (local.to_owned(), domain.to_owned());
    assert_eq!(
        directory.asked(),
        [of("A b", "example.org"), of("x", "xn--bcher-kva.example")]
    );
}

#[test]
fn what_a_submitter_may_send_as_is_the_directorys_to_say() {
    let directory = Fake::new(|_| Resolution::Unknown);
    let server = Running::start(Arc::clone(&directory));
    let mut peer = submitter(&server);
    peer.say("MAIL FROM:<yes@EXAMPLE.org>\r\n", "250");
    peer.say("RSET\r\n", "250");
    peer.say("MAIL FROM:<no@example.org>\r\n", "550 5.7.1");
    peer.say("MAIL FROM:<later@example.org>\r\n", "451 4.4.3");
    peer.say("MAIL FROM:<yes@elsewhere.example>\r\n", "550 5.7.1");
    peer.say("MAIL FROM:<>\r\n", "250");
    let asked: Vec<String> = directory.asked().into_iter().map(|(l, _)| l).collect();
    assert_eq!(asked, ["yes", "no", "later"]);
    // Mail from elsewhere may name anyone.
    let mut peer = Clear::connect(server.incoming, "EHLO");
    peer.say("MAIL FROM:<later@example.org>\r\n", "250");
}

#[test]
fn a_from_the_directory_cannot_speak_for_is_neither_sent_unsigned_nor_refused_for_good() {
    let server = Running::start(Fake::new(|local| deliver_to(&[local])));
    let mut peer = submitter(&server);
    for (from, code) in [("later", "451 4.3.0"), ("alice", "250"), ("no", "250")] {
        peer.say("MAIL FROM:<alice@example.org>\r\n", "250");
        peer.say("RCPT TO:<bob@example.org>\r\n", "250");
        peer.say("DATA\r\n", "354");
        peer.say(
            &format!("From: {from}@example.org\r\n\r\nbody\r\n.\r\n"),
            code,
        );
    }
    let messages = server.kept.messages();
    assert_eq!(messages.len(), 2);
    assert!(
        messages[0].1.contains("DKIM-Signature:"),
        "{}",
        messages[0].1
    );
    assert!(
        !messages[1].1.contains("DKIM-Signature:"),
        "{}",
        messages[1].1
    );
}

#[test]
fn lmtp_answers_from_what_each_recipient_resolved_to() {
    let directory = Fake::once();
    let server = Running::start(Arc::clone(&directory));
    let mut peer = Clear::connect(server.lmtp, "LHLO");
    peer.mail();
    peer.rcpt("alice@example.org", "250");
    peer.rcpt("team@example.org", "250");
    // One of its two mailboxes is alice, who has the message already; the other cannot be written.
    peer.rcpt("half@example.org", "250");
    peer.say("DATA\r\n", "354");
    peer.say("Subject: s\r\n\r\nbody\r\n.\r\n", "250");
    peer.expect("team", "250");
    peer.expect("half", "451 4.3.0");
    assert_eq!(
        (server.kept.copies("alice"), server.kept.copies("bob")),
        (1, 1)
    );
    assert_eq!(directory.asked().len(), 3);
}

#[test]
fn a_report_of_delivery_does_not_ask_the_directory_again() {
    let directory = Fake::once();
    let server = Running::start(directory);
    let mut peer = submitter(&server);
    peer.say("MAIL FROM:<alice@example.org>\r\n", "250");
    peer.say("RCPT TO:<bob@example.org> NOTIFY=SUCCESS\r\n", "250");
    peer.say("DATA\r\n", "354");
    peer.say("Subject: s\r\n\r\nbody\r\n.\r\n", "250");
    let messages = server.kept.messages();
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert_eq!(messages[1].0, ["alice@example.org"]);
    assert!(
        messages[1].1.contains("Action: delivered"),
        "{}",
        messages[1].1
    );
}
