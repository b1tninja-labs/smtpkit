//! Delivering straight to the recipients' mail exchangers. The exchangers are loopback peers and the DNS a loopback
//! server of zones made here; no name is looked up anywhere else and no mail leaves this machine.

mod common;
#[path = "../../smtpkit-resolver/tests/common/mod.rs"]
mod dns;

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use common::{Secured, data, start_tls};
use dnskit::wire::Rdata;
use smtpkit::base64_encode;
use smtpkit_server::Account;
use smtpkit_server::auth::users_line;
use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::{Problem, Route, Settings};
use smtpkit_server::queue::Queue;
use smtpkit_server::store::DirStore;

const PASSWORD: &str = "alice test password";
const BODY: &str = "Subject: a test\r\nFrom: alice@example.org\r\n\r\nthe body, kept private\r\n";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "smtpkit-direct-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let alice = Account::new("alice", "example.org").unwrap();
        let line = users_line(&alice, PASSWORD, b"salt-for-alice", 4096).unwrap();
        std::fs::write(path.join("users"), format!("{line}\n")).unwrap();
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

    /// The reports the submitter has.
    fn reports(&self) -> Vec<String> {
        self.delivered("example.org", "alice")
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

/// The settings of the sending server, delivering to `port`. A key in `extra` replaces the one written here.
fn sender_text(store: &Path, dns: &dns::Server, port: u16, extra: &str) -> String {
    let mut all = format!(
        "hostname mx.example.org\nlisten 127.0.0.1:0\nlisten-submission 127.0.0.1:0\nstore {}\n\
         domain example.org\nmailbox alice@example.org\npostmaster alice@example.org\nusers {}\n\
         tls-certificate {}\ntls-key {}\nqueue {}\nrelay-port {port}\nresolver {}\ndirect on\n{extra}",
        store.display(),
        store.join("users").display(),
        data("test-only-cert.pem"),
        data("test-only-key.pem"),
        store.join("queue").display(),
        dns.address,
    );
    for (key, value) in [
        ("relay-ca", data("relay-test-only-ca.pem")),
        ("relay-retry", "1".to_owned()),
        ("relay-revocation", "off".to_owned()),
        // The exchangers of these tests are on loopback.
        ("direct-private", "on".to_owned()),
    ] {
        if !extra.lines().any(|l| l.split(' ').next() == Some(key)) {
            let _ = writeln!(all, "{key} {value}");
        }
    }
    all
}

fn sender(store: &Scratch, dns: &dns::Server, port: u16, extra: &str) -> Running {
    Running::start(&sender_text(&store.0, dns, port, extra), &store.0)
}

/// A second server of this crate, the exchanger of `domain`, on a port of its own choosing.
fn far_server(store: &Scratch, hostname: &str, domain: &str) -> Running {
    let text = format!(
        "hostname {hostname}\nlisten 127.0.0.1:0\nstore {}\ndomain {domain}\nmailbox carol@{domain}\n\
         postmaster carol@{domain}\ntls-certificate {}\ntls-key {}\n",
        store.0.display(),
        data("relay-test-only-cert.pem"),
        data("relay-test-only-key.pem"),
    );
    Running::start(&text, &store.0)
}

fn authenticated(sender: &Running) -> Secured {
    let mut session = start_tls(sender.addresses[1]);
    session.say("EHLO client.example.com\r\n", "250");
    let response = base64_encode(format!("\0alice@example.org\0{PASSWORD}").as_bytes());
    session.say(&format!("AUTH PLAIN {response}\r\n"), "235");
    session
}

fn submit_asking(sender: &Running, mail: &str, recipients: &[&str]) {
    let mut session = authenticated(sender);
    session.say(&format!("MAIL FROM:<alice@example.org>{mail}\r\n"), "250");
    for to in recipients {
        session.say(&format!("RCPT TO:<{to}>\r\n"), "250");
    }
    session.say("DATA\r\n", "354");
    session.say(&format!("{BODY}.\r\n"), "250");
}

fn submit(sender: &Running, recipients: &[&str]) {
    submit_asking(sender, "", recipients);
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(60), "no {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// The one report the submitter gets, once nothing is left to send.
fn the_report(store: &Scratch) -> String {
    until("report", || !store.reports().is_empty());
    until("empty queue", || store.queued().is_empty());
    let mut reports = store.reports();
    assert_eq!(reports.len(), 1, "{reports:?}");
    reports.remove(0)
}

fn has(report: &str, wanted: &[&str]) {
    for wanted in wanted {
        assert!(report.contains(wanted), "{wanted:?} not in {report}");
    }
}

fn mx(owner: &str, preference: u16, exchange: &str) -> dnskit::wire::Record {
    let rdata = Rdata::Mx {
        preference,
        exchange: if exchange == "." {
            dnskit::wire::Name::from_presentation(".").unwrap()
        } else {
            dns::name(exchange)
        },
    };
    dns::record(owner, rdata)
}

fn at(owner: &str, address: [u8; 4]) -> dnskit::wire::Record {
    dns::record(owner, Rdata::A(Ipv4Addr::from(address)))
}

/// The DNS of `lab.test`: what the tests send to.
fn lab(records: &[dnskit::wire::Record]) -> dns::Server {
    dns::Server::zones(vec![dns::zone("lab.test", records)])
}

/// `mail.lab.test`, at 127.0.0.1, is the only exchanger of `far.lab.test`.
fn one_exchanger() -> dns::Server {
    lab(&[
        mx("far.lab.test", 10, "mail.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
    ])
}

/// How a scripted exchanger behaves.
#[derive(Clone, Copy, Default)]
struct Script {
    /// The greeting, without CR LF.
    greeting: Option<&'static str>,
    /// Offer `STARTTLS`, accept it, and then answer the handshake with rubbish.
    broken_tls: bool,
    /// The reply to a `RCPT` whose line contains the first part, this many times.
    refuse: Option<(&'static str, &'static str, usize)>,
}

/// A scripted exchanger: what each connection said, one list of command lines each.
struct Peer {
    port: u16,
    sessions: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Peer {
    fn start(address: [u8; 4], port: u16, script: Script) -> Self {
        let listener = TcpListener::bind((IpAddr::from(address), port)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let sessions = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&sessions);
        let refused = Arc::new(AtomicUsize::new(0));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let kept = Arc::clone(&kept);
                let refused = Arc::clone(&refused);
                let stream = stream.unwrap();
                let at = {
                    let mut all = kept.lock().unwrap();
                    all.push(Vec::new());
                    all.len() - 1
                };
                thread::spawn(move || {
                    let _ = serve(stream, script, &refused, &mut |line| {
                        kept.lock().unwrap()[at].push(line);
                    });
                });
            }
        });
        Self { port, sessions }
    }

    fn sessions(&self) -> Vec<Vec<String>> {
        self.sessions.lock().unwrap().clone()
    }

    /// The sessions that got as far as the content.
    fn taken(&self) -> Vec<Vec<String>> {
        let mut all = self.sessions();
        all.retain(|s| s.iter().any(|l| l == "."));
        all
    }
}

fn serve(
    stream: TcpStream,
    script: Script,
    refused: &AtomicUsize,
    heard: &mut dyn FnMut(String),
) -> std::io::Result<()> {
    let mut out = stream.try_clone()?;
    let mut input = BufReader::new(stream);
    let greeting = script.greeting.unwrap_or("220 peer.lab.test ESMTP");
    out.write_all(format!("{greeting}\r\n").as_bytes())?;
    let mut line = String::new();
    let mut content = false;
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let said = line.trim_end().to_owned();
        heard(said.clone());
        let reply = if content {
            if said != "." {
                continue;
            }
            content = false;
            "250 2.0.0 taken".to_owned()
        } else if said.starts_with("EHLO") {
            if script.broken_tls {
                "250-peer.lab.test\r\n250 STARTTLS".to_owned()
            } else {
                "250 peer.lab.test".to_owned()
            }
        } else if said == "STARTTLS" {
            out.write_all(b"220 2.0.0 go ahead\r\n")?;
            out.write_all(b"this is not a TLS record at all\r\n")?;
            // What the client's handshake sends is read and dropped, so that closing is orderly.
            let mut rest = [0; 4096];
            let _ = std::io::Read::read(&mut input, &mut rest);
            return Ok(());
        } else if said == "DATA" {
            content = true;
            "354 go on".to_owned()
        } else if said == "QUIT" {
            out.write_all(b"221 2.0.0 bye\r\n")?;
            return Ok(());
        } else if let Some((_, reply, _)) = script.refuse.filter(|(who, _, times)| {
            said.starts_with("RCPT")
                && said.contains(who)
                && refused.fetch_add(1, Ordering::SeqCst) < *times
        }) {
            reply.to_owned()
        } else {
            "250 2.0.0 ok".to_owned()
        };
        out.write_all(format!("{reply}\r\n").as_bytes())?;
    }
}

fn commands<'a>(session: &'a [String], verb: &str) -> Vec<&'a str> {
    session
        .iter()
        .map(String::as_str)
        .filter(|l| l.starts_with(verb))
        .collect()
}

#[test]
fn a_domain_gets_one_copy_at_its_most_preferred_exchanger() {
    let preferred = Peer::start([127, 0, 0, 1], 0, Script::default());
    let backup = Peer::start([127, 0, 0, 2], preferred.port, Script::default());
    let dns = lab(&[
        mx("far.lab.test", 20, "backup.lab.test"),
        mx("far.lab.test", 10, "mail.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
        at("backup.lab.test", [127, 0, 0, 2]),
    ]);
    let near = Scratch::new();
    let sender = sender(&near, &dns, preferred.port, "");

    submit(&sender, &["carol@far.lab.test", "dave@FAR.lab.test"]);
    until("empty queue", || near.queued().is_empty());

    let taken = preferred.taken();
    assert_eq!(taken.len(), 1, "{:?}", preferred.sessions());
    assert_eq!(commands(&taken[0], "RCPT").len(), 2, "{taken:?}");
    assert_eq!(commands(&taken[0], "EHLO"), ["EHLO mx.example.org"]);
    assert!(taken[0].iter().any(|l| l == "the body, kept private"));
    assert_eq!(backup.sessions().len(), 0);
    assert_eq!(near.reports().len(), 0);
}

#[test]
fn a_server_that_will_not_serve_is_passed_over_for_the_next() {
    let closed = Script {
        greeting: Some("554 5.3.2 no SMTP service here"),
        ..Script::default()
    };
    let preferred = Peer::start([127, 0, 0, 1], 0, closed);
    let backup = Peer::start([127, 0, 0, 2], preferred.port, Script::default());
    let dns = lab(&[
        mx("far.lab.test", 10, "mail.lab.test"),
        mx("far.lab.test", 20, "backup.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
        at("backup.lab.test", [127, 0, 0, 2]),
    ]);
    let near = Scratch::new();
    let sender = sender(&near, &dns, preferred.port, "");

    submit(&sender, &["carol@far.lab.test"]);
    until("empty queue", || near.queued().is_empty());

    assert_eq!(preferred.sessions().len(), 1);
    assert_eq!(backup.taken().len(), 1);
    assert_eq!(near.reports().len(), 0);
}

#[test]
fn a_domain_without_mx_records_is_its_own_exchanger() {
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = far_server(&far, "mail.lab.test", "plain.lab.test");
    let dns = lab(&[at("plain.lab.test", [127, 0, 0, 1])]);
    let sender = sender(&near, &dns, other.addresses[0].port(), "");

    submit(&sender, &["carol@plain.lab.test"]);
    until("delivery", || {
        !far.delivered("plain.lab.test", "carol").is_empty()
    });
    until("empty queue", || near.queued().is_empty());

    // TLS where it is offered, though the certificate is not for this name.
    let arrived = &far.delivered("plain.lab.test", "carol")[0];
    assert!(arrived.contains("with ESMTPS"), "{arrived}");
    assert!(arrived.ends_with("the body, kept private\r\n"));
    assert_eq!(near.reports().len(), 0);
}

#[test]
fn a_failed_handshake_gives_way_to_one_attempt_in_clear() {
    let broken = Script {
        broken_tls: true,
        ..Script::default()
    };
    // The same peer offers STARTTLS both times; the second time it is not taken up.
    let peer = Peer::start([127, 0, 0, 1], 0, broken);
    let near = Scratch::new();
    let sender = sender(&near, &one_exchanger(), peer.port, "");

    submit(&sender, &["carol@far.lab.test"]);
    until("empty queue", || near.queued().is_empty());

    let sessions = peer.sessions();
    assert_eq!(sessions.len(), 2, "{sessions:?}");
    assert_eq!(commands(&sessions[0], "STARTTLS").len(), 1);
    assert_eq!(commands(&sessions[1], "STARTTLS").len(), 0);
    assert_eq!(peer.taken().len(), 1);
}

#[test]
fn each_domain_is_delivered_and_reported_on_its_own() {
    let refusing = Script {
        refuse: Some(("nobody@", "550 5.1.1 no such user", usize::MAX)),
        ..Script::default()
    };
    let first = Peer::start([127, 0, 0, 1], 0, refusing);
    let second = Peer::start([127, 0, 0, 2], first.port, Script::default());
    let dns = lab(&[
        mx("one.lab.test", 10, "mail.lab.test"),
        mx("two.lab.test", 10, "other.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
        at("other.lab.test", [127, 0, 0, 2]),
    ]);
    let near = Scratch::new();
    let sender = sender(&near, &dns, first.port, "");

    submit(
        &sender,
        &[
            "carol@one.lab.test",
            "nobody@one.lab.test",
            "erin@two.lab.test",
        ],
    );
    let report = the_report(&near);
    has(
        &report,
        &[
            "Final-Recipient: rfc822; nobody@one.lab.test\r\n",
            "Status: 5.1.1\r\n",
            "Remote-MTA: dns; mail.lab.test\r\n",
            "Diagnostic-Code: smtp; 550",
        ],
    );
    assert!(!report.contains("erin@"), "{report}");
    assert_eq!(commands(&first.taken()[0], "RCPT").len(), 2);
    assert_eq!(
        commands(&second.taken()[0], "RCPT"),
        ["RCPT TO:<erin@two.lab.test>"]
    );
}

#[test]
fn a_recipient_deferred_is_tried_again() {
    let busy = Script {
        refuse: Some(("carol@", "451 4.3.0 try later", 1)),
        ..Script::default()
    };
    let peer = Peer::start([127, 0, 0, 1], 0, busy);
    let near = Scratch::new();
    let sender = sender(&near, &one_exchanger(), peer.port, "");

    submit(&sender, &["carol@far.lab.test", "dave@far.lab.test"]);
    until("empty queue", || near.queued().is_empty());

    let taken = peer.taken();
    assert_eq!(taken.len(), 2, "{taken:?}");
    // Only the one that was deferred goes again.
    assert_eq!(
        commands(&taken[1], "RCPT"),
        ["RCPT TO:<carol@far.lab.test>"]
    );
    assert_eq!(near.reports().len(), 0);
}

/// One message to `to`, which takes no mail: the report has `status`.
fn refused_for(dns: &dns::Server, extra: &str, port: u16, to: &str, status: &str) {
    let near = Scratch::new();
    let sender = sender(&near, dns, port, extra);
    submit(&sender, &[to]);
    let report = the_report(&near);
    has(
        &report,
        &["Action: failed\r\n", &format!("Status: {status}\r\n")],
    );
}

#[test]
fn a_null_mx_domain_is_given_up_on_at_once() {
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    // An address record beside the null MX is not used.
    let dns = lab(&[
        mx("none.lab.test", 0, "."),
        at("none.lab.test", [127, 0, 0, 1]),
    ]);
    refused_for(&dns, "", peer.port, "carol@none.lab.test", "5.1.10");
    assert_eq!(peer.sessions().len(), 0);
}

#[test]
fn a_domain_that_does_not_exist_or_leads_nowhere_is_given_up_on() {
    let dns = lab(&[
        mx("hollow.lab.test", 10, "gone.lab.test"),
        dns::record("empty.lab.test", Rdata::Txt(vec![b"nothing".to_vec()])),
    ]);
    refused_for(&dns, "", 25, "carol@absent.lab.test", "5.1.2");
    refused_for(&dns, "", 25, "carol@empty.lab.test", "5.1.2");
    refused_for(&dns, "", 25, "carol@hollow.lab.test", "5.4.4");
}

#[test]
fn mail_waits_while_the_dns_does_not_answer() {
    // The server refuses names outside its zone, which is no answer about them.
    let dns = lab(&[]);
    let near = Scratch::new();
    let sender = sender(&near, &dns, 25, "relay-retry 600\n");
    submit(&sender, &["carol@elsewhere.test"]);

    let queue = Queue::open(near.0.join("queue")).unwrap();
    until("an attempt", || {
        near.queued()
            .iter()
            .any(|id| queue.envelope(id).is_ok_and(|e| e.attempts > 0))
    });
    assert_eq!(near.queued().len(), 1);
    assert_eq!(near.reports().len(), 0);
}

#[test]
fn an_address_that_is_not_public_is_not_connected_to() {
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    refused_for(
        &one_exchanger(),
        "direct-private off\n",
        peer.port,
        "carol@far.lab.test",
        "5.4.4",
    );
    assert_eq!(peer.sessions().len(), 0);
    // Addresses inside one's own networks, and one carrying such an address, are no better.
    let inside = lab(&[
        mx("far.lab.test", 10, "mail.lab.test"),
        at("mail.lab.test", [10, 0, 0, 1]),
        at("mail.lab.test", [169, 254, 169, 254]),
        dns::record(
            "mail.lab.test",
            Rdata::Aaaa("::ffff:127.0.0.1".parse().unwrap()),
        ),
    ]);
    refused_for(
        &inside,
        "direct-private off\n",
        peer.port,
        "carol@far.lab.test",
        "5.4.4",
    );
    assert_eq!(peer.sessions().len(), 0);
}

#[test]
fn an_exchanger_that_is_this_host_by_name_ends_the_list() {
    let worse = Peer::start([127, 0, 0, 1], 0, Script::default());
    let dns = lab(&[
        mx("own.lab.test", 10, "mx.example.org"),
        mx("own.lab.test", 20, "mail.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
    ]);
    refused_for(&dns, "", worse.port, "carol@own.lab.test", "5.4.6");
    assert_eq!(worse.sessions().len(), 0);
}

#[test]
fn what_is_preferred_no_more_than_this_host_is_never_tried() {
    let closed = Script {
        greeting: Some("421 4.3.2 not now"),
        ..Script::default()
    };
    let better = Peer::start([127, 0, 0, 1], 0, closed);
    let worse = Peer::start([127, 0, 0, 3], better.port, Script::default());
    let dns = lab(&[
        mx("far.lab.test", 10, "mail.lab.test"),
        mx("far.lab.test", 20, "me.lab.test"),
        mx("far.lab.test", 30, "backup.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
        at("me.lab.test", [127, 0, 0, 2]),
        at("backup.lab.test", [127, 0, 0, 3]),
    ]);
    let near = Scratch::new();
    // `me.lab.test` is this host by its address.
    let extra = "direct-address 127.0.0.2\nrelay-retry 600\n";
    let sender = sender(&near, &dns, better.port, extra);
    submit(&sender, &["carol@far.lab.test"]);

    until("an attempt", || !better.sessions().is_empty());
    let queue = Queue::open(near.0.join("queue")).unwrap();
    until("deferral", || {
        near.queued()
            .iter()
            .any(|id| queue.envelope(id).is_ok_and(|e| e.attempts > 0))
    });
    assert_eq!(worse.sessions().len(), 0);
    assert_eq!(near.reports().len(), 0);

    // With nothing better than this host, the message has looped.
    let own = lab(&[
        mx("own.lab.test", 10, "me.lab.test"),
        at("me.lab.test", [127, 0, 0, 2]),
    ]);
    refused_for(
        &own,
        "direct-address 127.0.0.2\n",
        better.port,
        "carol@own.lab.test",
        "5.4.6",
    );
}

#[test]
fn a_server_that_greets_with_this_hosts_name_is_this_host() {
    let echo = Script {
        greeting: Some("220 MX.example.org ESMTP"),
        ..Script::default()
    };
    let peer = Peer::start([127, 0, 0, 1], 0, echo);
    refused_for(
        &one_exchanger(),
        "",
        peer.port,
        "carol@far.lab.test",
        "5.4.6",
    );
    assert!(peer.sessions().iter().all(Vec::is_empty));
}

#[test]
fn an_attempt_connects_to_no_more_than_eight_addresses() {
    let closed = Script {
        greeting: Some("421 4.3.2 not now"),
        ..Script::default()
    };
    let peer = Peer::start([127, 0, 0, 1], 0, closed);
    let mut records = Vec::new();
    for i in 0..30 {
        let host = format!("mail{i}.lab.test");
        records.push(mx("far.lab.test", i, &host));
        records.push(at(&host, [127, 0, 0, 1]));
    }
    let near = Scratch::new();
    let sender = sender(&near, &lab(&records), peer.port, "relay-retry 600\n");
    submit(&sender, &["carol@far.lab.test"]);

    let queue = Queue::open(near.0.join("queue")).unwrap();
    until("deferral", || {
        near.queued()
            .iter()
            .any(|id| queue.envelope(id).is_ok_and(|e| e.attempts > 0))
    });
    assert_eq!(peer.sessions().len(), 8);
}

#[test]
fn a_message_that_requires_tls_does_not_follow_an_unvalidated_mx() {
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let near = Scratch::new();
    let sender = sender(&near, &one_exchanger(), peer.port, "");
    submit_asking(&sender, " REQUIRETLS", &["carol@far.lab.test"]);
    has(&the_report(&near), &["Status: 5.7.30\r\n"]);
    assert_eq!(peer.sessions().len(), 0);
}

/// A message that requires TLS to a domain with no `MX`, whose certificate is judged against `ca`.
fn require_tls_of_an_implicit_exchanger(ca: &str) -> (Scratch, Scratch) {
    let (near, far) = (Scratch::new(), Scratch::new());
    // The certificate of the test server is for this name.
    let other = far_server(&far, "smarthost.test", "smarthost.test");
    let dns = dns::Server::zones(vec![dns::zone(
        "smarthost.test",
        &[at("smarthost.test", [127, 0, 0, 1])],
    )]);
    let extra = format!("relay-ca {}\n", data(ca));
    let sender = sender(&near, &dns, other.addresses[0].port(), &extra);
    submit_asking(&sender, " REQUIRETLS", &["carol@smarthost.test"]);
    until("an outcome", || {
        !far.delivered("smarthost.test", "carol").is_empty() || !near.reports().is_empty()
    });
    until("empty queue", || near.queued().is_empty());
    (near, far)
}

#[test]
fn a_message_that_requires_tls_goes_to_a_verified_exchanger() {
    let (near, far) = require_tls_of_an_implicit_exchanger("relay-test-only-ca.pem");
    assert_eq!(far.delivered("smarthost.test", "carol").len(), 1);
    assert_eq!(near.reports().len(), 0);
}

#[test]
fn a_message_that_requires_tls_is_given_up_when_the_certificate_does_not_verify() {
    let (near, far) = require_tls_of_an_implicit_exchanger("test-only-cert.pem");
    assert_eq!(far.delivered("smarthost.test", "carol").len(), 0);
    let report = &near.reports()[0];
    has(report, &["Status: 5.7.10\r\n"]);
    assert!(!report.contains("kept private"), "{report}");
}

#[test]
fn an_exchanger_without_requiretls_is_not_sent_a_message_that_requires_it() {
    // No TLS at all from this one.
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let dns = lab(&[at("plain.lab.test", [127, 0, 0, 1])]);
    let near = Scratch::new();
    let sender = sender(&near, &dns, peer.port, "");
    submit_asking(&sender, " REQUIRETLS", &["carol@plain.lab.test"]);
    has(&the_report(&near), &["Status: 5.7.10\r\n"]);
    assert_eq!(peer.taken().len(), 0);
    assert!(
        peer.sessions()
            .iter()
            .all(|s| commands(s, "MAIL").is_empty())
    );
}

#[test]
fn without_direct_on_nothing_is_looked_up_or_sent() {
    let near = Scratch::new();
    let text = format!(
        "hostname mx.example.org\nlisten 127.0.0.1:0\nlisten-submission 127.0.0.1:0\nstore {}\n\
         domain example.org\nmailbox alice@example.org\npostmaster alice@example.org\nusers {}\n\
         tls-certificate {}\ntls-key {}\n",
        near.0.display(),
        near.0.join("users").display(),
        data("test-only-cert.pem"),
        data("test-only-key.pem"),
    );
    let server = Running::start(&text, &near.0);
    let mut session = authenticated(&server);
    session.say("MAIL FROM:<alice@example.org>\r\n", "250");
    session.say("RCPT TO:<carol@far.lab.test>\r\n", "550");
}

#[test]
fn nobody_unauthenticated_has_mail_sent_on() {
    let near = Scratch::new();
    let server = sender(&near, &one_exchanger(), 25, "");
    let mut stream = common::connect(server.addresses[0]);
    common::clear_reply(&mut stream);
    for (line, code) in [
        ("EHLO client.example.com\r\n", "250"),
        ("MAIL FROM:<alice@example.org>\r\n", "250"),
        ("RCPT TO:<carol@far.lab.test>\r\n", "550"),
    ] {
        stream.write_all(line.as_bytes()).unwrap();
        assert!(common::clear_reply(&mut stream).starts_with(code));
    }
}

#[test]
fn the_direct_settings_are_checked() {
    let base = "hostname mx.example.org\nlisten 127.0.0.1:0\nlisten-submission 127.0.0.1:0\nstore s\n\
                domain example.org\nmailbox alice@example.org\npostmaster alice@example.org\nusers u\n\
                tls-certificate c\ntls-key k\n";
    let full = "direct on\nqueue q\nrelay-ca ca\nresolver 127.0.0.1:53\n";
    let settings = Settings::parse(&format!("{base}{full}")).unwrap();
    let relay = settings.relay.unwrap();
    assert_eq!(relay.port, 25);
    let Route::Direct(direct) = relay.route else {
        panic!("not direct");
    };
    assert!(!direct.private);
    assert_eq!(direct.own.len(), 0);

    let problem = |lines: &str| {
        Settings::parse(&format!("{base}{lines}"))
            .unwrap_err()
            .problem
    };
    for smarthost in [
        "relay-host h.test",
        "relay-tls implicit",
        "relay-credentials f",
    ] {
        assert_eq!(
            problem(&format!("{full}{smarthost}\n")),
            Problem::Conflict("direct")
        );
    }
    assert_eq!(
        problem("direct on\nqueue q\nrelay-ca ca\n"),
        Problem::Missing("resolver")
    );
    assert_eq!(
        problem("direct on\nrelay-ca ca\nresolver 127.0.0.1:53\n"),
        Problem::Missing("queue")
    );
    assert_eq!(problem("direct-private on\n"), Problem::Missing("direct"));
    assert_eq!(
        problem("direct off\ndirect-address 192.0.2.1\n"),
        Problem::Missing("direct")
    );
    assert_eq!(problem("direct maybe\n"), Problem::BadValue);
    assert_eq!(
        problem("direct-address 192.0.2.1\ndirect-address 192.0.2.1\n"),
        Problem::Repeated
    );
}

#[test]
fn a_destination_that_fails_is_left_alone_and_others_are_not() {
    let closed = Script {
        greeting: Some("421 4.3.2 not now"),
        ..Script::default()
    };
    let down = Peer::start([127, 0, 0, 1], 0, closed);
    let up = Peer::start([127, 0, 0, 2], down.port, Script::default());
    let dns = lab(&[
        at("down.lab.test", [127, 0, 0, 1]),
        at("up.lab.test", [127, 0, 0, 2]),
    ]);
    let near = Scratch::new();
    let sender = sender(&near, &dns, down.port, "relay-retry 600\n");

    submit(&sender, &["carol@down.lab.test"]);
    until("the first attempt", || down.sessions().len() == 1);
    submit(&sender, &["dave@down.lab.test"]);
    submit(&sender, &["erin@up.lab.test"]);
    let queue = Queue::open(near.0.join("queue")).unwrap();
    until("two waiting", || {
        let ids = near.queued();
        ids.len() == 2
            && ids
                .iter()
                .all(|id| queue.envelope(id).is_ok_and(|e| e.attempts > 0))
    });
    assert_eq!(down.sessions().len(), 1);
    assert_eq!(up.taken().len(), 1);
}

#[test]
fn a_server_that_says_nothing_does_not_hold_up_other_domains() {
    // Takes connections and never greets.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let up = Peer::start([127, 0, 0, 2], port, Script::default());
    let held = Arc::new(Mutex::new(Vec::new()));
    let keep = Arc::clone(&held);
    thread::spawn(move || {
        for stream in silent.incoming() {
            keep.lock().unwrap().push(stream.unwrap());
        }
    });
    let dns = lab(&[
        at("silent.lab.test", [127, 0, 0, 1]),
        at("up.lab.test", [127, 0, 0, 2]),
    ]);
    let near = Scratch::new();
    let sender = sender(&near, &dns, port, "");

    submit(&sender, &["carol@silent.lab.test"]);
    until("the connection", || !held.lock().unwrap().is_empty());
    submit(&sender, &["dave@silent.lab.test"]);
    submit(&sender, &["erin@up.lab.test"]);
    until("delivery", || up.taken().len() == 1);
    // And one domain has one connection at a time.
    assert_eq!(held.lock().unwrap().len(), 1);
    // Stopping does not wait for the silent server.
    let started = Instant::now();
    drop(sender);
    assert!(started.elapsed() < Duration::from_secs(20));
}
