//! What the direct delivery tests share: a sending server, scripted and real exchangers, a policy host and a
//! loopback DNS. No name is looked up anywhere else and no mail leaves this machine.

#![allow(dead_code)] // Each test binary uses its own part.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use dnskit::wire::Rdata;
use smtpkit::base64_encode;
use smtpkit_server::Account;
use smtpkit_server::auth::users_line;
use smtpkit_server::driver::{Host, ReportHandle, StopHandle};
use smtpkit_server::policy::Settings;
use smtpkit_server::queue::Queue;
use smtpkit_server::store::DirStore;
use smtpkit_server::tls::Identity;

use crate::common::{Secured, data, start_tls};
use crate::dns;

const PASSWORD: &str = "alice test password";
pub const BODY: &str =
    "Subject: a test\r\nFrom: alice@example.org\r\n\r\nthe body, kept private\r\n";

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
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

    pub fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }

    pub fn delivered(&self, domain: &str, local: &str) -> Vec<String> {
        let new = self.0.join(domain).join(local).join("new");
        let Ok(entries) = std::fs::read_dir(new) else {
            return Vec::new();
        };
        entries
            .map(|e| String::from_utf8(std::fs::read(e.unwrap().path()).unwrap()).unwrap())
            .collect()
    }

    /// The reports the submitter has.
    pub fn reports(&self) -> Vec<String> {
        self.delivered("example.org", "alice")
    }

    pub fn queued(&self) -> Vec<String> {
        Queue::open(self.0.join("queue")).unwrap().ids().unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Running {
    pub addresses: Vec<SocketAddr>,
    /// Sends aggregate reports now, where the server makes any.
    pub reports: Option<ReportHandle>,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    pub fn start(text: &str, store: &Path) -> Self {
        let settings = Settings::parse(text).unwrap();
        let host = Host::bind(settings, Arc::new(DirStore::open(store).unwrap())).unwrap();
        Self {
            addresses: host.local_addrs().unwrap(),
            reports: host.report_handle(),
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
pub fn sender_text(store: &Path, dns: &dns::Server, port: u16, extra: &str) -> String {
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

pub fn sender(store: &Scratch, dns: &dns::Server, port: u16, extra: &str) -> Running {
    Running::start(&sender_text(&store.0, dns, port, extra), &store.0)
}

/// A second server of this crate, the exchanger of `domain`, on a port of its own choosing.
pub fn far_server(store: &Scratch, hostname: &str, domain: &str) -> Running {
    far_server_with(
        store,
        hostname,
        domain,
        &data("relay-test-only-cert.pem"),
        &data("relay-test-only-key.pem"),
    )
}

/// [`far_server`] with a certificate and key of the caller's.
pub fn far_server_with(
    store: &Scratch,
    hostname: &str,
    domain: &str,
    certificate: &str,
    key: &str,
) -> Running {
    let text = format!(
        "hostname {hostname}\nlisten 127.0.0.1:0\nstore {}\ndomain {domain}\nmailbox carol@{domain}\n\
         postmaster carol@{domain}\ntls-certificate {certificate}\ntls-key {key}\n",
        store.0.display(),
    );
    Running::start(&text, &store.0)
}

pub fn authenticated(sender: &Running) -> Secured {
    let mut session = start_tls(sender.addresses[1]);
    session.say("EHLO client.example.com\r\n", "250");
    let response = base64_encode(format!("\0alice@example.org\0{PASSWORD}").as_bytes());
    session.say(&format!("AUTH PLAIN {response}\r\n"), "235");
    session
}

pub fn submit_asking(sender: &Running, mail: &str, recipients: &[&str]) {
    let mut session = authenticated(sender);
    session.say(&format!("MAIL FROM:<alice@example.org>{mail}\r\n"), "250");
    for to in recipients {
        session.say(&format!("RCPT TO:<{to}>\r\n"), "250");
    }
    session.say("DATA\r\n", "354");
    session.say(&format!("{BODY}.\r\n"), "250");
}

pub fn submit(sender: &Running, recipients: &[&str]) {
    submit_asking(sender, "", recipients);
}

pub fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(60), "no {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// The one report the submitter gets, once nothing is left to send.
pub fn the_report(store: &Scratch) -> String {
    until("report", || !store.reports().is_empty());
    until("empty queue", || store.queued().is_empty());
    let mut reports = store.reports();
    assert_eq!(reports.len(), 1, "{reports:?}");
    reports.remove(0)
}

pub fn has(report: &str, wanted: &[&str]) {
    for wanted in wanted {
        assert!(report.contains(wanted), "{wanted:?} not in {report}");
    }
}

pub fn mx(owner: &str, preference: u16, exchange: &str) -> dnskit::wire::Record {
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

pub fn at(owner: &str, address: [u8; 4]) -> dnskit::wire::Record {
    dns::record(owner, Rdata::A(Ipv4Addr::from(address)))
}

/// The DNS of `lab.test`: what the tests send to.
pub fn lab(records: &[dnskit::wire::Record]) -> dns::Server {
    dns::Server::zones(vec![dns::zone("lab.test", records)])
}

/// `mail.lab.test`, at 127.0.0.1, is the only exchanger of `far.lab.test`.
pub fn one_exchanger() -> dns::Server {
    lab(&[
        mx("far.lab.test", 10, "mail.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
    ])
}

/// How a scripted exchanger behaves.
#[derive(Clone, Copy, Default)]
pub struct Script {
    /// The greeting, without CR LF.
    pub greeting: Option<&'static str>,
    /// Offer `STARTTLS`, accept it, and then answer the handshake with rubbish.
    pub broken_tls: bool,
    /// The reply to a `RCPT` whose line contains the first part, this many times.
    pub refuse: Option<(&'static str, &'static str, usize)>,
}

/// A scripted exchanger: what each connection said, one list of command lines each.
pub struct Peer {
    pub port: u16,
    sessions: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Peer {
    pub fn start(address: [u8; 4], port: u16, script: Script) -> Self {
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

    pub fn sessions(&self) -> Vec<Vec<String>> {
        self.sessions.lock().unwrap().clone()
    }

    /// The sessions that got as far as the content.
    pub fn taken(&self) -> Vec<Vec<String>> {
        let mut all = self.sessions();
        all.retain(|s| s.iter().any(|l| l == "."));
        all
    }
}

pub fn serve(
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
            let _ = input.read(&mut rest);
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

pub fn commands<'a>(session: &'a [String], verb: &str) -> Vec<&'a str> {
    session
        .iter()
        .map(String::as_str)
        .filter(|l| l.starts_with(verb))
        .collect()
}

/// Wait until a queued message has been tried.
pub fn waiting(store: &Scratch) {
    let queue = Queue::open(store.0.join("queue")).unwrap();
    until("an attempt", || {
        store
            .queued()
            .iter()
            .any(|id| queue.envelope(id).is_ok_and(|e| e.attempts > 0))
    });
}

/// A loopback HTTPS server answering every request the same way, and what it was asked.
pub struct PolicyHost {
    pub port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

/// Where the header section of `request` ends and how long the body it announces is.
fn framing(request: &[u8]) -> Option<(usize, usize)> {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    Some((end, length))
}

impl PolicyHost {
    /// `status` is the rest of the status line, further header lines included.
    pub fn start(certificate: &str, key: &str, status: &str, body: &str) -> Self {
        let identity = Identity::load(Path::new(certificate), Path::new(key)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&requests);
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let kept_bodies = Arc::clone(&bodies);
        let answer = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut tls = identity.session().unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 4096];
                let whole = |r: &[u8]| framing(r).is_some_and(|(end, n)| r.len() >= end + n);
                while !whole(&request) {
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let received = tls.receive(&buffer[..n]);
                    request.extend(received.plaintext);
                    let _ = stream.write_all(&tls.take_output());
                    if received.closed {
                        break;
                    }
                }
                if whole(&request) {
                    let (end, _) = framing(&request).unwrap();
                    kept_bodies.lock().unwrap().push(request.split_off(end));
                    let request = String::from_utf8_lossy(&request).into_owned();
                    kept.lock().unwrap().push(request);
                    let _ = tls.send(answer.as_bytes());
                    tls.close();
                    let _ = stream.write_all(&tls.take_output());
                }
            }
        });
        Self {
            port,
            requests,
            bodies,
        }
    }

    /// The bodies of the requests.
    pub fn bodies(&self) -> Vec<Vec<u8>> {
        self.bodies.lock().unwrap().clone()
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}
