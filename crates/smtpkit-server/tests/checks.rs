//! SPF, DKIM, DMARC, ARC and `iprev` on arriving mail, over loopback: a server, a DNS server made with dnskit and a client.

#[path = "../../smtpkit-resolver/tests/common/mod.rs"]
mod dns;

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use cryptokit::rsa::RsaPrivateKey;
use dnskit::wire::{Rcode, Rdata, Record};
use smtpkit_dkim::arc::{ChainStatus, SealOptions, seal};
use smtpkit_dkim::{SignOptions, sign};
use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::{Problem, Settings};
use smtpkit_server::store::DirStore;

const KEY: &str = include_str!("../../smtpkit-dkim/tests/data/throwaway-rsa2048.txt");
const LETTER: &str = "Subject: hello\r\nFrom: <a@lab.test>\r\n\r\nHi.\r\n";

fn value(name: &str) -> &'static str {
    KEY.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .expect("value in the key file")
}

fn octets(name: &str) -> Vec<u8> {
    let text = value(name);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn key() -> RsaPrivateKey {
    RsaPrivateKey::from_be_bytes(&octets("n"), &octets("e"), &octets("d")).unwrap()
}

/// `letter` with an ARC set of `lab.test` in front, as a forwarder that found no chain on it would add.
fn sealed(letter: &str) -> String {
    let results = "forwarder.lab.test; dmarc=pass header.from=other.test";
    let options = SealOptions::new("lab.test", "sel", results, ChainStatus::None);
    let set = seal(letter.as_bytes(), &key(), &options).unwrap();
    format!("{set}{letter}")
}

fn signed(letter: &str) -> String {
    let key = key();
    let field = sign(
        letter.as_bytes(),
        &key,
        &SignOptions::new("lab.test", "sel"),
    )
    .unwrap();
    format!("{field}{letter}")
}

fn txt(owner: &str, text: &str) -> Record {
    let strings = text.as_bytes().chunks(255).map(<[u8]>::to_vec).collect();
    dns::record(owner, Rdata::Txt(strings))
}

/// `lab.test` lists the loopback address and signs; `other.test` lists somewhere else. Both publish `p=reject`. The
/// loopback address and `mail.lab.test` name each other.
fn zones() -> dns::Server {
    let key = format!("v=DKIM1; k=rsa; p={}", value("spki"));
    let back = dns::record(
        "1.0.0.127.in-addr.arpa",
        Rdata::Ptr(dns::name("mail.lab.test")),
    );
    let reverse = dns::zone("127.in-addr.arpa", &[back]);
    let forward = dns::zone(
        "test",
        &[
            dns::record("mail.lab.test", Rdata::A(Ipv4Addr::LOCALHOST)),
            txt("lab.test", "v=spf1 ip4:127.0.0.1 -all"),
            txt("sel._domainkey.lab.test", &key),
            txt("_dmarc.lab.test", "v=DMARC1; p=reject"),
            txt("other.test", "v=spf1 ip4:192.0.2.1 -all"),
            txt("_dmarc.other.test", "v=DMARC1; p=reject"),
        ],
    );
    dns::Server::zones(vec![forward, reverse])
}

struct Running {
    store: PathBuf,
    address: SocketAddr,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

fn settings_text(store: &std::path::Path, extra: &str) -> String {
    format!(
        "hostname mx.example.org\nlisten 127.0.0.1:0\nstore {}\ndomain example.org\n\
         mailbox alice@example.org\npostmaster alice@example.org\n{extra}",
        store.display()
    )
}

impl Running {
    fn start(extra: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let store = std::env::temp_dir().join(format!(
            "smtpkit-checks-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&store);
        std::fs::create_dir_all(&store).unwrap();
        let settings = Settings::parse(&settings_text(&store, extra)).unwrap();
        let delivery = Arc::new(DirStore::open(store.clone()).unwrap());
        let host = Host::bind(settings, delivery).unwrap();
        let address = host.local_addrs().unwrap()[0];
        let stop = host.stop_handle();
        Self {
            store,
            address,
            stop,
            thread: Some(thread::spawn(move || host.run())),
        }
    }

    /// Send `letter` from `from` and give the reply to the data.
    fn send(&self, from: &str, letter: &str) -> String {
        let stream = TcpStream::connect(self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(90)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        let reply = |reader: &mut BufReader<TcpStream>| loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0, "closed");
            if line.as_bytes().get(3) != Some(&b'-') {
                break line;
            }
        };
        assert!(reply(&mut reader).starts_with("220"));
        for command in [
            "EHLO mail.lab.test\r\n",
            &format!("MAIL FROM:<{from}>\r\n"),
            "RCPT TO:<alice@example.org>\r\n",
            "DATA\r\n",
        ] {
            reader.get_mut().write_all(command.as_bytes()).unwrap();
            let got = reply(&mut reader);
            assert!(got.starts_with(['2', '3']), "{command:?} gave {got:?}");
        }
        reader
            .get_mut()
            .write_all(format!("{letter}.\r\n").as_bytes())
            .unwrap();
        reply(&mut reader)
    }

    fn delivered(&self) -> Vec<String> {
        let new = self.store.join("example.org/alice/new");
        let Ok(entries) = std::fs::read_dir(new) else {
            return Vec::new();
        };
        entries
            .map(|e| String::from_utf8(std::fs::read(e.unwrap().path()).unwrap()).unwrap())
            .collect()
    }

    /// The one delivered message.
    fn only(&self) -> String {
        let mut all = self.delivered();
        assert_eq!(all.len(), 1);
        all.remove(0)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(&self.store);
    }
}

/// The unfolded `Authentication-Results` fields of a message.
fn results(message: &str) -> Vec<String> {
    let header = message.split("\r\n\r\n").next().unwrap();
    header
        .replace("\r\n\t", " ")
        .replace("\r\n ", " ")
        .lines()
        .filter(|l| l.starts_with("Authentication-Results:"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

#[test]
fn arriving_mail_is_checked_and_the_results_stand_above_the_trace_field() {
    let dns = zones();
    let server = Running::start(&format!("resolver {}\n", dns.address));
    assert!(
        server
            .send("a@lab.test", &signed(LETTER))
            .starts_with("250")
    );
    let message = server.only();
    assert_eq!(
        results(&message),
        [
            "Authentication-Results: mx.example.org; spf=none smtp.helo=mail.lab.test; \
          spf=pass smtp.mailfrom=lab.test; \
          dkim=pass header.d=lab.test header.s=sel header.a=rsa-sha256; \
          dmarc=pass header.from=lab.test; \
          arc=none; \
          iprev=pass policy.iprev=127.0.0.1"
        ]
    );
    let at = |name| message.find(name).unwrap();
    assert!(at("Return-Path:") < at("Authentication-Results:"));
    assert!(at("Authentication-Results:") < at("Received:"));
}

#[test]
fn a_dmarc_failure_is_recorded_and_the_mail_kept_unless_the_settings_say_reject() {
    let letter = "From: <a@other.test>\r\nSubject: s\r\n\r\nHi.\r\n";
    let dns = zones();

    let records = Running::start(&format!("resolver {}\n", dns.address));
    assert!(records.send("a@other.test", letter).starts_with("250"));
    let found = results(&records.only());
    assert!(
        found[0].contains("spf=fail smtp.mailfrom=other.test"),
        "{found:?}"
    );
    assert!(found[0].contains("dkim=none"), "{found:?}");
    assert!(
        found[0].contains("dmarc=fail (p=reject) header.from=other.test"),
        "{found:?}"
    );

    let refuses = Running::start(&format!("resolver {}\ndmarc reject\n", dns.address));
    assert!(
        refuses
            .send("a@other.test", letter)
            .starts_with("550 5.7.1")
    );
    assert_eq!(refuses.delivered(), Vec::<String>::new());
    // What passes is still taken.
    assert!(
        refuses
            .send("a@lab.test", &signed(LETTER))
            .starts_with("250")
    );
}

#[test]
fn an_arc_chain_is_recorded_and_does_not_override_dmarc() {
    let letter = sealed("From: <a@other.test>\r\nSubject: s\r\n\r\nHi.\r\n");
    let dns = zones();

    let records = Running::start(&format!("resolver {}\n", dns.address));
    assert!(records.send("a@other.test", &letter).starts_with("250"));
    let found = results(&records.only());
    assert!(found[0].contains("dmarc=fail (p=reject)"), "{found:?}");
    assert!(
        found[0].contains("; arc=pass smtp.remote-ip=127.0.0.1 header.oldest-pass=0; iprev=pass "),
        "{found:?}"
    );

    // A passing chain is not a reason to take what the author domain says to refuse.
    let refuses = Running::start(&format!("resolver {}\ndmarc reject\n", dns.address));
    assert!(
        refuses
            .send("a@other.test", &letter)
            .starts_with("550 5.7.1")
    );
    assert_eq!(refuses.delivered(), Vec::<String>::new());

    // A chain that fails is recorded, and is no reason to refuse either.
    let broken = sealed(&signed(LETTER)).replace("Hi.", "Ho.");
    assert!(records.send("a@other.test", &broken).starts_with("250"));
    assert!(
        records.delivered().iter().any(|m| results(m)[0].contains(
            "; arc=fail (message signature: body hash did not verify) smtp.remote-ip=127.0.0.1; iprev="
        )),
        "{:?}",
        records.delivered()
    );
}

#[test]
fn rejecting_covers_a_second_from_field() {
    let letter = "From: <a@lab.test>\r\nFrom: <b@other.test>\r\n\r\nHi.\r\n";
    let dns = zones();
    let refuses = Running::start(&format!("resolver {}\ndmarc reject\n", dns.address));
    assert!(refuses.send("a@lab.test", letter).starts_with("550 5.7.1"));
}

#[test]
fn a_resolver_that_does_not_answer_is_recorded_and_the_mail_is_taken() {
    // A port nothing listens on.
    let nobody = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let server = Running::start(&format!("resolver {nobody}\ndmarc reject\n"));
    assert!(server.send("a@other.test", LETTER).starts_with("250"));
    let found = results(&server.only());
    assert!(found[0].contains("spf=temperror"), "{found:?}");
    assert!(found[0].contains("dmarc=temperror"), "{found:?}");
}

#[test]
fn results_claiming_this_host_are_removed_with_or_without_checks() {
    let forged = "Authentication-Results: mx.example.org; dmarc=pass header.from=bank.test\r\n\
                  Authentication-Results: mx.elsewhere.test; spf=pass\r\n";
    let dns = zones();
    for extra in [String::new(), format!("resolver {}\n", dns.address)] {
        let checked = !extra.is_empty();
        let server = Running::start(&extra);
        let letter = format!("{forged}{LETTER}");
        assert!(server.send("a@lab.test", &letter).starts_with("250"));
        let message = server.only();
        assert!(!message.contains("bank.test"), "{message}");
        assert!(message.contains("mx.elsewhere.test; spf=pass"), "{message}");
        assert_eq!(results(&message).len(), 1 + usize::from(checked));
    }
}

#[test]
fn check_settings() {
    let store = std::env::temp_dir();
    let parse = |extra| Settings::parse(&settings_text(&store, extra));
    assert_eq!(parse("").unwrap().checks, None);
    let checks = parse("resolver 127.0.0.1:53\nresolver [::1]:53\n")
        .unwrap()
        .checks
        .unwrap();
    assert_eq!(checks.resolvers.len(), 2);
    assert!(!checks.reject);
    let problem = |extra| parse(extra).unwrap_err().problem;
    assert_eq!(problem("dmarc reject\n"), Problem::Missing("resolver"));
    assert_eq!(problem("resolver 127.0.0.1:0\n"), Problem::BadValue);
    assert_eq!(problem("resolver 0.0.0.0:53\n"), Problem::BadValue);
    assert_eq!(problem("resolver nameserver\n"), Problem::BadValue);
    assert_eq!(
        problem("resolver 127.0.0.1:53\ndmarc enforce\n"),
        Problem::BadValue
    );
}

#[test]
fn a_lookup_that_failed_is_not_made_again_for_the_next_message() {
    let broken = dns::Server::start(|query, _| {
        let failed = dns::response(query, Rcode::SERVFAIL, Vec::new());
        vec![dns::encode(&failed)]
    });
    let server = Running::start(&format!("resolver {}\n", broken.address));
    assert!(server.send("a@lab.test", LETTER).starts_with("250"));
    let asked = broken.seen().len();
    assert!(asked > 0);
    assert!(server.send("a@lab.test", LETTER).starts_with("250"));
    assert_eq!(broken.seen().len(), asked);
}
