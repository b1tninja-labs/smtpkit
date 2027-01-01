//! TLS reports (RFC 8460) about direct delivery. The DNS, the exchangers, the policy host and the report host are
//! loopback servers made here; no name is looked up anywhere else and no mail leaves this machine.

mod common;
#[path = "../../smtpkit-resolver/tests/common/mod.rs"]
mod dns;
mod inflate;
mod pki;
mod world;

use std::net::{Ipv4Addr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dnskit::wire::{Rdata, Record};
use smtpkit::base64_decode;
use smtpkit::dkim::{VerifyOptions, verify};
use smtpkit::lookup::MemoryLookup;
use smtpkit_server::policy::{Problem, Settings};
use world::{
    Peer, PolicyHost, Running, Scratch, Script, at, far_server_with, mx, sender, sender_text,
    submit, until, waiting,
};

/// An authority of the tests and the certificates it issued.
struct Certificates {
    scratch: Scratch,
}

impl Certificates {
    fn new() -> Self {
        let scratch = Scratch::new();
        std::fs::write(scratch.path("anchor.pem"), pki::authority()).unwrap();
        for name in ["mail.lab.test", "tls.lab.test", "mta-sts.far.lab.test"] {
            std::fs::write(scratch.path(name), pki::issue(&[name])).unwrap();
        }
        Self { scratch }
    }

    fn exchanger(store: &Scratch, certificate: &str) -> Running {
        far_server_with(
            store,
            "mail.lab.test",
            "far.lab.test",
            certificate,
            &common::data("relay-test-only-key.pem"),
        )
    }

    fn verified(&self, store: &Scratch) -> Running {
        Self::exchanger(store, &self.scratch.path("mail.lab.test"))
    }

    fn host(&self, name: &str, status: &'static str, body: &str) -> PolicyHost {
        PolicyHost::start(
            &self.scratch.path(name),
            &common::data("relay-test-only-key.pem"),
            status,
            body,
        )
    }

    fn settings(&self) -> String {
        format!(
            "relay-ca {}\nrelay-retry 600\ndkim example.org sel {}\n\
             alias tlsrpt@example.org alice@example.org\ntls-report tlsrpt@example.org\n",
            self.scratch.path("anchor.pem"),
            common::data("throwaway-dkim-key.pem"),
        )
    }
}

/// `far.lab.test` with its one exchanger, asking for reports at `rua`.
fn records(rua: &str) -> Vec<Record> {
    let txt = |name: &str, value: String| dns::record(name, Rdata::Txt(vec![value.into_bytes()]));
    vec![
        mx("far.lab.test", 10, "mail.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
        txt("_smtp._tls.far.lab.test", format!("v=TLSRPTv1; rua={rua}")),
        dns::record("tls.lab.test", Rdata::A(Ipv4Addr::LOCALHOST)),
        dns::record("mta-sts.far.lab.test", Rdata::A(Ipv4Addr::LOCALHOST)),
    ]
}

fn with_policy(rua: &str) -> Vec<Record> {
    let mut all = records(rua);
    all.push(dns::record(
        "_mta-sts.far.lab.test",
        Rdata::Txt(vec![b"v=STSv1; id=1;".to_vec()]),
    ));
    all
}

fn lab(records: &[Record]) -> dns::Server {
    dns::Server::zones(vec![dns::zone("lab.test", records)])
}

const ENFORCE: &str = "version: STSv1\r\nmode: enforce\r\nmx: mail.lab.test\r\nmax_age: 86400\r\n";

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

/// The JSON attached to a report message.
fn attached(message: &str) -> String {
    let (_, part) = message
        .split_once("Content-Type: application/tlsrpt+gzip")
        .unwrap_or_else(|| panic!("no attachment: {message}"));
    let (_, body) = part.split_once("\r\n\r\n").unwrap();
    let encoded: String = body
        .split("\r\n")
        .take_while(|line| !line.starts_with("--"))
        .collect();
    let packed = base64_decode(encoded.as_bytes()).unwrap();
    String::from_utf8(inflate::gunzip(&packed)).unwrap()
}

/// The fields signed by the one signature of `message` that verifies with the test key for `example.org`.
fn signed_fields(message: &str) -> Vec<String> {
    let mut dns = MemoryLookup::default();
    let public = include_str!("data/throwaway-dkim-key.pub").trim();
    dns.add_txt(
        "sel._domainkey.example.org",
        format!("v=DKIM1; k=rsa; p={public}"),
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let report = verify(message.as_bytes(), now, &VerifyOptions::default(), &mut dns).unwrap();
    let passed: Vec<_> = report
        .signatures
        .iter()
        .filter(|s| s.verdict == smtpkit::dkim::Verdict::Pass)
        .collect();
    let [signature] = passed[..] else {
        panic!("not signed once: {message}");
    };
    assert_eq!(signature.domain.as_deref(), Some("example.org"));
    signature.signed_fields.clone()
}

fn send_now(sender: &Running) {
    sender.reports.as_ref().unwrap().send_now();
}

#[test]
fn a_session_is_reported_by_mail_signed_and_the_report_is_not() {
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.verified(&far);
    let dns = lab(&records("mailto:carol@far.lab.test"));
    let port = other.addresses[0].port();
    let sender = sender(&near, &dns, port, &certificates.settings());
    submit(&sender, &["carol@far.lab.test"]);
    let arrived = || far.delivered("far.lab.test", "carol");
    until("delivery", || arrived().len() == 1);

    // The session is counted before the entry leaves the queue, and seen at the other end before that.
    until("empty queue", || near.queued().is_empty());
    send_now(&sender);
    until("report", || arrived().len() == 2);
    let report = arrived()
        .into_iter()
        .find(|m| m.contains("TLS-Report-Domain"))
        .unwrap();
    assert_eq!(field(&report, "TLS-Report-Domain"), "far.lab.test");
    assert_eq!(field(&report, "TLS-Report-Submitter"), "example.org");
    assert_eq!(field(&report, "From"), "tlsrpt@example.org");
    let signed = signed_fields(&report);
    for name in [
        "tls-report-domain",
        "tls-report-submitter",
        "subject",
        "from",
    ] {
        assert!(
            signed.iter().any(|f| f.eq_ignore_ascii_case(name)),
            "{name} in {signed:?}"
        );
    }
    let json = attached(&report);
    for wanted in [
        "\"policy-type\":\"no-policy-found\"",
        "\"policy-domain\":\"far.lab.test\"",
        "\"total-successful-session-count\":1",
        "\"total-failure-session-count\":0",
    ] {
        assert!(json.contains(wanted), "{wanted} not in {json}");
    }
    assert!(!json.contains("carol"), "{json}");

    // The session that carried the report is not counted, so there is nothing to report now.
    until("empty queue", || near.queued().is_empty());
    send_now(&sender);
    thread::sleep(Duration::from_millis(600));
    assert_eq!(arrived().len(), 2);
}

#[test]
fn a_server_without_starttls_is_reported() {
    let certificates = Certificates::new();
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let near = Scratch::new();
    let dns = lab(&records("mailto:alice@example.org"));
    let sender = sender(&near, &dns, peer.port, &certificates.settings());
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || peer.taken().len() == 1);
    until("empty queue", || near.queued().is_empty());

    send_now(&sender);
    until("report", || near.reports().len() == 1);
    let json = attached(&near.reports()[0]);
    for wanted in [
        "\"result-type\":\"starttls-not-supported\"",
        "\"receiving-mx-hostname\":\"mail.lab.test\"",
        "\"receiving-ip\":\"127.0.0.1\"",
        "\"total-failure-session-count\":1",
        "\"total-successful-session-count\":0",
    ] {
        assert!(json.contains(wanted), "{wanted} not in {json}");
    }
}

/// Under an enforced policy, an exchanger whose certificate does not verify: the message is held, and the report
/// goes to the same exchanger all the same.
#[test]
fn a_report_by_mail_is_delivered_whatever_the_policy_says() {
    let certificates = Certificates::new();
    let policy = certificates.host("mta-sts.far.lab.test", "200 OK", ENFORCE);
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = Certificates::exchanger(&far, &common::data("relay-test-only-cert.pem"));
    let dns = lab(&with_policy("mailto:carol@far.lab.test"));
    let port = other.addresses[0].port();
    let extra = format!(
        "{}mta-sts on\nmta-sts-port {}\n",
        certificates.settings(),
        policy.port
    );
    let sender = sender(&near, &dns, port, &extra);
    submit(&sender, &["carol@far.lab.test"]);
    waiting(&near);
    assert_eq!(far.delivered("far.lab.test", "carol").len(), 0);

    send_now(&sender);
    until("report", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    let json = attached(&far.delivered("far.lab.test", "carol")[0]);
    for wanted in [
        "\"policy-type\":\"sts\"",
        "\"mode: enforce\"",
        "\"mx-host\":[\"mail.lab.test\"]",
        "\"result-type\":\"certificate-not-trusted\"",
        "\"total-failure-session-count\":1",
    ] {
        assert!(json.contains(wanted), "{wanted} not in {json}");
    }
}

#[test]
fn a_policy_that_cannot_be_had_is_reported() {
    let certificates = Certificates::new();
    // The policy host shows a certificate for another name.
    let policy = certificates.host("tls.lab.test", "200 OK", ENFORCE);
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let near = Scratch::new();
    let dns = lab(&with_policy("mailto:alice@example.org"));
    let extra = format!(
        "{}mta-sts on\nmta-sts-port {}\n",
        certificates.settings(),
        policy.port
    );
    let sender = sender(&near, &dns, peer.port, &extra);
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || peer.taken().len() == 1);
    until("empty queue", || near.queued().is_empty());

    send_now(&sender);
    until("report", || near.reports().len() == 1);
    let json = attached(&near.reports()[0]);
    assert!(
        json.contains("\"result-type\":\"sts-webpki-invalid\""),
        "{json}"
    );
}

#[test]
fn a_report_is_posted_to_an_https_destination() {
    let certificates = Certificates::new();
    let host = certificates.host("tls.lab.test", "201 Created", "");
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.verified(&far);
    let dns = lab(&records(&format!("https://tls.lab.test:{}/v1", host.port)));
    let port = other.addresses[0].port();
    let sender = sender(&near, &dns, port, &certificates.settings());
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    until("empty queue", || near.queued().is_empty());
    send_now(&sender);
    until("post", || host.bodies().len() == 1);
    let request = host.requests()[0].to_ascii_lowercase();
    assert!(request.starts_with("post /v1 http/1.1\r\n"), "{request}");
    assert!(
        request.contains("content-type: application/tlsrpt+gzip\r\n"),
        "{request}"
    );
    let json = String::from_utf8(inflate::gunzip(&host.bodies()[0])).unwrap();
    assert!(
        json.contains("\"total-successful-session-count\":1"),
        "{json}"
    );
}

/// Eight URIs of one record, each as given.
fn eight(port: u16) -> String {
    let uris: Vec<String> = (0..8)
        .map(|i| format!("https://tls.lab.test:{port}/{i}"))
        .collect();
    uris.join(",")
}

#[test]
fn a_report_is_posted_to_no_more_than_two_uris_of_a_record() {
    let certificates = Certificates::new();
    let host = certificates.host("tls.lab.test", "201 Created", "");
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.verified(&far);
    let dns = lab(&records(&eight(host.port)));
    let port = other.addresses[0].port();
    let sender = sender(&near, &dns, port, &certificates.settings());
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    until("empty queue", || near.queued().is_empty());
    send_now(&sender);
    until("two posts", || host.bodies().len() == 2);
    // The stop sends whatever is left, so nothing more was waiting to go.
    drop(sender);
    assert_eq!(host.bodies().len(), 2);
}

/// A stranger names the destinations; ones that take a connection and say nothing must not hold up a stop.
#[test]
fn a_stop_does_not_wait_for_silent_report_hosts() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let https = silent.local_addr().unwrap().port();
    let held = Arc::new(Mutex::new(Vec::new()));
    let keep = Arc::clone(&held);
    thread::spawn(move || {
        for stream in silent.incoming() {
            keep.lock().unwrap().push(stream.unwrap());
        }
    });
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.verified(&far);
    let dns = lab(&records(&eight(https)));
    let port = other.addresses[0].port();
    let extra = format!("{}tls-report-stop-wait 2\n", certificates.settings());
    let sender = sender(&near, &dns, port, &extra);
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    until("empty queue", || near.queued().is_empty());
    let started = Instant::now();
    drop(sender);
    let took = started.elapsed();
    assert!(took < Duration::from_secs(8), "stop took {took:?}");
    assert_eq!(held.lock().unwrap().len(), 1);
}

#[test]
fn a_report_host_that_does_not_prove_its_name_is_sent_nothing() {
    let certificates = Certificates::new();
    let host = certificates.host("mta-sts.far.lab.test", "200 OK", "");
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.verified(&far);
    let dns = lab(&records(&format!("https://tls.lab.test:{}/v1", host.port)));
    let port = other.addresses[0].port();
    let sender = sender(&near, &dns, port, &certificates.settings());
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    until("empty queue", || near.queued().is_empty());
    send_now(&sender);
    thread::sleep(Duration::from_millis(1000));
    assert_eq!(host.requests().len(), 0);
}

#[test]
fn tls_report_belongs_to_direct_delivery_and_is_signed() {
    let near = Scratch::new();
    let dns = lab(&records("mailto:alice@example.org"));
    let certificates = Certificates::new();
    let good = sender_text(&near.0, &dns, 25, &certificates.settings());
    assert!(Settings::parse(&good).is_ok());
    let problem = |text: String| Settings::parse(&text).unwrap_err().problem;
    let without = |key: &str| {
        good.lines()
            .filter(|l| l.split(' ').next() != Some(key))
            .flat_map(|l| [l, "\n"])
            .collect::<String>()
    };
    assert_eq!(problem(without("dkim")), Problem::Missing("dkim"));
    let smarthost = without("direct")
        .replace("direct-private on\n", "")
        .replace("direct on\n", "")
        + "relay-host 127.0.0.1\n";
    assert_eq!(problem(smarthost), Problem::Missing("direct"));
}
