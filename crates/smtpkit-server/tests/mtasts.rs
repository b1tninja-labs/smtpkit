//! Direct delivery under MTA-STS (RFC 8461). The DNS, the policy host and the exchangers are loopback servers made
//! here; no name is looked up anywhere else and no mail leaves this machine.

mod common;
#[path = "../../smtpkit-resolver/tests/common/mod.rs"]
mod dns;
mod pki;
mod world;

use std::net::{Ipv4Addr, TcpListener};
use std::thread;
use std::time::{Duration, SystemTime};

use dnskit::wire::{Rdata, Record};
use smtpkit::{MailDsn, RcptDsn};
use smtpkit_server::policy::{Problem, Route, Settings};
use smtpkit_server::queue::{Envelope, Queue, Queued};
use world::{
    Peer, PolicyHost, Running, Scratch, Script, at, commands, far_server_with, mx, sender, submit,
    submit_asking, the_report, until, waiting,
};

/// An authority of the tests, the certificate of the policy host and that of the exchanger.
struct Certificates {
    scratch: Scratch,
    policy_host: (String, String),
}

impl Certificates {
    fn new() -> Self {
        let scratch = Scratch::new();
        let anchor = scratch.path("anchor.pem");
        let host = scratch.path("policy-host.pem");
        let exchanger = scratch.path("exchanger.pem");
        let authority = pki::authority();
        std::fs::write(&anchor, &authority).unwrap();
        std::fs::write(&host, pki::issue(&["mta-sts.far.lab.test"])).unwrap();
        std::fs::write(&exchanger, pki::issue(&["mail.lab.test"])).unwrap();
        Self {
            scratch,
            policy_host: (host, common::data("relay-test-only-key.pem")),
        }
    }

    fn anchor(&self) -> String {
        self.scratch.path("anchor.pem")
    }

    /// The exchanger of `far.lab.test`, with a certificate that verifies.
    fn exchanger(&self, store: &Scratch) -> Running {
        far_server_with(
            store,
            "mail.lab.test",
            "far.lab.test",
            &self.scratch.path("exchanger.pem"),
            &common::data("relay-test-only-key.pem"),
        )
    }

    fn policy_host(&self, status: &'static str, body: &str) -> PolicyHost {
        PolicyHost::start(&self.policy_host.0, &self.policy_host.1, status, body)
    }

    fn settings(&self, policy: &PolicyHost) -> String {
        format!(
            "mta-sts on\nmta-sts-port {}\nrelay-ca {}\n",
            policy.port,
            self.anchor()
        )
    }
}

fn body(mode: &str, pattern: &str) -> String {
    format!("version: STSv1\r\nmode: {mode}\r\nmx: {pattern}\r\nmax_age: 86400\r\n")
}

fn records() -> Vec<Record> {
    vec![
        mx("far.lab.test", 10, "mail.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
    ]
}

fn published() -> Vec<Record> {
    let mut all = records();
    all.push(dns::record(
        "_mta-sts.far.lab.test",
        Rdata::Txt(vec![b"v=STSv1; id=1;".to_vec()]),
    ));
    all.push(dns::record(
        "mta-sts.far.lab.test",
        Rdata::A(Ipv4Addr::LOCALHOST),
    ));
    all
}

/// The record says `id=2` and the exchanger has moved: what a domain publishes when it changes its policy.
fn moved() -> Vec<Record> {
    vec![
        mx("far.lab.test", 10, "new.lab.test"),
        at("new.lab.test", [127, 0, 0, 1]),
        dns::record(
            "_mta-sts.far.lab.test",
            Rdata::Txt(vec![b"v=STSv1; id=2;".to_vec()]),
        ),
        dns::record("mta-sts.far.lab.test", Rdata::A(Ipv4Addr::LOCALHOST)),
    ]
}

/// A policy of `mode` is kept, then a newer one is announced that cannot be fetched.
fn stale_policy_holds(mode: &str) {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body(mode, "mail.lab.test"));
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far);
    let port = other.addresses[0].port();
    {
        let dns = lab(&published());
        let sender = sender(&near, &dns, port, &certificates.settings(&policy));
        submit(&sender, &["carol@far.lab.test"]);
        until("delivery", || {
            far.delivered("far.lab.test", "carol").len() == 1
        });
        until("empty queue", || near.queued().is_empty());
    }
    // Nothing listens here any more.
    let gone = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let extra = format!(
        "relay-retry 600\nmta-sts on\nmta-sts-port {gone}\nrelay-ca {}\n",
        certificates.anchor()
    );
    let dns = lab(&moved());
    let sender = sender(&near, &dns, port, &extra);
    submit_asking(&sender, " REQUIRETLS", &["carol@far.lab.test"]);
    waiting(&near);
    assert_eq!(near.reports().len(), 0, "{:?}", near.reports());
}

/// RFC 8461 section 5.1: nothing is failed for good while a newer policy is announced.
#[test]
fn a_stale_policy_fails_nothing_for_good_while_a_newer_one_is_announced() {
    stale_policy_holds("enforce");
    stale_policy_holds("none");
}

/// A stranger publishes where DMARC reports go, so what is met on the way there takes up no room among the policies.
#[test]
fn the_policy_of_a_dmarc_report_destination_is_applied_and_not_kept() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("enforce", "mail.lab.test"));
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far);
    let queue = Queue::open(near.0.join("queue")).unwrap();
    let envelope = Envelope {
        from: Some("alice@example.org".into()),
        owner: "alice@example.org".into(),
        queued: SystemTime::now(),
        attempts: 0,
        next: SystemTime::now(),
        dsn: MailDsn::default(),
        recipients: vec![Queued {
            address: "carol@far.lab.test".into(),
            dsn: RcptDsn::default(),
        }],
        delayed: true,
        requiretls: false,
    };
    let message = b"Subject: a report\r\n\r\nnothing\r\n";
    let staged = queue.stage("dmarc-1", &[message]).unwrap();
    staged.commit(&envelope).unwrap();
    let dns = lab(&published());
    let _sender = sender(
        &near,
        &dns,
        other.addresses[0].port(),
        &certificates.settings(&policy),
    );
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    assert_eq!(policy.requests().len(), 1);
    let kept = std::fs::read_dir(near.0.join("queue").join("mta-sts")).unwrap();
    assert_eq!(kept.count(), 0);
}

/// The greeting comes before TLS, so anybody on the path writes it. Under `enforce` it must not end the message.
#[test]
fn a_greeting_with_this_hosts_name_ends_nothing_that_an_enforced_policy_protects() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("enforce", "mail.lab.test"));
    let script = Script {
        greeting: Some("220 mx.example.org ESMTP"),
        ..Script::default()
    };
    let peer = Peer::start([127, 0, 0, 1], 0, script);
    let near = Scratch::new();
    let extra = format!("relay-retry 600\n{}", certificates.settings(&policy));
    let dns = lab(&published());
    let sender = sender(&near, &dns, peer.port, &extra);
    submit(&sender, &["carol@far.lab.test"]);
    held(&near, &peer);
}

fn lab(records: &[Record]) -> dns::Server {
    dns::Server::zones(vec![dns::zone("lab.test", records)])
}

/// The message stays in the queue, tried, with nothing reported and nothing of it said to `peer`.
fn held(near: &Scratch, peer: &Peer) {
    waiting(near);
    assert_eq!(near.reports().len(), 0);
    assert!(
        peer.sessions()
            .iter()
            .all(|s| commands(s, "MAIL").is_empty()),
        "{:?}",
        peer.sessions()
    );
}

#[test]
fn an_enforced_policy_is_fetched_once_and_delivery_is_verified() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("enforce", "mail.lab.test"));
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far);
    let dns = lab(&published());
    let port = other.addresses[0].port();
    let sender = sender(&near, &dns, port, &certificates.settings(&policy));

    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 2
    });

    let requests = policy.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].starts_with("GET /.well-known/mta-sts.txt HTTP/1.1\r\n"));
    assert!(requests[0].contains("mta-sts.far.lab.test"), "{requests:?}");
}

/// Under `enforce` with the policy `body`, the message is held from the plain peer.
fn enforced_holds(pattern: &str) {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("enforce", pattern));
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let near = Scratch::new();
    let extra = format!("relay-retry 600\n{}", certificates.settings(&policy));
    let sender = sender(&near, &lab(&published()), peer.port, &extra);
    submit(&sender, &["carol@far.lab.test"]);
    held(&near, &peer);
    assert_eq!(policy.requests().len(), 1);
}

#[test]
fn an_enforced_policy_keeps_mail_from_an_exchanger_without_tls() {
    enforced_holds("mail.lab.test");
}

#[test]
fn an_enforced_policy_keeps_mail_from_an_exchanger_it_does_not_name() {
    enforced_holds("*.example.test");
}

#[test]
fn an_enforced_policy_keeps_mail_from_a_certificate_that_does_not_verify() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("enforce", "mail.lab.test"));
    let (near, far) = (Scratch::new(), Scratch::new());
    // Of another authority, and for other names.
    let other = far_server_with(
        &far,
        "mail.lab.test",
        "far.lab.test",
        &common::data("relay-test-only-cert.pem"),
        &common::data("relay-test-only-key.pem"),
    );
    let extra = format!("relay-retry 600\n{}", certificates.settings(&policy));
    let sender = sender(&near, &lab(&published()), other.addresses[0].port(), &extra);
    submit(&sender, &["carol@far.lab.test"]);
    waiting(&near);
    assert_eq!(far.delivered("far.lab.test", "carol").len(), 0);
}

#[test]
fn a_testing_policy_holds_nothing_back() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("testing", "*.example.test"));
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let near = Scratch::new();
    let sender = sender(
        &near,
        &lab(&published()),
        peer.port,
        &certificates.settings(&policy),
    );
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || peer.taken().len() == 1);
    assert_eq!(policy.requests().len(), 1);
}

/// The policy cannot be had, and never was: delivery is as to a domain without one.
fn as_without(policy: &PolicyHost, certificates: &Certificates, extra: &str) {
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let near = Scratch::new();
    let extra = format!("{extra}{}", certificates.settings(policy));
    let sender = sender(&near, &lab(&published()), peer.port, &extra);
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || peer.taken().len() == 1);
}

#[test]
fn a_redirect_is_not_followed() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host(
        "301 Moved Permanently\r\nLocation: /elsewhere",
        &body("enforce", "mail.lab.test"),
    );
    as_without(&policy, &certificates, "");
    assert_eq!(policy.requests().len(), 1);
}

#[test]
fn a_policy_from_a_host_with_another_name_is_not_believed() {
    let certificates = Certificates::new();
    // The exchanger's certificate, on the policy host.
    let policy = PolicyHost::start(
        &certificates.scratch.path("exchanger.pem"),
        &common::data("relay-test-only-key.pem"),
        "200 OK",
        &body("enforce", "mail.lab.test"),
    );
    as_without(&policy, &certificates, "");
    assert_eq!(policy.requests().len(), 0);
}

#[test]
fn a_policy_hosts_revocation_is_asked_about() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("enforce", "mail.lab.test"));
    // Its certificate names no CRL, so under `require` its status cannot be had.
    as_without(&policy, &certificates, "relay-revocation require\n");
}

#[test]
fn a_kept_policy_applies_after_a_restart_when_it_can_no_longer_be_had() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("enforce", "mail.lab.test"));
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far);
    {
        let sender = sender(
            &near,
            &lab(&published()),
            other.addresses[0].port(),
            &certificates.settings(&policy),
        );
        submit(&sender, &["carol@far.lab.test"]);
        until("delivery", || {
            far.delivered("far.lab.test", "carol").len() == 1
        });
        until("empty queue", || near.queued().is_empty());
    }
    // Neither record nor policy host any more, and the exchanger offers no TLS.
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let extra = format!("relay-retry 600\n{}", certificates.settings(&policy));
    let sender = sender(&near, &lab(&records()), peer.port, &extra);
    submit(&sender, &["carol@far.lab.test"]);
    held(&near, &peer);
}

#[test]
fn a_policy_vouches_for_the_exchanger_of_a_message_that_requires_tls() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("enforce", "mail.lab.test"));
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far);
    let sender = sender(
        &near,
        &lab(&published()),
        other.addresses[0].port(),
        &certificates.settings(&policy),
    );
    submit_asking(&sender, " REQUIRETLS", &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    assert_eq!(near.reports().len(), 0);
}

#[test]
fn a_message_that_requires_tls_does_not_go_to_an_exchanger_the_policy_omits() {
    let certificates = Certificates::new();
    let policy = certificates.policy_host("200 OK", &body("testing", "*.example.test"));
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let near = Scratch::new();
    let sender = sender(
        &near,
        &lab(&published()),
        peer.port,
        &certificates.settings(&policy),
    );
    submit_asking(&sender, " REQUIRETLS", &["carol@far.lab.test"]);
    assert!(the_report(&near).contains("Status: 5.7.30\r\n"));
    thread::sleep(Duration::from_millis(100));
    assert_eq!(peer.sessions().len(), 0);
}

#[test]
fn mta_sts_belongs_to_direct_delivery() {
    let base = "hostname mx.example.org\nlisten 127.0.0.1:0\nlisten-submission 127.0.0.1:0\nstore s\n\
                domain example.org\nmailbox alice@example.org\npostmaster alice@example.org\nusers u\n\
                tls-certificate c\ntls-key k\n";
    let full = "direct on\nqueue q\nrelay-ca ca\nresolver 127.0.0.1:53\n";
    let port = |lines: &str| {
        let settings = Settings::parse(&format!("{base}{full}{lines}")).unwrap();
        let Route::Direct(direct) = settings.relay.unwrap().route else {
            panic!("not direct");
        };
        direct.mta_sts
    };
    assert_eq!(port(""), None);
    assert_eq!(port("mta-sts off\n"), None);
    assert_eq!(port("mta-sts on\n"), Some(443));

    let problem = |lines: &str| {
        Settings::parse(&format!("{base}{lines}"))
            .unwrap_err()
            .problem
    };
    assert_eq!(problem("mta-sts on\n"), Problem::Missing("direct"));
    assert_eq!(
        problem(&format!("{full}mta-sts-port 8443\n")),
        Problem::Missing("mta-sts")
    );
}
