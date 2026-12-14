//! Direct delivery under DANE (RFC 7672). The resolver is a loopback server that sets the `AD` bit for the names it
//! is told are signed, standing in for a validating resolver; the exchangers are loopback servers made here.

mod common;
#[path = "../../smtpkit-resolver/tests/common/mod.rs"]
mod dns;
mod inflate;
mod pki;
mod world;

use dnskit::wire::{Rcode, Rdata, Record, Type};
use smtpkit_server::policy::{Problem, Route, Settings};
use world::{
    Peer, Running, Scratch, Script, at, commands, far_server_with, mx, sender, submit,
    submit_asking, the_report, until, waiting,
};

/// How the resolver answers: the records, what it says it validated and what it cannot answer.
#[derive(Clone, Default)]
struct Signed {
    records: Vec<Record>,
    /// Names not under a signed zone.
    insecure: Vec<&'static str>,
    /// Names whose questions fail, as bogus data does.
    failing: Vec<&'static str>,
    /// One name and the one type whose question for it fails.
    failing_one: Option<(&'static str, Type)>,
    /// Say `AD` whether or not it was asked for.
    sloppy: bool,
}

fn is(name: &dnskit::wire::Name, text: &str) -> bool {
    name.to_string()
        .trim_end_matches('.')
        .eq_ignore_ascii_case(text)
}

fn resolver(zone: Signed) -> dns::Server {
    dns::Server::start(move |query, _| {
        let question = &query.questions[0];
        let mut name = question.name.clone();
        let mut answers = Vec::new();
        let mut validated = true;
        let mut failing = false;
        for _ in 0..4 {
            validated &= !zone.insecure.iter().any(|i| is(&name, i));
            failing |= zone.failing.iter().any(|f| is(&name, f));
            failing |= zone
                .failing_one
                .is_some_and(|(f, t)| is(&name, f) && question.qtype == t);
            let alias = zone.records.iter().find_map(|r| match &r.rdata {
                Rdata::Cname(target) if r.name == name => Some((r.clone(), target.clone())),
                _ => None,
            });
            match alias {
                Some((record, target)) => {
                    answers.push(record);
                    if question.qtype == Type::CNAME {
                        break;
                    }
                    name = target;
                }
                None => break,
            }
        }
        if question.qtype != Type::CNAME {
            answers.extend(
                zone.records
                    .iter()
                    .filter(|r| r.name == name && r.rdata.rtype() == question.qtype)
                    .cloned(),
            );
        }
        let exists = zone.records.iter().any(|r| r.name == name);
        let rcode = if failing {
            answers.clear();
            Rcode::SERVFAIL
        } else if exists {
            Rcode::NOERROR
        } else {
            Rcode::NXDOMAIN
        };
        let mut message = dns::response(query, rcode, answers);
        message.header.ad = validated && !failing && (query.header.ad || zone.sloppy);
        vec![dns::encode(&message)]
    })
}

/// The certificates of the tests: an authority, and what the exchanger presents.
struct Certificates {
    scratch: Scratch,
}

impl Certificates {
    fn new() -> Self {
        let scratch = Scratch::new();
        let authority = pki::authority();
        let leaf = pki::issue(&["mail.lab.test"]);
        std::fs::write(scratch.path("leaf.pem"), &leaf).unwrap();
        std::fs::write(scratch.path("chain.pem"), format!("{leaf}{authority}")).unwrap();
        std::fs::write(scratch.path("authority.pem"), authority).unwrap();
        Self { scratch }
    }

    fn der(&self, file: &str) -> Vec<u8> {
        let text = std::fs::read_to_string(self.scratch.path(file)).unwrap();
        tlskit_pki::pem::parse_all(&text)
            .unwrap()
            .remove(0)
            .data
            .clone()
    }

    fn exchanger(&self, store: &Scratch, certificate: &str) -> Running {
        far_server_with(
            store,
            "mail.lab.test",
            "far.lab.test",
            &self.scratch.path(certificate),
            &common::data("relay-test-only-key.pem"),
        )
    }

    /// `DANE-EE SPKI SHA2-256` of the leaf.
    fn ee(&self) -> Record {
        let der = self.der("leaf.pem");
        let spki = tlskit_pki::spki::spki_of_certificate(&der).unwrap();
        tlsa(3, 1, 1, cryptokit::sha2::sha256(spki).to_vec())
    }

    /// `DANE-TA Cert SHA2-256` of the authority.
    fn ta(&self) -> Record {
        let digest = cryptokit::sha2::sha256(&self.der("authority.pem"));
        tlsa(2, 0, 1, digest.to_vec())
    }
}

/// A record at `mail.lab.test`; the port in the owner is put in when the DNS is made.
fn tlsa(usage: u8, selector: u8, matching: u8, data: Vec<u8>) -> Record {
    dns::record(
        "_25._tcp.mail.lab.test",
        Rdata::Tlsa {
            usage,
            selector,
            matching,
            data,
        },
    )
}

fn wrong() -> Record {
    tlsa(3, 1, 1, vec![7; 32])
}

/// `far.lab.test` with its one exchanger, and `records` at the exchanger's port.
fn zone(port: u16, records: &[Record]) -> Signed {
    let mut all = vec![
        mx("far.lab.test", 10, "mail.lab.test"),
        at("mail.lab.test", [127, 0, 0, 1]),
    ];
    for record in records {
        let mut record = record.clone();
        record.name = dns::name(&format!("_{port}._tcp.mail.lab.test"));
        all.push(record);
    }
    Signed {
        records: all,
        ..Signed::default()
    }
}

const DANE: &str = "dane on\nrelay-retry 600\n";

/// One message to an exchanger with `certificate`; whether it arrived, after the first attempt.
fn delivery(
    certificate: &str,
    records: impl Fn(&Certificates) -> Vec<Record>,
    change: impl Fn(&mut Signed),
) -> bool {
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far, certificate);
    let port = other.addresses[0].port();
    let mut signed = zone(port, &records(&certificates));
    change(&mut signed);
    let dns = resolver(signed);
    let sender = sender(&near, &dns, port, DANE);
    submit(&sender, &["carol@far.lab.test"]);
    let arrived = || far.delivered("far.lab.test", "carol").len() == 1;
    let queue = smtpkit_server::queue::Queue::open(near.0.join("queue")).unwrap();
    until("an outcome", || {
        arrived()
            || near
                .queued()
                .iter()
                .any(|id| queue.envelope(id).is_ok_and(|e| e.attempts > 0))
    });
    assert_eq!(near.reports().len(), 0);
    arrived()
}

#[test]
fn a_matching_end_entity_record_authenticates_a_certificate_no_authority_here_vouches_for() {
    assert!(delivery("leaf.pem", |c| vec![c.ee()], |_| {}));
}

/// RFC 7672 section 2.2: with a usable record the server has to be authenticated, wherever in the answer it stands.
#[test]
fn a_usable_record_behind_many_unusable_ones_still_authenticates() {
    // `PKIX-EE` means nothing here; the record after them is usable and of a key the server does not have.
    let records = |_: &Certificates| {
        let mut records: Vec<Record> = (0..32).map(|i| tlsa(1, 1, 1, vec![i; 32])).collect();
        records.push(wrong());
        records
    };
    assert!(!delivery("leaf.pem", records, |_| {}));
}

#[test]
fn a_record_that_does_not_match_holds_the_message() {
    assert!(!delivery("leaf.pem", |_| vec![wrong()], |_| {}));
}

#[test]
fn a_trust_anchor_record_authenticates_a_chain_that_reaches_it() {
    assert!(delivery("chain.pem", |c| vec![c.ta()], |_| {}));
    // The authority is not sent, so nothing matches.
    assert!(!delivery("leaf.pem", |c| vec![c.ta()], |_| {}));
}

#[test]
fn answers_that_were_not_validated_are_as_none() {
    let insecure = |signed: &mut Signed| {
        signed.insecure = vec!["mail.lab.test"];
    };
    assert!(delivery("leaf.pem", |_| vec![wrong()], insecure));
}

#[test]
fn records_of_usages_that_mean_nothing_here_require_tls_and_nothing_more() {
    let unusable = |_: &Certificates| vec![tlsa(1, 1, 1, vec![7; 32])];
    assert!(delivery("leaf.pem", unusable, |_| {}));
}

#[test]
fn records_in_an_answer_that_was_not_validated_count_for_nothing() {
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far, "leaf.pem");
    let port = other.addresses[0].port();
    let mut signed = zone(port, &[wrong()]);
    // Only the zone of the records is not signed.
    signed.insecure = vec![format!("_{port}._tcp.mail.lab.test").leak()];
    let dns = resolver(signed);
    let sender = sender(&near, &dns, port, DANE);
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
}

#[test]
fn without_dane_on_no_answer_is_taken_for_validated() {
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far, "leaf.pem");
    let port = other.addresses[0].port();
    let mut signed = zone(port, &[wrong()]);
    signed.sloppy = true;
    let dns = resolver(signed);
    let sender = sender(&near, &dns, port, "relay-retry 600\n");
    submit(&sender, &["carol@far.lab.test"]);
    until("delivery", || {
        far.delivered("far.lab.test", "carol").len() == 1
    });
    // Nor does it vouch for the exchanger of a message that requires TLS.
    submit_asking(&sender, " REQUIRETLS", &["carol@far.lab.test"]);
    until("report", || near.reports().len() == 1);
    assert!(near.reports()[0].contains("Status: 5.7.30\r\n"));
    assert_eq!(far.delivered("far.lab.test", "carol").len(), 1);
}

#[test]
fn a_mismatch_is_reported_under_the_tlsa_policy() {
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far, "leaf.pem");
    let port = other.addresses[0].port();
    let mut signed = zone(port, &[wrong()]);
    signed.records.push(dns::record(
        "_smtp._tls.far.lab.test",
        Rdata::Txt(vec![b"v=TLSRPTv1; rua=mailto:alice@example.org".to_vec()]),
    ));
    let dns = resolver(signed);
    let extra = format!(
        "{DANE}dkim example.org sel {}\ntls-report alice@example.org\n",
        common::data("throwaway-dkim-key.pem")
    );
    let sender = sender(&near, &dns, port, &extra);
    submit(&sender, &["carol@far.lab.test"]);
    waiting(&near);
    sender.reports.as_ref().unwrap().send_now();
    until("report", || near.reports().len() == 1);
    let report = &near.reports()[0];
    let (_, attachment) = report
        .split_once("Content-Type: application/tlsrpt+gzip")
        .unwrap();
    let (_, body) = attachment.split_once("\r\n\r\n").unwrap();
    let encoded: String = body
        .split("\r\n")
        .take_while(|line| !line.starts_with("--"))
        .collect();
    let packed = smtpkit::base64_decode(encoded.as_bytes()).unwrap();
    let json = String::from_utf8(inflate::gunzip(&packed)).unwrap();
    for wanted in [
        "\"policy-type\":\"tlsa\"",
        "\"3 1 1 0707",
        "\"result-type\":\"certificate-not-trusted\"",
        "\"total-failure-session-count\":1",
    ] {
        assert!(json.contains(wanted), "{wanted} not in {json}");
    }
}

/// RFC 7672 section 2.2.2: the other family's answer does not make up for one that failed.
#[test]
fn an_address_question_that_fails_leaves_the_exchanger_unused() {
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far, "leaf.pem");
    let port = other.addresses[0].port();
    let mut signed = zone(port, &[certificates.ee()]);
    signed.failing_one = Some(("mail.lab.test", Type::AAAA));
    let dns = resolver(signed);
    let sender = sender(&near, &dns, port, DANE);
    submit(&sender, &["carol@far.lab.test"]);
    let arrived = || far.delivered("far.lab.test", "carol").len() == 1;
    let queue = smtpkit_server::queue::Queue::open(near.0.join("queue")).unwrap();
    until("an outcome", || {
        arrived()
            || near
                .queued()
                .iter()
                .any(|id| queue.envelope(id).is_ok_and(|e| e.attempts > 0))
    });
    assert!(!arrived());
    assert_eq!(near.reports().len(), 0);
}

/// The message is held from a peer without TLS, which is told nothing of it.
fn held_from_a_plain_peer(records: &[Record], tlsa_fails: bool) -> Vec<Vec<String>> {
    let peer = Peer::start([127, 0, 0, 1], 0, Script::default());
    let near = Scratch::new();
    let mut signed = zone(peer.port, records);
    // The owner of the failing question names the port, which is only known now.
    if tlsa_fails {
        let owner = format!("_{}._tcp.mail.lab.test", peer.port);
        signed.failing = vec![owner.leak()];
    }
    let dns = resolver(signed);
    let sender = sender(&near, &dns, peer.port, DANE);
    submit(&sender, &["carol@far.lab.test"]);
    waiting(&near);
    assert_eq!(near.reports().len(), 0);
    let sessions = peer.sessions();
    assert!(sessions.iter().all(|s| commands(s, "MAIL").is_empty()));
    sessions
}

#[test]
fn a_host_with_records_is_sent_nothing_without_tls() {
    let sessions = held_from_a_plain_peer(&[wrong()], false);
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    let unusable = tlsa(0, 0, 1, vec![7; 32]);
    let sessions = held_from_a_plain_peer(&[unusable], false);
    assert_eq!(sessions.len(), 1, "{sessions:?}");
}

#[test]
fn a_tlsa_question_that_fails_leaves_the_exchanger_unused() {
    let sessions = held_from_a_plain_peer(&[], true);
    assert_eq!(sessions.len(), 0, "{sessions:?}");
}

/// A message that requires TLS, and whether it arrived.
fn requiretls(insecure: Vec<&'static str>) -> bool {
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far, "leaf.pem");
    let port = other.addresses[0].port();
    let mut signed = zone(port, &[certificates.ee()]);
    signed.insecure = insecure;
    let dns = resolver(signed);
    let sender = sender(&near, &dns, port, DANE);
    submit_asking(&sender, " REQUIRETLS", &["carol@far.lab.test"]);
    let arrived = || far.delivered("far.lab.test", "carol").len() == 1;
    until("an outcome", || arrived() || near.reports().len() == 1);
    if !arrived() {
        assert!(the_report(&near).contains("Status: 5.7.30\r\n"));
    }
    arrived()
}

#[test]
fn a_validated_mx_answer_and_a_matching_record_carry_a_message_that_requires_tls() {
    assert!(requiretls(Vec::new()));
    // The MX answer is not validated, and there is no policy.
    assert!(!requiretls(vec!["far.lab.test"]));
}

#[test]
fn records_under_a_validated_alias_apply() {
    let certificates = Certificates::new();
    let (near, far) = (Scratch::new(), Scratch::new());
    let other = certificates.exchanger(&far, "leaf.pem");
    let port = other.addresses[0].port();
    // `mail.lab.test` is an alias of `host.lab.test`, where the (wrong) record is.
    let mut wrong = wrong();
    wrong.name = dns::name(&format!("_{port}._tcp.host.lab.test"));
    let signed = Signed {
        records: vec![
            mx("far.lab.test", 10, "mail.lab.test"),
            dns::cname("mail.lab.test", "host.lab.test"),
            at("host.lab.test", [127, 0, 0, 1]),
            wrong,
        ],
        ..Signed::default()
    };
    let dns = resolver(signed);
    let sender = sender(&near, &dns, port, DANE);
    submit(&sender, &["carol@far.lab.test"]);
    waiting(&near);
    assert_eq!(far.delivered("far.lab.test", "carol").len(), 0);
}

#[test]
fn dane_is_taken_only_from_a_resolver_on_this_host() {
    let base = "hostname mx.example.org\nlisten 127.0.0.1:0\nlisten-submission 127.0.0.1:0\nstore s\n\
                domain example.org\nmailbox alice@example.org\npostmaster alice@example.org\nusers u\n\
                tls-certificate c\ntls-key k\n";
    let full = "direct on\nqueue q\nrelay-ca ca\n";
    let dane = |lines: &str| {
        let settings = Settings::parse(&format!("{base}{full}{lines}")).unwrap();
        let Route::Direct(direct) = settings.relay.unwrap().route else {
            panic!("not direct");
        };
        direct.dane
    };
    assert!(!dane("resolver 192.0.2.53:53\n"));
    assert!(dane("resolver 127.0.0.1:53\nresolver [::1]:53\ndane on\n"));

    let problem = |lines: &str| {
        Settings::parse(&format!("{base}{lines}"))
            .unwrap_err()
            .problem
    };
    assert_eq!(
        problem(&format!(
            "{full}resolver 127.0.0.1:53\nresolver 192.0.2.53:53\ndane on\n"
        )),
        Problem::Untrusted("dane")
    );
    assert_eq!(problem("dane on\n"), Problem::Missing("direct"));
}
