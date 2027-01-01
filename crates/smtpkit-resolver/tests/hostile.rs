//! Forged, broken and missing answers.

mod common;

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use common::{
    Server, a, config, encode, name, patient, record, respond, responder, response, zone,
};
use dnskit::wire::{Message, Rcode, Rdata, Type};
use smtpkit::lookup::{Lookup, LookupError};
use smtpkit_resolver::{Config, ConfigError, Random, RandomError, StubResolver};

const GOOD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn good(query: &Message) -> Vec<u8> {
    let asked = query.questions[0].name.to_string();
    encode(&response(query, Rcode::NOERROR, vec![a(&asked, 1)]))
}

fn forged(query: &Message) -> Message {
    let asked = query.questions[0].name.to_string();
    response(query, Rcode::NOERROR, vec![a(&asked, 66)])
}

/// A UDP server for one query, for replies that [`Server`] cannot send.
fn once(reply: impl FnOnce(&UdpSocket, SocketAddr, Message) + Send + 'static) -> SocketAddr {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let mut buffer = [0; 2048];
        let (length, peer) = listener.recv_from(&mut buffer).unwrap();
        let query = Message::decode(&buffer[..length]).unwrap();
        reply(&listener, peer, query);
    });
    address
}

#[test]
fn wrong_id_is_ignored() {
    let server = Server::start(|query, _| {
        let mut bad = forged(query);
        bad.header.id = bad.header.id.wrapping_add(1);
        vec![encode(&bad), good(query)]
    });
    assert_eq!(server.resolver().ipv4("host.lab.test"), Ok(vec![GOOD]));
}

#[test]
fn wrong_question_is_ignored() {
    let server = Server::start(|query, _| {
        let mut other_name = forged(query);
        other_name.questions[0].name = name("evil.lab.test");
        let mut other_type = forged(query);
        other_type.questions[0].qtype = Type::AAAA;
        let mut not_a_response = forged(query);
        not_a_response.header.qr = false;
        vec![
            encode(&other_name),
            encode(&other_type),
            encode(&not_a_response),
            vec![0; 5],
            good(query),
        ]
    });
    assert_eq!(server.resolver().ipv4("host.lab.test"), Ok(vec![GOOD]));
}

#[test]
fn datagram_from_another_port_is_ignored() {
    let address = once(|listener, peer, query| {
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        other.send_to(&encode(&forged(&query)), peer).unwrap();
        thread::sleep(Duration::from_millis(50));
        listener.send_to(&good(&query), peer).unwrap();
    });
    let mut resolver = StubResolver::new(patient(&[address])).unwrap();
    assert_eq!(resolver.ipv4("host.lab.test"), Ok(vec![GOOD]));
}

#[test]
fn silence_is_temporary_after_the_configured_attempts() {
    let first = Server::start(|_, _| Vec::new());
    let second = Server::start(|_, _| Vec::new());
    let mut resolver = StubResolver::new(Config {
        timeout: Duration::from_millis(100),
        attempts: 3,
        // Far off: a slow machine must not end the question before the attempts do.
        deadline: Duration::from_secs(60),
        ..config(&[first.address, second.address])
    })
    .unwrap();
    assert_eq!(resolver.ipv4("host.lab.test"), Err(LookupError::Temporary));
    let asked = (first.seen_at_least(3).len(), second.seen_at_least(3).len());
    assert_eq!(asked, (3, 3));
}

#[test]
fn deadline_bounds_the_whole_question() {
    let server = Server::start(|_, _| Vec::new());
    let mut resolver = StubResolver::new(Config {
        timeout: Duration::from_secs(30),
        attempts: 3,
        deadline: Duration::from_secs(2),
        ..config(&[server.address])
    })
    .unwrap();
    let start = Instant::now();
    assert_eq!(resolver.ipv4("host.lab.test"), Err(LookupError::Temporary));
    // Well under the first wait, which the deadline cuts short, with room for a loaded machine.
    assert!(start.elapsed() < Duration::from_secs(20));
    assert_eq!(server.seen_at_least(1).len(), 1);
}

#[test]
fn ignored_datagrams_do_not_extend_the_timeout() {
    let address = once(|listener, peer, query| {
        let mut bad = forged(&query);
        bad.header.id = bad.header.id.wrapping_add(1);
        let bad = encode(&bad);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(30) {
            let _ = listener.send_to(&bad, peer);
            thread::sleep(Duration::from_millis(10));
        }
    });
    let mut resolver = StubResolver::new(Config {
        timeout: Duration::from_millis(300),
        ..config(&[address])
    })
    .unwrap();
    let start = Instant::now();
    assert_eq!(resolver.ipv4("host.lab.test"), Err(LookupError::Temporary));
    // Had each datagram started the wait again, it would have lasted as long as they came.
    assert!(start.elapsed() < Duration::from_secs(20));
}

#[test]
fn failure_codes_are_temporary_and_the_next_server_is_asked() {
    for rcode in [Rcode::SERVFAIL, Rcode::REFUSED, Rcode::NOTIMP] {
        let failing =
            Server::start(move |query, _| vec![encode(&response(query, rcode, Vec::new()))]);
        assert_eq!(
            failing.resolver().ipv4("host.lab.test"),
            Err(LookupError::Temporary),
            "{rcode:?}"
        );
        let working = Server::start(|query, _| vec![good(query)]);
        let mut resolver = StubResolver::new(patient(&[failing.address, working.address])).unwrap();
        assert_eq!(resolver.ipv4("host.lab.test"), Ok(vec![GOOD]), "{rcode:?}");
    }
}

#[test]
fn truncated_answer_is_asked_again_over_tcp() {
    // Larger than the 1232 octets offered over UDP, so dnskit sets TC there.
    let records: Vec<_> = (0..10_u8)
        .map(|i| record("big.lab.test", Rdata::Txt(vec![vec![b'a' + i; 200]])))
        .collect();
    let server = Server::zones(vec![zone("lab.test", &records)]);
    let answers = server.resolver().txt("big.lab.test").unwrap();
    assert_eq!(answers.len(), 10);
    let transports: Vec<bool> = server.seen().iter().map(|seen| seen.tcp).collect();
    assert_eq!(transports, [false, true]);
}

#[test]
fn truncated_records_are_not_used() {
    // TC over UDP with a partial set, then silence or TC again over TCP (RFC 2181 9).
    for tcp_answers in [false, true] {
        let server = Server::start(move |query, tcp| {
            let mut reply = forged(query);
            reply.header.tc = true;
            if tcp && !tcp_answers {
                return Vec::new();
            }
            vec![encode(&reply)]
        });
        assert_eq!(
            server.resolver().ipv4("host.lab.test"),
            Err(LookupError::Temporary)
        );
        assert_eq!(server.seen().len(), 2);
    }
}

#[test]
fn server_without_edns_is_asked_again_without_it() {
    let server = Server::start(|query, _| {
        if query.additional.is_empty() {
            vec![good(query)]
        } else {
            vec![encode(&response(query, Rcode::FORMERR, Vec::new()))]
        }
    });
    assert_eq!(server.resolver().ipv4("host.lab.test"), Ok(vec![GOOD]));
    assert_eq!(server.seen().len(), 2);
}

#[test]
fn query_ids_and_source_ports_change() {
    let authority = responder(vec![zone("lab.test", &[a("host.lab.test", 1)])]);
    let server = Server::start(move |query, tcp| vec![respond(&authority, query, tcp)]);
    let mut resolver = server.resolver();
    for _ in 0..24 {
        assert_eq!(resolver.ipv4("host.lab.test"), Ok(vec![GOOD]));
    }
    let seen = server.seen();
    let mut ids: Vec<u16> = seen.iter().map(|seen| seen.query.header.id).collect();
    let steps: Vec<u16> = ids.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
    assert!(steps.iter().any(|&step| step != steps[0]), "{ids:?}");
    ids.sort_unstable();
    ids.dedup();
    assert!(ids.len() >= 20, "{ids:?}");
    let mut ports: Vec<u16> = seen.iter().map(|seen| seen.port).collect();
    ports.sort_unstable();
    ports.dedup();
    assert!(ports.len() >= 20, "{ports:?}");
}

struct NoRandom;

impl Random for NoRandom {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

#[test]
fn failed_random_source_sends_nothing() {
    let server = Server::start(|query, _| vec![good(query)]);
    let mut resolver = StubResolver::with_random(config(&[server.address]), NoRandom).unwrap();
    assert_eq!(resolver.ipv4("host.lab.test"), Err(LookupError::Temporary));
    assert!(server.seen().is_empty());
}

#[test]
fn unusable_configurations_are_refused() {
    let server: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let refused = |config: Config| StubResolver::new(config).err();
    assert_eq!(refused(Config::new([])), Some(ConfigError::NoServers));
    for bad in ["0.0.0.0:53", "127.0.0.1:0"] {
        let bad: SocketAddr = bad.parse().unwrap();
        assert_eq!(
            refused(Config::new([server, bad])),
            Some(ConfigError::BadServer(bad))
        );
    }
    assert_eq!(
        refused(Config {
            attempts: 4,
            ..Config::new([server])
        }),
        Some(ConfigError::TooManyAttempts)
    );
    let base = Config::new([server]);
    for zero in [
        Config {
            timeout: Duration::ZERO,
            ..base.clone()
        },
        Config {
            attempts: 0,
            ..base.clone()
        },
        Config {
            deadline: Duration::ZERO,
            ..base.clone()
        },
    ] {
        assert_eq!(refused(zero), Some(ConfigError::Zero));
    }
    assert_eq!(refused(base), None);
}

#[test]
fn unbounded_waits_do_not_panic() {
    let server = Server::start(|query, _| vec![good(query)]);
    let mut resolver = StubResolver::new(Config {
        timeout: Duration::MAX,
        deadline: Duration::MAX,
        ..config(&[server.address])
    })
    .unwrap();
    assert_eq!(resolver.ipv4("host.lab.test"), Ok(vec![GOOD]));
}

#[test]
fn a_failure_is_remembered_and_shared_by_clones() {
    let server =
        Server::start(|query, _| vec![encode(&response(query, Rcode::SERVFAIL, Vec::new()))]);
    let mut resolver = server.resolver();
    let failed = Err(LookupError::Temporary);
    assert_eq!(resolver.ipv4("host.lab.test"), failed);
    // The test resolver asks once.
    assert_eq!(server.seen().len(), 1);
    assert_eq!(resolver.ipv4("host.lab.test"), failed);
    assert_eq!(resolver.clone().ipv4("HOST.lab.test"), failed);
    assert_eq!(server.seen().len(), 1);
    // Another question is another matter.
    assert_eq!(resolver.ipv4("other.lab.test"), failed);
    assert_eq!(server.seen().len(), 2);
}

#[test]
fn special_names_are_not_sent() {
    let server = Server::start(|query, _| vec![good(query)]);
    let mut resolver = server.resolver();
    assert_eq!(resolver.txt("x.onion"), Err(LookupError::NoSuchDomain));
    assert_eq!(resolver.txt("x.invalid."), Err(LookupError::NoSuchDomain));
    assert_eq!(resolver.ipv4("printer.local"), Err(LookupError::Temporary));
    assert_eq!(resolver.ipv4("localhost"), Ok(vec![Ipv4Addr::LOCALHOST]));
    assert_eq!(resolver.mx("localhost"), Ok(Vec::new()));
    assert_eq!(server.seen().len(), 0);
}
