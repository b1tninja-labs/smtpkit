//! A fake recursive resolver on loopback, over UDP and TCP on one port.

#![allow(dead_code)] // Each test binary uses its own part.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dnskit::server::{Config as ServerConfig, Reply, RequestContext, Responder};
use dnskit::stream::{self, Reassembler};
use dnskit::wire::{Class, EncodeOptions, Header, Message, Name, Rcode, Rdata, Record, Soa, Ttl};
use dnskit::zone::{Zone, ZoneSet};
use smtpkit_resolver::{Config, StubResolver};

/// What the server saw of one query.
#[derive(Clone, Debug)]
pub struct Seen {
    pub tcp: bool,
    pub port: u16,
    pub query: Message,
}

pub struct Server {
    pub address: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    /// `answer` gets the query and whether it came over TCP; it returns the replies to send, none for silence.
    pub fn start(answer: impl Fn(&Message, bool) -> Vec<Vec<u8>> + Send + Sync + 'static) -> Self {
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()) {
                break (udp, tcp);
            }
        };
        let address = udp.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answer = Arc::new(answer);

        let (log, reply) = (Arc::clone(&seen), Arc::clone(&answer));
        thread::spawn(move || {
            let mut buffer = [0; 2048];
            loop {
                let Ok((length, peer)) = udp.recv_from(&mut buffer) else {
                    continue;
                };
                let query = Message::decode(&buffer[..length]).unwrap();
                log.lock().unwrap().push(Seen {
                    tcp: false,
                    port: peer.port(),
                    query: query.clone(),
                });
                for message in reply(&query, false) {
                    let _ = udp.send_to(&message, peer);
                }
            }
        });

        let (log, reply) = (Arc::clone(&seen), answer);
        thread::spawn(move || {
            for connection in tcp.incoming() {
                let mut connection = connection.unwrap();
                connection
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let port = connection.peer_addr().unwrap().port();
                let mut messages = Reassembler::default();
                let mut buffer = [0; 2048];
                let request = loop {
                    let length = connection.read(&mut buffer).unwrap_or(0);
                    if length == 0 {
                        break None;
                    }
                    let mut input = &buffer[..length];
                    if let Some(message) = messages.next_message(&mut input).unwrap() {
                        break Some(message);
                    }
                };
                let Some(request) = request else { continue };
                let query = Message::decode(&request).unwrap();
                log.lock().unwrap().push(Seen {
                    tcp: true,
                    port,
                    query: query.clone(),
                });
                for message in reply(&query, true) {
                    let _ = connection.write_all(&stream::frame(&message).unwrap());
                }
            }
        });

        Self { address, seen }
    }

    /// An authoritative server for `zones`, made by dnskit.
    pub fn zones(zones: Vec<Zone>) -> Self {
        let responder = responder(zones);
        Self::start(move |query, tcp| vec![respond(&responder, query, tcp)])
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// What was seen once there are `count` queries, for a test whose resolver gave up without waiting for the server
    /// to read what it sent. After thirty seconds, whatever there is.
    pub fn seen_at_least(&self, count: usize) -> Vec<Seen> {
        let start = Instant::now();
        while self.seen().len() < count && start.elapsed() < Duration::from_secs(30) {
            thread::sleep(Duration::from_millis(10));
        }
        self.seen()
    }

    /// A resolver for tests that expect an answer: see [`patient`].
    pub fn resolver(&self) -> StubResolver {
        StubResolver::new(patient(&[self.address])).unwrap()
    }
}

/// For tests that expect an answer: waits long enough that a loaded machine does not fail them.
pub fn patient(servers: &[SocketAddr]) -> Config {
    Config {
        timeout: Duration::from_secs(20),
        deadline: Duration::from_secs(60),
        ..config(servers)
    }
}

/// One attempt and short waits, for tests that expect to run out of time.
pub fn config(servers: &[SocketAddr]) -> Config {
    Config {
        timeout: Duration::from_millis(750),
        attempts: 1,
        deadline: Duration::from_secs(5),
        ..Config::new(servers)
    }
}

pub fn responder(zones: Vec<Zone>) -> Responder {
    let mut set = ZoneSet::new();
    for zone in zones {
        set.insert(zone).unwrap();
    }
    Responder::new(set, ServerConfig::default())
}

pub fn respond(responder: &Responder, query: &Message, tcp: bool) -> Vec<u8> {
    let context = if tcp {
        RequestContext::tcp()
    } else {
        RequestContext::udp()
    };
    let Reply::Send(reply) = responder.handle(&encode(query), &context) else {
        panic!("the query is answered");
    };
    reply
}

pub fn name(text: &str) -> Name {
    Name::from_dotted(text).unwrap()
}

pub fn record(owner: &str, rdata: Rdata) -> Record {
    Record {
        name: name(owner),
        class: Class::IN,
        ttl: Ttl::from_wire(300),
        rdata,
    }
}

pub fn a(owner: &str, last: u8) -> Record {
    record(owner, Rdata::A(Ipv4Addr::new(192, 0, 2, last)))
}

pub fn cname(owner: &str, target: &str) -> Record {
    record(owner, Rdata::Cname(name(target)))
}

/// A zone holding `records` and its SOA.
pub fn zone(origin: &str, records: &[Record]) -> Zone {
    let soa = Soa {
        mname: name("ns.lab.test"),
        rname: name("hostmaster.lab.test"),
        serial: 1,
        refresh: 7200,
        retry: 900,
        expire: 1_209_600,
        minimum: 300,
    };
    let mut builder = Zone::builder(name(origin))
        .allow_non_test_origin("a loopback fixture")
        .add(name(origin), 300, Rdata::Soa(soa));
    for record in records {
        builder = builder.add(record.name.clone(), 300, record.rdata.clone());
    }
    builder.build().unwrap()
}

/// A response to `query` with `answers`.
pub fn response(query: &Message, rcode: Rcode, answers: Vec<Record>) -> Message {
    Message {
        header: Header {
            id: query.header.id,
            qr: true,
            rd: true,
            ra: true,
            rcode,
            ..Header::default()
        },
        questions: query.questions.clone(),
        answers,
        authority: Vec::new(),
        additional: Vec::new(),
    }
}

pub fn encode(message: &Message) -> Vec<u8> {
    message.encode(&EncodeOptions::default()).unwrap().bytes
}
