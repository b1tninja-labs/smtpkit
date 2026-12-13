//! A DNS stub resolver: [`StubResolver`] answers the [`Lookup`] questions of SPF, DKIM and DMARC by asking recursive
//! resolvers the caller names. It blocks, over `std` sockets; dnskit does the wire format, the response matching and
//! the TCP framing.
//!
//! # Answers are not authenticated
//!
//! **Nothing is DNSSEC validated**, and the AD bit is not read. An answer is as trustworthy as the configured resolver
//! and the path to it, so use a resolver on the same host or on a network you control. Against an off-path forger the
//! defences are those of RFC 5452: an unpredictable ID from the operating system ([`SystemRandom`]), a source port chosen by the operating system for each query (as unpredictable as that system makes it), a
//! connected socket, and the question matched.
//!
//! # What a question costs
//!
//! Each server is asked in turn, and the whole list up to [`Config::attempts`] times, until one answers `NOERROR` or
//! `NXDOMAIN`. [`Config::timeout`] bounds each wait and [`Config::deadline`] the whole question, the queries for a
//! `CNAME` chain included. A truncated answer is asked for again over TCP. Nothing is cached: the recursive resolver
//! does that.
//!
//! # What the answers mean
//!
//! * `NXDOMAIN`, for the name or for the end of its `CNAME` chain, is [`LookupError::NoSuchDomain`].
//! * A name that exists without records of the type is an empty list.
//! * Silence, `SERVFAIL`, `REFUSED`, any other response code, a referral, a `CNAME` loop and a chain longer than
//!   [`MAX_CNAMES`] are [`LookupError::Temporary`].
//! * A name that cannot be put on the wire is [`LookupError::BadName`] and nothing is sent. Names are read with the
//!   `\.` and `\DDD` escapes of master files, and names in answers are written the same way. A non-ASCII name is
//!   refused: pass A-labels.
//!
//! An answer is at most one DNS message, so no more than 65535 octets.
//!
//! # Where dnskit falls short
//!
//! * `Name::from_dotted` reads no escapes, so this crate has its own parser for them.
//! * The matcher decodes a whole message before it looks at TC. A server that cuts a datagram in the middle of a
//!   record, rather than between records, is ignored: the question times out instead of moving to TCP.
//! * The matcher requires the question in every response, so a `FORMERR` that leaves it out is ignored too, and the
//!   retry without EDNS does not happen for such a server.

mod name;
mod transport;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use dnskit::client::{ChainStatus, Query, Response};
use dnskit::wire::{Class, Name, Rcode, Rdata, Type};
use smtpkit_lookup::{Lookup, LookupError};

pub use tlskit::tls::{Random, RandomError};
/// The operating system's generator, the default source of query IDs.
pub use tlskit_io::random::OsRandom as SystemRandom;

/// The most `CNAME` records followed for one question, across all the queries it takes.
pub const MAX_CNAMES: usize = 8;

/// The UDP payload size stated with EDNS(0).
const UDP_PAYLOAD: u16 = 1232;

/// The longest deadline honoured; a longer one is cut to this.
const LONGEST_DEADLINE: Duration = Duration::from_secs(86_400);

/// Where to ask and how patiently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The recursive resolvers, in the order to try them.
    pub servers: Vec<SocketAddr>,
    /// The longest wait for one server over one transport.
    pub timeout: Duration,
    /// How many times the list of servers is gone through: one more than the number of retries.
    pub attempts: u32,
    /// The longest one question may take.
    pub deadline: Duration,
}

impl Config {
    /// `servers` with a two second timeout, two attempts and a ten second deadline.
    #[must_use]
    pub fn new(servers: impl Into<Vec<SocketAddr>>) -> Self {
        Self {
            servers: servers.into(),
            timeout: Duration::from_secs(2),
            attempts: 2,
            deadline: Duration::from_secs(10),
        }
    }
}

/// A [`Config`] that cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// No server is named.
    NoServers,
    /// A server with an unspecified address or port 0.
    BadServer(SocketAddr),
    /// The timeout, the attempts or the deadline is zero.
    Zero,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoServers => f.write_str("no DNS server is configured"),
            Self::BadServer(server) => write!(f, "{server} is not a DNS server address"),
            Self::Zero => f.write_str("the timeout, attempts and deadline must not be zero"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A blocking stub resolver. One question at a time: give each thread its own.
pub struct StubResolver {
    config: Config,
    random: Box<dyn Random + Send>,
    buffer: Vec<u8>,
}

impl fmt::Debug for StubResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StubResolver")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl StubResolver {
    /// A resolver that takes its query IDs from [`SystemRandom`].
    ///
    /// # Errors
    ///
    /// See [`ConfigError`].
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        Self::with_random(config, SystemRandom)
    }

    /// A resolver that takes its query IDs from `random`. When the source fails, nothing is sent and the question
    /// fails with [`LookupError::Temporary`].
    ///
    /// # Errors
    ///
    /// See [`ConfigError`].
    pub fn with_random(
        config: Config,
        random: impl Random + Send + 'static,
    ) -> Result<Self, ConfigError> {
        if config.servers.is_empty() {
            return Err(ConfigError::NoServers);
        }
        if let Some(&bad) = config
            .servers
            .iter()
            .find(|server| server.ip().is_unspecified() || server.port() == 0)
        {
            return Err(ConfigError::BadServer(bad));
        }
        if config.timeout.is_zero() || config.attempts == 0 || config.deadline.is_zero() {
            return Err(ConfigError::Zero);
        }
        Ok(Self {
            config,
            random: Box::new(random),
            buffer: vec![0; dnskit::client::MAX_RESPONSE_LEN],
        })
    }

    /// The records of `qtype` at `name` or at the end of its `CNAME` chain.
    fn records(&mut self, name: Name, qtype: Type) -> Result<Vec<Rdata>, LookupError> {
        let deadline = Instant::now() + self.config.deadline.min(LONGEST_DEADLINE);
        let mut chain = vec![name];
        loop {
            let asked = chain.last().ok_or(LookupError::Temporary)?.clone();
            let response = self.ask(&asked, qtype, deadline)?;
            if response.chain != ChainStatus::Complete {
                return Err(LookupError::Temporary);
            }
            for target in &response.cname_chain {
                if chain.contains(target) || chain.len() > MAX_CNAMES {
                    return Err(LookupError::Temporary);
                }
                chain.push(target.clone());
            }
            // With a chain, the response code is about its last name (RFC 6604 3).
            if response.rcode == Rcode::NXDOMAIN {
                return Err(LookupError::NoSuchDomain);
            }
            let owner = chain.last().ok_or(LookupError::Temporary)?;
            let message = response.message;
            let records: Vec<Rdata> = message
                .answers
                .into_iter()
                .filter(|record| {
                    record.class == Class::IN
                        && record.name == *owner
                        && record.rdata.rtype() == qtype
                })
                .map(|record| record.rdata)
                .collect();
            if !records.is_empty() {
                return Ok(records);
            }
            let authority = |rtype| {
                message
                    .authority
                    .iter()
                    .any(|record| record.rdata.rtype() == rtype)
            };
            let negative = authority(Type::SOA);
            // NS records and no SOA make a referral, not "no such records" (RFC 2308 2.2).
            if !negative && authority(Type::NS) {
                return Err(LookupError::Temporary);
            }
            if negative || response.cname_chain.is_empty() {
                return Ok(Vec::new());
            }
            // The answer stopped part way down the chain: ask about where it stopped.
        }
    }

    /// The first `NOERROR` or `NXDOMAIN` response any server gives.
    fn ask(
        &mut self,
        name: &Name,
        qtype: Type,
        deadline: Instant,
    ) -> Result<Response, LookupError> {
        for _ in 0..self.config.attempts {
            for index in 0..self.config.servers.len() {
                let server = self.config.servers.get(index).copied();
                let (Some(server), true) = (server, Instant::now() < deadline) else {
                    return Err(LookupError::Temporary);
                };
                match self.ask_one(server, name, qtype, deadline) {
                    Some(response)
                        if matches!(response.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) =>
                    {
                        return Ok(response);
                    }
                    _ => {}
                }
            }
        }
        Err(LookupError::Temporary)
    }

    fn ask_one(
        &mut self,
        server: SocketAddr,
        name: &Name,
        qtype: Type,
        deadline: Instant,
    ) -> Option<Response> {
        let mut edns = true;
        loop {
            let mut id = [0; 2];
            self.random.fill(&mut id).ok()?;
            let mut query = Query::new(u16::from_be_bytes(id), name.clone(), qtype).ok()?;
            if edns {
                query = query.edns(UDP_PAYLOAD).ok()?;
            }
            let response = transport::exchange(
                server,
                &query,
                self.config.timeout,
                deadline,
                &mut self.buffer,
            )?;
            // A server without EDNS answers FORMERR with no OPT: ask it again without (RFC 6891 7).
            if edns && response.rcode == Rcode::FORMERR && response.edns.is_none() {
                edns = false;
                continue;
            }
            return Some(response);
        }
    }
}

impl Lookup for StubResolver {
    fn txt(&mut self, name: &str) -> Result<Vec<Vec<u8>>, LookupError> {
        let records = self.records(name::parse(name)?, Type::TXT)?;
        Ok(records
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::Txt(strings) => Some(strings.concat()),
                _ => None,
            })
            .collect())
    }

    fn ipv4(&mut self, name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
        let records = self.records(name::parse(name)?, Type::A)?;
        Ok(records
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::A(address) => Some(address),
                _ => None,
            })
            .collect())
    }

    fn ipv6(&mut self, name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
        let records = self.records(name::parse(name)?, Type::AAAA)?;
        Ok(records
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::Aaaa(address) => Some(address),
                _ => None,
            })
            .collect())
    }

    fn mx(&mut self, name: &str) -> Result<Vec<String>, LookupError> {
        let records = self.records(name::parse(name)?, Type::MX)?;
        let mut exchanges: Vec<(u16, Name)> = records
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::Mx {
                    preference,
                    exchange,
                } => Some((preference, exchange)),
                _ => None,
            })
            .collect();
        // Stable: equal preferences keep the order of the answer.
        exchanges.sort_by_key(|&(preference, _)| preference);
        Ok(exchanges
            .iter()
            .map(|(_, exchange)| name::text(exchange))
            .collect())
    }

    fn ptr(&mut self, address: IpAddr) -> Result<Vec<String>, LookupError> {
        let records = self.records(name::reverse(address)?, Type::PTR)?;
        Ok(records
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::Ptr(target) => Some(name::text(&target)),
                _ => None,
            })
            .collect())
    }
}
