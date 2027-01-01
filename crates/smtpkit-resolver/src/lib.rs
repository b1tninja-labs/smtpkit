//! A DNS stub resolver: [`StubResolver`] answers the [`Lookup`] questions of SPF, DKIM and DMARC, and the
//! [`RecordLookup`] ones of a caller looking at what a domain publishes, by asking recursive
//! resolvers the caller names. It blocks, over `std` sockets; dnskit does the wire format, the response matching and
//! the TCP framing.
//!
//! # Answers are not authenticated here
//!
//! **Nothing is DNSSEC validated here.** With [`Config::authentic_data`] the queries ask a validating resolver to say
//! whether it validated an answer (RFC 6840 section 5.7), and the methods that return that `AD` bit pass on its word,
//! which is worth no more than the resolver and the path to it (RFC 4035 section 4.9.3). An answer is as trustworthy
//! as the configured resolver and the path to it, so use a resolver on the same host or on a network you control. Against an off-path forger the
//! defences are those of RFC 5452: an unpredictable ID from the operating system ([`SystemRandom`]), a source port chosen by the operating system for each query (as unpredictable as that system makes it), a
//! connected socket, and the question matched.
//!
//! # What a question costs
//!
//! The policy of asking is dnskit's stub resolver, with its defaults: each server in turn, the list up to
//! [`Config::attempts`] times with the wait doubling each time, until one answers `NOERROR` or `NXDOMAIN`; a truncated
//! answer again over TCP; a server without EDNS asked again without it. [`Config::timeout`] is the first wait and
//! [`Config::deadline`] bounds the whole question, the queries for a `CNAME` chain included.
//!
//! No answer is cached: the recursive resolver does that. A **failure** is (RFC 9520 3.2): the same question is not
//! sent again for five seconds, doubling up to five minutes. A [`Clone`] of a resolver shares that memory, so make one
//! and clone it, rather than a new one for each use.
//!
//! # Names that are not asked
//!
//! `.onion` and `.invalid` names do not exist here, `.local` names fail as [`LookupError::Temporary`] (they belong to
//! multicast DNS), and `localhost` names are the loopback address. None of them is sent to a server.
//!
//! # What the answers mean
//!
//! * `NXDOMAIN`, for the name or for the end of its `CNAME` chain, is [`LookupError::NoSuchDomain`].
//! * A name that exists without records of the type is an empty list.
//! * Silence, `SERVFAIL`, `REFUSED`, any other response code, a referral, a `CNAME` loop, a chain longer than
//!   [`MAX_CNAMES`] and a failure still remembered are [`LookupError::Temporary`].
//! * A name that cannot be put on the wire is [`LookupError::BadName`] and nothing is sent. Names are read with the
//!   `\.` and `\DDD` escapes of master files, and names in answers are written the same way. A non-ASCII name is
//!   refused: pass A-labels.
//!
//! An answer is at most one DNS message, so no more than 65535 octets.

mod caa;
mod name;
mod transport;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use dnskit::client::stub::{self, Policy, Step};
use dnskit::wire::{Name, Rcode, Rdata, Type};
use smtpkit::lookup::{Caa, Lookup, LookupError, RecordLookup, Soa};

pub use tlskit::tls::{Random, RandomError};
/// The operating system's generator, the default source of query IDs.
pub use tlskit_io::random::OsRandom as SystemRandom;

/// The most `CNAME` records followed for one question, across all the queries it takes.
pub const MAX_CNAMES: usize = 8;

/// The most attempts a configuration may ask for (RFC 9520 3.1).
pub const MAX_ATTEMPTS: u32 = 3;

/// The longest deadline honoured; a longer one is cut to this.
const LONGEST_DEADLINE: Duration = Duration::from_secs(86_400);

/// Where to ask and how patiently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The recursive resolvers, in the order to try them.
    pub servers: Vec<SocketAddr>,
    /// The wait for one server over one transport on the first pass; later passes wait longer.
    pub timeout: Duration,
    /// How many times the list of servers is gone through: one more than the number of retries, at most
    /// [`MAX_ATTEMPTS`].
    pub attempts: u32,
    /// The longest one question may take.
    pub deadline: Duration,
    /// Set `AD` in queries, so that a validating resolver says what it validated.
    pub authentic_data: bool,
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
            authentic_data: false,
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
    /// More than [`MAX_ATTEMPTS`].
    TooManyAttempts,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoServers => f.write_str("no DNS server is configured"),
            Self::BadServer(server) => write!(f, "{server} is not a DNS server address"),
            Self::Zero => f.write_str("the timeout, attempts and deadline must not be zero"),
            Self::TooManyAttempts => write!(f, "more than {MAX_ATTEMPTS} attempts"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// One `TLSA` record (RFC 6698 section 2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlsa {
    /// The certificate usage.
    pub usage: u8,
    /// What of a certificate the data is of.
    pub selector: u8,
    /// Whether the data is that itself or a digest of it.
    pub matching: u8,
    /// The certificate association data.
    pub data: Vec<u8>,
}

/// The `MX` records of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchanges {
    /// Preference and exchange, the most preferred first.
    pub records: Vec<(u16, String)>,
    /// The resolver said it validated the answer, the `CNAME` chain included.
    pub validated: bool,
    /// Where the `CNAME` chain ends, when there is one.
    pub expanded: Option<String>,
}

/// The addresses of a name in one family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addresses {
    /// The addresses.
    pub addresses: Vec<IpAddr>,
    /// The resolver said it validated the answer, the `CNAME` chain included.
    pub validated: bool,
    /// Where the `CNAME` chain ends, when there is one.
    pub expanded: Option<String>,
}

/// The records of an answer, and what came with them.
struct Answer {
    records: Vec<Rdata>,
    validated: bool,
    expanded: Option<Name>,
}

/// A blocking stub resolver. One question at a time: give each thread its own clone, which shares the memory of
/// failures and the source of query IDs.
#[derive(Clone)]
pub struct StubResolver {
    config: Config,
    /// dnskit's policy and remembered failures, held only while it is asked, never across a wait.
    engine: Arc<Mutex<stub::StubResolver>>,
    /// The fixed point the engine's clock counts from.
    epoch: Instant,
    random: Arc<Mutex<dyn Random + Send>>,
}

impl fmt::Debug for StubResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StubResolver")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// A lock whose holder panicked still guards usable state.
fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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
        if let Some(&bad) = config
            .servers
            .iter()
            .find(|server| server.ip().is_unspecified() || server.port() == 0)
        {
            return Err(ConfigError::BadServer(bad));
        }
        if config.attempts > MAX_ATTEMPTS {
            return Err(ConfigError::TooManyAttempts);
        }
        let usual = Policy::default();
        let policy = Policy {
            attempts: config.attempts,
            timeout: config.timeout,
            max_timeout: usual.max_timeout.max(config.timeout),
            deadline: config.deadline.min(LONGEST_DEADLINE),
            max_cnames: MAX_CNAMES,
            authentic_data: config.authentic_data,
            ..usual
        };
        let engine =
            stub::StubResolver::new(policy, config.servers.len()).map_err(|e| match e {
                stub::PolicyError::NoServers => ConfigError::NoServers,
                _ => ConfigError::Zero,
            })?;
        Ok(Self {
            config,
            engine: Arc::new(Mutex::new(engine)),
            epoch: Instant::now(),
            random: Arc::new(Mutex::new(random)),
        })
    }

    /// The records of `qtype` at `name` or at the end of its `CNAME` chain.
    fn records(&mut self, name: Name, qtype: Type) -> Result<Vec<Rdata>, LookupError> {
        Ok(self.answer(name, qtype)?.records)
    }

    fn answer(&mut self, name: Name, qtype: Type) -> Result<Answer, LookupError> {
        let mut question = lock(&self.engine)
            .resolve(name, qtype, self.epoch.elapsed())
            .map_err(|_| LookupError::BadName)?;
        let mut buffer = Vec::new();
        loop {
            let mut id = [0; 2];
            lock(&self.random)
                .fill(&mut id)
                .map_err(|_| LookupError::Temporary)?;
            let step = question.step(
                &mut lock(&self.engine),
                self.epoch.elapsed(),
                u16::from_be_bytes(id),
            );
            match step {
                Step::Done(Ok(answer)) if answer.rcode == Rcode::NXDOMAIN => {
                    return Err(LookupError::NoSuchDomain);
                }
                Step::Done(Ok(answer)) => {
                    let aliased = !answer.cname_chain.is_empty();
                    return Ok(Answer {
                        records: answer.records.into_iter().map(|r| r.rdata).collect(),
                        validated: answer.authentic_data,
                        expanded: aliased.then_some(answer.name),
                    });
                }
                Step::Done(Err(_)) => return Err(LookupError::Temporary),
                Step::Send {
                    server,
                    transport,
                    message,
                    timeout,
                } => {
                    let Some(&address) = self.config.servers.get(server) else {
                        return Err(LookupError::Temporary);
                    };
                    buffer.resize(dnskit::client::MAX_RESPONSE_LEN, 0);
                    transport::exchange(
                        address,
                        transport,
                        &message,
                        timeout,
                        &mut buffer,
                        |bytes| {
                            question
                                .receive(&mut lock(&self.engine), self.epoch.elapsed(), bytes)
                                .is_none()
                        },
                    );
                }
            }
        }
    }
}

impl StubResolver {
    /// The `MX` records of `name`, each with its preference, the most preferred first and equal ones in the order of
    /// the answer, and what the answer came with. A null MX (RFC 7505 section 3) is an exchange `.`. A sender
    /// needs the preferences, which [`Lookup::mx`] leaves out.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    pub fn mx_records(&mut self, name: &str) -> Result<Exchanges, LookupError> {
        let answer = self.answer(name::parse(name)?, Type::MX)?;
        let mut exchanges: Vec<(u16, String)> = answer
            .records
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::Mx {
                    preference,
                    exchange,
                } => Some((preference, name::text(&exchange))),
                _ => None,
            })
            .collect();
        // Stable: equal preferences keep the order of the answer.
        exchanges.sort_by_key(|&(preference, _)| preference);
        Ok(Exchanges {
            records: exchanges,
            validated: answer.validated,
            expanded: answer.expanded.as_ref().map(name::text),
        })
    }

    /// The name servers in the `NS` records of `name` (RFC 1035 section 3.3.11), in the order of the answer. For a
    /// name that is not the top of a zone a resolver has no such records to give, and the list is empty.
    ///
    /// This is not part of [`Lookup`]: checking mail needs no name servers. It is here for a caller that must see
    /// where a domain is delegated.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    pub fn name_servers(&mut self, name: &str) -> Result<Vec<String>, LookupError> {
        Ok(self
            .records(name::parse(name)?, Type::NS)?
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::Ns(server) => Some(name::text(&server)),
                _ => None,
            })
            .collect())
    }

    /// The `AAAA` records of `name`, or with `v6` off its `A` records, and what the answer came with.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    pub fn addresses(&mut self, name: &str, v6: bool) -> Result<Addresses, LookupError> {
        let qtype = if v6 { Type::AAAA } else { Type::A };
        let answer = self.answer(name::parse(name)?, qtype)?;
        let addresses = answer
            .records
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::A(address) if !v6 => Some(address.into()),
                Rdata::Aaaa(address) if v6 => Some(address.into()),
                _ => None,
            })
            .collect();
        Ok(Addresses {
            addresses,
            validated: answer.validated,
            expanded: answer.expanded.as_ref().map(name::text),
        })
    }

    /// Whether `name` is an alias whose `CNAME` record was validated.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    pub fn cname_validated(&mut self, name: &str) -> Result<bool, LookupError> {
        let answer = self.answer(name::parse(name)?, Type::CNAME)?;
        let alias = answer.records.iter().any(|r| matches!(r, Rdata::Cname(_)));
        Ok(alias && answer.validated)
    }

    /// The `TLSA` records of `name`, such as `_25._tcp.mail.example.org`, and whether the answer was validated.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    pub fn tlsa(&mut self, name: &str) -> Result<(Vec<Tlsa>, bool), LookupError> {
        let answer = self.answer(name::parse(name)?, Type::TLSA)?;
        let records = answer
            .records
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::Tlsa {
                    usage,
                    selector,
                    matching,
                    data,
                } => Some(Tlsa {
                    usage,
                    selector,
                    matching,
                    data,
                }),
                _ => None,
            })
            .collect();
        Ok((records, answer.validated))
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
        Ok(self
            .mx_records(name)?
            .records
            .into_iter()
            .map(|(_, exchange)| exchange)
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

impl RecordLookup for StubResolver {
    fn mx_preferences(&mut self, name: &str) -> Result<Vec<(u16, String)>, LookupError> {
        Ok(self.mx_records(name)?.records)
    }

    fn soa(&mut self, name: &str) -> Result<Option<Soa>, LookupError> {
        let mut found = self
            .records(name::parse(name)?, Type::SOA)?
            .into_iter()
            .filter_map(|rdata| match rdata {
                Rdata::Soa(soa) => Some(Soa {
                    mname: name::text(&soa.mname),
                    rname: name::text(&soa.rname),
                    serial: soa.serial,
                    refresh: soa.refresh,
                    retry: soa.retry,
                    expire: soa.expire,
                    minimum: soa.minimum,
                }),
                _ => None,
            });
        let soa = found.next();
        // A zone has one (RFC 2181 section 6.1): with more, neither can be taken for it.
        if found.next().is_some() {
            return Err(LookupError::Temporary);
        }
        Ok(soa)
    }

    fn caa(&mut self, name: &str) -> Result<Vec<Caa>, LookupError> {
        self.records(name::parse(name)?, caa::TYPE)?
            .iter()
            .map(|rdata| caa::decode(rdata).ok_or(LookupError::Temporary))
            .collect()
    }
}
