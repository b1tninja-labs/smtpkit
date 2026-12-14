//! Delivering straight to a recipient domain's mail exchangers (RFC 5321 section 5.1).
//!
//! The `MX` records of the domain are looked up and tried in order of preference, equal ones in random order. A domain
//! without `MX` records is its own exchanger (the "implicit MX"); one with a null MX (RFC 7505) takes no mail. An
//! exchanger that is this host, by name, by address or by the name it greets with, ends the list: records of its
//! preference and worse are not used, and with none left the message has looped.
//!
//! **The addresses come from a stranger's DNS**, so only public ones are connected to unless `direct-private` is on,
//! and the address is looked at again once connected. Names are resolved only by the configured resolvers, never by
//! the system.
//!
//! **TLS is opportunistic** (RFC 7435): used where the exchanger offers it, whatever its certificate, and given up for
//! one attempt in clear when the handshake fails. A message that requires TLS (RFC 8689) is held to it: a verified
//! certificate for the exchanger's name and `REQUIRETLS` offered inside TLS, and an exchanger named by an `MX` record
//! only when an MTA-STS policy names it too.
//!
//! **MTA-STS** (RFC 8461, `mta-sts on`): a domain whose policy is in `enforce` mode is delivered to only at the
//! exchangers it names, inside TLS with a verified certificate; otherwise the message waits.
//!
//! Another address is tried when one cannot be connected to or does not let the server in. What a server says of the
//! sender, a recipient or the message is its domain's answer, and once content has been sent no other server is
//! tried, so that a message is not delivered twice.

use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use smtpkit::ClientError;
use smtpkit::Stage;
use smtpkit_lookup::{Lookup, LookupError, ascii_form};
use smtpkit_mtasts::Mode;
use smtpkit_resolver::{Config, StubResolver};
use tlskit::tls::Random;
use tlskit_io::random::OsRandom;

use crate::policy::{DirectSettings, RelaySettings};
use crate::queue::Envelope;
use crate::relay::{
    Attempt, CONNECT_TIMEOUT, Demand, Hop, NO_TLS, Relay, Site, Trouble, prepare, refused_whole,
};
use crate::sts::{Applied, Sts};
use crate::verify::Anchors;

/// The most `MX` records used, the most preferred ones.
const MAX_EXCHANGERS: usize = 16;
/// The most addresses connected to in one attempt at a destination.
const MAX_ADDRESSES: usize = 8;
/// The most addresses of one exchanger connected to in one attempt.
const MAX_PER_HOST: usize = 4;
/// How long one attempt at a destination may take, look-ups and sessions together.
const ATTEMPT_BUDGET: Duration = Duration::from_secs(30 * 60);
/// The status for a message that requires TLS and finds no server that would keep the promise.
const NO_REQUIRETLS: &str = "5.7.30";

/// What direct delivery needs.
pub(crate) struct Direct {
    resolver: StubResolver,
    private: bool,
    own: Vec<IpAddr>,
    port: u16,
    sts: Option<Sts>,
}

/// Whether an address a stranger's DNS gave may be connected to; `private` allows those that are not public.
pub(crate) fn permitted(address: IpAddr, private: bool) -> bool {
    let address = address.to_canonical();
    let nobody = address.is_unspecified()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(v4) if v4.is_broadcast());
    !nobody && (private || certpath_fetch::addr::is_global(address))
}

/// The exchangers of a domain, with their preferences, best first.
struct Exchangers {
    list: Vec<(u16, String)>,
    /// There are no `MX` records: the domain is its own exchanger.
    implicit: bool,
}

/// Why there is nobody to connect to.
enum Unroutable {
    /// Asking again changes nothing: the status and why.
    Never(&'static str, &'static str),
    NotNow(&'static str),
}

impl Unroutable {
    fn attempt(self, envelope: &Envelope) -> Attempt {
        match self {
            Self::Never(status, why) => Attempt::fail(envelope, status, why),
            Self::NotNow(why) => {
                let mut attempt = Attempt::defer(envelope, why);
                attempt.unreachable = !envelope.requiretls;
                attempt
            }
        }
    }
}

const LOOPS: Unroutable = Unroutable::Never(
    "5.4.6",
    "the MX records of the domain lead back to this host",
);

/// A name as compared: A-labels, lower case, no trailing dot.
fn plain(name: &str) -> String {
    ascii_form(name.trim_end_matches('.')).to_ascii_lowercase()
}

/// Put records of equal preference in random order (RFC 5321 section 5.1: to spread the load).
fn shuffle(list: &mut [(u16, String)]) {
    for level in list.chunk_by_mut(|a, b| a.0 == b.0) {
        for i in (1..level.len()).rev() {
            let mut octets = [0; 4];
            // Without randomness the order of the answer stands.
            if OsRandom.fill(&mut octets).is_err() {
                return;
            }
            level.swap(i, u32::from_be_bytes(octets) as usize % (i + 1));
        }
    }
}

fn exchangers(
    dns: &mut StubResolver,
    domain: &str,
    hostname: &str,
) -> Result<Exchangers, Unroutable> {
    let records = dns.mx_records(domain).map_err(|e| match e {
        LookupError::NoSuchDomain => Unroutable::Never("5.1.2", "the domain does not exist"),
        LookupError::BadName => {
            Unroutable::Never("5.1.2", "the domain is not a name that can be looked up")
        }
        LookupError::Temporary => Unroutable::NotNow("the MX records could not be looked up"),
    })?;
    let implicit = records.is_empty();
    let mut list = if implicit {
        vec![(0, domain.to_owned())]
    } else {
        records
    };
    // The exchange `.` names nobody; alone it is the null MX of RFC 7505.
    list.retain(|(_, name)| name != ".");
    if list.is_empty() {
        return Err(Unroutable::Never(
            "5.1.10",
            "the domain accepts no mail (null MX)",
        ));
    }
    let myself = plain(hostname);
    if let Some(mine) = list
        .iter()
        .filter(|(_, name)| plain(name) == myself)
        .map(|&(preference, _)| preference)
        .min()
    {
        list.retain(|&(preference, _)| preference < mine);
        if list.is_empty() {
            return Err(LOOPS);
        }
    }
    shuffle(&mut list);
    list.truncate(MAX_EXCHANGERS);
    Ok(Exchangers { list, implicit })
}

/// The addresses of an exchanger, the two families taking turns, IPv6 first. An error only when nothing was learned.
fn addresses(dns: &mut StubResolver, name: &str) -> Result<Vec<IpAddr>, LookupError> {
    let v6 = dns.ipv6(name);
    let v4 = dns.ipv4(name);
    if let (Err(a), Err(b)) = (&v6, &v4) {
        let temporary = [*a, *b].contains(&LookupError::Temporary);
        return if temporary {
            Err(LookupError::Temporary)
        } else {
            Ok(Vec::new())
        };
    }
    // A family without addresses says nothing while the other could not be asked.
    let unasked = [v6.as_ref().err(), v4.as_ref().err()].contains(&Some(&LookupError::Temporary));
    let v6 = v6.unwrap_or_default();
    let v4 = v4.unwrap_or_default();
    let mut all = Vec::with_capacity(v6.len() + v4.len());
    for i in 0..v6.len().max(v4.len()) {
        all.extend(v6.get(i).map(|&a| IpAddr::from(a)));
        all.extend(v4.get(i).map(|&a| IpAddr::from(a)));
    }
    if all.is_empty() && unasked {
        return Err(LookupError::Temporary);
    }
    Ok(all)
}

/// What the addresses tried so far came to.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // Independent things learned, not a state.
struct Failures {
    /// How many were connected to.
    tried: usize,
    /// Why the last one failed.
    note: Option<String>,
    /// A failure that says nothing about TLS: another time may go better.
    passing: bool,
    /// The status owed to a message that requires TLS, when a server would not give it.
    no_tls: Option<&'static str>,
    /// An exchanger's addresses could not be looked up.
    unanswered: bool,
    /// An exchanger has an address that may not be connected to.
    forbidden: bool,
    /// An exchanger was passed over because the policy does not name it.
    unlisted: bool,
    /// The policy could not be asked about, so nothing is given up on because of it (RFC 8461 section 5).
    unsettled: bool,
}

impl Failures {
    /// What becomes of the message when no server took or refused it.
    fn outcome(self, envelope: &Envelope, required: bool, implicit: bool) -> Attempt {
        let may_fail = required && !self.unanswered && !self.unsettled;
        if self.tried == 0 {
            let why = if self.unanswered {
                Unroutable::NotNow("the addresses of the exchangers could not be looked up")
            } else if self.unlisted && may_fail {
                Unroutable::Never(
                    NO_REQUIRETLS,
                    "no exchanger is named by the domain's MTA-STS policy",
                )
            } else if self.unlisted {
                Unroutable::NotNow("no exchanger is named by the domain's MTA-STS policy")
            } else if self.forbidden {
                Unroutable::Never(
                    "5.4.4",
                    "the domain's mail servers have no address that may be connected to",
                )
            } else if implicit {
                Unroutable::Never("5.1.2", "the domain has neither MX nor address records")
            } else {
                Unroutable::Never("5.4.4", "the domain's mail exchangers have no address")
            };
            return why.attempt(envelope);
        }
        let note = self.note.unwrap_or_default();
        match self.no_tls {
            // Every server that was reached would not give what the message requires.
            Some(status) if may_fail && !self.passing => Attempt::fail(envelope, status, &note),
            _ => {
                let mut attempt = Attempt::defer(envelope, note);
                attempt.unreachable = !envelope.requiretls;
                attempt
            }
        }
    }
}

/// What becomes of a message that requires TLS when no policy is there to vouch for the exchangers.
fn unvouched(policy: &Applied, envelope: &Envelope) -> Option<Attempt> {
    match policy {
        Applied::Policy { .. } => None,
        Applied::Unknown => {
            let why = "whether the domain has an MTA-STS policy could not be found out";
            Some(Unroutable::NotNow(why).attempt(envelope))
        }
        Applied::Nothing => Some(Attempt::fail(
            envelope,
            NO_REQUIRETLS,
            "the MX records of the domain cannot be validated, which REQUIRETLS needs",
        )),
    }
}

impl Direct {
    pub(crate) fn new(
        settings: &DirectSettings,
        relay: &RelaySettings,
        anchors: &Anchors,
    ) -> Result<Self, String> {
        let resolver = StubResolver::new(Config::new(settings.resolvers.clone()))
            .map_err(|e| format!("resolver: {e}"))?;
        let sts = settings
            .mta_sts
            .map(|port| {
                let kept = relay.queue.join("mta-sts");
                Sts::open(anchors.clone(), port, settings.private, kept)
            })
            .transpose()?;
        Ok(Self {
            resolver,
            private: settings.private,
            own: settings.own.clone(),
            port: relay.port,
            sts,
        })
    }

    /// Whether `address` is one this host is known by, on the port mail is sent to.
    fn is_self(&self, address: IpAddr, listening: &[SocketAddr]) -> bool {
        let address = address.to_canonical();
        self.own.iter().any(|own| own.to_canonical() == address)
            || listening
                .iter()
                .any(|l| l.port() == self.port && l.ip().to_canonical() == address)
    }

    /// Try every recipient of `envelope`, all in `domain`. `None` when told to stop.
    pub(crate) fn deliver(
        &self,
        relay: &Relay,
        site: &Site,
        domain: &str,
        envelope: &Envelope,
        content: &File,
    ) -> Option<Attempt> {
        let deadline = Instant::now() + ATTEMPT_BUDGET;
        let mut dns = self.resolver.clone();
        let exchangers = match exchangers(&mut dns, domain, site.hostname.as_str()) {
            Ok(exchangers) => exchangers,
            Err(why) => return Some(why.attempt(envelope)),
        };
        let policy = match &self.sts {
            Some(sts) => sts.applied(&mut dns, relay.revocation(), domain),
            None => Applied::Nothing,
        };
        // A bounce is not held back (RFC 8689 section 4.2.1).
        let required = envelope.requiretls && envelope.from.is_some();
        // The MX answer is not validated, so a policy has to vouch for the name.
        let vouched = required && !exchangers.implicit;
        if let Some(attempt) = unvouched(&policy, envelope).filter(|_| vouched) {
            return Some(attempt);
        }
        let enforced = matches!(
            &policy,
            Applied::Policy { policy, .. } if policy.mode == Mode::Enforce
        );
        let rules = Rules {
            domain,
            policy: &policy,
            listed_only: enforced || vouched,
        };
        let job = Job {
            relay,
            site,
            envelope,
            content,
            demand: if required || enforced {
                Demand::Verified
            } else {
                Demand::Opportunistic
            },
            deadline,
        };
        let mut failures = Failures {
            unsettled: matches!(
                policy,
                Applied::Unknown | Applied::Policy { asked: false, .. }
            ),
            ..Failures::default()
        };
        'levels: for (level, records) in exchangers.list.chunk_by(|a, b| a.0 == b.0).enumerate() {
            let mut hosts = Vec::new();
            for (_, name) in records {
                if site.stop.load(Ordering::SeqCst) {
                    return None;
                }
                if Instant::now() > deadline {
                    break 'levels;
                }
                match addresses(&mut dns, name) {
                    Ok(list) => hosts.push((name.as_str(), list)),
                    Err(_) => failures.unanswered = true,
                }
            }
            // Known by an address: its level and every worse one go (RFC 5321 section 5.1).
            let mine = |ip: &IpAddr| self.is_self(*ip, &site.listening);
            if hosts.iter().any(|(_, list)| list.iter().any(mine)) {
                if level == 0 {
                    return Some(LOOPS.attempt(envelope));
                }
                break;
            }
            for (name, list) in hosts {
                match self.at_host(&job, &rules, name, list, &mut failures) {
                    Host::Done(attempt) => return attempt,
                    Host::Next => {}
                    Host::Myself if level == 0 => return Some(LOOPS.attempt(envelope)),
                    Host::Enough | Host::Myself => break 'levels,
                }
            }
        }
        Some(failures.outcome(envelope, required, exchangers.implicit))
    }

    /// The addresses of one exchanger, in turn.
    fn at_host(
        &self,
        job: &Job<'_>,
        rules: &Rules<'_>,
        name: &str,
        list: Vec<IpAddr>,
        failures: &mut Failures,
    ) -> Host {
        let unlisted = matches!(
            rules.policy,
            Applied::Policy { policy, .. } if !policy.matches_mx(name)
        );
        if unlisted && rules.listed_only {
            eprintln!(
                "{name}: not named by the MTA-STS policy of {}",
                rules.domain
            );
            failures.unlisted = true;
            return Host::Next;
        }
        failures.forbidden |= list.iter().any(|&ip| !permitted(ip, self.private));
        let usable = list.into_iter().filter(|&ip| permitted(ip, self.private));
        for ip in usable.take(MAX_PER_HOST) {
            // Connecting takes a while: looked at between addresses, not only inside a session.
            if job.site.stop.load(Ordering::SeqCst) {
                return Host::Done(None);
            }
            if failures.tried == MAX_ADDRESSES || Instant::now() > job.deadline {
                return Host::Enough;
            }
            failures.tried += 1;
            match self.at_address(job, name, ip, failures) {
                Next::Done(attempt) => return Host::Done(attempt),
                Next::Another => {}
                Next::Myself => {
                    failures.passing = true;
                    failures.note = Some(format!("{name} [{ip}] is this host"));
                    return Host::Myself;
                }
            }
        }
        Host::Next
    }

    /// One address: a session, and a second one in clear when opportunistic TLS failed.
    fn at_address(&self, job: &Job<'_>, name: &str, ip: IpAddr, failures: &mut Failures) -> Next {
        let envelope = job.envelope;
        let (mut attempt, mut result) = self.session(job, name, ip, job.demand);
        // The handshake failed and TLS was only hoped for: once more without it.
        let handshake = matches!(result, Err(Trouble::Tls(_) | Trouble::Network(_)))
            && attempt.tls_begun
            && !attempt.secured;
        if handshake && job.demand == Demand::Opportunistic {
            eprintln!("{name} [{ip}]: TLS failed, trying without it");
            (attempt, result) = self.session(job, name, ip, Demand::Clear);
        }
        if matches!(result, Err(Trouble::Stopped)) {
            return Next::Done(None);
        }
        // Some of the message has gone: whether it arrived is not known, unless the server said, so no other server.
        if attempt.sent {
            match result {
                Ok(()) | Err(Trouble::Stopped) => {}
                Err(Trouble::Smtp(error)) => refused_whole(&mut attempt, envelope, &error),
                Err(Trouble::Network(note) | Trouble::Tls(note) | Trouble::Local(note)) => {
                    attempt.deferred = crate::relay::addresses(envelope);
                    attempt.note = Some(note);
                }
                Err(Trouble::Loop) => attempt.deferred = crate::relay::addresses(envelope),
            }
            return Next::Done(Some(attempt));
        }
        let note = match result {
            Ok(()) => return Next::Done(Some(attempt)),
            Err(Trouble::Stopped) => return Next::Done(None),
            Err(Trouble::Local(note)) => return Next::Done(Some(Attempt::defer(envelope, note))),
            Err(Trouble::Loop) => return Next::Myself,
            Err(Trouble::Network(note)) => {
                failures.passing = true;
                note
            }
            Err(Trouble::Tls(note)) => {
                failures.no_tls = Some(NO_TLS);
                note
            }
            Err(Trouble::Smtp(error)) => match error {
                ClientError::TlsUnavailable | ClientError::Refused(Stage::StartTls, _) => {
                    failures.no_tls = Some(NO_TLS);
                    error.to_string()
                }
                ClientError::RequireTlsUnavailable => {
                    failures.no_tls = Some(NO_REQUIRETLS);
                    error.to_string()
                }
                // The domain's answer about this message.
                ClientError::Refused(
                    Stage::Mail | Stage::Recipient | Stage::Data | Stage::Content,
                    _,
                )
                | ClientError::NeedsSmtpUtf8
                | ClientError::Needs8BitMime
                | ClientError::NeedsBinaryMime
                | ClientError::TooLarge
                | ClientError::Content(_)
                | ClientError::NoRecipients => {
                    refused_whole(&mut attempt, envelope, &error);
                    return Next::Done(Some(attempt));
                }
                _ => {
                    failures.passing = true;
                    error.to_string()
                }
            },
        };
        let note = format!("{name} [{ip}]: {note}");
        eprintln!("cannot deliver through {note}");
        failures.note = Some(note);
        Next::Another
    }

    /// One connection to one address of an exchanger.
    fn session(
        &self,
        job: &Job<'_>,
        name: &str,
        ip: IpAddr,
        demand: Demand,
    ) -> (Attempt, Result<(), Trouble>) {
        let site = job.site;
        let mut attempt = Attempt::default();
        name.clone_into(&mut attempt.mta);
        let network = |e: io::Error| Trouble::Network(format!("cannot connect: {e}"));
        let address = SocketAddr::new(ip, self.port);
        let result = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
            .and_then(|stream| {
                prepare(&stream)?;
                Ok((stream.peer_addr()?.ip(), stream.local_addr()?.ip(), stream))
            })
            .map_err(network)
            .and_then(|(peer, local, stream)| {
                // What was connected to, not only what was asked for.
                if !permitted(peer, self.private) {
                    return Err(Trouble::Network("the address may not be used".into()));
                }
                // A listener on every address: connecting to one of one's own is connecting to oneself.
                let everywhere = site
                    .listening
                    .iter()
                    .any(|l| l.port() == self.port && l.ip().is_unspecified());
                if everywhere && peer.to_canonical() == local.to_canonical() {
                    return Err(Trouble::Loop);
                }
                let hop = Hop {
                    stream,
                    name,
                    demand,
                    implicit_tls: false,
                    myself: Some(site.hostname.as_str()),
                    deadline: Some(job.deadline),
                };
                job.relay
                    .converse(site, &hop, None, job.envelope, job.content, &mut attempt)
            });
        (attempt, result)
    }
}

/// What every session of one attempt has in common.
struct Job<'a> {
    relay: &'a Relay,
    site: &'a Site,
    envelope: &'a Envelope,
    content: &'a File,
    demand: Demand,
    deadline: Instant,
}

/// What the policy of the domain asks of its exchangers.
struct Rules<'a> {
    domain: &'a str,
    policy: &'a Applied,
    /// Only exchangers the policy names are used.
    listed_only: bool,
}

/// What follows from one exchanger.
enum Host {
    /// The attempt is over; `None` when told to stop.
    Done(Option<Attempt>),
    Next,
    /// No more is to be tried.
    Enough,
    /// The server there is this host.
    Myself,
}

/// What follows from one address.
enum Next {
    /// The attempt is over; `None` when told to stop.
    Done(Option<Attempt>),
    Another,
    /// The server there is this host.
    Myself,
}
