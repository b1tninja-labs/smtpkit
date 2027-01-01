//! Delivering straight to a recipient domain's mail exchangers (RFC 5321 section 5.1).
//!
//! The `MX` records of the domain are looked up and tried in order of preference, equal ones in random order. A domain
//! without `MX` records is its own exchanger (the "implicit MX"); one with a null MX (RFC 7505) takes no mail. An
//! exchanger that is this host, by name, by address or by the name it greets with, ends the list: records of its
//! preference and worse are not used, and with none left the message has looped. A greeting is in clear: where TLS is
//! demanded, one with this host's name only fails that address for now.
//!
//! **The addresses come from a stranger's DNS**, so only public ones are connected to unless `direct-private` is on,
//! and the address is looked at again once connected. Names are resolved only by the configured resolvers, never by
//! the system.
//!
//! **TLS is opportunistic** (RFC 7435): used where the exchanger offers it, whatever its certificate, and given up for
//! one attempt in clear when the handshake fails. A message that requires TLS (RFC 8689) is held to it: a verified
//! certificate for the exchanger's name and `REQUIRETLS` offered inside TLS, and an exchanger named by an `MX` record
//! only when that record was validated (`dane on`) or an MTA-STS policy names it.
//!
//! **DANE** (RFC 7672, `dane on`): an exchanger whose `TLSA` records the resolver says it validated is sent nothing
//! outside TLS that those records authenticate. See `dane`.
//!
//! **MTA-STS** (RFC 8461, `mta-sts on`): a domain whose policy is in `enforce` mode is delivered to only at the
//! exchangers it names, inside TLS with a verified certificate; otherwise the message waits.
//!
//! Another address is tried when one cannot be connected to or does not let the server in. What a server says of the
//! sender, a recipient or the message is its domain's answer, and once content has been sent no other server is
//! tried, so that a message is not delivered twice.

use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use smtpkit::ClientError;
use smtpkit::Stage;
use smtpkit::lookup::{LookupError, ascii_form};
use smtpkit::mtasts::Mode;
use smtpkit::tlsrpt::{FailureDetail, Policy as ReportPolicy, PolicyType, ResultType};
use smtpkit_resolver::{Config, StubResolver};
use tlskit::Alert;
use tlskit::tls::Random;
use tlskit_io::random::OsRandom;

use crate::aggregate;
use crate::dane::{self, Dane};
use crate::policy::{DirectSettings, RelaySettings};
use crate::queue::Envelope;
use crate::relay::{
    Attempt, CONNECT_TIMEOUT, Demand, Hop, NO_TLS, Relay, Site, Trouble, prepare, refused_whole,
};
use crate::sts::{Applied, Sts};
use crate::tlsreport::{Https, QUEUE_PREFIX, TlsReporting};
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
    /// Apply DANE: the resolvers are believed when they say they validated an answer.
    dane: bool,
}

/// Whether an address a stranger's DNS gave may be connected to; `private` allows those that are not public.
pub(crate) fn permitted(address: IpAddr, private: bool) -> bool {
    let address = address.to_canonical();
    let nobody = address.is_unspecified()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(v4) if v4.is_broadcast());
    !nobody && (private || certpath_cli::fetch::addr::is_global(address))
}

/// The exchangers of a domain, with their preferences, best first.
struct Exchangers {
    list: Vec<(u16, String)>,
    /// There are no `MX` records: the domain is its own exchanger.
    implicit: bool,
    /// The answer was validated.
    secure: bool,
    /// Where the domain's `CNAME` chain ends.
    expanded: Option<String>,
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
    let answer = dns.mx_records(domain).map_err(|e| match e {
        LookupError::NoSuchDomain => Unroutable::Never("5.1.2", "the domain does not exist"),
        LookupError::BadName => {
            Unroutable::Never("5.1.2", "the domain is not a name that can be looked up")
        }
        LookupError::Temporary => Unroutable::NotNow("the MX records could not be looked up"),
    })?;
    let implicit = answer.records.is_empty();
    let mut list = if implicit {
        vec![(0, domain.to_owned())]
    } else {
        answer.records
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
    Ok(Exchangers {
        list,
        implicit,
        secure: answer.validated,
        expanded: answer.expanded,
    })
}

/// An exchanger and its addresses.
struct Exchanger {
    name: String,
    addresses: Vec<IpAddr>,
    /// Every answer they came in was validated.
    secure: bool,
    /// Where the name's `CNAME` chain ends.
    expanded: Option<String>,
}

/// The addresses of an exchanger, the two families taking turns, IPv6 first. An error when nothing was learned, and
/// under DANE (`strict`) when either question failed (RFC 7672 section 2.2.2).
fn addresses(dns: &mut StubResolver, name: &str, strict: bool) -> Result<Exchanger, LookupError> {
    let v6 = dns.addresses(name, true);
    let v4 = dns.addresses(name, false);
    let mut found = Exchanger {
        name: name.to_owned(),
        addresses: Vec::new(),
        secure: false,
        expanded: None,
    };
    if let (Err(a), Err(b)) = (&v6, &v4) {
        let temporary = [*a, *b].contains(&LookupError::Temporary);
        return if temporary {
            Err(LookupError::Temporary)
        } else {
            Ok(found)
        };
    }
    // A family without addresses says nothing while the other could not be asked.
    let unasked = [v6.as_ref().err(), v4.as_ref().err()].contains(&Some(&LookupError::Temporary));
    if strict && unasked {
        return Err(LookupError::Temporary);
    }
    let answered: Vec<_> = [&v6, &v4].into_iter().flatten().collect();
    found.secure = answered.iter().all(|a| a.validated);
    found.expanded = answered.iter().find_map(|a| a.expanded.clone());
    let v6 = v6.map(|a| a.addresses).unwrap_or_default();
    let v4 = v4.map(|a| a.addresses).unwrap_or_default();
    for i in 0..v6.len().max(v4.len()) {
        found.addresses.extend(v6.get(i).copied());
        found.addresses.extend(v4.get(i).copied());
    }
    if found.addresses.is_empty() && unasked {
        return Err(LookupError::Temporary);
    }
    Ok(found)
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
    /// An exchanger's addresses, or its `TLSA` records, could not be looked up.
    unanswered: bool,
    /// An exchanger has an address that may not be connected to.
    forbidden: bool,
    /// An exchanger was passed over because the policy does not name it.
    unlisted: bool,
    /// The policy could not be asked about, or a newer one is announced and cannot be had, so nothing is given up on
    /// because of it (RFC 8461 sections 5 and 5.1).
    unsettled: bool,
}

impl Failures {
    /// What becomes of the message when no server took or refused it.
    fn outcome(self, envelope: &Envelope, required: bool, implicit: bool) -> Attempt {
        let may_fail = required && !self.unanswered && !self.unsettled;
        if self.tried == 0 {
            let why = if self.unanswered {
                Unroutable::NotNow(
                    "the addresses or TLSA records of the exchangers could not be had",
                )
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
            "the MX records of the domain are not validated, which REQUIRETLS needs",
        )),
    }
}

impl Direct {
    pub(crate) fn new(
        settings: &DirectSettings,
        relay: &RelaySettings,
        anchors: &Anchors,
    ) -> Result<Self, String> {
        let mut config = Config::new(settings.resolvers.clone());
        config.authentic_data = settings.dane;
        let resolver = StubResolver::new(config).map_err(|e| format!("resolver: {e}"))?;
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
            dane: settings.dane,
        })
    }

    /// What TLS reports are posted with.
    pub(crate) fn https(&self, anchors: Anchors) -> Https {
        Https {
            anchors,
            private: self.private,
            dns: self.resolver.clone(),
        }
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
        entry: &str,
    ) -> Option<Attempt> {
        let report = entry.starts_with(QUEUE_PREFIX);
        // A stranger published where a DMARC report goes, so no policy met on the way there takes up room.
        let learn = !entry.starts_with(aggregate::QUEUE_PREFIX);
        // A TLS report is delivered whatever MTA-STS and DANE say, and is not itself counted (RFC 8460 section 3).
        let dane = self.dane && !report;
        let reports = site.reports.as_deref().filter(|_| !report);
        let deadline = Instant::now() + ATTEMPT_BUDGET;
        let mut dns = self.resolver.clone();
        let mut exchangers = match exchangers(&mut dns, domain, site.hostname.as_str()) {
            Ok(exchangers) => exchangers,
            Err(why) => return Some(why.attempt(envelope)),
        };
        let mut unfetched = None;
        let policy = match &self.sts {
            Some(sts) if !report => {
                sts.applied(&mut dns, relay.revocation(), domain, learn, &mut unfetched)
            }
            _ => Applied::Nothing,
        };
        if let (Some(reports), Some(kind)) = (reports, unfetched) {
            let unknown = report_policy(PolicyType::Sts, Vec::new(), Vec::new());
            reports.count(domain, &unknown, &[FailureDetail::new(kind)]);
        }
        // A bounce is not held back (RFC 8689 section 4.2.1).
        let required = envelope.requiretls && envelope.from.is_some();
        // What a resolver that is not trusted for it says of validation counts for nothing.
        exchangers.secure &= dane;
        // An MX answer that was not validated needs a policy to vouch for the name.
        let vouched = required && !exchangers.implicit && !exchangers.secure;
        if let Some(attempt) = unvouched(&policy, envelope).filter(|_| vouched) {
            return Some(attempt);
        }
        let enforced = matches!(
            &policy,
            Applied::Policy { policy, .. } if policy.mode == Mode::Enforce
        );
        // Under DANE, the names of the recipient domain a certificate may be for, when the way from it is validated.
        let next_hops: Vec<&str> = [Some(domain), exchangers.expanded.as_deref()]
            .into_iter()
            .flatten()
            .filter(|_| exchangers.secure)
            .collect();
        let rules = Rules {
            next_hops: &next_hops,
            domain,
            policy: &policy,
            listed_only: enforced || vouched,
            dane,
            reports,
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
            dane: None,
            watch: None,
            deadline,
        };
        let mut failures = Failures {
            unsettled: matches!(
                policy,
                Applied::Unknown | Applied::Policy { settled: false, .. }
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
                match addresses(&mut dns, name, dane) {
                    Ok(found) => hosts.push(found),
                    Err(_) => failures.unanswered = true,
                }
            }
            // Known by an address: its level and every worse one go (RFC 5321 section 5.1).
            let mine = |ip: &IpAddr| self.is_self(*ip, &site.listening);
            if hosts.iter().any(|h| h.addresses.iter().any(mine)) {
                if level == 0 {
                    return Some(LOOPS.attempt(envelope));
                }
                break;
            }
            for exchanger in hosts {
                match self.at_host(&job, &rules, &exchanger, &mut dns, &mut failures) {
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
        exchanger: &Exchanger,
        dns: &mut StubResolver,
        failures: &mut Failures,
    ) -> Host {
        let name = exchanger.name.as_str();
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
            if let Some(reports) = rules.reports {
                let flaw = unnamed(name);
                reports.count(rules.domain, &rules.reported(None), &[flaw]);
            }
            return Host::Next;
        }
        let allowed = |ip: &IpAddr| permitted(*ip, self.private);
        failures.forbidden |= !exchanger.addresses.iter().all(allowed);
        if !exchanger.addresses.iter().any(allowed) {
            return Host::Next;
        }
        let records = if rules.dane {
            let asked = dane::Host {
                name,
                expanded: exchanger.expanded.as_deref(),
                secure: exchanger.secure,
            };
            match dane::find(dns, &asked, self.port, rules.next_hops) {
                Ok(found) => found.map(Arc::new),
                // RFC 7672 section 2.1.2: not knowing is not the same as there being none.
                Err(e) => {
                    unused(rules, name, &e);
                    failures.unanswered = true;
                    return Host::Next;
                }
            }
        } else {
            None
        };
        let reported = rules.reports.map(|_| rules.reported(records.as_deref()));
        let watch = rules
            .reports
            .zip(reported.as_ref())
            .map(|(reports, policy)| {
                let unusable = records.as_ref().is_some_and(|r| r.records.is_empty());
                Watch {
                    reports,
                    domain: rules.domain,
                    policy,
                    authenticates: policy.kind != PolicyType::NoPolicyFound && !unusable,
                    flaw: if unusable {
                        Some(ResultType::TlsaInvalid)
                    } else if unlisted {
                        Some(ResultType::ValidationFailure)
                    } else {
                        None
                    },
                }
            });
        let job = &Job {
            demand: match &records {
                Some(records) if !records.records.is_empty() => Demand::Dane,
                Some(_) if job.demand == Demand::Opportunistic => Demand::Encrypted,
                _ => job.demand,
            },
            dane: records.as_ref(),
            watch: watch.as_ref(),
            ..*job
        };
        let usable = exchanger.addresses.iter().copied().filter(allowed);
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
        if let Some(watch) = job.watch {
            watch.session(&result, &attempt, job.demand, name, ip);
        }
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
                    // Under DANE the server is asked for by the name its records are under (RFC 7672 section 8.1).
                    name: job.dane.map_or(name, |d| d.base.as_str()),
                    demand,
                    dane: job.dane.filter(|_| demand == Demand::Dane),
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
#[derive(Clone, Copy)]
struct Job<'a> {
    relay: &'a Relay,
    site: &'a Site,
    envelope: &'a Envelope,
    content: &'a File,
    demand: Demand,
    /// The `TLSA` records of the exchanger being tried.
    dane: Option<&'a Arc<Dane>>,
    /// Where what a session comes to is counted.
    watch: Option<&'a Watch<'a>>,
    deadline: Instant,
}

/// What the policy of the domain asks of its exchangers.
struct Rules<'a> {
    domain: &'a str,
    /// The recipient domain's names, when the way from it to the exchangers is validated.
    next_hops: &'a [&'a str],
    policy: &'a Applied,
    /// Only exchangers the policy names are used.
    listed_only: bool,
    /// `TLSA` records are looked for.
    dane: bool,
    reports: Option<&'a TlsReporting>,
}

/// The most of a policy that a report quotes: records or lines, their length, and `mx` patterns.
const MAX_QUOTED: usize = 32;
const MAX_QUOTED_LINE: usize = 256;

impl Rules<'_> {
    /// The policy a session is reported under (RFC 8460 section 4.2): the `TLSA` records where there are any, else
    /// the MTA-STS policy, else none.
    fn reported(&self, records: Option<&Dane>) -> ReportPolicy {
        if let Some(records) = records {
            let quoted = records.records.iter().take(MAX_QUOTED).map(|r| {
                let data = r.data.iter().take(MAX_QUOTED_LINE / 2);
                data.fold(
                    format!("{} {} {} ", r.usage, r.selector, r.matching),
                    |mut text, octet| {
                        // Writing to a `String` cannot fail.
                        let _ = write!(text, "{octet:02x}");
                        text
                    },
                )
            });
            return report_policy(PolicyType::Tlsa, quoted.collect(), Vec::new());
        }
        match self.policy {
            Applied::Policy { policy, .. } => {
                let cut = |line: &String| line.chars().take(MAX_QUOTED_LINE).collect();
                report_policy(
                    PolicyType::Sts,
                    policy.lines.iter().take(MAX_QUOTED).map(cut).collect(),
                    policy.mx.iter().take(MAX_QUOTED).map(cut).collect(),
                )
            }
            _ => report_policy(PolicyType::NoPolicyFound, Vec::new(), Vec::new()),
        }
    }
}

fn report_policy(kind: PolicyType, strings: Vec<String>, mx_host: Vec<String>) -> ReportPolicy {
    ReportPolicy {
        kind,
        strings,
        mx_host,
    }
}

/// An exchanger the policy does not name.
fn unnamed(name: &str) -> FailureDetail {
    let mut flaw = FailureDetail::new(ResultType::ValidationFailure);
    flaw.receiving_mx_hostname = Some(name.to_owned());
    flaw.failure_reason_code = Some("the policy does not name this host".into());
    flaw
}

/// Say, and count, that an exchanger's `TLSA` records leave it unused (RFC 7672 section 2.1.2).
fn unused(rules: &Rules<'_>, name: &str, why: &dane::Unusable) {
    let (kind, why) = match why {
        dane::Unusable::Lookup(e) => (
            ResultType::DnssecInvalid,
            format!("could not be looked up: {e:?}"),
        ),
        dane::Unusable::TooMany => (
            ResultType::TlsaInvalid,
            "are too many to be judged by".to_owned(),
        ),
    };
    eprintln!("{name}: the TLSA records {why}");
    if let Some(reports) = rules.reports {
        let policy = report_policy(PolicyType::Tlsa, Vec::new(), Vec::new());
        let mut flaw = FailureDetail::new(kind);
        flaw.receiving_mx_hostname = Some(name.to_owned());
        reports.count(rules.domain, &policy, &[flaw]);
    }
}

/// Counts the sessions with one exchanger.
struct Watch<'a> {
    reports: &'a TlsReporting,
    domain: &'a str,
    policy: &'a ReportPolicy,
    /// The policy says what certificate the server has to have.
    authenticates: bool,
    /// What is wrong however the handshake goes.
    flaw: Option<ResultType>,
}

/// What a session came to, for a report.
#[derive(Clone, Copy)]
enum Tls {
    Success,
    Failure(ResultType),
}

/// What a session says about TLS with a server: nothing, a success, or how it failed (RFC 8460 section 4.3). Failures
/// to connect and the like are left out (section 4.3.4).
fn outcome_of(
    result: &Result<(), Trouble>,
    attempt: &Attempt,
    demand: Demand,
    authenticates: bool,
) -> Option<Tls> {
    let kind = |alert: Alert| match alert {
        Alert::UnknownCa => ResultType::CertificateNotTrusted,
        Alert::BadCertificate => ResultType::CertificateHostMismatch,
        Alert::CertificateExpired => ResultType::CertificateExpired,
        _ => ResultType::ValidationFailure,
    };
    let failed = |kind| Some(Tls::Failure(kind));
    match result {
        Err(Trouble::Stopped | Trouble::Local(_) | Trouble::Loop) => None,
        _ if attempt.secured => Some(
            attempt
                .certificate
                .filter(|_| authenticates)
                .map_or(Tls::Success, |alert| Tls::Failure(kind(alert))),
        ),
        Err(Trouble::Tls(_)) => failed(
            attempt
                .certificate
                .map_or(ResultType::ValidationFailure, kind),
        ),
        // An opportunistic handshake asks nothing that could fail for a reason of this side.
        Err(Trouble::Network(_)) if attempt.tls_begun && demand == Demand::Opportunistic => {
            failed(ResultType::ValidationFailure)
        }
        Err(Trouble::Smtp(
            ClientError::TlsUnavailable | ClientError::Refused(Stage::StartTls, _),
        )) => failed(ResultType::StartTlsNotSupported),
        Ok(()) if !attempt.tls_begun => failed(ResultType::StartTlsNotSupported),
        _ => None,
    }
}

impl Watch<'_> {
    fn session(
        &self,
        result: &Result<(), Trouble>,
        attempt: &Attempt,
        demand: Demand,
        name: &str,
        ip: IpAddr,
    ) {
        let Some(outcome) = outcome_of(result, attempt, demand, self.authenticates) else {
            return;
        };
        let kind = match outcome {
            Tls::Failure(kind) => Some(kind),
            Tls::Success => self.flaw,
        };
        let failure = kind.map(|kind| {
            let mut failure = FailureDetail::new(kind);
            failure.receiving_mx_hostname = Some(name.to_owned());
            failure.receiving_ip = Some(ip);
            failure.failure_reason_code = attempt.certificate.map(|a| format!("{a:?}"));
            failure
        });
        self.reports
            .count(self.domain, self.policy, failure.as_slice());
    }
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
