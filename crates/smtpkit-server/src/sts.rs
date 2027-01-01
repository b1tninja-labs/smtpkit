//! MTA-STS (RFC 8461) as direct delivery applies it: the record from the DNS, the policy over HTTPS with a verified
//! certificate, and the policies kept.
//!
//! The record is asked for at every attempt and the policy fetched when its `id` is new or it is a day old. A fetched
//! policy is kept in memory and in the queue directory for its `max_age`, so that a restart, or somebody who can stop
//! the next fetch, does not take it away (§3.3). A domain without one, or whose policy cannot be had and was never
//! had, is delivered to as if it had none, as §3.3 requires.
//!
//! **Only so many are kept, and an `enforce` policy in force is never dropped for another domain's**, or whoever can
//! have mail sent to enough domains of their own could remove the one that protects a domain they want to intercept.
//! With no room left a new policy is applied and not kept.
//!
//! The policy host's name is built from a stranger's domain, so it is resolved by the configured resolvers, connected
//! to only at addresses delivery may use, never redirected, and read up to 64 KiB.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use certpath_cli::fetch::http::{Client, Config, Limits, Redirects, Request, Resolver};
use certpath_cli::fetch::https::TlskitConnector;
use certpath_cli::fetch::url::Url;
use smtpkit::lookup::Lookup;
use smtpkit::mtasts::{
    CachedPolicy, MAX_POLICY, Mode, Policy, RETRY_FETCH_AFTER, Step, discover,
    may_fail_permanently, next_step, policy_url, record_name,
};
use smtpkit::tlsrpt::ResultType;
use smtpkit_resolver::StubResolver;

use crate::revocation::{Checker, Finding};
use crate::verify::{Anchors, Judged, Verifier};

/// The most policies kept, and the most failed fetches remembered.
const MAX_CACHED: usize = 5000;
/// The longest file of a kept policy that is read.
const MAX_FILE: u64 = 2 * MAX_POLICY as u64;
/// The suggested limit on one fetch (§3.3).
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest wait for one address, read or write of a fetch.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// What applies to a delivery to a domain.
pub(crate) enum Applied {
    /// This policy, in mode `enforce` or `testing`. `settled` says that the record was asked for and answered now and
    /// announces no policy newer than this one, without which nothing may be given up on because of it (§5, §5.1).
    Policy { policy: Box<Policy>, settled: bool },
    /// The domain has none.
    Nothing,
    /// Whether it has one could not be found out.
    Unknown,
}

#[derive(Default)]
struct State {
    policies: HashMap<String, CachedPolicy>,
    /// The `id` a fetch failed for, and until when the policy host is left alone.
    failed: HashMap<String, (String, Instant)>,
}

/// Where policies come from and are kept.
pub(crate) struct Sts {
    anchors: Anchors,
    /// The port of the policy host: 443, unless the settings say otherwise.
    port: u16,
    /// Addresses that are not public may be connected to.
    private: bool,
    directory: PathBuf,
    state: Mutex<State>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Addresses from the configured resolvers, never from the system's.
pub(crate) struct Addresses {
    pub dns: StubResolver,
    /// The port to connect to in place of the URL's.
    pub port: Option<u16>,
}

impl Resolver for Addresses {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let mut dns = self.dns.clone();
        let v6 = dns.ipv6(host).unwrap_or_default();
        let v4 = dns.ipv4(host).unwrap_or_default();
        let all: Vec<SocketAddr> = v6
            .into_iter()
            .map(IpAddr::from)
            .chain(v4.into_iter().map(IpAddr::from))
            .take(8)
            .map(|ip| SocketAddr::new(ip, self.port.unwrap_or(port)))
            .collect();
        if all.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(all)
    }
}

/// The name of the file a domain's policy is kept in: a digest, so that no name from outside is made into a path.
fn file_name(domain: &str) -> String {
    let digest = cryptokit::sha2::sha256(domain.as_bytes());
    digest.iter().fold(String::new(), |mut name, b| {
        // Writing to a `String` cannot fail.
        let _ = write!(name, "{b:02x}");
        name
    })
}

/// The policy that may be dropped to make room for another: one that has expired, or one that requires nothing.
fn evictable(policies: &HashMap<String, CachedPolicy>, now: u64) -> Option<String> {
    policies
        .iter()
        .filter(|(_, c)| !c.is_valid(now) || c.policy.mode != Mode::Enforce)
        .min_by_key(|(_, c)| c.fetched + u64::from(c.policy.max_age))
        .map(|(domain, _)| domain.clone())
}

/// The domain, the record's `id`, the time of the fetch, then the lines of the policy.
fn read_policy(text: &str) -> Option<(String, CachedPolicy)> {
    let mut parts = text.splitn(4, '\n');
    let domain = parts.next()?.to_owned();
    let id = parts.next()?.to_owned();
    let fetched = parts.next()?.parse().ok()?;
    let policy = Policy::parse(parts.next()?.as_bytes()).ok()?;
    let cached = CachedPolicy {
        policy,
        id,
        fetched,
    };
    Some((domain, cached))
}

impl Sts {
    /// Read what is kept in `directory`, creating it when absent and dropping what has expired.
    pub(crate) fn open(
        anchors: Anchors,
        port: u16,
        private: bool,
        directory: PathBuf,
    ) -> Result<Self, String> {
        let wrong = |e: io::Error| format!("{}: {e}", directory.display());
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&directory).map_err(wrong)?;
        let mut state = State::default();
        for entry in fs::read_dir(&directory).map_err(wrong)? {
            let path = entry.map_err(wrong)?.path();
            let mut text = String::new();
            let read = fs::File::open(&path)
                .and_then(|f| f.take(MAX_FILE).read_to_string(&mut text))
                .is_ok();
            let kept = read
                .then(|| read_policy(&text))
                .flatten()
                .filter(|(_, c)| c.is_valid(now()));
            match kept {
                Some((domain, cached)) if state.policies.len() < MAX_CACHED => {
                    state.policies.insert(domain, cached);
                }
                // Expired, cut short or not this program's.
                _ => {
                    let _ = fs::remove_file(path);
                }
            }
        }
        Ok(Self {
            anchors,
            port,
            private,
            directory,
            state: Mutex::new(state),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Maps: whole after a panic elsewhere.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The policy that applies to mail for `domain` now. A policy fetched for it is kept when `learn` says so: not
    /// for a destination a stranger chose.
    pub(crate) fn applied(
        &self,
        dns: &mut StubResolver,
        revocation: &Checker,
        domain: &str,
        learn: bool,
        failed: &mut Option<ResultType>,
    ) -> Applied {
        if record_name(domain).is_none() {
            return Applied::Nothing;
        }
        let now = now();
        let cached = self.state().policies.get(domain).cloned();
        let discovered = discover(dns, domain);
        let asked = discovered.is_ok();
        let record = discovered.unwrap_or(None);
        let apply = |cached: &CachedPolicy, settled: bool| match cached.policy.mode {
            // A policy that has been withdrawn and replaced by one that cannot be had says nothing.
            Mode::None if settled => Applied::Nothing,
            Mode::None => Applied::Unknown,
            _ => Applied::Policy {
                policy: Box::new(cached.policy.clone()),
                settled,
            },
        };
        match next_step(cached.as_ref(), record.as_ref(), now) {
            Step::Apply(cached) => apply(cached, asked),
            Step::NoPolicy if asked => Applied::Nothing,
            Step::NoPolicy => Applied::Unknown,
            Step::Fetch { fallback } => {
                // A fetch is chosen only where there is a record.
                let id = record.as_ref().map_or("", |r| r.id.as_str());
                let lately = self
                    .state()
                    .failed
                    .get(domain)
                    .is_some_and(|(failed, until)| failed == id && Instant::now() < *until);
                let fetched = if lately {
                    None
                } else {
                    match self.fetch(dns, revocation, domain) {
                        Ok(policy) => Some(CachedPolicy {
                            policy,
                            id: id.to_owned(),
                            fetched: now,
                        }),
                        Err((kind, why)) => {
                            eprintln!("MTA-STS policy of {domain}: {why}");
                            *failed = Some(kind);
                            self.remember_failure(domain, id);
                            None
                        }
                    }
                };
                match fetched {
                    Some(new) => {
                        let applied = apply(&new, true);
                        // A policy already kept is brought up to date whoever the mail is for.
                        if learn || cached.is_some() {
                            self.keep(domain, new);
                        }
                        applied
                    }
                    None => fallback.map_or(Applied::Unknown, |old| {
                        apply(old, may_fail_permanently(old, record.as_ref()))
                    }),
                }
            }
        }
    }

    fn remember_failure(&self, domain: &str, id: &str) {
        let mut state = self.state();
        let now = Instant::now();
        state.failed.retain(|_, (_, until)| now < *until);
        if state.failed.len() < MAX_CACHED {
            let until = now + Duration::from_secs(RETRY_FETCH_AFTER);
            state
                .failed
                .insert(domain.to_owned(), (id.to_owned(), until));
        }
    }

    fn keep(&self, domain: &str, cached: CachedPolicy) {
        let text = format!(
            "{domain}\n{}\n{}\n{}\n",
            cached.id,
            cached.fetched,
            cached.policy.lines.join("\n")
        );
        let mut state = self.state();
        state.failed.remove(domain);
        if state.policies.len() >= MAX_CACHED && !state.policies.contains_key(domain) {
            let Some(gone) = evictable(&state.policies, now()) else {
                eprintln!(
                    "the MTA-STS policy of {domain} is not kept: {MAX_CACHED} enforced ones are"
                );
                return;
            };
            state.policies.remove(&gone);
            let _ = fs::remove_file(self.directory.join(file_name(&gone)));
        }
        state.policies.insert(domain.to_owned(), cached);
        // Written under the lock, so that two writers of one domain do not interleave.
        let path = self.directory.join(file_name(domain));
        let temporary = path.with_extension("tmp");
        let written = fs::File::create(&temporary)
            .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()))
            .and_then(|()| fs::rename(&temporary, &path));
        if let Err(e) = written {
            eprintln!("the MTA-STS policy of {domain} is not kept past a restart: {e}");
        }
    }

    /// One `GET` of the policy (§3.3).
    fn fetch(
        &self,
        dns: &StubResolver,
        revocation: &Checker,
        domain: &str,
    ) -> Result<Policy, (ResultType, String)> {
        let unfetched = |why: &str| (ResultType::StsPolicyFetchError, why.to_owned());
        let untrusted = |why: &str| (ResultType::StsWebpkiInvalid, why.to_owned());
        let url = policy_url(domain).ok_or_else(|| unfetched("not a domain name"))?;
        let url = Url::parse(&url).map_err(|_| unfetched("not a usable URL"))?;
        let config = Config {
            limits: Limits {
                max_body: MAX_POLICY + 1,
                max_redirects: 0,
                connect_timeout: STEP_TIMEOUT,
                io_timeout: STEP_TIMEOUT,
                total_timeout: FETCH_TIMEOUT,
                ..Limits::default()
            },
            redirects: Redirects::Refuse,
            allow_non_global: self.private,
            user_agent: "smtpkit".into(),
        };
        let judged = Judged::default();
        let (anchors, kept) = (self.anchors.clone(), Arc::clone(&judged));
        let private = self.private;
        let client = Client::new(config)
            .with_resolver(Box::new(Addresses {
                dns: dns.clone(),
                port: Some(self.port),
            }))
            .with_address_filter(Box::new(move |ip| crate::direct::permitted(ip, private)))
            .with_tls(Box::new(TlskitConnector::new(move |host: &str| {
                Verifier::new(anchors.clone(), host, Arc::clone(&kept), false)
            })));
        let response = client
            .send(&Request::get(&url, "text/plain"))
            .map_err(|e| {
                // The handshake's judgement, when it came to one, says whether it was the certificate.
                let refused = judged
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .is_some_and(Result::is_err);
                if refused {
                    untrusted(&e.to_string())
                } else {
                    unfetched(&e.to_string())
                }
            })?;
        // Before the answer is believed.
        let accepted = judged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .and_then(Result::ok)
            .ok_or_else(|| untrusted("the certificate was not judged"))?;
        if revocation.check(&accepted) != Finding::Good {
            return Err(untrusted(
                "the certificate is revoked, or its status could not be established",
            ));
        }
        Policy::from_response(
            response.status,
            response.header("content-type"),
            &response.body,
        )
        .map_err(|e| (ResultType::StsPolicyInvalid, e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(mode: &str, max_age: u32) -> CachedPolicy {
        let body =
            format!("version: STSv1\r\nmode: {mode}\r\nmx: mx.example\r\nmax_age: {max_age}\r\n");
        CachedPolicy {
            policy: Policy::parse(body.as_bytes()).unwrap(),
            id: "1".into(),
            fetched: now(),
        }
    }

    /// Whoever can have mail sent to many domains of their own must not push another domain's policy out.
    #[test]
    fn an_enforced_policy_in_force_is_not_dropped_for_another_domains() {
        let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
        let anchors = Anchors::load(&data.join("relay-test-only-ca.pem")).unwrap();
        let directory = std::env::temp_dir().join(format!("smtpkit-sts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let sts = Sts::open(anchors, 443, false, directory.clone()).unwrap();
        // A week, as a large mail provider might publish, among others that ask for a year.
        {
            let policies = &mut sts.state().policies;
            policies.insert("victim.example".into(), kept("enforce", 604_800));
            policies.insert("testing.example".into(), kept("testing", 31_557_600));
            for i in 2..MAX_CACHED {
                let domain = format!("d{i}.attacker.example");
                policies.insert(domain, kept("enforce", 31_557_600));
            }
        }
        // The one that requires nothing goes first, then nothing does.
        sts.keep("one.attacker.example", kept("enforce", 31_557_600));
        sts.keep("two.attacker.example", kept("enforce", 31_557_600));
        let state = sts.state();
        let has = |domain: &str| state.policies.contains_key(domain);
        let seen = (
            has("victim.example"),
            has("testing.example"),
            has("one.attacker.example"),
            has("two.attacker.example"),
            state.policies.len(),
        );
        drop(state);
        let _ = fs::remove_dir_all(&directory);
        assert_eq!(seen, (true, false, true, false, MAX_CACHED));
    }
}
