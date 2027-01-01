//! SMTP TLS reports (RFC 8460) about direct delivery: what each session with a recipient domain's exchangers came to is
//! counted for a UTC day, and at its end each domain that asks in its `_smtp._tls` record is sent a report, by mail
//! through the queue, DKIM signed, or by `POST` to an `https` URI.
//!
//! **What is kept** is what [`Collector`] counts, in memory and within limits: names and addresses of exchangers,
//! policies and results. No mail address, subject or content is. A server that is stopped sends what it has counted;
//! one that dies loses it, and so does a destination not yet reached.
//!
//! **A stranger names the destinations**, so they are bounded: at most [`MAX_DOMAINS`] domains a period, the caps of
//! [`Sent`] on what one day sends, `https` only to addresses delivery may use and to [`MAX_POSTS`] URIs of one record,
//! over TLS that verifies, following no redirect. A stop waits no longer for them than it was told to. A report sent by mail is delivered whatever MTA-STS and DANE say of the destination (section 3), and the
//! session that carries it is not counted.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use certpath_cli::fetch::http::{Client, Config, Limits, Redirects, Request};
use certpath_cli::fetch::https::TlskitConnector;
use certpath_cli::fetch::url::Url;
use smtpkit::tlsrpt::{
    Address, Collector, Destination, FailureDetail, MEDIA_TYPE_GZIP, Metadata, Policy, Report,
    discover,
};
use smtpkit_resolver::StubResolver;

use crate::Account;
use crate::aggregate::{Outbox, Sent, send_report};
use crate::sts::Addresses;
use crate::verify::{Anchors, Judged, Verifier};

/// A reporting period: a UTC day.
const PERIOD: u64 = 86_400;
/// The most domains counted in one period.
const MAX_DOMAINS: usize = 1000;
/// The longest a report waits after its day has ended, so that not every sender posts at midnight (section 4.1).
const MAX_DELAY: u32 = 4 * 3600;
/// The most reports waiting to be tried again.
const MAX_WAITING: usize = 100;
/// How often one is tried, the waits doubling from an hour: within the day of section 5.5.
const TRIES: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(3600);
const TICK: Duration = Duration::from_millis(100);
/// The longest one `POST`, and one read or write of it.
const POST_TIMEOUT: Duration = Duration::from_secs(30);
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest one `POST` of a stopping server.
const LAST_POST_TIMEOUT: Duration = Duration::from_secs(5);
/// The most `https` URIs of one record that are posted to (section 3: each may be tried, one is enough).
const MAX_POSTS: usize = 2;
/// The most of an answer to a `POST` that is read.
const MAX_ANSWER: usize = 64 * 1024;

/// What `https` destinations are reached with.
pub(crate) struct Https {
    pub anchors: Anchors,
    pub private: bool,
    pub dns: StubResolver,
}

impl Https {
    /// `POST` a compressed report (section 5.4), taking no longer than `limit`.
    fn post(&self, url: &str, body: &[u8], limit: Duration) -> Result<(), String> {
        let url = Url::parse(url).map_err(|_| "not a usable URL")?;
        let config = Config {
            limits: Limits {
                max_body: MAX_ANSWER,
                max_redirects: 0,
                connect_timeout: STEP_TIMEOUT.min(limit),
                io_timeout: STEP_TIMEOUT.min(limit),
                total_timeout: limit,
                ..Limits::default()
            },
            redirects: Redirects::Refuse,
            allow_non_global: self.private,
            user_agent: "smtpkit".into(),
        };
        let (anchors, private) = (self.anchors.clone(), self.private);
        let client = Client::new(config)
            .with_resolver(Box::new(Addresses {
                dns: self.dns.clone(),
                port: None,
            }))
            .with_address_filter(Box::new(move |ip| crate::direct::permitted(ip, private)))
            .with_tls(Box::new(TlskitConnector::new(move |host: &str| {
                Verifier::new(anchors.clone(), host, Judged::default(), false)
            })));
        let response = client
            .send(&Request::post(&url, "*/*", MEDIA_TYPE_GZIP, body))
            .map_err(|e| e.to_string())?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(format!("answered {}", response.status))
        }
    }
}

struct Collected {
    domains: BTreeMap<String, Collector>,
    /// The first second of the period under way.
    begin: u64,
    /// That there was no room has been said this period.
    full: bool,
}

/// Where one report has to go next.
enum Next {
    /// Ask the domain where.
    Ask,
    Post(String),
}

struct Waiting {
    report: Report,
    domain: String,
    next: Next,
    tries: u32,
    due: Instant,
}

/// Collects for the reports and sends them.
pub(crate) struct TlsReporting {
    from: Account,
    collected: Mutex<Collected>,
    /// Asks for what has been counted to be sent before the day is over.
    now: AtomicBool,
    /// When it was said that no more will be counted: what there is is sent, and the thread ends.
    stopping: OnceLock<Instant>,
    /// How long after that reports may still be sent.
    last_words: Duration,
    sequence: AtomicU64,
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn delay() -> Duration {
    let mut octets = [0; 4];
    // Without randomness the report goes now.
    let drawn = tlskit_io::random::boxed()
        .fill(&mut octets)
        .map_or(0, |()| u32::from_be_bytes(octets));
    Duration::from_secs(u64::from(drawn % MAX_DELAY))
}

impl TlsReporting {
    /// Reports from `from`, the first period starting at `started`, a stop waiting `last_words` for them.
    pub(crate) fn new(from: Account, started: SystemTime, last_words: Duration) -> Self {
        Self {
            from,
            collected: Mutex::new(Collected {
                domains: BTreeMap::new(),
                begin: seconds(started),
                full: false,
            }),
            now: AtomicBool::new(false),
            stopping: OnceLock::new(),
            last_words,
            sequence: AtomicU64::new(0),
        }
    }

    fn collected(&self) -> MutexGuard<'_, Collected> {
        // Counts are whole after a panic elsewhere, so counting goes on.
        self.collected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Count one session with an exchanger of `domain`, in A-labels: a success when nothing failed.
    pub(crate) fn count(&self, domain: &str, policy: &Policy, failures: &[FailureDetail]) {
        let mut collected = self.collected();
        if !collected.domains.contains_key(domain) {
            if collected.domains.len() >= MAX_DOMAINS {
                if !collected.full {
                    collected.full = true;
                    eprintln!("no room for more domains in the TLS reports of this period");
                }
                return;
            }
            let Some(new) = Collector::new(domain) else {
                return;
            };
            collected.domains.insert(domain.to_owned(), new);
        }
        if let Some(collector) = collected.domains.get_mut(domain) {
            collector.session(policy, failures);
        }
    }

    /// Send what has been counted without waiting for the end of the day.
    pub(crate) fn send_now(&self) {
        self.now.store(true, Ordering::SeqCst);
    }

    /// Say that no more will be counted.
    pub(crate) fn finish(&self) {
        self.stopping.get_or_init(Instant::now);
    }

    /// How long a `POST` begun at `at` may take; `None` when it is too late for one.
    fn post_limit(&self, at: Instant) -> Option<Duration> {
        let Some(stopping) = self.stopping.get() else {
            return Some(POST_TIMEOUT);
        };
        let left = (*stopping + self.last_words).saturating_duration_since(at);
        (!left.is_zero()).then(|| left.min(LAST_POST_TIMEOUT))
    }

    /// The period that is over at `now`, or the one under way when `early`, taken out with its first and last
    /// seconds. A new one is started.
    fn take(&self, now: u64, early: bool) -> Option<(BTreeMap<String, Collector>, u64, u64)> {
        let mut collected = self.collected();
        let begin = collected.begin;
        let day_ends = (begin / PERIOD + 1) * PERIOD;
        let next = if now >= day_ends {
            day_ends
        } else if early {
            now.max(begin + 1)
        } else {
            return None;
        };
        let taken = std::mem::take(&mut collected.domains);
        collected.full = false;
        collected.begin = if now >= day_ends {
            next.max(now / PERIOD * PERIOD)
        } else {
            next
        };
        Some((taken, begin, next - 1))
    }

    /// The thread that sends the reports: until [`finish`](Self::finish), and then once more.
    pub(crate) fn run(&self, outbox: &Outbox<'_>, https: &Https) {
        let mut waiting: Vec<Waiting> = Vec::new();
        let mut sent = Sent::default();
        let mut day = seconds(SystemTime::now()) / PERIOD;
        loop {
            let last = self.stopping.get().is_some();
            let early = self.now.swap(false, Ordering::SeqCst) || last;
            let now = seconds(SystemTime::now());
            if now / PERIOD != day {
                day = now / PERIOD;
                sent = Sent::default();
            }
            if let Some((domains, start, end)) = self.take(now, early) {
                for (domain, collector) in domains {
                    let Some(report) = self.report(outbox, &domain, &collector, start, end) else {
                        continue;
                    };
                    let after = if early { Duration::ZERO } else { delay() };
                    waiting.push(Waiting {
                        report,
                        domain,
                        next: Next::Ask,
                        tries: 0,
                        due: Instant::now() + after,
                    });
                }
            }
            loop {
                let at = Instant::now();
                // Asked to send, or stopping: nothing is held back that has not failed.
                let due = |w: &Waiting| w.due <= at || (early && w.tries == 0);
                let Some(one) = waiting.iter().position(due) else {
                    break;
                };
                if self.post_limit(at).is_none() {
                    eprintln!("stopping: not every TLS report was sent");
                    break;
                }
                let one = waiting.swap_remove(one);
                self.dispatch(outbox, https, one, &mut sent, &mut waiting);
            }
            if last {
                return;
            }
            thread::sleep(TICK);
        }
    }

    fn report(
        &self,
        outbox: &Outbox<'_>,
        domain: &str,
        collector: &Collector,
        start: u64,
        end: u64,
    ) -> Option<Report> {
        let contact = Address::new(&self.from.to_string())?;
        let report_id = self.name(end, outbox.hostname);
        let metadata = Metadata {
            organization: outbox.hostname,
            contact: &contact,
            report_id: &report_id,
            start,
            end,
        };
        collector
            .report(&metadata)
            .map_err(|e| eprintln!("no TLS report for {domain}: {e}"))
            .ok()
    }

    /// A name no other report or message of this server has: `dot-atom@dot-atom` of at most 200 characters.
    fn name(&self, time: u64, hostname: &str) -> String {
        let n = self.sequence.fetch_add(1, Ordering::Relaxed);
        let left = format!("tlsrpt.{time:x}.{:x}.{n:x}", std::process::id());
        let name = format!("{left}@{hostname}");
        if name.len() > 200 {
            format!("{left}@localhost")
        } else {
            name
        }
    }

    /// Try again later, if there is a try and room left.
    fn again(mut one: Waiting, waiting: &mut Vec<Waiting>, why: &str) {
        one.tries += 1;
        let held = waiting.iter().filter(|w| w.tries > 0).count();
        if one.tries >= TRIES || held >= MAX_WAITING {
            eprintln!("TLS report about {} given up: {why}", one.domain);
            return;
        }
        eprintln!("TLS report about {} not sent yet: {why}", one.domain);
        one.due = Instant::now() + FIRST_WAIT * (1 << (one.tries - 1));
        waiting.push(one);
    }

    fn dispatch(
        &self,
        outbox: &Outbox<'_>,
        https: &Https,
        one: Waiting,
        sent: &mut Sent,
        waiting: &mut Vec<Waiting>,
    ) {
        match &one.next {
            Next::Ask => {
                let record = match discover(&mut https.dns.clone(), &one.domain) {
                    Ok(Some(record)) => record,
                    Ok(None) => return,
                    Err(_) => {
                        return Self::again(one, waiting, "the record could not be looked up");
                    }
                };
                let mut posts = 0;
                for destination in record.rua {
                    match destination {
                        Destination::Mail(to) => {
                            if sent.allow(to.domain()) {
                                self.mail(outbox, &one.report, &to);
                            }
                        }
                        Destination::Https(url) => {
                            // Counted by the host the report would be posted to, however the URI is written.
                            if posts < MAX_POSTS
                                && host_of(&url).is_some_and(|host| sent.allow(&host))
                            {
                                posts += 1;
                                self.post(
                                    https,
                                    Waiting {
                                        report: one.report.clone(),
                                        domain: one.domain.clone(),
                                        next: Next::Post(url),
                                        tries: one.tries,
                                        due: one.due,
                                    },
                                    waiting,
                                );
                            }
                        }
                    }
                }
            }
            Next::Post(_) => self.post(https, one, waiting),
        }
    }

    fn post(&self, https: &Https, one: Waiting, waiting: &mut Vec<Waiting>) {
        let Next::Post(url) = &one.next else {
            return;
        };
        // Looked at before each one: a stop is not to wait for every URI a stranger wrote.
        let Some(limit) = self.post_limit(Instant::now()) else {
            eprintln!(
                "stopping: the TLS report about {} was not posted",
                one.domain
            );
            return;
        };
        match https.post(url, &one.report.compressed(), limit) {
            Ok(()) => eprintln!("TLS report about {} posted", one.domain),
            Err(why) => Self::again(one, waiting, &why),
        }
    }

    /// Compose one report as a message and hand it over.
    fn mail(&self, outbox: &Outbox<'_>, report: &Report, to: &Address) {
        let now = SystemTime::now();
        let Some(from) = Address::new(&self.from.to_string()) else {
            return;
        };
        let message_id = self.name(seconds(now), outbox.hostname);
        let mut random = [0u8; 16];
        if tlskit_io::random::boxed().fill(&mut random).is_err() {
            eprintln!("TLS report not sent: no random octets");
            return;
        }
        let boundary = random
            .iter()
            .fold(String::from("report-"), |mut text, byte| {
                // Writing to a String cannot fail.
                let _ = write!(text, "{byte:02x}");
                text
            });
        let message = match report.message(&from, to, seconds(now), &message_id, &boundary) {
            Ok(message) => message,
            Err(e) => {
                eprintln!("TLS report not composed: {e}");
                return;
            }
        };
        let n = self.sequence.fetch_add(1, Ordering::Relaxed);
        // The name of the queue entry is how delivery knows it for a report.
        let id = format!(
            "{QUEUE_PREFIX}{:x}-{:x}-{n:x}",
            seconds(now),
            std::process::id()
        );
        let signed = ["TLS-Report-Domain", "TLS-Report-Submitter"];
        if let Err(e) = send_report(outbox, &self.from, &message, &[to], &id, &signed, now) {
            eprintln!("TLS report {message_id} not sent: {e}");
        }
    }
}

/// How the name of a queue entry that holds a TLS report begins.
pub(crate) const QUEUE_PREFIX: &str = "tlsrpt-";

/// The host a `POST` to `url` would go to, without port, path or fragment; `None` where nothing could be posted.
fn host_of(url: &str) -> Option<String> {
    Url::parse(url).ok().map(|url| url.host_text())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stopping_server_posts_briefly_and_then_not_at_all() {
        let from = Account::new("tlsrpt", "example.org").unwrap();
        let reporting = TlsReporting::new(from, SystemTime::now(), Duration::from_secs(30));
        let start = Instant::now();
        assert_eq!(reporting.post_limit(start), Some(POST_TIMEOUT));
        reporting.finish();
        let stopping = *reporting.stopping.get().unwrap();
        let after = |seconds| reporting.post_limit(stopping + Duration::from_secs(seconds));
        assert_eq!(after(0), Some(LAST_POST_TIMEOUT));
        assert_eq!(after(28), Some(Duration::from_secs(2)));
        assert_eq!(after(30), None);
    }

    /// The daily cap for one destination must hold however its URI is written.
    #[test]
    fn one_https_host_is_one_destination_however_the_uri_is_written() {
        let mut sent = Sent::default();
        let mut allowed = 0;
        for i in 0..500 {
            let uri = match i % 6 {
                0 => format!("https://victim.example#{i}"),
                1 => format!("https://victim.example:{}/", 1000 + i),
                2 => format!("https://victim.example:{}#x", 2000 + i),
                3 => format!("https://victim.example./{i}"),
                4 => format!("https://VICTIM.example?{i}"),
                _ => format!("HTTPS://victim%2Eexample/{i}"),
            };
            allowed += usize::from(host_of(&uri).is_some_and(|host| sent.allow(&host)));
        }
        assert_eq!(allowed, crate::aggregate::MAX_PER_DESTINATION);
    }
}
