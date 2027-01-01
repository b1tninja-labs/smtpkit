//! Sending submitted mail on: the queue, the SMTP session with the next server, and what is told of the outcome.
//!
//! **Through a smarthost** no DNS is looked up for the recipients and no `MX` is followed: the smarthost does that.
//! The connection is always inside TLS, and the smarthost's certificate is verified (`verify.rs`); there is no
//! setting to turn either off. One message and one connection at a time.
//!
//! **Directly** (`direct.rs`) each recipient domain's mail exchangers are looked up and tried. The recipients of an
//! entry are worked through one domain at a time, several entries at once, never two connections to one domain. How
//! the sessions are shared out, so that destinations that say nothing cannot take them all, is in `schedule.rs`.
//!
//! When a destination cannot be reached or does not let the server in, no other message connects to it until
//! `relay-retry` has passed (RFC 5321 section 4.5.4.1: a sender MUST delay retrying a destination that failed).
//!
//! Requests for delivery status notifications (RFC 3461) are passed on to a server that offers `DSN`. To one that
//! does not, section 5.2.2 applies: a recipient whose success was to be reported is reported as relayed, and the
//! others are reported on as their `NOTIFY` says.
//!
//! A message tagged `REQUIRETLS` (RFC 8689) goes only to a server that offers that extension inside TLS, with a
//! verified certificate. When the smarthost does not, or TLS with it cannot be had, the message is given up on at
//! once (section 4.2.1 forbids sending it, and there is no second host to try), and its report returns the header
//! section only (section 5). The smarthost is the next hop the operator named, so no `MX` answer has to be validated.
//!
//! A message that has waited `relay-delay-notice` is reported as delayed, once. A recipient is given up on, and the
//! sender told, when a server refuses it, the sender, or the message with a 5yz reply, or when the DNS says that its
//! domain takes no mail. Everything else, a refused login included, is tried again until the message expires, so
//! that a mistake in the settings loses no mail.

use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use smtpkit::lookup::ascii_form;
use smtpkit::sasl::PlainClient;
use smtpkit::{
    Client, ClientConfig, ClientError, ClientEvent, ContentScan, Domain, MAX_TEXT_LINE, Mailbox,
    RcptDsn, Recipient, Reply, Return, Stage, TlsPolicy,
};
use tlskit::Alert;
use tlskit::tls::Event;

use crate::Account;
use crate::aggregate;
use crate::dane::Dane;
use crate::direct::Direct;
use crate::policy::{RelaySettings, Route, Smarthost};
use crate::queue::{Envelope, Queue, Queued};
use crate::report::{Action, Failed, MAX_HEADERS, Report};
use crate::revocation::{Checker, Finding};
use crate::schedule::{self, Limits, Schedule};
use crate::spool::{self, Joined};
use crate::store::Delivery;
use crate::tlsreport::{Https, QUEUE_PREFIX, TlsReporting};
use crate::verify::{self, Anchors, Judged, Verifier};

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(180);
const TICK: Duration = Duration::from_millis(100);
/// How often the queue is looked through when nothing new has arrived.
const SCAN: Duration = Duration::from_secs(1);
/// The longest wait between two attempts, unless the first wait is longer.
const MAX_RETRY: Duration = Duration::from_secs(3 * 3600);
/// Largest credentials file.
const MAX_CREDENTIALS: u64 = 4096;
/// The status of RFC 8689 section 4.2.1 for a TLS session that could not be had.
pub(crate) const NO_TLS: &str = "5.7.10";
/// How much of a greeting is looked at for the server's name.
const MAX_GREETING: usize = 512;

/// The name and password for a smarthost. `Debug` shows neither.
#[derive(Clone)]
pub struct Login {
    pub(crate) name: String,
    pub(crate) password: String,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login(redacted)")
    }
}

impl Login {
    /// A name and a password to authenticate with `AUTH PLAIN`.
    ///
    /// # Errors
    ///
    /// A text that holds neither, for one that cannot be sent.
    pub fn new(name: &str, password: &str) -> Result<Self, String> {
        PlainClient::new("", name, password)
            .map_err(|_| "a name or password that cannot be sent")?;
        Ok(Self {
            name: name.into(),
            password: password.into(),
        })
    }

    /// The two lines of a credentials file, the user name and the password. A byte order mark is left out.
    ///
    /// # Errors
    ///
    /// A text that holds nothing of what was read.
    pub fn read(source: impl Read) -> Result<Self, String> {
        let mut text = String::new();
        source
            .take(MAX_CREDENTIALS)
            .read_to_string(&mut text)
            .map_err(|e| e.to_string())?;
        let mut lines = text.strip_prefix('\u{feff}').unwrap_or(&text).lines();
        let (Some(name), Some(password), None) = (lines.next(), lines.next(), lines.next()) else {
            return Err("expected the user name and the password, a line each".into());
        };
        Self::new(name, password)
    }

    /// As [`read`](Self::read), from a file.
    ///
    /// # Errors
    ///
    /// A text that names the file and never its content.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        File::open(path)
            .map_err(|e| e.to_string())
            .and_then(Self::read)
            .map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// Where mail goes.
enum Way {
    /// The smarthost, and the login for it.
    Smarthost(Smarthost, Option<Login>),
    Direct(Box<Direct>),
}

/// Everything sending needs, read at start.
pub struct Relay {
    settings: RelaySettings,
    way: Way,
    anchors: Anchors,
    revocation: Checker,
    queue: Queue,
    /// Set when a message has been queued or a worker is done, so that nothing is left waiting for the next look.
    fresh: AtomicBool,
    reports: AtomicU64,
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// Who this host is, for reports and `EHLO`.
pub(crate) struct Site {
    pub hostname: Domain,
    pub postmaster: String,
    pub delivery: Arc<dyn Delivery>,
    pub stop: Arc<AtomicBool>,
    /// The addresses this server listens on, so that it can tell when it is about to send to itself.
    pub listening: Vec<SocketAddr>,
    /// Present when TLS reports are made.
    pub reports: Option<Arc<TlsReporting>>,
}

/// What an attempt ended with, for the reports.
struct Outcome {
    failed: Vec<Failed>,
    deferred: Vec<String>,
    relayed: Vec<String>,
    taken: Option<String>,
    dsn: bool,
    /// The server that answered.
    mta: String,
}

/// What one attempt did with each recipient.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // Independent facts.
pub(crate) struct Attempt {
    pub(crate) failed: Vec<Failed>,
    pub(crate) deferred: Vec<String>,
    /// The ones taken, with the reply that took the message.
    relayed: Vec<String>,
    taken: Option<String>,
    /// The server offers `DSN`, so its requests went with the message.
    dsn: bool,
    /// Why the deferred ones were, for the log and a report on expiry.
    pub(crate) note: Option<String>,
    /// TLS was started.
    pub(crate) tls_begun: bool,
    /// The connection got inside TLS.
    pub(crate) secured: bool,
    /// Why the certificate was not accepted, whether or not that ended the session.
    pub(crate) certificate: Option<Alert>,
    /// Some of the message has been sent: another server is not tried, or two might take it.
    pub(crate) sent: bool,
    /// It failed in a way that any other message to the destination would fail too.
    pub(crate) unreachable: bool,
    /// The server connected to.
    pub(crate) mta: String,
}

impl Attempt {
    /// The parts that reports are made from; the note stays.
    fn outcome(&mut self) -> Outcome {
        Outcome {
            failed: std::mem::take(&mut self.failed),
            deferred: std::mem::take(&mut self.deferred),
            relayed: std::mem::take(&mut self.relayed),
            taken: self.taken.take(),
            dsn: self.dsn,
            mta: std::mem::take(&mut self.mta),
        }
    }

    /// Every recipient of `envelope` waits, because of `note`.
    pub(crate) fn defer(envelope: &Envelope, note: impl Into<String>) -> Self {
        Self {
            deferred: addresses(envelope),
            note: Some(note.into()),
            ..Self::default()
        }
    }

    /// Every recipient of `envelope` is given up on.
    pub(crate) fn fail(envelope: &Envelope, status: &str, why: &str) -> Self {
        Self {
            failed: addresses(envelope)
                .into_iter()
                .map(|recipient| Failed {
                    recipient,
                    status: status.into(),
                    diagnostic: Some(why.into()),
                    orcpt: None,
                })
                .collect(),
            note: Some(why.into()),
            ..Self::default()
        }
    }
}

fn lock(state: &Mutex<Schedule>) -> MutexGuard<'_, Schedule> {
    // Maps of names: whole after a panic elsewhere.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An entry taken by one worker, and given back however it ends.
struct Claim<'a> {
    relay: &'a Relay,
    state: &'a Mutex<Schedule>,
    id: String,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        lock(self.state).finish(&self.id);
        self.relay.wake();
    }
}

/// How long the reply awaited at `stage` may take: the minimum per-command timeouts of RFC 5321 section 4.5.3.2,
/// which a sender SHOULD allow. It names none for `EHLO`, `STARTTLS` or `AUTH`, which are given what `MAIL` is.
pub(crate) fn reply_timeout(stage: Option<Stage>) -> Duration {
    let minutes = match stage {
        Some(Stage::Data) => 2,
        Some(Stage::Content) => 10,
        _ => 5,
    };
    Duration::from_secs(minutes * 60)
}

/// How sure of the other end a connection has to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Demand {
    /// Inside TLS, with a certificate that verifies for the name and is not revoked, or nothing is said.
    Verified,
    /// Inside TLS, with a certificate the server's `TLSA` records vouch for, or nothing is said (RFC 7672).
    Dane,
    /// Inside TLS, whatever the certificate, or nothing is said: the server has `TLSA` records, none of them usable.
    Encrypted,
    /// TLS where it is offered, whatever the certificate (RFC 7435).
    Opportunistic,
    /// No TLS.
    Clear,
}

/// One connection to make: to whom, over what, and what is insisted on.
pub(crate) struct Hop<'a> {
    pub stream: TcpStream,
    /// The server's name, which a certificate that is verified has to be for.
    pub name: &'a str,
    pub demand: Demand,
    /// The `TLSA` records to judge by, under [`Demand::Dane`].
    pub dane: Option<&'a Arc<Dane>>,
    pub implicit_tls: bool,
    /// This host's name, when a server that greets with it is to be taken for this host. The greeting is read in
    /// clear, so where TLS is demanded it only holds the message back.
    pub myself: Option<&'a str>,
    /// When the whole session has to be over.
    pub deadline: Option<Instant>,
}

impl Relay {
    /// Read the anchors and the login, and open the queue.
    ///
    /// # Errors
    ///
    /// A text that names a file and never its content.
    pub fn open(settings: RelaySettings) -> Result<Self, String> {
        let anchors = Anchors::load(&settings.ca)?;
        let way = match &settings.route {
            Route::Smarthost(smarthost) => {
                let login = smarthost
                    .credentials
                    .as_deref()
                    .map(Login::from_file)
                    .transpose()?;
                Way::Smarthost(smarthost.clone(), login)
            }
            Route::Direct(direct) => {
                let direct = Direct::new(direct, &settings, &anchors)?;
                Way::Direct(Box::new(direct))
            }
        };
        let queue = Queue::open(&settings.queue)
            .and_then(|q| q.sweep().map(|()| q))
            .map_err(|e| format!("cannot open the queue {}: {e}", settings.queue.display()))?;
        let revocation = Checker::new(settings.revocation, settings.revocation_private);
        Ok(Self {
            settings,
            way,
            anchors,
            revocation,
            queue,
            fresh: AtomicBool::new(false),
            reports: AtomicU64::new(0),
        })
    }

    /// The queue mail is put in.
    #[must_use]
    pub fn queue(&self) -> &Queue {
        &self.queue
    }

    /// Say that there is something new to send.
    pub fn wake(&self) {
        self.fresh.store(true, Ordering::SeqCst);
    }

    fn limits(&self) -> Limits {
        match self.way {
            Way::Smarthost(..) => schedule::SMARTHOST,
            Way::Direct(_) => schedule::DIRECT,
        }
    }

    /// Send what is due, until told to stop.
    pub(crate) fn run(&self, site: &Site) {
        let state = Mutex::new(Schedule::default());
        thread::scope(|scope| {
            while !site.stop.load(Ordering::SeqCst) {
                self.fresh.store(false, Ordering::SeqCst);
                let ids = self.queue.ids().unwrap_or_else(|e| {
                    eprintln!("cannot read the queue: {e}");
                    Vec::new()
                });
                for id in ids {
                    if site.stop.load(Ordering::SeqCst) || lock(&state).is_full(self.limits()) {
                        break;
                    }
                    let Some(claim) = self.claim(&state, id) else {
                        continue;
                    };
                    let state = &state;
                    let work = move || {
                        if let Err(e) = self.work(site, &claim.id, state) {
                            eprintln!("queue entry {}: {e}", claim.id);
                            lock(state)
                                .stuck
                                .insert(claim.id.clone(), Instant::now() + self.settings.retry);
                        }
                    };
                    let builder = thread::Builder::new().name("smtp-send".into());
                    if let Err(e) = builder.spawn_scoped(scope, work) {
                        eprintln!("cannot start a sending thread: {e}");
                        break;
                    }
                }
                let looked = Instant::now();
                while looked.elapsed() < SCAN
                    && !self.fresh.load(Ordering::SeqCst)
                    && !site.stop.load(Ordering::SeqCst)
                {
                    thread::sleep(TICK);
                }
            }
        });
    }

    /// Take an entry that is due, has a destination that can be sent to now, and has room.
    fn claim<'a>(&'a self, state: &'a Mutex<Schedule>, id: String) -> Option<Claim<'a>> {
        if lock(state).passes_over(&id, Instant::now()) {
            return None;
        }
        let envelope = match self.queue.envelope(&id) {
            Ok(envelope) => envelope,
            // Sent and removed since the directory was read.
            Err(e) if e.kind() == ErrorKind::NotFound => return None,
            Err(e) => {
                eprintln!("queue entry {id}: {e}");
                lock(state)
                    .stuck
                    .insert(id, Instant::now() + self.settings.retry);
                return None;
            }
        };
        if envelope.next > SystemTime::now() {
            return None;
        }
        let groups = self.groups(&envelope);
        let report = id.starts_with(QUEUE_PREFIX) || id.starts_with(aggregate::QUEUE_PREFIX);
        let destinations = groups.iter().map(|(d, _)| d.as_str());
        let now = Instant::now();
        let taken = lock(state).take(
            self.limits(),
            &id,
            &envelope.owner,
            report,
            destinations,
            now,
        );
        taken.then(|| Claim {
            relay: self,
            state,
            id,
        })
    }

    /// The recipients of an entry by destination: all of them under the empty name for a smarthost, which is one
    /// destination, and by domain, in the order first met, when mail goes directly.
    fn groups(&self, envelope: &Envelope) -> Vec<(String, Vec<String>)> {
        if matches!(self.way, Way::Smarthost(..)) {
            return vec![(String::new(), addresses(envelope))];
        }
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        for address in addresses(envelope) {
            let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
            let domain = ascii_form(domain).to_ascii_lowercase();
            match groups.iter_mut().find(|(d, _)| *d == domain) {
                Some((_, members)) => members.push(address),
                None => groups.push((domain, vec![address])),
            }
        }
        groups
    }

    /// One attempt at each destination of one entry that can be sent to now.
    fn work(&self, site: &Site, id: &str, state: &Mutex<Schedule>) -> std::io::Result<()> {
        let mut envelope = self.queue.envelope(id)?;
        // Read a piece at a time, as often as it is needed.
        let content = self.queue.open_message(id)?;
        let mut note = None;
        let report = id.starts_with(QUEUE_PREFIX);
        let mut groups = self.groups(&envelope);
        // What is quick is not kept waiting behind what is slow.
        let now = Instant::now();
        groups.sort_by_cached_key(|(destination, _)| lock(state).is_slow(destination, now));
        // Destinations passed over, and recipients an attempt left waiting.
        let (mut passed_over, mut deferred) = (false, false);
        for (destination, members) in groups {
            // Somebody else is sending there, or there is no room for one more slow destination.
            if !lock(state).hold(self.limits(), id, &destination, Instant::now()) {
                passed_over = true;
                continue;
            }
            let mut part = envelope.clone();
            part.recipients.retain(|r| members.contains(&r.address));
            let left_alone = lock(state)
                .down
                .get(&destination)
                .filter(|(until, _)| !report && Instant::now() < *until)
                .map(|(_, note)| note.clone());
            let mut attempt = if let Some(why) = left_alone {
                // No connection: the recipients wait, and expire, as if this attempt had failed.
                Attempt {
                    deferred: addresses(&part),
                    note: why,
                    ..Attempt::default()
                }
            } else {
                // Told to stop in the middle: nothing is known of these, so nothing changes.
                let begun = Instant::now();
                let Some(attempt) = self.attempt(site, &destination, &part, &content, id) else {
                    return Ok(());
                };
                if !report {
                    let unserved = attempt.taken.is_none() && !attempt.deferred.is_empty();
                    let ended = Instant::now();
                    lock(state).note(&destination, ended - begun, unserved, ended);
                }
                // A report is delivered by other rules: what became of it says nothing about other mail.
                if attempt.unreachable && !report {
                    let until = Instant::now() + self.settings.retry;
                    lock(state)
                        .down
                        .insert(destination.clone(), (until, attempt.note.clone()));
                }
                attempt
            };
            let age = SystemTime::now()
                .duration_since(envelope.queued)
                .unwrap_or_default();
            if age >= self.settings.expire {
                for recipient in attempt.deferred.drain(..) {
                    attempt.failed.push(Failed {
                        recipient,
                        status: "4.4.7".into(),
                        diagnostic: attempt.note.clone(),
                        orcpt: None,
                    });
                }
            }
            lock(state).release(id);
            deferred |= !attempt.deferred.is_empty();
            note = attempt.note.take().or(note);
            let remaining = self.report(site, id, &part, &content, attempt.outcome());
            envelope
                .recipients
                .retain(|r| !members.contains(&r.address) || remaining.contains(&r.address));
            // What has been delivered is not sent again, whatever happens to the rest.
            if remaining.len() < members.len() && !envelope.recipients.is_empty() {
                self.queue.update(id, &envelope)?;
            }
        }
        if envelope.recipients.is_empty() {
            drop(content);
            return self.queue.remove(id);
        }
        let now = SystemTime::now();
        let age = now.duration_since(envelope.queued).unwrap_or_default();
        // Nothing that was tried is waiting: what was passed over is due, and no attempt has been made at it.
        if passed_over && !deferred {
            return self.queue.update(id, &envelope);
        }
        self.report_delay(site, id, &mut envelope, &content, age, note.as_deref());
        envelope.attempts = envelope.attempts.saturating_add(1);
        let wait = if envelope.attempts <= 2 {
            self.settings.retry
        } else {
            (self.settings.retry * 4).min(MAX_RETRY.max(self.settings.retry))
        };
        envelope.next = now + wait;
        if let Some(note) = &note {
            eprintln!("queue entry {id}: not sent yet: {note}");
        }
        self.queue.update(id, &envelope)
    }

    /// Report what an attempt ended for good, and give the addresses that are still to be delivered.
    fn report(
        &self,
        site: &Site,
        id: &str,
        envelope: &Envelope,
        content: &File,
        outcome: Outcome,
    ) -> Vec<String> {
        // Success that was to be reported, and will not be by the server it went to. The message is that server's
        // now, so a report that cannot be made is not a reason to keep it.
        if !outcome.dsn {
            let relayed: Vec<Failed> = wanted(envelope, &outcome.relayed, RcptDsn::on_success)
                .map(|recipient| Failed {
                    recipient: recipient.address.clone(),
                    status: "2.0.0".into(),
                    diagnostic: outcome.taken.clone(),
                    orcpt: recipient.dsn.orcpt.clone(),
                })
                .collect();
            let action = Action::Relayed;
            if let Err(e) = self.tell(site, envelope, content, action, &relayed, &outcome.mta) {
                eprintln!("queue entry {id}: cannot report the relaying: {e}");
            }
        }
        let mut remaining = outcome.deferred;
        // Those who asked not to hear of failure are dropped without a report.
        let failed: Vec<Failed> = outcome
            .failed
            .into_iter()
            .filter_map(|mut f| {
                let queued = envelope
                    .recipients
                    .iter()
                    .find(|r| r.address == f.recipient);
                f.orcpt = queued.and_then(|r| r.dsn.orcpt.clone());
                queued.is_none_or(|r| r.dsn.on_failure()).then_some(f)
            })
            .collect();
        // Recipients stay queued until the sender has been told.
        let action = Action::Failed;
        if let Err(e) = self.tell(site, envelope, content, action, &failed, &outcome.mta) {
            eprintln!("queue entry {id}: cannot report the failure: {e}");
            remaining.extend(failed.into_iter().map(|f| f.recipient));
        }
        remaining
    }

    /// Say once, to the submitter, that a message which has waited `age` is still waiting.
    fn report_delay(
        &self,
        site: &Site,
        id: &str,
        envelope: &mut Envelope,
        content: &File,
        age: Duration,
        note: Option<&str>,
    ) {
        let notice = self.settings.delay_notice;
        if envelope.delayed || notice.is_zero() || age < notice || age >= self.settings.expire {
            return;
        }
        let waiting: Vec<Failed> = envelope
            .recipients
            .iter()
            .filter(|r| r.dsn.on_delay())
            .map(|recipient| Failed {
                recipient: recipient.address.clone(),
                status: "4.0.0".into(),
                diagnostic: note.map(str::to_owned),
                orcpt: recipient.dsn.orcpt.clone(),
            })
            .collect();
        let until = envelope.queued + self.settings.expire;
        let action = Action::Delayed { until };
        let mta = match &self.way {
            Way::Smarthost(smarthost, _) => smarthost.host.as_str(),
            Way::Direct(_) => "",
        };
        match self.tell(site, envelope, content, action, &waiting, mta) {
            Ok(()) => envelope.delayed = true,
            Err(e) => eprintln!("queue entry {id}: cannot report the delay: {e}"),
        }
    }

    /// Put a delivery report in the submitter's mailbox, when there is anyone to report on. None is made for mail
    /// sent from `<>` (RFC 3461 section 5.2).
    fn tell(
        &self,
        site: &Site,
        envelope: &Envelope,
        content: &File,
        action: Action,
        recipients: &[Failed],
        mta: &str,
    ) -> Result<(), String> {
        if recipients.is_empty() {
            return Ok(());
        }
        let Some(from) = &envelope.from else {
            if action == Action::Failed {
                eprintln!("undeliverable mail from <> dropped");
            }
            return Ok(());
        };
        let owner = envelope
            .owner
            .split_once('@')
            .and_then(|(local, domain)| Account::new(local, domain).ok())
            .ok_or("the entry names no account")?;
        let now = SystemTime::now();
        let id = format!(
            "dsn-{:x}-{:x}-{:x}",
            now.duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            std::process::id(),
            self.reports.fetch_add(1, Ordering::Relaxed)
        );
        // RFC 8689 section 5: of such a message a report returns the header section, whatever `RET` asked.
        let mut dsn = envelope.dsn.clone();
        if envelope.requiretls {
            dsn.ret = Some(Return::Headers);
        }
        // The beginning holds as much of the header section as a report returns.
        let mut start = Vec::new();
        let mut file = content;
        file.seek(SeekFrom::Start(0))
            .and_then(|_| file.take(MAX_HEADERS as u64 + 4).read_to_end(&mut start))
            .map_err(|e| e.to_string())?;
        let report = Report {
            hostname: site.hostname.as_str(),
            postmaster: &site.postmaster,
            dsn: &dsn,
            to: from,
            smarthost: mta,
            id: &id,
            original: &start,
            now,
        };
        let whole = report.whole(action, content).map_err(|e| e.to_string())?;
        let (before, after) = report.around(action, recipients, whole);
        let message = Joined {
            before: &[b"Return-Path: <>\r\n", &before],
            file: whole.map(|_| content),
            after: &after,
        };
        site.delivery
            .deliver_notice_from(&[owner], &message, now)
            .map_err(|e| e.to_string())?;
        eprintln!("reported {} recipient(s): {action:?}", recipients.len());
        Ok(())
    }

    /// What TLS reports are posted with, when mail goes to the recipients' exchangers.
    pub(crate) fn https(&self) -> Option<Https> {
        match &self.way {
            Way::Direct(direct) => Some(direct.https(self.anchors.clone())),
            Way::Smarthost(..) => None,
        }
    }

    /// How certificates that have to be verified are asked about.
    pub(crate) fn revocation(&self) -> &Checker {
        &self.revocation
    }

    /// Try to send to every recipient of `envelope`, all of which are for `destination`. `None` when told to stop.
    fn attempt(
        &self,
        site: &Site,
        destination: &str,
        envelope: &Envelope,
        content: &File,
        id: &str,
    ) -> Option<Attempt> {
        match &self.way {
            Way::Smarthost(smarthost, login) => {
                self.through(site, smarthost, login.as_ref(), envelope, content)
            }
            Way::Direct(direct) => direct.deliver(self, site, destination, envelope, content, id),
        }
    }

    /// One attempt through the smarthost.
    fn through(
        &self,
        site: &Site,
        smarthost: &Smarthost,
        login: Option<&Login>,
        envelope: &Envelope,
        content: &File,
    ) -> Option<Attempt> {
        let mut attempt = Attempt::default();
        let result = self.connect(smarthost).and_then(|stream| {
            let hop = Hop {
                stream,
                name: &smarthost.host,
                demand: Demand::Verified,
                dane: None,
                implicit_tls: smarthost.implicit_tls,
                myself: None,
                deadline: None,
            };
            self.converse(site, &hop, login, envelope, content, &mut attempt)
        });
        attempt.mta.clone_from(&smarthost.host);
        match result {
            Ok(()) => {}
            Err(Trouble::Stopped) => return None,
            // Nothing is learned of the smarthost: the entry waits. It is never taken for this host.
            Err(Trouble::Local(note)) => {
                attempt.deferred = addresses(envelope);
                attempt.note = Some(note);
            }
            Err(Trouble::Loop) => attempt.deferred = addresses(envelope),
            Err(Trouble::Network(note)) => {
                attempt.deferred = addresses(envelope);
                attempt.note = Some(note);
                attempt.unreachable = !attempt.secured;
            }
            Err(Trouble::Tls(note)) => {
                // RFC 8689 section 4.2.1: there is no other host to try.
                if envelope.requiretls && envelope.from.is_some() {
                    attempt.failed = Attempt::fail(envelope, NO_TLS, &note).failed;
                } else {
                    attempt.deferred = addresses(envelope);
                }
                attempt.note = Some(note);
                attempt.unreachable = !attempt.secured;
            }
            Err(Trouble::Smtp(error)) => {
                attempt.unreachable = matches!(
                    error,
                    ClientError::Refused(
                        Stage::Greeting | Stage::Hello | Stage::StartTls | Stage::Auth,
                        _
                    ) | ClientError::TlsUnavailable
                        | ClientError::AuthUnavailable
                );
                // For a message that requires TLS, a server that will not give it is not tried again.
                let no_tls = envelope.requiretls
                    && envelope.from.is_some()
                    && matches!(
                        error,
                        ClientError::TlsUnavailable | ClientError::Refused(Stage::StartTls, _)
                    );
                if no_tls {
                    let why = error.to_string();
                    attempt.failed = Attempt::fail(envelope, NO_TLS, &why).failed;
                    attempt.note = Some(why);
                } else {
                    refused_whole(&mut attempt, envelope, &error);
                }
            }
        }
        Some(attempt)
    }

    fn client(
        site: &Site,
        hop: &Hop<'_>,
        login: Option<&Login>,
        envelope: &Envelope,
        content: &File,
    ) -> Result<Client, Trouble> {
        let mailbox = |text: &str| {
            Mailbox::parse_with(text, true)
                // Not the server's doing: only this entry waits.
                .map_err(|_| Trouble::Smtp(ClientError::NoRecipients))
        };
        let from = envelope.from.as_deref().map(mailbox).transpose()?;
        let recipients = envelope
            .recipients
            .iter()
            .map(|r| mailbox(&r.address).map(Recipient::Mailbox))
            .collect::<Result<_, _>>()?;
        let config = ClientConfig {
            name: site.hostname.clone(),
            tls: match hop.demand {
                _ if hop.implicit_tls => TlsPolicy::Active,
                Demand::Verified | Demand::Dane | Demand::Encrypted => TlsPolicy::Required,
                Demand::Opportunistic => TlsPolicy::Opportunistic,
                Demand::Clear => TlsPolicy::Never,
            },
        };
        // What did not arrive as text, only `BDAT` carries: it is never put behind `DATA`.
        let mut scan = ContentScan::new(MAX_TEXT_LINE);
        spool::pieces(content, |piece| {
            scan.push(piece);
            Ok(())
        })
        .map_err(|e| Trouble::Local(format!("queue: {e}")))?;
        let info = scan.finish();
        let binary = info.text.is_err();
        let mut client =
            Client::streamed(config, from, recipients, info, binary).map_err(Trouble::Smtp)?;
        let requests = envelope.recipients.iter().map(|r| r.dsn.clone()).collect();
        client.request_notifications(envelope.dsn.clone(), requests);
        if envelope.requiretls {
            client.require_tls();
        }
        if let Some(login) = login {
            let plain = PlainClient::new("", &login.name, &login.password)
                .map_err(|e| Trouble::Smtp(ClientError::Auth(e)))?;
            client.authenticate(Box::new(plain));
        }
        Ok(client)
    }

    /// Connect to the smarthost, whose name the operator gave and the system resolves.
    fn connect(&self, smarthost: &Smarthost) -> Result<TcpStream, Trouble> {
        let network = |e: std::io::Error| Trouble::Network(format!("cannot connect: {e}"));
        let mut last = Trouble::Network("the smarthost has no address".into());
        for address in (smarthost.host.as_str(), self.settings.port)
            .to_socket_addrs()
            .map_err(network)?
        {
            match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    prepare(&stream).map_err(network)?;
                    return Ok(stream);
                }
                Err(e) => last = network(e),
            }
        }
        Err(last)
    }

    fn tls(
        &self,
        hop: &Hop<'_>,
        judged: &Judged,
    ) -> Result<tlskit::tls::Client<Verifier>, Trouble> {
        let lenient = !matches!(hop.demand, Demand::Verified | Demand::Dane);
        verify::client(&self.anchors, hop.name, judged, lenient, hop.dane).map_err(Trouble::Network)
    }

    /// Whether the certificate just accepted may be used, by what is known of its revocation.
    fn unrevoked(&self, judged: &Judged) -> Result<(), Trouble> {
        let found = self
            .revocation
            .judged(judged)
            .ok_or_else(|| Trouble::Tls("TLS: the certificate was not judged".into()))?;
        match found {
            Finding::Good => Ok(()),
            Finding::Revoked => Err(Trouble::Tls(
                "TLS: the server's certificate is revoked".into(),
            )),
            // Nothing is learned against the server, so even a message that requires TLS waits.
            Finding::Unknown => Err(Trouble::Network(
                "TLS: the revocation status of the server's certificate could not be established"
                    .into(),
            )),
        }
    }

    /// One connection, from the greeting to the answer for the data.
    #[allow(clippy::too_many_lines)] // One loop over one connection.
    pub(crate) fn converse(
        &self,
        site: &Site,
        hop: &Hop<'_>,
        login: Option<&Login>,
        envelope: &Envelope,
        content: &File,
        attempt: &mut Attempt,
    ) -> Result<(), Trouble> {
        let network = |e: std::io::Error| Trouble::Network(format!("connection: {e}"));
        let mut smtp = Self::client(site, hop, login, envelope, content)?;
        let mut stream = hop.stream.try_clone().map_err(network)?;
        let deadline = hop.deadline;
        let mut tls = None;
        let mut secured = false;
        let judged = Judged::default();
        if hop.implicit_tls {
            let mut session = self.tls(hop, &judged)?;
            write_by(&mut stream, &session.take_output(), deadline).map_err(network)?;
            tls = Some(session);
        }
        // The start of the greeting, while it is to be looked at.
        let mut greeting = hop.myself.map(|name| (name, Vec::new()));
        let mut buffer = vec![0u8; 16 * 1024];
        let mut waiting = Instant::now();
        loop {
            if site.stop.load(Ordering::SeqCst) {
                return Err(Trouble::Stopped);
            }
            if deadline.is_some_and(|d| Instant::now() > d) {
                return Err(Trouble::Network("the session took too long".into()));
            }
            let n = match stream.read(&mut buffer) {
                Ok(0) => return Err(Trouble::Network("the server closed early".into())),
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    if waiting.elapsed() > reply_timeout(smtp.awaiting()) {
                        return Err(Trouble::Network("the server stopped answering".into()));
                    }
                    continue;
                }
                Err(e) => return Err(network(e)),
            };
            // The greeting is timed from the connection, so that it cannot be drawn out an octet at a time.
            if smtp.awaiting() != Some(Stage::Greeting) {
                waiting = Instant::now();
            }
            if let Some((name, line)) = &mut greeting {
                line.extend_from_slice(&buffer[..n.min(MAX_GREETING - line.len())]);
                if let Some(named) = greeted_as(line) {
                    if named.eq_ignore_ascii_case(name) {
                        // Anybody on the path can write this. Where a session has to be protected from them, it must
                        // not end a message for good.
                        return Err(match hop.demand {
                            Demand::Opportunistic | Demand::Clear => Trouble::Loop,
                            Demand::Verified | Demand::Dane | Demand::Encrypted => {
                                Trouble::Network(
                                    "the server greets, in clear, with this host's name".into(),
                                )
                            }
                        });
                    }
                    greeting = None;
                }
            }
            match &mut tls {
                None => smtp.receive(&buffer[..n]),
                Some(session) => {
                    let handled = session.handle_input(&buffer[..n]);
                    // Handshake flights, or the alert that says why not.
                    let sent = write_by(&mut stream, &session.take_output(), deadline);
                    if attempt.certificate.is_none() {
                        attempt.certificate = refusal(&judged);
                    }
                    handled.map_err(|e| {
                        let note = format!("TLS: {e}");
                        if secured {
                            Trouble::Network(note)
                        } else {
                            Trouble::Tls(note)
                        }
                    })?;
                    sent.map_err(network)?;
                    while let Some(event) = session.poll_event() {
                        match event {
                            Event::HandshakeComplete => {
                                // Before anything is said, the login and the message least of all.
                                if hop.demand == Demand::Verified {
                                    self.unrevoked(&judged)?;
                                }
                                secured = true;
                                attempt.secured = true;
                                if !hop.implicit_tls {
                                    smtp.tls_started().map_err(Trouble::Smtp)?;
                                }
                            }
                            Event::ApplicationData(data) => smtp.receive(&data),
                            _ => {}
                        }
                    }
                }
            }
            let done = match smtp.poll() {
                Ok(Some(ClientEvent::StartTls)) => {
                    attempt.tls_begun = true;
                    let mut session = self.tls(hop, &judged)?;
                    write_by(&mut stream, &session.take_output(), deadline).map_err(network)?;
                    tls = Some(session);
                    false
                }
                Ok(Some(ClientEvent::Delivered(outcome))) => {
                    attempt.relayed = outcome.accepted.iter().map(ToString::to_string).collect();
                    attempt.taken = Some(reply_text(&outcome.reply));
                    attempt.dsn = smtp.extensions().dsn;
                    refused(attempt, outcome.refused);
                    true
                }
                Ok(Some(ClientEvent::AllRefused(all))) => {
                    refused(attempt, all);
                    true
                }
                Ok(Some(ClientEvent::Closed)) => true,
                Ok(None) => false,
                Ok(Some(ClientEvent::SendContent)) => {
                    attempt.sent = true;
                    let session = tls.as_mut();
                    send_content(
                        site,
                        &mut smtp,
                        &mut stream,
                        session,
                        secured,
                        content,
                        deadline,
                    )?;
                    waiting = Instant::now();
                    false
                }
                Err(error) => {
                    // The QUIT that may be waiting is courtesy.
                    let output = smtp.take_output();
                    let _ = send(&mut stream, tls.as_mut(), secured, &output, deadline);
                    return Err(Trouble::Smtp(error));
                }
            };
            let output = smtp.take_output();
            let sent = send(&mut stream, tls.as_mut(), secured, &output, deadline);
            if done {
                // The outcome is known; a QUIT that cannot be sent changes nothing.
                return Ok(());
            }
            sent.map_err(network)?;
        }
    }
}

/// What the certificate was refused for, when it was.
fn refusal(judged: &Judged) -> Option<Alert> {
    let held = judged.lock().unwrap_or_else(PoisonError::into_inner);
    held.as_ref().and_then(|r| r.as_ref().err().copied())
}

/// The name a server greets with, empty when there is none, once `line` holds its first line or as much as is looked
/// at. `None` while more is needed.
fn greeted_as(line: &[u8]) -> Option<&str> {
    let end = line.iter().position(|&b| b == b'\n');
    if end.is_none() && line.len() < MAX_GREETING {
        return None;
    }
    let line = &line[..end.unwrap_or(line.len())];
    let name = std::str::from_utf8(line)
        .ok()
        .and_then(|line| line.get(4..))
        .and_then(|rest| rest.split_ascii_whitespace().next());
    Some(name.unwrap_or_default())
}

/// Socket settings: a read that wakes to look at the clock, and a write that does not wait for ever.
pub(crate) fn prepare(stream: &TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TICK))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))
}

/// Write all of `data`, and no longer than until `deadline` for a peer that takes it an octet at a time.
pub(crate) fn write_by(
    stream: &mut TcpStream,
    mut data: &[u8],
    deadline: Option<Instant>,
) -> io::Result<()> {
    while !data.is_empty() {
        if deadline.is_some_and(|d| Instant::now() > d) {
            return Err(ErrorKind::TimedOut.into());
        }
        match stream.write(data) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Give the client the message it has asked for, sending as it goes.
fn send_content(
    site: &Site,
    smtp: &mut Client,
    stream: &mut TcpStream,
    mut tls: Option<&mut tlskit::tls::Client<Verifier>>,
    secured: bool,
    content: &File,
    deadline: Option<Instant>,
) -> Result<(), Trouble> {
    let mut trouble = None;
    let read = spool::pieces(content, |piece| {
        let sent = if site.stop.load(Ordering::SeqCst) {
            Err(Trouble::Stopped)
        } else {
            smtp.send_content(piece)
                .map_err(Trouble::Smtp)
                .and_then(|()| {
                    let output = smtp.take_output();
                    send(stream, tls.as_deref_mut(), secured, &output, deadline)
                        .map_err(|e| Trouble::Network(format!("connection: {e}")))
                })
        };
        sent.map_err(|why| {
            trouble = Some(why);
            io::ErrorKind::Other.into()
        })
    });
    if let Some(why) = trouble {
        return Err(why);
    }
    read.map_err(|e| Trouble::Local(format!("queue: {e}")))?;
    smtp.finish_content().map_err(Trouble::Smtp)
}

/// Write protocol octets. While a handshake runs they wait in the client.
pub(crate) fn send(
    stream: &mut TcpStream,
    tls: Option<&mut tlskit::tls::Client<Verifier>>,
    secured: bool,
    data: &[u8],
    deadline: Option<Instant>,
) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    match tls {
        None => write_by(stream, data, deadline),
        Some(session) if secured => {
            session
                .send_application_data(data)
                .map_err(std::io::Error::other)?;
            write_by(stream, &session.take_output(), deadline)
        }
        // Nothing is ever written in clear once TLS has begun.
        Some(_) => Err(std::io::Error::other("output during the handshake")),
    }
}

/// What ended an attempt early.
pub(crate) enum Trouble {
    Stopped,
    /// The queued message could not be read.
    Local(String),
    Network(String),
    /// The handshake failed, the certificate included.
    Tls(String),
    /// The server greets with this host's name.
    Loop,
    Smtp(ClientError),
}

/// A server's refusal of the whole transaction, recipient by recipient: given up on when it will never be taken.
pub(crate) fn refused_whole(attempt: &mut Attempt, envelope: &Envelope, error: &ClientError) {
    for recipient in addresses(envelope) {
        let permanent = if *error == ClientError::NeedsSmtpUtf8 {
            Some(needs_utf8(envelope))
        } else {
            permanent(error)
        };
        match permanent {
            Some((status, diagnostic)) => attempt.failed.push(Failed {
                recipient,
                status,
                diagnostic,
                orcpt: None,
            }),
            None => attempt.deferred.push(recipient),
        }
    }
    attempt.note = Some(match error {
        ClientError::Refused(stage, reply) => format!("{stage:?}: {}", reply_text(reply)),
        other => other.to_string(),
    });
}

pub(crate) fn addresses(envelope: &Envelope) -> Vec<String> {
    envelope
        .recipients
        .iter()
        .map(|r| r.address.clone())
        .collect()
}

/// The recipients of `envelope` among `addresses` whose requests `ask` for something.
fn wanted<'a>(
    envelope: &'a Envelope,
    addresses: &'a [String],
    ask: fn(&RcptDsn) -> bool,
) -> impl Iterator<Item = &'a Queued> {
    envelope
        .recipients
        .iter()
        .filter(move |r| ask(&r.dsn) && addresses.contains(&r.address))
}

fn reply_text(reply: &Reply) -> String {
    format!("{} {}", reply.code(), reply.lines().join(" "))
}

/// The status of a 5yz reply, its own enhanced code when it gave one of the right class.
fn status(reply: &Reply) -> String {
    match reply.enhanced() {
        Some(code) if code.class == 5 => {
            format!("{}.{}.{}", code.class, code.subject, code.detail)
        }
        _ => "5.0.0".into(),
    }
}

/// Recipients refused one by one: for good with 5yz, for now otherwise.
fn refused(attempt: &mut Attempt, all: Vec<(Recipient, Reply)>) {
    for (recipient, reply) in all {
        let recipient = recipient.to_string();
        if reply.is_permanent() {
            attempt.failed.push(Failed {
                recipient,
                status: status(&reply),
                diagnostic: Some(reply_text(&reply)),
                orcpt: None,
            });
        } else {
            attempt.note = Some(reply_text(&reply));
            attempt.deferred.push(recipient);
        }
    }
}

/// The status for a smarthost without `SMTPUTF8`, to which a message that needs it is not sent: 5.6.7 when an
/// address does, and 5.6.9 when only the header fields do (RFC 6531 sections 3.2 and 3.5). Nothing is rewritten to
/// make it fit.
fn needs_utf8(envelope: &Envelope) -> (String, Option<String>) {
    let ascii = envelope.from.as_deref().is_none_or(str::is_ascii)
        && envelope.recipients.iter().all(|r| r.address.is_ascii());
    let (status, why) = if ascii {
        ("5.6.9", "the next server takes no UTF-8 header fields")
    } else {
        ("5.6.7", "550 the next server takes no UTF-8 addresses")
    };
    (status.into(), Some(why.into()))
}

/// Whether an error means the message will never be taken, with the status and reply to report if so.
fn permanent(error: &ClientError) -> Option<(String, Option<String>)> {
    let fixed = |status: &str, why: &str| Some((status.into(), Some(why.into())));
    match error {
        ClientError::Refused(
            Stage::Mail | Stage::Recipient | Stage::Data | Stage::Content,
            reply,
        ) if reply.is_permanent() => Some((status(reply), Some(reply_text(reply)))),
        ClientError::TooLarge => fixed("5.3.4", "552 message larger than the next server takes"),
        ClientError::Needs8BitMime => fixed("5.6.3", "554 the next server takes no 8 bit mail"),
        ClientError::Content(_) => fixed("5.6.0", "554 the message cannot be sent as it is"),
        // RFC 3030 section 3: what cannot be converted is a permanent failure. Nothing is converted here.
        ClientError::NeedsBinaryMime => fixed("5.6.3", "the next server takes no binary mail"),
        // RFC 8689 section 4.2.1. Not written as a reply: the server did not say it.
        ClientError::RequireTlsUnavailable => {
            fixed("5.7.30", "the next server does not offer REQUIRETLS")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_reply_is_given_the_time_the_standard_asks_for() {
        let minutes = |stage| reply_timeout(Some(stage)).as_secs() / 60;
        assert_eq!(minutes(Stage::Greeting), 5);
        assert_eq!(minutes(Stage::Mail), 5);
        assert_eq!(minutes(Stage::Recipient), 5);
        assert_eq!(minutes(Stage::Data), 2);
        assert_eq!(minutes(Stage::Content), 10);
        assert_eq!(WRITE_TIMEOUT.as_secs(), 3 * 60);
    }
}
