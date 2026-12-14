//! Sending submitted mail on through one configured server, a smarthost.
//!
//! No DNS is looked up for the recipients and no `MX` is followed: the smarthost does that. The connection is
//! always inside TLS, and the smarthost's certificate is verified (`verify.rs`); there is no setting to turn
//! either off. One thread works through the queue, one message and one connection at a time.
//!
//! When the smarthost cannot be reached or does not let the server in, no other message connects until
//! `relay-retry` has passed (RFC 5321 section 4.5.4.1: a sender MUST delay retrying a destination that failed).
//!
//! Requests for delivery status notifications (RFC 3461) are passed on to a smarthost that offers `DSN`. To one
//! that does not, section 5.2.2 applies: a recipient whose success was to be reported is reported as relayed, and
//! the others are reported on as their `NOTIFY` says.
//!
//! A message tagged `REQUIRETLS` (RFC 8689) goes only to a smarthost that offers that extension inside TLS. When it
//! does not, or TLS with it cannot be had, the message is given up on at once (section 4.2.1 forbids sending it, and
//! there is no second host to try), and its report returns the header section only (section 5). The next hop is the
//! one the operator named, so no `MX` answer has to be validated.
//!
//! A message that has waited `relay-delay-notice` is reported as delayed, once. A recipient is given up on, and the
//! sender told, when the smarthost refuses it, the sender, or the message with a
//! 5yz reply. Everything else, a refused login included, is tried again until the message expires, so that a mistake
//! in the settings loses no mail.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use smtpkit::sasl::PlainClient;
use smtpkit::{
    Client, ClientConfig, ClientError, ClientEvent, ContentScan, Domain, MAX_TEXT_LINE, Mailbox,
    RcptDsn, Recipient, Reply, Return, Stage, TlsPolicy,
};
use tlskit::tls::{ConfigBuilder, Event};
use tlskit_io::random;

use crate::Account;
use crate::policy::RelaySettings;
use crate::queue::{Envelope, Queue, Queued};
use crate::report::{Action, Failed, MAX_HEADERS, Report};
use crate::revocation::{Checker, Finding};
use crate::spool::{self, Joined};
use crate::store::Delivery;
use crate::verify::{Anchors, Judged, Verifier};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest wait for the smarthost to say something. RFC 5321 section 4.5.3.2 allows up to ten minutes after
/// the data.
const REPLY_TIMEOUT: Duration = Duration::from_secs(600);
const WRITE_TIMEOUT: Duration = Duration::from_secs(180);
const TICK: Duration = Duration::from_millis(100);
/// How often the queue is looked through when nothing new has arrived.
const SCAN: Duration = Duration::from_secs(1);
/// The longest wait between two attempts, unless the first wait is longer.
const MAX_RETRY: Duration = Duration::from_secs(3 * 3600);
/// Largest credentials file.
const MAX_CREDENTIALS: u64 = 4096;
/// The status of RFC 8689 section 4.2.1 for a TLS session that could not be had.
const NO_TLS: &str = "5.7.10";

/// The name and password for the smarthost. `Debug` shows neither.
#[derive(Clone)]
struct Login {
    name: String,
    password: String,
}

/// Everything sending needs, read at start.
pub struct Relay {
    settings: RelaySettings,
    anchors: Anchors,
    revocation: Checker,
    login: Option<Login>,
    queue: Queue,
    /// Set when a message has been queued, so that it is not left waiting for the next look.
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
}

/// What an attempt ended with, for the reports.
struct Outcome {
    failed: Vec<Failed>,
    deferred: Vec<String>,
    relayed: Vec<String>,
    taken: Option<String>,
    dsn: bool,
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
        }
    }
}

/// What one attempt did with each recipient.
#[derive(Default)]
struct Attempt {
    failed: Vec<Failed>,
    deferred: Vec<String>,
    /// The ones taken, with the reply that took the message.
    relayed: Vec<String>,
    taken: Option<String>,
    /// The smarthost offers `DSN`, so its requests went with the message.
    dsn: bool,
    /// Why the deferred ones were, for the log and a report on expiry.
    note: Option<String>,
    /// The connection got inside TLS, so the smarthost is there and is who it should be.
    secured: bool,
    /// It failed in a way that any other message would fail too.
    unreachable: bool,
}

/// What the sending thread remembers between looks at the queue.
#[derive(Default)]
struct Memory {
    /// Until when the smarthost is left alone, and why.
    down: Option<(Instant, Option<String>)>,
    /// Entries whose state could not be written: left alone for a while, so that nothing is sent over and over.
    stuck: HashMap<String, Instant>,
}

impl Relay {
    /// Read the anchors and the login, and open the queue.
    ///
    /// # Errors
    ///
    /// A text that names a file and never its content.
    pub fn open(settings: RelaySettings) -> Result<Self, String> {
        let anchors = Anchors::load(&settings.ca)?;
        let login = settings.credentials.as_ref().map(read_login).transpose()?;
        let queue = Queue::open(&settings.queue)
            .and_then(|q| q.sweep().map(|()| q))
            .map_err(|e| format!("cannot open the queue {}: {e}", settings.queue.display()))?;
        let revocation = Checker::new(settings.revocation, settings.revocation_private);
        Ok(Self {
            settings,
            anchors,
            revocation,
            login,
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

    /// Send what is due, until told to stop.
    pub(crate) fn run(&self, site: &Site) {
        let mut memory = Memory::default();
        while !site.stop.load(Ordering::SeqCst) {
            self.fresh.store(false, Ordering::SeqCst);
            match self.queue.ids() {
                Ok(ids) => {
                    for id in ids {
                        if site.stop.load(Ordering::SeqCst) {
                            return;
                        }
                        if memory.stuck.get(&id).is_some_and(|t| Instant::now() < *t) {
                            continue;
                        }
                        if let Err(e) = self.work(site, &id, &mut memory.down) {
                            eprintln!("queue entry {id}: {e}");
                            memory
                                .stuck
                                .insert(id, Instant::now() + self.settings.retry);
                        }
                    }
                }
                Err(e) => eprintln!("cannot read the queue: {e}"),
            }
            let looked = Instant::now();
            while looked.elapsed() < SCAN
                && !self.fresh.load(Ordering::SeqCst)
                && !site.stop.load(Ordering::SeqCst)
            {
                thread::sleep(TICK);
            }
        }
    }

    /// One attempt at one entry, if it is due.
    fn work(
        &self,
        site: &Site,
        id: &str,
        down: &mut Option<(Instant, Option<String>)>,
    ) -> std::io::Result<()> {
        let mut envelope = self.queue.envelope(id)?;
        let now = SystemTime::now();
        if envelope.next > now {
            return Ok(());
        }
        // Read a piece at a time, as often as it is needed.
        let content = self.queue.open_message(id)?;
        let mut attempt = match down {
            // No connection: the entry waits, and expires, as if this one had failed.
            Some((until, note)) if Instant::now() < *until => Attempt {
                deferred: addresses(&envelope),
                note: note.clone(),
                ..Attempt::default()
            },
            _ => {
                let Some(attempt) = self.attempt(site, &envelope, &content) else {
                    // Told to stop in the middle: nothing is known, so nothing changes.
                    return Ok(());
                };
                *down = attempt
                    .unreachable
                    .then(|| (Instant::now() + self.settings.retry, attempt.note.clone()));
                attempt
            }
        };
        let now = SystemTime::now();
        let age = now.duration_since(envelope.queued).unwrap_or_default();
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
        let remaining = self.report(site, id, &envelope, &content, attempt.outcome());
        let recipients: Vec<Queued> = envelope
            .recipients
            .iter()
            .filter(|r| remaining.contains(&r.address))
            .cloned()
            .collect();
        if recipients.is_empty() {
            drop(content);
            return self.queue.remove(id);
        }
        envelope.recipients = recipients;
        self.report_delay(
            site,
            id,
            &mut envelope,
            &content,
            age,
            attempt.note.as_deref(),
        );
        envelope.attempts = envelope.attempts.saturating_add(1);
        let wait = if envelope.attempts <= 2 {
            self.settings.retry
        } else {
            (self.settings.retry * 4).min(MAX_RETRY.max(self.settings.retry))
        };
        envelope.next = now + wait;
        if let Some(note) = &attempt.note {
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
            if let Err(e) = self.tell(site, envelope, content, Action::Relayed, &relayed) {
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
        if let Err(e) = self.tell(site, envelope, content, Action::Failed, &failed) {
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
        match self.tell(site, envelope, content, Action::Delayed { until }, &waiting) {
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
            smarthost: &self.settings.host,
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
            .deliver_from(&[owner], &message, now)
            .map_err(|e| e.to_string())?;
        eprintln!("reported {} recipient(s): {action:?}", recipients.len());
        Ok(())
    }

    /// Try to send to every recipient of an entry. `None` when told to stop.
    fn attempt(&self, site: &Site, envelope: &Envelope, content: &File) -> Option<Attempt> {
        let mut attempt = Attempt::default();
        match self.converse(site, envelope, content, &mut attempt) {
            Ok(()) => Some(attempt),
            Err(Trouble::Stopped) => None,
            // Nothing is learned of the smarthost: the entry waits.
            Err(Trouble::Local(note)) => {
                attempt.deferred = addresses(envelope);
                attempt.note = Some(note);
                Some(attempt)
            }
            Err(Trouble::Network(note)) => {
                attempt.deferred = addresses(envelope);
                attempt.note = Some(note);
                attempt.unreachable = !attempt.secured;
                Some(attempt)
            }
            Err(Trouble::Tls(note)) => {
                // RFC 8689 section 4.2.1: there is no other host to try.
                if envelope.requiretls && envelope.from.is_some() {
                    attempt.failed = addresses(envelope)
                        .into_iter()
                        .map(|recipient| Failed {
                            recipient,
                            status: NO_TLS.into(),
                            diagnostic: Some(note.clone()),
                            orcpt: None,
                        })
                        .collect();
                } else {
                    attempt.deferred = addresses(envelope);
                }
                attempt.note = Some(note);
                attempt.unreachable = !attempt.secured;
                Some(attempt)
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
                for recipient in addresses(envelope) {
                    let permanent = if no_tls {
                        Some((NO_TLS.into(), Some(error.to_string())))
                    } else if error == ClientError::NeedsSmtpUtf8 {
                        Some(needs_utf8(envelope))
                    } else {
                        permanent(&error)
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
                attempt.note = Some(match &error {
                    ClientError::Refused(stage, reply) => {
                        format!("{stage:?}: {}", reply_text(reply))
                    }
                    other => other.to_string(),
                });
                Some(attempt)
            }
        }
    }

    fn client(&self, site: &Site, envelope: &Envelope, content: &File) -> Result<Client, Trouble> {
        let mailbox = |text: &str| {
            Mailbox::parse_with(text, true)
                // Not the smarthost's doing: only this entry waits.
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
            tls: if self.settings.implicit_tls {
                TlsPolicy::Active
            } else {
                TlsPolicy::Required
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
        if let Some(login) = &self.login {
            let plain = PlainClient::new("", &login.name, &login.password)
                .map_err(|e| Trouble::Smtp(ClientError::Auth(e)))?;
            client.authenticate(Box::new(plain));
        }
        Ok(client)
    }

    fn connect(&self) -> Result<TcpStream, Trouble> {
        let network = |e: std::io::Error| Trouble::Network(format!("cannot connect: {e}"));
        let mut last = Trouble::Network("the smarthost has no address".into());
        for address in (self.settings.host.as_str(), self.settings.port)
            .to_socket_addrs()
            .map_err(network)?
        {
            match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    stream
                        .set_read_timeout(Some(TICK))
                        .and_then(|()| stream.set_write_timeout(Some(WRITE_TIMEOUT)))
                        .map_err(network)?;
                    return Ok(stream);
                }
                Err(e) => last = network(e),
            }
        }
        Err(last)
    }

    fn tls(&self, judged: &Judged) -> Result<tlskit::tls::Client<Verifier>, Trouble> {
        let name = &self.settings.host;
        // An address is not sent as a server name.
        let config = ConfigBuilder {
            server_name: name
                .parse::<std::net::IpAddr>()
                .is_err()
                .then(|| name.clone()),
            ..ConfigBuilder::default()
        };
        let broken = |e: tlskit::Error| Trouble::Network(format!("TLS: {e}"));
        tlskit::tls::Client::new(
            config
                .build()
                .map_err(|e| Trouble::Network(format!("TLS: {e}")))?,
            random::boxed(),
            Verifier::new(self.anchors.clone(), name, Arc::clone(judged)),
        )
        .map_err(broken)
    }

    /// One connection, from the greeting to the answer for the data.
    /// Whether the certificate just accepted may be used, by what is known of its revocation.
    fn unrevoked(&self, judged: &Judged) -> Result<(), Trouble> {
        let accepted = judged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| Trouble::Tls("TLS: the certificate was not judged".into()))?;
        match self.revocation.check(&accepted) {
            Finding::Good => Ok(()),
            Finding::Revoked => Err(Trouble::Tls(
                "TLS: the smarthost's certificate is revoked".into(),
            )),
            // Nothing is learned against the smarthost, so even a message that requires TLS waits.
            Finding::Unknown => Err(Trouble::Network(
                "TLS: the revocation status of the smarthost's certificate could not be established".into(),
            )),
        }
    }

    fn converse(
        &self,
        site: &Site,
        envelope: &Envelope,
        content: &File,
        attempt: &mut Attempt,
    ) -> Result<(), Trouble> {
        let network = |e: std::io::Error| Trouble::Network(format!("connection: {e}"));
        let mut smtp = self.client(site, envelope, content)?;
        let mut stream = self.connect()?;
        let mut tls = None;
        let mut secured = false;
        let judged = Judged::default();
        if self.settings.implicit_tls {
            let mut session = self.tls(&judged)?;
            stream.write_all(&session.take_output()).map_err(network)?;
            tls = Some(session);
        }
        let mut buffer = vec![0u8; 16 * 1024];
        let mut waiting = Instant::now();
        loop {
            if site.stop.load(Ordering::SeqCst) {
                return Err(Trouble::Stopped);
            }
            let n = match stream.read(&mut buffer) {
                Ok(0) => return Err(Trouble::Network("the smarthost closed early".into())),
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    if waiting.elapsed() > REPLY_TIMEOUT {
                        return Err(Trouble::Network("the smarthost stopped answering".into()));
                    }
                    continue;
                }
                Err(e) => return Err(network(e)),
            };
            waiting = Instant::now();
            match &mut tls {
                None => smtp.receive(&buffer[..n]),
                Some(session) => {
                    let handled = session.handle_input(&buffer[..n]);
                    // Handshake flights, or the alert that says why not.
                    let sent = stream.write_all(&session.take_output());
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
                                self.unrevoked(&judged)?;
                                secured = true;
                                attempt.secured = true;
                                if !self.settings.implicit_tls {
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
                    let mut session = self.tls(&judged)?;
                    stream.write_all(&session.take_output()).map_err(network)?;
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
                    send_content(site, &mut smtp, &mut stream, tls.as_mut(), secured, content)?;
                    waiting = Instant::now();
                    false
                }
                Err(error) => {
                    // The QUIT that may be waiting is courtesy.
                    let _ = send(&mut stream, tls.as_mut(), secured, &smtp.take_output());
                    return Err(Trouble::Smtp(error));
                }
            };
            let sent = send(&mut stream, tls.as_mut(), secured, &smtp.take_output());
            if done {
                // The outcome is known; a QUIT that cannot be sent changes nothing.
                return Ok(());
            }
            sent.map_err(network)?;
        }
    }
}

/// Give the client the message it has asked for, sending as it goes.
fn send_content(
    site: &Site,
    smtp: &mut Client,
    stream: &mut TcpStream,
    mut tls: Option<&mut tlskit::tls::Client<Verifier>>,
    secured: bool,
    content: &File,
) -> Result<(), Trouble> {
    let mut trouble = None;
    let read = spool::pieces(content, |piece| {
        let sent = if site.stop.load(Ordering::SeqCst) {
            Err(Trouble::Stopped)
        } else {
            smtp.send_content(piece)
                .map_err(Trouble::Smtp)
                .and_then(|()| {
                    send(stream, tls.as_deref_mut(), secured, &smtp.take_output())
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
fn send(
    stream: &mut TcpStream,
    tls: Option<&mut tlskit::tls::Client<Verifier>>,
    secured: bool,
    data: &[u8],
) -> std::io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    match tls {
        None => stream.write_all(data),
        Some(session) if secured => {
            session
                .send_application_data(data)
                .map_err(std::io::Error::other)?;
            stream.write_all(&session.take_output())
        }
        // Nothing is ever written in clear once TLS has begun.
        Some(_) => Err(std::io::Error::other("output during the handshake")),
    }
}

/// What ended an attempt early.
enum Trouble {
    Stopped,
    /// The queued message could not be read.
    Local(String),
    Network(String),
    /// The handshake failed, the certificate included.
    Tls(String),
    Smtp(ClientError),
}

fn addresses(envelope: &Envelope) -> Vec<String> {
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
        ("5.6.9", "the smarthost takes no UTF-8 header fields")
    } else {
        ("5.6.7", "550 the smarthost takes no UTF-8 addresses")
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
        ClientError::TooLarge => fixed("5.3.4", "552 message larger than the smarthost takes"),
        ClientError::Needs8BitMime => fixed("5.6.3", "554 the smarthost takes no 8 bit mail"),
        ClientError::Content(_) => fixed("5.6.0", "554 the message cannot be sent as it is"),
        // RFC 3030 section 3: what cannot be converted is a permanent failure. Nothing is converted here.
        ClientError::NeedsBinaryMime => fixed("5.6.3", "the smarthost takes no binary mail"),
        // RFC 8689 section 4.2.1. Not written as a reply: the smarthost did not say it.
        ClientError::RequireTlsUnavailable => {
            fixed("5.7.30", "the smarthost does not offer REQUIRETLS")
        }
        _ => None,
    }
}

fn read_login(path: &PathBuf) -> Result<Login, String> {
    let wrong = |what: &str| format!("{}: {what}", path.display());
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_CREDENTIALS).read_to_string(&mut text))
        .map_err(|e| wrong(&e.to_string()))?;
    let mut lines = text.lines();
    let (Some(name), Some(password), None) = (lines.next(), lines.next(), lines.next()) else {
        return Err(wrong(
            "expected the user name and the password, a line each",
        ));
    };
    // Refused now rather than on every attempt.
    PlainClient::new("", name, password)
        .map_err(|_| wrong("a name or password that cannot be sent"))?;
    Ok(Login {
        name: name.into(),
        password: password.into(),
    })
}
