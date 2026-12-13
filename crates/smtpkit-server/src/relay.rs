//! Sending submitted mail on through one configured server, a smarthost.
//!
//! No DNS is looked up for the recipients and no `MX` is followed: the smarthost does that. The connection is
//! always inside TLS, and the smarthost's certificate is verified (`verify.rs`); there is no setting to turn
//! either off. One thread works through the queue, one message and one connection at a time.
//!
//! When the smarthost cannot be reached or does not let the server in, no other message connects until
//! `relay-retry` has passed (RFC 5321 section 4.5.4.1: a sender MUST delay retrying a destination that failed).
//!
//! A message that has waited `relay-delay-notice` is reported as delayed, once. A recipient is given up on, and the
//! sender told, when the smarthost refuses it, the sender, or the message with a
//! 5yz reply. Everything else, a refused login included, is tried again until the message expires, so that a mistake
//! in the settings loses no mail.

use std::collections::HashMap;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use smtpkit::sasl::PlainClient;
use smtpkit::{
    Client, ClientConfig, ClientError, ClientEvent, Domain, Mailbox, Recipient, Reply, Stage,
    TlsPolicy, Transaction,
};
use tlskit::tls::{ConfigBuilder, Event};
use tlskit_io::random;

use crate::Account;
use crate::policy::RelaySettings;
use crate::queue::{Envelope, Queue};
use crate::report::{Action, Failed, Report};
use crate::store::Delivery;
use crate::verify::{Anchors, Verifier};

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

/// What one attempt did with each recipient. One that is in neither list was accepted.
#[derive(Default)]
struct Attempt {
    failed: Vec<Failed>,
    deferred: Vec<String>,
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
        Ok(Self {
            settings,
            anchors,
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
        let content = self.queue.message(id)?;
        let mut attempt = match down {
            // No connection: the entry waits, and expires, as if this one had failed.
            Some((until, note)) if Instant::now() < *until => Attempt {
                deferred: envelope.recipients.clone(),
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
                });
            }
        }
        let mut remaining = attempt.deferred;
        if !attempt.failed.is_empty() {
            // Recipients stay queued until the sender has been told.
            if let Err(e) = self.tell(site, &envelope, &content, Action::Failed, &attempt.failed) {
                eprintln!("queue entry {id}: cannot report the failure: {e}");
                remaining.extend(attempt.failed.into_iter().map(|f| f.recipient));
            }
        }
        if remaining.is_empty() {
            return self.queue.remove(id);
        }
        let notice = self.settings.delay_notice;
        if !envelope.delayed && !notice.is_zero() && age >= notice && age < self.settings.expire {
            let waiting: Vec<Failed> = remaining
                .iter()
                .map(|recipient| Failed {
                    recipient: recipient.clone(),
                    status: "4.0.0".into(),
                    diagnostic: attempt.note.clone(),
                })
                .collect();
            let until = envelope.queued + self.settings.expire;
            match self.tell(
                site,
                &envelope,
                &content,
                Action::Delayed { until },
                &waiting,
            ) {
                Ok(()) => envelope.delayed = true,
                Err(e) => eprintln!("queue entry {id}: cannot report the delay: {e}"),
            }
        }
        envelope.attempts = envelope.attempts.saturating_add(1);
        let wait = if envelope.attempts <= 2 {
            self.settings.retry
        } else {
            (self.settings.retry * 4).min(MAX_RETRY.max(self.settings.retry))
        };
        envelope.next = now + wait;
        envelope.recipients = remaining;
        if let Some(note) = &attempt.note {
            eprintln!("queue entry {id}: not sent yet: {note}");
        }
        self.queue.update(id, &envelope)
    }

    /// Put a delivery report in the submitter's mailbox. None is made for mail sent from `<>`.
    fn tell(
        &self,
        site: &Site,
        envelope: &Envelope,
        content: &[u8],
        action: Action,
        failed: &[Failed],
    ) -> Result<(), String> {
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
        let report = Report {
            hostname: site.hostname.as_str(),
            postmaster: &site.postmaster,
            to: from,
            smarthost: &self.settings.host,
            id: &id,
            original: content,
            now,
        }
        .write(action, failed);
        site.delivery
            .deliver(&[owner], &[b"Return-Path: <>\r\n", &report], now)
            .map_err(|e| e.to_string())?;
        eprintln!("reported {} recipient(s): {action:?}", failed.len());
        Ok(())
    }

    /// Try to send to every recipient of an entry. `None` when told to stop.
    fn attempt(&self, site: &Site, envelope: &Envelope, content: &[u8]) -> Option<Attempt> {
        let mut attempt = Attempt::default();
        match self.converse(site, envelope, content, &mut attempt) {
            Ok(()) => Some(attempt),
            Err(Trouble::Stopped) => None,
            Err(Trouble::Network(note)) => {
                attempt.deferred.clone_from(&envelope.recipients);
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
                for recipient in &envelope.recipients {
                    match permanent(&error) {
                        Some((status, diagnostic)) => attempt.failed.push(Failed {
                            recipient: recipient.clone(),
                            status,
                            diagnostic,
                        }),
                        None => attempt.deferred.push(recipient.clone()),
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

    fn client(&self, site: &Site, envelope: &Envelope, content: &[u8]) -> Result<Client, Trouble> {
        let mailbox = |text: &str| {
            Mailbox::parse_with(text, true)
                // Not the smarthost's doing: only this entry waits.
                .map_err(|_| Trouble::Smtp(ClientError::NoRecipients))
        };
        let transaction = Transaction {
            from: envelope.from.as_deref().map(mailbox).transpose()?,
            recipients: envelope
                .recipients
                .iter()
                .map(|r| mailbox(r).map(Recipient::Mailbox))
                .collect::<Result<_, _>>()?,
            content: content.to_vec(),
        };
        let config = ClientConfig {
            name: site.hostname.clone(),
            tls: if self.settings.implicit_tls {
                TlsPolicy::Active
            } else {
                TlsPolicy::Required
            },
        };
        let mut client = Client::new(config, transaction).map_err(Trouble::Smtp)?;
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

    fn tls(&self) -> Result<tlskit::tls::Client<Verifier>, Trouble> {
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
            Verifier::new(self.anchors.clone(), name),
        )
        .map_err(broken)
    }

    /// One connection, from the greeting to the answer for the data.
    fn converse(
        &self,
        site: &Site,
        envelope: &Envelope,
        content: &[u8],
        attempt: &mut Attempt,
    ) -> Result<(), Trouble> {
        let network = |e: std::io::Error| Trouble::Network(format!("connection: {e}"));
        let mut smtp = self.client(site, envelope, content)?;
        let mut stream = self.connect()?;
        let mut tls = None;
        let mut secured = false;
        if self.settings.implicit_tls {
            let mut session = self.tls()?;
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
                    handled.map_err(|e| Trouble::Network(format!("TLS: {e}")))?;
                    sent.map_err(network)?;
                    while let Some(event) = session.poll_event() {
                        match event {
                            Event::HandshakeComplete => {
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
                    let mut session = self.tls()?;
                    stream.write_all(&session.take_output()).map_err(network)?;
                    tls = Some(session);
                    false
                }
                Ok(Some(ClientEvent::Delivered(outcome))) => {
                    refused(attempt, outcome.refused);
                    true
                }
                Ok(Some(ClientEvent::AllRefused(all))) => {
                    refused(attempt, all);
                    true
                }
                Ok(Some(ClientEvent::Closed)) => true,
                Ok(None) => false,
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
    Network(String),
    Smtp(ClientError),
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
            });
        } else {
            attempt.note = Some(reply_text(&reply));
            attempt.deferred.push(recipient);
        }
    }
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
        ClientError::NeedsSmtpUtf8 => fixed("5.6.7", "550 the smarthost takes no UTF-8 addresses"),
        ClientError::Content(_) => fixed("5.6.0", "554 the message cannot be sent as it is"),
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
