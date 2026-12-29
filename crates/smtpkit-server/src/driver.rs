//! The sockets: listeners, one thread per connection, deadlines, and the calls into policy, limits, trace and store.

use std::cell::Cell;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use smtpkit::{Config, ConfigError, Event, Incoming, Mailbox, Recipient, Reply, Secret, Server};

use crate::Account;
use crate::aggregate::{Outbox, Reporting, Seen};
use crate::auth::{Credentials, MAX_USERS_FILE, Users, Verdict, check_plain};
use crate::checks::{self, Assessment, Subject, assess, strip_claimed};
use crate::directory::{Addresses, Directory, Resolution, SendAs};
use crate::feedback::{self, Finding};
use crate::limits::{Limiter, Permit, RateFloor};
use crate::policy::Settings;
use crate::queue::{Envelope, Queued, Staged};
use crate::relay::{Relay, Site};
use crate::report::{Action, Failed, Report};
use crate::seal::Sealer;
use crate::sendlimit::{Charge, Ledger};
use crate::signing::Signers;
use crate::spool::{Joined, Spool};
use crate::store::{Delivery, MAX_RECIPIENTS, StoreError};
use crate::tls::{Identity, Received, Session, TlsError};
use crate::tlsreport::TlsReporting;
use crate::trace::{
    TraceInfo, missing_message_id, received_field, too_many_hops, trace_fields, unqualified_address,
};
use crate::unsubscribe;
use smtpkit_resolver::StubResolver;

/// How often a blocked read wakes to look at the clock and the stop flag.
const TICK: Duration = Duration::from_millis(100);
/// How long one write may block before the peer is given up on.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest a TLS handshake may take, when the command timeout is not shorter.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Why the server could not start.
#[derive(Debug)]
pub enum StartError {
    /// A listener could not be bound or prepared.
    Io(io::Error),
    /// The settings make no usable protocol server.
    Config(ConfigError),
    /// No listen address was given.
    NoListener,
    /// The certificate or key could not be used.
    Tls(TlsError),
    /// A submission listener has no TLS or nobody to check passwords with.
    Submission(&'static str),
    /// The users file could not be used. The text names no password material.
    Users(String),
    /// The settings for sending mail on could not be used. The text names no password material.
    Relay(String),
    /// A DKIM key could not be used. The text names no key material.
    Dkim(String),
    /// The `seal-key` file could not be used. The text names no key material.
    SealKey(String),
    /// The resolvers that senders are checked with could not be used.
    Resolver(String),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot listen: {e}"),
            Self::Config(e) => write!(f, "bad settings: {e}"),
            Self::NoListener => f.write_str("no listen address"),
            Self::Tls(e) => write!(f, "cannot use TLS: {e}"),
            Self::Submission(what) => write!(f, "cannot take submissions: {what}"),
            Self::Users(what) => f.write_str(what),
            Self::Relay(what) => write!(f, "cannot send mail on: {what}"),
            Self::Dkim(what) => write!(f, "cannot sign: {what}"),
            Self::SealKey(what) => write!(f, "cannot seal tokens: {what}"),
            Self::Resolver(what) => write!(f, "cannot check senders: {what}"),
        }
    }
}

impl std::error::Error for StartError {}

impl From<io::Error> for StartError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Asks a running [`Host`] to stop: it takes no new connection and answers 421 on the open ones.
#[derive(Debug, Clone)]
pub struct StopHandle(Arc<AtomicBool>);

impl StopHandle {
    /// Ask the server to stop.
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct Shared {
    settings: Settings,
    delivery: Arc<dyn Delivery>,
    directory: Arc<dyn Directory>,
    stop: Arc<AtomicBool>,
    sequence: AtomicU64,
    identity: Option<Identity>,
    credentials: Option<Arc<dyn Credentials>>,
    relay: Option<Arc<Relay>>,
    signers: Signers,
    sealer: Option<Sealer>,
    /// Present when DMARC aggregate reports are sent.
    reporting: Option<Arc<Reporting>>,
    /// Present when TLS reports are sent.
    tls_reporting: Option<Arc<TlsReporting>>,
    /// Cloned for each message that is checked.
    resolver: Option<StubResolver>,
    /// What submitters have sent of their limits.
    sent: Ledger,
}

/// Asks a running [`Host`] that sends aggregate reports, DMARC or TLS, to send what it has counted now rather than at
/// the end of the day.
#[derive(Clone)]
pub struct ReportHandle(Option<Arc<Reporting>>, Option<Arc<TlsReporting>>);

impl ReportHandle {
    /// Send what has been counted.
    pub fn send_now(&self) {
        if let Some(reporting) = &self.0 {
            reporting.send_now();
        }
        if let Some(reporting) = &self.1 {
            reporting.send_now();
        }
    }
}

impl std::fmt::Debug for ReportHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReportHandle")
    }
}

/// What a listener is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Role {
    /// Takes mail from this host's own users, who must authenticate (RFC 6409).
    pub submission: bool,
    /// Speaks TLS from the first octet (RFC 8314 section 3.3).
    pub implicit_tls: bool,
    /// Speaks LMTP (RFC 2033) to a mail server on this host, which has done the checking and is not rate limited.
    pub lmtp: bool,
}

impl Shared {
    fn config(&self, role: Role) -> Config {
        let hostname = self.settings.hostname.clone();
        let mut config = if role.submission {
            Config::submission(hostname, &["PLAIN"])
        } else {
            Config::new(hostname)
        };
        config.max_message_size = self.settings.max_message_size;
        config.implicit_tls = role.implicit_tls;
        config.starttls = self.identity.is_some() && !role.implicit_tls;
        // Recipients may be written in UTF-8 and so may header fields. The names of local mailboxes are ASCII, but
        // their domains may arrive as U-labels.
        config.smtputf8 = true;
        // Only to a submitter: a report goes to the return path, which anybody else may forge.
        config.dsn = role.submission;
        // Announced inside TLS only. What arrives from outside is stored here and never sent on.
        config.requiretls = self.identity.is_some();
        config.lmtp = role.lmtp;
        config.chunking = true;
        config.binary_mime = self.settings.binary_mime;
        config
    }

    /// Who the local addresses belong to.
    fn addresses(&self) -> Addresses<'_> {
        Addresses {
            policy: &self.settings.policy,
            directory: &*self.directory,
        }
    }

    /// A name for one message, for the trace field and the log.
    fn next_id(&self, now: SystemTime) -> String {
        let seconds = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let n = self.sequence.fetch_add(1, Ordering::Relaxed);
        // Hyphens, not dots: the trace field takes an atom (RFC 5322 section 3.2.3).
        format!("{seconds:x}-{:x}-{n:x}", std::process::id())
    }
}

/// A bound server that has not yet started to accept.
pub struct Host {
    shared: Arc<Shared>,
    listeners: Vec<(TcpListener, Role)>,
    limiter: Arc<Limiter>,
}

impl Host {
    /// Bind every listen address. The passwords of submitters are those of the `users` file.
    ///
    /// # Errors
    ///
    /// [`StartError`].
    pub fn bind(settings: Settings, delivery: Arc<dyn Delivery>) -> Result<Self, StartError> {
        let credentials = match &settings.users {
            Some(path) => Some(load_users(path, &settings)?),
            None => None,
        };
        Self::bind_with(settings, delivery, credentials)
    }

    /// As [`bind`](Self::bind), asking `credentials` about passwords; the `users` setting is not read.
    ///
    /// # Errors
    ///
    /// [`StartError`].
    pub fn bind_with(
        settings: Settings,
        delivery: Arc<dyn Delivery>,
        credentials: Option<Arc<dyn Credentials>>,
    ) -> Result<Self, StartError> {
        let directory = Arc::new(settings.policy.clone());
        Self::bind_with_directory(settings, delivery, credentials, directory)
    }

    /// As [`bind_with`](Self::bind_with), asking `directory` who the local addresses belong to in place of the
    /// `mailbox` and `alias` lines. The `domain` and `postmaster` lines still hold, and the addresses that other
    /// settings name (`feedback`, `dmarc-report`, `tls-report`, `unsubscribe`) still have to be among the `mailbox`
    /// and `alias` lines. [`crate::directory`] says what the server keeps for itself.
    ///
    /// # Errors
    ///
    /// [`StartError`].
    pub fn bind_with_directory(
        settings: Settings,
        delivery: Arc<dyn Delivery>,
        credentials: Option<Arc<dyn Credentials>>,
        directory: Arc<dyn Directory>,
    ) -> Result<Self, StartError> {
        if settings.listen.is_empty() && settings.listen_lmtp.is_empty() {
            return Err(StartError::NoListener);
        }
        let identity = settings
            .tls
            .as_ref()
            .map(|(certificate, key)| Identity::load(certificate, key))
            .transpose()
            .map_err(StartError::Tls)?;
        if identity.as_ref().is_some_and(Identity::is_rsa) {
            eprintln!("warning: RSA signing here has no blinding; prefer an ECDSA certificate");
        }
        let submits =
            !settings.listen_submission.is_empty() || !settings.listen_submissions.is_empty();
        if submits && identity.is_none() {
            return Err(StartError::Submission("no TLS certificate"));
        }
        if submits && credentials.is_none() {
            return Err(StartError::Submission("no users"));
        }
        let relay = settings
            .relay
            .clone()
            .map(Relay::open)
            .transpose()
            .map_err(StartError::Relay)?
            .map(Arc::new);
        let signers = Signers::load(&settings.dkim).map_err(StartError::Dkim)?;
        let resolver = settings
            .checks
            .as_ref()
            .map(checks::resolver)
            .transpose()
            .map_err(|e| StartError::Resolver(e.to_string()))?;
        let sealer = settings
            .extras
            .seal_key
            .as_deref()
            .map(Sealer::load)
            .transpose()
            .map_err(StartError::SealKey)?;
        let reporting = settings
            .extras
            .dmarc_report
            .clone()
            .map(|from| Arc::new(Reporting::new(from, SystemTime::now())));
        let tls_reporting = settings.extras.tls_report.clone().map(|from| {
            let wait = settings.extras.tls_report_stop_wait;
            Arc::new(TlsReporting::new(from, SystemTime::now(), wait))
        });
        let limiter = Limiter::new(settings.limits.clone());
        let sent = Ledger::new(settings.send_limits.clone());
        let shared = Arc::new(Shared {
            settings,
            delivery,
            directory,
            stop: Arc::new(AtomicBool::new(false)),
            sequence: AtomicU64::new(0),
            identity,
            credentials,
            relay,
            signers,
            sealer,
            reporting,
            tls_reporting,
            resolver,
            sent,
        });
        let settings = &shared.settings;
        let kinds = [
            (&settings.listen, false, false, false),
            (&settings.listen_tls, false, true, false),
            (&settings.listen_submission, true, false, false),
            (&settings.listen_submissions, true, true, false),
            (&settings.listen_lmtp, false, false, true),
        ];
        let mut listeners = Vec::new();
        for (addresses, submission, implicit_tls, lmtp) in kinds {
            let role = Role {
                submission,
                implicit_tls,
                lmtp,
            };
            for address in addresses {
                // Fail now, not on the first connection.
                Server::new(shared.config(role)).map_err(StartError::Config)?;
                let listener = TcpListener::bind(address)?;
                listener.set_nonblocking(true)?;
                listeners.push((listener, role));
            }
        }
        Ok(Self {
            shared,
            listeners,
            limiter,
        })
    }

    /// The addresses actually bound, which shows the port chosen for port 0.
    ///
    /// # Errors
    ///
    /// The operating system's, when it cannot say.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.listeners.iter().map(|(l, _)| l.local_addr()).collect()
    }

    /// What each address of [`local_addrs`](Self::local_addrs) is for, in the same order.
    #[must_use]
    pub fn roles(&self) -> Vec<Role> {
        self.listeners.iter().map(|(_, role)| *role).collect()
    }

    /// A handle that stops [`run`](Self::run) from another thread.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle(Arc::clone(&self.shared.stop))
    }

    /// A handle that has aggregate reports sent early; `None` where none are sent.
    #[must_use]
    pub fn report_handle(&self) -> Option<ReportHandle> {
        let dmarc = self.shared.reporting.clone();
        let tls = self.shared.tls_reporting.clone();
        (dmarc.is_some() || tls.is_some()).then_some(ReportHandle(dmarc, tls))
    }

    /// Accept and serve until stopped, then wait for the open connections to end.
    pub fn run(self) {
        let mut threads: Vec<JoinHandle<()>> = Vec::new();
        let sender = self.start_sender();
        let reporter = self.start_reporter();
        let tls_reporter = self.start_tls_reporter();
        while !self.shared.stop.load(Ordering::SeqCst) {
            let mut idle = true;
            for (listener, role) in &self.listeners {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        idle = false;
                        threads.extend(self.start(stream, peer.ip(), *role));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    // Running out of descriptors and the like: report, and do not spin.
                    Err(e) => eprintln!("accept failed: {e}"),
                }
            }
            threads.retain(|t| !t.is_finished());
            if idle {
                thread::sleep(Duration::from_millis(20));
            }
        }
        for t in threads {
            // A panicked connection has already been reported by the panic hook.
            let _ = t.join();
        }
        // Nothing more will arrive: what has been counted is reported, and queued, before the server ends.
        if let Some(reporting) = &self.shared.reporting {
            reporting.finish();
        }
        if let Some(reporting) = &self.shared.tls_reporting {
            reporting.finish();
        }
        if let Some(reporter) = tls_reporter {
            let _ = reporter.join();
        }
        if let Some(reporter) = reporter {
            let _ = reporter.join();
        }
        if let Some(sender) = sender {
            let _ = sender.join();
        }
    }

    /// The thread that works through the queue, when mail is sent on.
    fn start_sender(&self) -> Option<JoinHandle<()>> {
        let relay = Arc::clone(self.shared.relay.as_ref()?);
        let settings = &self.shared.settings;
        let site = Site {
            hostname: settings.hostname.clone(),
            postmaster: settings.policy.postmaster().to_string(),
            delivery: Arc::clone(&self.shared.delivery),
            stop: Arc::clone(&self.shared.stop),
            listening: self.local_addrs().unwrap_or_default(),
            reports: self.shared.tls_reporting.clone(),
        };
        thread::Builder::new()
            .name("smtp-relay".into())
            .spawn(move || relay.run(&site))
            // Mail is still queued, and is sent after a restart.
            .map_err(|e| eprintln!("cannot start the sending thread: {e}"))
            .ok()
    }

    /// The thread that sends the DMARC aggregate reports, when they are sent.
    fn start_reporter(&self) -> Option<JoinHandle<()>> {
        let shared = Arc::clone(&self.shared);
        let reporting = Arc::clone(shared.reporting.as_ref()?);
        thread::Builder::new()
            .name("smtp-report".into())
            .spawn(move || {
                // The settings require all three.
                let (Some(relay), Some(resolver), Some(checks)) =
                    (&shared.relay, &shared.resolver, &shared.settings.checks)
                else {
                    return;
                };
                let outbox = Outbox {
                    hostname: shared.settings.hostname.as_str(),
                    addresses: shared.addresses(),
                    signers: &shared.signers,
                    relay,
                    delivery: &*shared.delivery,
                };
                reporting.run(&outbox, || checks::bounded(resolver.clone(), checks.budget));
            })
            .map_err(|e| eprintln!("cannot start the reporting thread: {e}"))
            .ok()
    }

    /// The thread that sends the TLS reports, when they are sent.
    fn start_tls_reporter(&self) -> Option<JoinHandle<()>> {
        let shared = Arc::clone(&self.shared);
        let reporting = Arc::clone(shared.tls_reporting.as_ref()?);
        thread::Builder::new()
            .name("smtp-tlsrpt".into())
            .spawn(move || {
                // The settings require direct delivery.
                let Some(relay) = &shared.relay else {
                    return;
                };
                let Some(https) = relay.https() else {
                    return;
                };
                let outbox = Outbox {
                    hostname: shared.settings.hostname.as_str(),
                    addresses: shared.addresses(),
                    signers: &shared.signers,
                    relay,
                    delivery: &*shared.delivery,
                };
                reporting.run(&outbox, &https);
            })
            .map_err(|e| eprintln!("cannot start the TLS reporting thread: {e}"))
            .ok()
    }

    fn start(&self, mut stream: TcpStream, peer: IpAddr, role: Role) -> Option<JoinHandle<()>> {
        // Windows hands the listener's non-blocking mode on to the accepted socket.
        let prepared = stream
            .set_nonblocking(false)
            .and_then(|()| stream.set_read_timeout(Some(TICK)))
            .and_then(|()| stream.set_write_timeout(Some(WRITE_TIMEOUT)));
        if prepared.is_err() {
            return None;
        }
        let Ok(permit) = self.limiter.connect(peer, Instant::now()) else {
            // Best effort, on the accept thread: a few octets into an empty socket buffer.
            // On a TLS port there is nothing a refused peer could read, so it is only dropped.
            if !role.implicit_tls {
                if let Ok(mut server) = Server::new(self.shared.config(role)) {
                    let _ = server.take_output();
                    server.shutdown();
                    let _ = stream.write_all(&server.take_output());
                }
            }
            eprintln!("refused {peer}: connection limit");
            return None;
        };
        let shared = Arc::clone(&self.shared);
        thread::Builder::new()
            .name("smtp-connection".into())
            .spawn(move || {
                if let Err(e) = serve(&shared, &permit, stream, peer, role) {
                    eprintln!("connection from {peer} ended: {e}");
                }
            })
            .map_err(|e| eprintln!("cannot start a thread: {e}"))
            .ok()
    }
}

/// The text of the users file. A file longer than [`MAX_USERS_FILE`] is refused whole: reading the first part of it
/// would drop the accounts after it without a word. Nothing of the file is in an error.
fn read_users_file(path: &std::path::Path) -> Result<String, StartError> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_USERS_FILE + 1).read_to_string(&mut text))
        .map_err(|e| StartError::Users(format!("cannot read {}: {e}", path.display())))?;
    if text.len() as u64 > MAX_USERS_FILE {
        return Err(StartError::Users(format!(
            "{} is larger than {MAX_USERS_FILE} octets",
            path.display()
        )));
    }
    Ok(text)
}

/// The users file, every account of which must be a configured mailbox.
fn load_users(
    path: &std::path::Path,
    settings: &Settings,
) -> Result<Arc<dyn Credentials>, StartError> {
    let text = read_users_file(path)?;
    let users = Users::parse(&text).map_err(|e| StartError::Users(e.to_string()))?;
    if let Some(account) = users.accounts().find(|a| !settings.policy.is_mailbox(a)) {
        return Err(StartError::Users(format!(
            "users file: {account} is not a configured mailbox"
        )));
    }
    Ok(Arc::new(users))
}

/// What one connection has established.
struct Connection<'a> {
    shared: &'a Shared,
    permit: &'a Permit,
    peer: IpAddr,
    role: Role,
    /// Who authenticated.
    user: Option<Account>,
    /// The mailboxes of the transaction under way.
    accounts: Vec<Account>,
    /// What each accepted local recipient resolved to. The directory is not asked twice about one.
    resolved: Vec<(Recipient, Vec<Account>)>,
    /// Its recipients elsewhere, which are sent on.
    remote: Vec<String>,
    /// The message being received.
    message: Option<Receiving>,
    /// The size `MAIL` declared for the transaction under way (RFC 1870).
    declared: Option<u64>,
}

/// A message as it arrives.
struct Receiving {
    incoming: Incoming,
    spool: Spool,
    /// Writing it down failed: it is read to its end, and refused then.
    failed: bool,
}

/// A message as it is stored and sent on: its header section, which may have been edited, and what follows.
struct Content<'a> {
    head: &'a [u8],
    spool: &'a Spool,
}

impl Shared {
    /// The protocol of one connection. Messages are asked for in pieces, so that none is held whole.
    fn server(&self, role: Role) -> Option<Server> {
        let mut server = Server::new(self.config(role)).ok()?;
        server.stream_messages();
        Some(server)
    }
}

/// One connection, from greeting to close.
fn serve(
    shared: &Shared,
    permit: &Permit,
    mut stream: TcpStream,
    peer: IpAddr,
    role: Role,
) -> io::Result<()> {
    let Some(mut server) = shared.server(role) else {
        return Ok(());
    };
    let mut connection = Connection::new(shared, permit, peer, role);
    let mut buffer = vec![0u8; 16 * 1024];
    // When the current wait began: the last reply for a command, the last octets for data.
    let mut waiting_since = Instant::now();
    let mut clock = Clock::default();
    let mut counted = 0;
    let mut tls = if role.implicit_tls {
        Some(new_session(shared)?)
    } else {
        None
    };
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            server.shutdown();
        }
        let suite = tls.as_ref().and_then(Session::suite);
        let start_tls = connection.answer_events(&mut server, suite.as_deref());
        while counted < server.commands_received() {
            counted += 1;
            // A mail server handing over over LMTP sends as much as it has.
            if !role.lmtp && permit.command(Instant::now()).is_err() {
                server.shutdown();
                break;
            }
        }
        // While the handshake of a TLS port runs, the greeting waits in the server.
        if tls.as_ref().is_none_or(Session::is_established) {
            let output = server.take_output();
            if !output.is_empty() {
                send(&mut stream, tls.as_mut(), &output)?;
                waiting_since = Instant::now();
            }
        }
        if start_tls {
            // The 220 has gone out in clear; everything after it is TLS.
            let output = server.take_output();
            stream.write_all(&output)?;
            tls = Some(new_session(shared)?);
            waiting_since = Instant::now();
        }
        if server.is_closed() {
            if let Some(session) = &mut tls {
                session.close();
                stream.write_all(&session.take_output())?;
            }
            return Ok(());
        }
        match clock.check(shared, &server, tls.as_ref(), waiting_since) {
            Deadline::Running => {}
            Deadline::Expired => {
                server.shutdown();
                continue;
            }
            // Mid-handshake there is nothing that can be said.
            Deadline::Handshake => return Ok(()),
        }
        let n = match stream.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        let decrypted;
        let mut closing = false;
        let data = match &mut tls {
            None => &buffer[..n],
            Some(session) => {
                let received = decrypt(&mut stream, session, &mut server, &buffer[..n])?;
                if received.established {
                    waiting_since = Instant::now();
                }
                closing = received.closed;
                decrypted = received.plaintext;
                &decrypted[..]
            }
        };
        if !data.is_empty() {
            if server.is_receiving_data() {
                waiting_since = Instant::now();
                clock.record(data.len());
            }
            server.receive(data);
        }
        if closing {
            // Nothing that arrived with the closure can be answered.
            return Ok(());
        }
    }
}

/// What the time says about a connection.
enum Deadline {
    Running,
    /// A command or data wait is over: say 421.
    Expired,
    /// The TLS handshake took too long.
    Handshake,
}

/// The deadlines of one connection.
#[derive(Default)]
struct Clock {
    floor: Option<RateFloor>,
}

impl Clock {
    fn check(
        &mut self,
        shared: &Shared,
        server: &Server,
        tls: Option<&Session>,
        waiting_since: Instant,
    ) -> Deadline {
        let limits = &shared.settings.limits;
        let now = Instant::now();
        let waited = now.duration_since(waiting_since);
        if tls.is_some_and(|s| !s.is_established()) {
            let limit = HANDSHAKE_TIMEOUT.min(limits.command_timeout);
            if shared.stop.load(Ordering::SeqCst) || waited > limit {
                return Deadline::Handshake;
            }
        } else if server.is_receiving_data() {
            let floor = self
                .floor
                .get_or_insert_with(|| RateFloor::new(limits, now));
            if waited > limits.data_timeout || floor.too_slow(now) {
                return Deadline::Expired;
            }
            floor.checkpoint(now);
        } else {
            self.floor = None;
            if waited > limits.command_timeout {
                return Deadline::Expired;
            }
        }
        Deadline::Running
    }

    fn record(&mut self, octets: usize) {
        if let Some(floor) = &mut self.floor {
            floor.record(octets as u64);
        }
    }
}

/// Pass arriving octets through TLS, send what TLS answers, and tell the server when a handshake completes.
fn decrypt(
    stream: &mut TcpStream,
    session: &mut Session,
    server: &mut Server,
    ciphertext: &[u8],
) -> io::Result<Received> {
    let received = session.receive(ciphertext);
    // Handshake flights, and the alert of a failure.
    stream.write_all(&session.take_output())?;
    if received.established {
        // A TLS port has nothing to tell the server; after STARTTLS it forgets the clear text session.
        let _ = server.tls_started();
    }
    Ok(received)
}

fn new_session(shared: &Shared) -> io::Result<Session> {
    let identity = shared
        .identity
        .as_ref()
        .ok_or_else(|| io::Error::other("TLS is not configured"))?;
    identity.session().map_err(io::Error::other)
}

/// Write protocol octets, through TLS when the connection has it.
fn send(stream: &mut TcpStream, tls: Option<&mut Session>, data: &[u8]) -> io::Result<()> {
    match tls {
        None => stream.write_all(data),
        Some(session) => {
            if !session.send(data) {
                return Err(io::Error::other("TLS can no longer send"));
            }
            stream.write_all(&session.take_output())
        }
    }
}

impl<'a> Connection<'a> {
    fn new(shared: &'a Shared, permit: &'a Permit, peer: IpAddr, role: Role) -> Self {
        Self {
            shared,
            permit,
            peer,
            role,
            user: None,
            accounts: Vec::new(),
            resolved: Vec::new(),
            remote: Vec::new(),
            message: None,
            declared: None,
        }
    }

    /// Answer everything the server asks. `true` when it asks for the TLS handshake to start.
    fn answer_events(&mut self, server: &mut Server, cipher: Option<&str>) -> bool {
        let mut start_tls = false;
        while let Some(event) = server.poll() {
            if event == Event::StartTls {
                start_tls = true;
            } else {
                self.answer(server, event, cipher);
            }
        }
        start_tls
    }

    /// Decide what one event asks. Leaving a decision unmade refuses it, so every early return is a refusal.
    fn answer(&mut self, server: &mut Server, event: Event, cipher: Option<&str>) {
        match event {
            Event::Mail(mail) => {
                self.forget_recipients();
                self.declared = mail.size;
                match self.may_send_as(mail.from.as_ref()) {
                    // A decision is pending, so accepting cannot fail.
                    SendAs::Allowed => match self.within_send_limit(1) {
                        Ok(()) => {
                            let _ = server.accept();
                        }
                        Err((code, text)) => reject(server, code, text),
                    },
                    SendAs::Refused => reject(server, 550, "5.7.1 Not your address"),
                    SendAs::TryLater => reject(server, 451, TRY_ADDRESS_LATER),
                }
            }
            Event::Recipient(to) => self.recipient(server, &to),
            Event::MessageStart(incoming) => {
                self.message = Some(Receiving {
                    incoming,
                    spool: Spool::new(self.shared.settings.store.join(".spool")),
                    failed: false,
                });
            }
            Event::MessageData(data) => {
                if let Some(message) = &mut self.message {
                    if !message.failed {
                        if let Err(e) = message.spool.write(&data) {
                            eprintln!("could not hold a message from {}: {e}", self.peer);
                            message.failed = true;
                        }
                    }
                }
            }
            Event::MessageEnd { .. } => {
                if let Some(message) = self.message.take() {
                    self.received(server, &message, cipher);
                }
                self.forget_recipients();
            }
            Event::MessageAbort => self.message = None,
            // The core offers `PLAIN` alone, and only on a submission listener inside TLS.
            Event::Auth { initial, .. } => match initial {
                Some(response) => self.authenticate(server, &response),
                None => {
                    let _ = server.auth_challenge(b"");
                }
            },
            Event::AuthResponse(response) => self.authenticate(server, &response),
            // `StartTls` is handled by the caller, and messages are only asked for in pieces.
            Event::StartTls | Event::Message(_) => server.shutdown(),
        }
    }

    /// Decide on a message that has arrived whole.
    fn received(&self, server: &mut Server, message: &Receiving, cipher: Option<&str>) {
        let Receiving {
            incoming,
            spool,
            failed,
        } = message;
        let refusal = if *failed {
            Some((451, "4.3.0 Message not stored, try later"))
        } else if !spool.header_fits() {
            Some((554, "5.6.0 Header section too large"))
        } else {
            None
        };
        if let Some((code, text)) = refusal {
            reject(server, code, text);
        } else if self.role.lmtp {
            self.hand_over(server, incoming, spool, cipher);
        } else {
            match self.take_message(server, incoming, spool, cipher) {
                Ok(()) => {
                    let _ = server.accept();
                }
                Err((code, text)) => reject(server, code, text),
            }
        }
    }

    /// A submitter sends as an address the directory says is theirs (in the configuration file's table, one that
    /// delivers to their own mailbox), or with the null path of a report (RFC 6409 section 6.1). Mail arriving from
    /// elsewhere may name anyone.
    fn may_send_as(&self, from: Option<&Mailbox>) -> SendAs {
        if !self.role.submission {
            return SendAs::Allowed;
        }
        let Some(user) = &self.user else {
            return SendAs::Refused;
        };
        from.map_or(SendAs::Allowed, |from| {
            self.shared.addresses().may_send_as(
                user,
                &from.local_unquoted(),
                from.domain().as_str(),
            )
        })
    }

    fn forget_recipients(&mut self) {
        self.accounts.clear();
        self.resolved.clear();
        self.remote.clear();
    }

    /// The accounts an accepted recipient resolved to; none for one that is elsewhere.
    fn accounts_of(&self, to: &Recipient) -> &[Account] {
        self.resolved
            .iter()
            .find(|(known, _)| known == to)
            .map_or(&[], |(_, accounts)| accounts)
    }

    /// Whether the submitter may still send a message to `recipients`. Asked at `MAIL` and `RCPT` so that a client
    /// hears early; the count is made, and the last word said, when the message has arrived.
    fn within_send_limit(&self, recipients: usize) -> Result<(), (u16, &'static str)> {
        let Some(user) = self.user.as_ref().filter(|_| self.role.submission) else {
            return Ok(());
        };
        self.shared
            .sent
            .check(user, recipients as u64, Instant::now())
            .map_err(|over| {
                eprintln!("{user} is at a sending limit");
                over.reply()
            })
    }

    /// Count the message against the submitter's sending limits and the server's.
    fn charge_send(&self) -> Result<Option<Charge<'a>>, (u16, &'static str)> {
        let Some(user) = self.user.as_ref().filter(|_| self.role.submission) else {
            return Ok(None);
        };
        let shared: &'a Shared = self.shared;
        let recipients = (self.resolved.len() + self.remote.len()) as u64;
        match shared.sent.charge(user, recipients, Instant::now()) {
            Ok(charge) => Ok(Some(charge)),
            Err(over) => {
                eprintln!("{user} is at a sending limit");
                Err(over.reply())
            }
        }
    }

    fn recipient(&mut self, server: &mut Server, to: &Recipient) {
        let with_this_one = self.resolved.len() + self.remote.len() + 1;
        if let Err((code, text)) = self.within_send_limit(with_this_one) {
            reject(server, code, text);
            return;
        }
        match self.shared.addresses().recipient(to) {
            Resolution::Deliver(accounts) => self.local_recipient(server, to, accounts),
            Resolution::TryLater => reject(server, 451, TRY_ADDRESS_LATER),
            Resolution::Unknown => self.other_recipient(server, to),
        }
    }

    /// Take a recipient that is delivered here, unless the transaction then has more mailboxes than one delivery
    /// takes: 452, so that the client sends the rest in another (RFC 5321 section 4.5.3.1.10).
    fn local_recipient(&mut self, server: &mut Server, to: &Recipient, accounts: Vec<Account>) {
        let new: Vec<Account> = accounts
            .iter()
            .filter(|a| !self.accounts.contains(a))
            .cloned()
            .collect();
        if self.accounts.len() + new.len() > MAX_RECIPIENTS {
            reject(server, 452, "4.5.3 Too many recipients");
            return;
        }
        if let Some((code, text)) = self.no_room(&accounts) {
            reject(server, code, text);
            return;
        }
        self.accounts.extend(new);
        self.resolved.push((to.clone(), accounts));
        let _ = server.accept();
    }

    /// Why the quota of one of `accounts` refuses the recipient before its data: the mailbox is full, or the size
    /// declared does not go into it (RFC 1870 section 6.4). The store has the last word when it delivers.
    fn no_room(&self, accounts: &[Account]) -> Option<(u16, &'static str)> {
        let declared = self.declared.unwrap_or(0);
        let mut full = None;
        for account in accounts {
            match self.shared.delivery.quota(account) {
                Ok(None) => {}
                Ok(Some(quota)) if declared > quota.limit => {
                    return quota_refusal(StoreError::LargerThanQuota);
                }
                Ok(Some(quota)) => {
                    if quota.used >= quota.limit || declared > quota.limit - quota.used {
                        full = quota_refusal(StoreError::OverQuota);
                    }
                }
                Err(e) => {
                    eprintln!("cannot tell what {account} holds: {e}");
                    return Some((451, "4.3.0 Cannot take mail for this mailbox, try later"));
                }
            }
        }
        full
    }

    /// A recipient that is not delivered here: it is sent on, or refused.
    fn other_recipient(&mut self, server: &mut Server, to: &Recipient) {
        if let Some(remote) = self.elsewhere(to) {
            if !self.remote.contains(&remote) {
                self.remote.push(remote);
            }
            let _ = server.accept();
        } else if self.role.submission
            && to
                .mailbox()
                .is_some_and(|m| self.shared.settings.policy.serves(m.domain().as_str()))
        {
            reject(server, 550, "5.1.1 No such mailbox here");
        } else if self.role.submission {
            reject(
                server,
                550,
                "5.7.1 Only local mailboxes: this server sends nothing on",
            );
        } else {
            reject(server, 550, "5.1.1 No such mailbox here, and no relaying");
        }
    }

    /// The address to send to, when `to` is in another domain and this peer may have mail sent there: an
    /// authenticated submitter, on a server that sends mail on. An address literal is not sent on.
    fn elsewhere(&self, to: &Recipient) -> Option<String> {
        if !self.role.submission || self.user.is_none() || self.shared.relay.is_none() {
            return None;
        }
        let mailbox = to.mailbox()?;
        let domain = mailbox.domain();
        (!domain.is_literal() && !self.shared.settings.policy.serves(domain.as_str()))
            .then(|| mailbox.to_string())
    }

    /// Check one `PLAIN` response. A name that failed is not logged: it may be a password typed in the wrong box.
    fn authenticate(&mut self, server: &mut Server, response: &Secret) {
        let Some(credentials) = &self.shared.credentials else {
            return;
        };
        if self.permit.auth_attempt(Instant::now()).is_err() {
            reject(
                server,
                454,
                "4.7.0 Too many failed authentications, try later",
            );
            return;
        }
        let verdict = response
            .decode()
            .map_or(Verdict::Refused, |m| check_plain(&**credentials, &m));
        match verdict {
            Verdict::Accepted(account) => {
                self.permit.auth_succeeded();
                eprintln!("{account} authenticated from {}", self.peer);
                self.user = Some(account);
                let _ = server.accept();
            }
            Verdict::Refused => {
                eprintln!("authentication failed from {}", self.peer);
                reject(server, 535, "5.7.8 Authentication credentials invalid");
            }
            Verdict::Unavailable => {
                self.permit.auth_succeeded();
                reject(server, 454, "4.7.0 Temporary authentication failure");
            }
        }
    }

    /// Check and store one message. `Ok` means it is durable and 250 may be said.
    fn take_message(
        &self,
        server: &Server,
        message: &Incoming,
        spool: &Spool,
        cipher: Option<&str>,
    ) -> Result<(), (u16, &'static str)> {
        let (shared, peer, accounts) = (self.shared, self.peer, &self.accounts);
        // The header section is all in the head.
        if too_many_hops(spool.head()) {
            return Err((554, "5.4.6 Too many hops, or an unreadable header section"));
        }
        if self.permit.message(spool.len(), Instant::now()).is_err() {
            return Err((451, "4.7.0 Too much mail from you, try later"));
        }
        if accounts.is_empty() && self.remote.is_empty() {
            return Err((451, "4.3.0 Local error"));
        }
        // Counted now, and taken back unless the message is kept.
        let charge = self.charge_send()?;
        if self.role.submission {
            if let Some(why) = unqualified_address(spool.head()) {
                return Err((554, why));
            }
        }
        let list_fields = self.list_fields(message, spool.head())?;
        let now = SystemTime::now();
        let id = shared.next_id(now);
        // `None` writes the null path of a delivery report.
        let return_path = message.mail.from.as_ref().map(ToString::to_string);
        let recipient = match message.recipients.as_slice() {
            [only] => Some(only.to_string()),
            _ => None,
        };
        let helo = server.helo().map_or_else(String::new, ToString::to_string);
        let info = TraceInfo {
            helo: &helo,
            peer,
            hostname: shared.settings.hostname.as_str(),
            extended: server.is_extended(),
            lmtp: false,
            tls: server.is_tls(),
            authenticated: server.is_authenticated(),
            smtputf8: message.mail.smtputf8,
            cipher,
            id: &id,
            return_path: return_path.as_deref(),
            recipient: recipient.as_deref(),
            now,
        };
        let mut added = self
            .role
            .submission
            .then(|| missing_message_id(spool.head(), &id, shared.settings.hostname.as_str()))
            .flatten()
            .unwrap_or_default();
        let failed = |e: &dyn std::fmt::Display| {
            eprintln!("could not store {id} from {peer}: {e}");
            (451, "4.3.0 Message not stored, try later")
        };
        let assessment = self
            .assess_sender(message, spool, &helo, return_path.as_deref(), now)
            .map_err(|e| failed(&e))?;
        if let Some(why) = assessment.as_ref().and_then(|a| a.refuse) {
            self.count(assessment.as_ref().map(|a| &a.seen), spool, true);
            eprintln!("refused {id} from {peer}: {why}");
            return Err((550, why));
        }
        let dmarc = assessment.as_ref().map_or("unchecked", |a| a.dmarc);
        // What the reports are told, once the message is kept.
        let checked = assessment
            .as_ref()
            .map(|a| (a.signed.clone(), a.seen.clone()));
        added.push_str(&self.origin_field(&id, now).unwrap_or_default());
        let results = assessment.map_or_else(Vec::new, |a| a.field);
        // Nobody else may have written results in this host's name (RFC 8601 section 5).
        let head = strip_claimed(spool.head(), &self.own_names());
        let content = Content { head: &head, spool };
        let dkim = self.sign_accepted(&mut added, &content, now, list_fields.as_deref(), &id)?;
        // The results stand above the other trace fields (RFC 8601 section 4).
        let received = received_field(&info);
        let mut trace = trace_fields(&info);
        let at = trace.len() - received.len();
        trace.splice(at..at, results);
        self.keep(message, &info, &trace, added.as_bytes(), &content)
            .map_err(|e| {
                let store = e.get_ref().and_then(|e| e.downcast_ref::<StoreError>());
                match store.copied().and_then(quota_refusal) {
                    Some(refusal) => {
                        eprintln!("could not store {id} from {peer}: {e}");
                        refusal
                    }
                    None => failed(&e),
                }
            })?;
        eprintln!(
            "accepted {id} from {peer}: {} octets, {} mailbox(es), {} to send on, dmarc {dmarc}{dkim}",
            spool.len(),
            accounts.len(),
            self.remote.len()
        );
        if let Some(charge) = charge {
            charge.keep();
        }
        self.report_on(checked, spool, &id);
        Ok(())
    }

    /// Sign what is kept, last of all, over the message as it will be stored and sent (RFC 6376 section 5.3).
    /// Says what the log line is to say about it.
    fn sign_accepted(
        &self,
        added: &mut String,
        content: &Content<'_>,
        now: SystemTime,
        list_fields: Option<&str>,
        id: &str,
    ) -> Result<&'static str, (u16, &'static str)> {
        let peer = self.peer;
        added.push_str(list_fields.unwrap_or_default());
        let oversigned = match list_fields {
            Some(_) => unsubscribe::OVERSIGNED,
            None => &[],
        };
        let signed = self.sign(added, content, now, oversigned).map_err(|e| {
            eprintln!("could not store {id} from {peer}: {e}");
            (451, "4.3.0 Message not stored, try later")
        })?;
        if let Some(Err(why)) = &signed {
            eprintln!("not signing {id} from {peer}: {why}");
        }
        // RFC 8058 section 4: list mail goes out signed or not at all.
        if list_fields.is_some() && !matches!(signed, Some(Ok(_))) {
            return Err((554, "5.7.0 List mail must be signed, and this cannot be"));
        }
        Ok(match signed {
            None => "",
            Some(Ok(field)) => {
                added.insert_str(0, &field);
                ", signed"
            }
            Some(Err(_)) => ", not signed",
        })
    }

    /// Deliver and queue an accepted message.
    fn keep(
        &self,
        message: &Incoming,
        info: &TraceInfo,
        trace: &[u8],
        added: &[u8],
        content: &Content<'_>,
    ) -> io::Result<()> {
        let (shared, id) = (self.shared, info.id);
        // The queued copy is written first and committed last, so that a failure leaves nothing to be sent.
        let queued = self.stage(message, id, info, added, content)?;
        if !self.accounts.is_empty() {
            let stored = Joined {
                before: &[trace, added, content.head],
                file: content.spool.rest(),
                after: &[],
            };
            shared
                .delivery
                .deliver_from(&self.accounts, &stored, info.now)
                .map_err(io::Error::other)?;
        }
        if let Some((staged, envelope)) = queued {
            staged.commit(&envelope)?;
            if let Some(relay) = &shared.relay {
                relay.wake();
            }
        }
        // The message is taken: a report that cannot be made does not undo that. Such a report returns the header
        // section alone.
        if let Err(e) = self.report_delivered(message, &[trace, added, content.head], id) {
            eprintln!("cannot report the delivery of {id}: {e}");
        }
        Ok(())
    }

    /// Store a message handed over with LMTP and answer for each recipient as it fares (RFC 2033 section 4.2).
    /// The peer is this host's own mail server: the message is taken as it comes, nothing about its sender is
    /// checked, and results it wrote are left where they are.
    fn hand_over(
        &self,
        server: &mut Server,
        message: &Incoming,
        spool: &Spool,
        cipher: Option<&str>,
    ) {
        if too_many_hops(spool.head()) {
            reject(
                server,
                554,
                "5.4.6 Too many hops, or an unreadable header section",
            );
            return;
        }
        let shared = self.shared;
        let now = SystemTime::now();
        let id = shared.next_id(now);
        let return_path = message.mail.from.as_ref().map(ToString::to_string);
        let recipient = match message.recipients.as_slice() {
            [only] => Some(only.to_string()),
            _ => None,
        };
        let helo = server.helo().map_or_else(String::new, ToString::to_string);
        let trace = trace_fields(&TraceInfo {
            helo: &helo,
            peer: self.peer,
            hostname: shared.settings.hostname.as_str(),
            extended: true,
            lmtp: true,
            tls: server.is_tls(),
            authenticated: false,
            smtputf8: message.mail.smtputf8,
            cipher,
            id: &id,
            return_path: return_path.as_deref(),
            recipient: recipient.as_deref(),
            now,
        });
        // An account named twice gets one copy, and both names the same answer. `None` is stored.
        let mut done: Vec<(Account, Option<(u16, &str)>)> = Vec::new();
        for to in &message.recipients {
            let accounts = self.accounts_of(to);
            let new: Vec<Account> = accounts
                .iter()
                .filter(|a| !done.iter().any(|(d, _)| d == *a))
                .cloned()
                .collect();
            let mut group = None;
            if !new.is_empty() {
                let copy = Joined {
                    before: &[&trace, spool.head()],
                    file: spool.rest(),
                    after: &[],
                };
                let result = shared.delivery.deliver_from(&new, &copy, now);
                let refusal = result.err().map(|e| {
                    for account in &new {
                        eprintln!("could not store {id} for {account}: {e}");
                    }
                    // One full mailbox of a group does not answer for the others: each that is also named by
                    // itself is tried by itself.
                    if let Some(refusal) = quota_refusal(e) {
                        if new.len() > 1 {
                            group = Some(refusal);
                        }
                        return refusal;
                    }
                    (451, "4.3.0 Message not stored, try later")
                });
                if group.is_none() {
                    done.extend(new.into_iter().map(|a| (a, refusal)));
                }
            }
            // A group is stored when every one of its mailboxes has the message.
            let failed = accounts
                .iter()
                .find_map(|a| match done.iter().find(|(d, _)| d == a) {
                    Some((_, refusal)) => *refusal,
                    None => group.or(Some((451, "4.3.0 Message not stored, try later"))),
                });
            let (code, text) = match failed {
                None if !accounts.is_empty() => (250, "2.0.0 OK"),
                None => (451, "4.3.0 Message not stored, try later"),
                Some(refusal) => refusal,
            };
            if let Ok(reply) = Reply::new(code, text) {
                // One reply for each recipient: this cannot fail.
                let _ = server.answer_recipient(&reply);
            }
        }
        eprintln!(
            "handed over {id}: {} octets, {} of {} mailbox(es) stored",
            spool.len(),
            done.iter().filter(|(_, refusal)| refusal.is_none()).count(),
            self.accounts.len()
        );
    }

    /// Put a report of delivery in the submitter's mailbox, for the local recipients that asked for one (RFC 3461
    /// section 5.2.3). Only a submitter is offered `DSN`, so no report goes anywhere else.
    fn report_delivered(
        &self,
        message: &Incoming,
        stored: &[&[u8]],
        id: &str,
    ) -> Result<(), StoreError> {
        let (Some(user), Some(from)) = (&self.user, &message.mail.from) else {
            return Ok(());
        };
        let policy = &self.shared.settings.policy;
        let delivered: Vec<Failed> = message
            .recipients
            .iter()
            .zip(&message.recipient_dsn)
            .filter(|(to, dsn)| dsn.on_success() && !self.accounts_of(to).is_empty())
            .map(|(to, dsn)| Failed {
                recipient: to.to_string(),
                status: "2.0.0".into(),
                diagnostic: None,
                orcpt: dsn.orcpt.clone(),
            })
            .collect();
        if delivered.is_empty() {
            return Ok(());
        }
        let now = SystemTime::now();
        let original = stored.concat();
        let report = Report {
            hostname: self.shared.settings.hostname.as_str(),
            postmaster: &policy.postmaster().to_string(),
            dsn: &message.mail.dsn,
            to: &from.to_string(),
            smarthost: "",
            id: &format!("dsn-{id}"),
            original: &original,
            now,
        }
        .write(Action::Delivered, &delivered);
        let notice = Joined {
            before: &[b"Return-Path: <>\r\n", &report],
            file: None,
            after: &[],
        };
        self.shared
            .delivery
            .deliver_notice_from(std::slice::from_ref(user), &notice, now)?;
        Ok(())
    }

    /// What the reports make of a message that has been kept: it is counted, and read if it is a report itself.
    fn report_on(&self, checked: Option<(Vec<String>, Seen)>, spool: &Spool, id: &str) {
        let (signed, seen) = checked.map_or((Vec::new(), None), |(s, seen)| (s, Some(seen)));
        self.count(seen.as_ref(), spool, false);
        self.read_feedback(spool, &signed, id);
    }

    /// Count a message that was checked for the aggregate report of its author's domain.
    fn count(&self, seen: Option<&Seen>, spool: &Spool, refused: bool) {
        if let (Some(reporting), Some(seen)) = (&self.shared.reporting, seen) {
            reporting.count(seen, self.peer, spool.head(), refused);
        }
    }

    /// The field by which a report about a message that is sent on can be told to be about one from here.
    fn origin_field(&self, id: &str, now: SystemTime) -> Option<String> {
        self.shared.settings.extras.feedback.as_ref()?;
        if self.remote.is_empty() {
            return None;
        }
        let (sealer, user) = (self.shared.sealer.as_ref()?, self.user.as_ref()?);
        let field = feedback::origin_field(sealer, user, id, now);
        if field.is_none() {
            eprintln!("{id}: no origin field could be made");
        }
        field
    }

    /// Say what a report that has arrived at the `feedback` address is worth. It has been delivered already.
    fn read_feedback(&self, spool: &Spool, signed: &[String], id: &str) {
        let settings = &self.shared.settings.extras.feedback;
        let (false, Some(settings), Some(sealer)) =
            (self.role.submission, settings, &self.shared.sealer)
        else {
            return;
        };
        let address = &settings.address;
        let found = self
            .shared
            .addresses()
            .resolve(address.local(), address.domain());
        if !may_have_arrived(&found, &self.accounts) {
            return;
        }
        if spool.len() > feedback::MAX_MESSAGE {
            eprintln!("{id}: too long to be read as a feedback report");
            return;
        }
        // A message this short is all in the head.
        let finding = feedback::examine(sealer, &settings.reporters, spool.head(), signed);
        if finding != Finding::NotReport {
            eprintln!("{id}: {finding}");
        }
    }

    /// The fields a message of one of this host's lists is given, or why it is refused.
    fn list_fields(
        &self,
        message: &Incoming,
        head: &[u8],
    ) -> Result<Option<String>, (u16, &'static str)> {
        let lists = &self.shared.settings.extras.lists;
        let (true, Some(sealer)) = (self.role.submission, &self.shared.sealer) else {
            return Ok(None);
        };
        unsubscribe::list_of(lists, head)
            .map(|list| unsubscribe::fields(sealer, list, &message.recipients, head))
            .transpose()
    }

    /// Sign what a submitter sends, when their `From` domain has a key.
    fn sign(
        &self,
        added: &str,
        content: &Content<'_>,
        now: SystemTime,
        oversigned: &[&str],
    ) -> io::Result<Option<Result<String, &'static str>>> {
        if !self.role.submission {
            return Ok(None);
        }
        let Some(user) = &self.user else {
            return Ok(None);
        };
        let message = Joined {
            before: &[added.as_bytes(), content.head],
            file: content.spool.rest(),
            after: &[],
        };
        let unsaid = Cell::new(false);
        let own = |local: &str, domain: &str| {
            let answer = self.shared.addresses().may_send_as(user, local, domain);
            unsaid.set(answer == SendAs::TryLater);
            answer == SendAs::Allowed
        };
        let signed = self.shared.signers.sign(&message, now, own, oversigned);
        // Neither sent unsigned nor refused for good on an answer that was not given.
        if unsaid.get() {
            return Err(io::Error::other(
                "the directory cannot say whose the From address is",
            ));
        }
        signed
    }

    /// The names under which only this host may report authentication results.
    fn own_names(&self) -> Vec<String> {
        let settings = &self.shared.settings;
        let mut names = vec![settings.hostname.as_str().to_ascii_lowercase()];
        names.extend(settings.policy.domains().map(str::to_owned));
        names
    }

    /// Check SPF, DKIM, DMARC and ARC, for mail from elsewhere when resolvers are configured. A submitter has
    /// been authenticated already.
    fn assess_sender(
        &self,
        message: &Incoming,
        spool: &Spool,
        helo: &str,
        mail_from: Option<&str>,
        now: SystemTime,
    ) -> io::Result<Option<Assessment>> {
        let Some(checks) = &self.shared.settings.checks else {
            return Ok(None);
        };
        if self.role.submission {
            return Ok(None);
        }
        let domain = message.mail.from.as_ref().map(|m| m.domain().as_str());
        let Some(resolver) = self.shared.resolver.clone() else {
            return Ok(None);
        };
        assess(
            resolver,
            checks,
            &Subject {
                hostname: self.shared.settings.hostname.as_str(),
                peer: self.peer,
                helo,
                mail_from,
                mail_from_domain: domain,
                content: spool.head(),
                rest: spool.rest(),
                now,
            },
        )
        .map(Some)
    }

    /// Write the copy of a message that is to be sent on, if it has recipients elsewhere.
    fn stage(
        &self,
        message: &Incoming,
        id: &str,
        info: &TraceInfo,
        added: &[u8],
        content: &Content<'_>,
    ) -> io::Result<Option<(Staged, Envelope)>> {
        if self.remote.is_empty() {
            return Ok(None);
        }
        let (Some(relay), Some(user)) = (&self.shared.relay, &self.user) else {
            return Err(io::Error::other("nowhere to send it"));
        };
        let copy = Joined {
            before: &[&received_field(info), added, content.head],
            file: content.spool.rest(),
            after: &[],
        };
        let staged = relay.queue().stage_from(id, &copy)?;
        // What each was asked of; of an address named twice, the first request counts.
        let recipients = self
            .remote
            .iter()
            .map(|address| Queued {
                address: address.clone(),
                dsn: message
                    .recipients
                    .iter()
                    .zip(&message.recipient_dsn)
                    .find(|(to, _)| to.to_string() == *address)
                    .map(|(_, dsn)| dsn.clone())
                    .unwrap_or_default(),
            })
            .collect();
        let envelope = Envelope {
            from: info.return_path.map(str::to_owned),
            owner: user.to_string(),
            queued: info.now,
            attempts: 0,
            next: info.now,
            dsn: message.mail.dsn.clone(),
            recipients,
            delayed: false,
            requiretls: message.mail.requiretls,
        };
        Ok(Some((staged, envelope)))
    }
}

/// The reply while the directory cannot answer (RFC 3463 section 3.5, `X.4.3`).
const TRY_ADDRESS_LATER: &str = "4.4.3 Cannot look the address up, try later";

/// Whether a message stored for `accounts` may have arrived at an address the directory says this of. While it cannot
/// say, it may have: reading it as a feedback report only writes a log line.
fn may_have_arrived(found: &Resolution, accounts: &[Account]) -> bool {
    match found {
        Resolution::Deliver(found) => found.iter().any(|a| accounts.contains(a)),
        Resolution::TryLater => true,
        Resolution::Unknown => false,
    }
}

/// The reply to a delivery a quota refused. A full mailbox is a persistent transient failure (RFC 3463 section 3.3,
/// `X.2.2`), so that the sender tries again when there may be room; a message larger than the whole quota never fits
/// (`X.2.3`). 452 and 552 are those of RFC 1870 section 6.
fn quota_refusal(error: StoreError) -> Option<(u16, &'static str)> {
    match error {
        StoreError::OverQuota => Some((452, "4.2.2 Mailbox full, try later")),
        StoreError::LargerThanQuota => {
            Some((552, "5.2.3 Message larger than the mailbox may hold"))
        }
        _ => None,
    }
}

fn reject(server: &mut Server, code: u16, text: &str) {
    if let Ok(reply) = Reply::new(code, text) {
        // Without a pending decision there is nothing to refuse.
        let _ = server.reject(&reply);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::Directory;

    /// A directory that answers one thing of every address.
    struct Says(Resolution);

    impl Directory for Says {
        fn resolve(&self, _: &str, _: &str) -> Resolution {
            self.0.clone()
        }

        fn may_send_as(&self, _: &Account, _: &str, _: &str) -> SendAs {
            SendAs::Refused
        }
    }

    fn users_scratch(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("smtpkit-users-{name}-{}", std::process::id()))
    }

    #[test]
    fn a_users_file_over_the_limit_is_refused_not_cut_short() {
        let path = users_scratch("over");
        // A comment line fills the limit; what follows would be an account that is silently lost.
        let mut text = format!(
            "#{}\n",
            "x".repeat(usize::try_from(MAX_USERS_FILE).unwrap())
        );
        text.push_str("alice@example.org SCRAM-SHA-256 4096 AAAA AAAA AAAA\n");
        std::fs::write(&path, &text).unwrap();
        let refused = read_users_file(&path);
        let _ = std::fs::remove_file(&path);
        let Err(StartError::Users(what)) = refused else {
            panic!("an oversized users file was taken");
        };
        assert!(what.contains("larger than"), "{what}");
        assert!(!what.contains("alice") && !what.contains("SCRAM"), "{what}");
    }

    #[test]
    fn a_users_file_of_exactly_the_limit_is_read_whole() {
        let path = users_scratch("exact");
        let mut text = "#".repeat(usize::try_from(MAX_USERS_FILE).unwrap() - 1);
        text.push('\n');
        std::fs::write(&path, &text).unwrap();
        let read = read_users_file(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(read.unwrap().len() as u64, MAX_USERS_FILE);
    }

    #[test]
    fn a_report_address_that_cannot_be_looked_up_does_not_hide_a_report() {
        let settings = Settings::parse(
            "hostname mx.example.org\nlisten 127.0.0.1:0\nstore s\ndomain example.org\n\
             mailbox alice@example.org\npostmaster alice@example.org\n",
        )
        .unwrap();
        let alice = Account::new("alice", "example.org").unwrap();
        let bob = Account::new("bob", "example.org").unwrap();
        let here = std::slice::from_ref(&alice);
        for (says, read) in [
            (Resolution::Deliver(vec![bob.clone(), alice.clone()]), true),
            (Resolution::Deliver(vec![bob]), false),
            (Resolution::Unknown, false),
            (Resolution::TryLater, true),
        ] {
            let directory = Says(says.clone());
            let addresses = Addresses {
                policy: &settings.policy,
                directory: &directory,
            };
            let found = addresses.resolve("abuse", "example.org");
            assert_eq!(may_have_arrived(&found, here), read, "{says:?}");
        }
    }
}
