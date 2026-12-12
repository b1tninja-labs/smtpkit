//! The sockets: listeners, one thread per connection, deadlines, and the calls into policy, limits, trace and store.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use smtpkit::{Config, ConfigError, Event, Message, Reply, Server};

use crate::Account;
use crate::limits::{Limiter, Permit, RateFloor};
use crate::policy::Settings;
use crate::store::Delivery;
use crate::tls::{Identity, Received, Session, TlsError};
use crate::trace::{TraceInfo, too_many_hops, trace_fields};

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
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot listen: {e}"),
            Self::Config(e) => write!(f, "bad settings: {e}"),
            Self::NoListener => f.write_str("no listen address"),
            Self::Tls(e) => write!(f, "cannot use TLS: {e}"),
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
    stop: Arc<AtomicBool>,
    sequence: AtomicU64,
    identity: Option<Identity>,
}

impl Shared {
    fn config(&self, implicit_tls: bool) -> Config {
        let mut config = Config::new(self.settings.hostname.clone());
        config.max_message_size = self.settings.max_message_size;
        config.implicit_tls = implicit_tls;
        config.starttls = self.identity.is_some() && !implicit_tls;
        config
    }

    /// A name for one message, for the trace field and the log.
    fn next_id(&self, now: SystemTime) -> String {
        let seconds = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let n = self.sequence.fetch_add(1, Ordering::Relaxed);
        format!("{seconds:x}.{:x}.{n:x}", std::process::id())
    }
}

/// A bound server that has not yet started to accept.
pub struct Host {
    shared: Arc<Shared>,
    /// Each with whether it speaks TLS from the start.
    listeners: Vec<(TcpListener, bool)>,
    limiter: Arc<Limiter>,
}

impl Host {
    /// Bind every listen address.
    ///
    /// # Errors
    ///
    /// [`StartError`].
    pub fn bind(settings: Settings, delivery: Arc<dyn Delivery>) -> Result<Self, StartError> {
        if settings.listen.is_empty() {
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
        let limiter = Limiter::new(settings.limits.clone());
        let shared = Arc::new(Shared {
            settings,
            delivery,
            stop: Arc::new(AtomicBool::new(false)),
            sequence: AtomicU64::new(0),
            identity,
        });
        // Fail now, not on the first connection.
        Server::new(shared.config(false)).map_err(StartError::Config)?;
        let mut listeners = Vec::new();
        let plain = shared.settings.listen.iter().map(|a| (a, false));
        let implicit = shared.settings.listen_tls.iter().map(|a| (a, true));
        for (address, tls) in plain.chain(implicit) {
            let listener = TcpListener::bind(address)?;
            listener.set_nonblocking(true)?;
            listeners.push((listener, tls));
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

    /// A handle that stops [`run`](Self::run) from another thread.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle(Arc::clone(&self.shared.stop))
    }

    /// Accept and serve until stopped, then wait for the open connections to end.
    pub fn run(self) {
        let mut threads: Vec<JoinHandle<()>> = Vec::new();
        while !self.shared.stop.load(Ordering::SeqCst) {
            let mut idle = true;
            for (listener, implicit) in &self.listeners {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        idle = false;
                        threads.extend(self.start(stream, peer.ip(), *implicit));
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
    }

    fn start(&self, mut stream: TcpStream, peer: IpAddr, implicit: bool) -> Option<JoinHandle<()>> {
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
            if !implicit {
                if let Ok(mut server) = Server::new(self.shared.config(false)) {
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
                if let Err(e) = serve(&shared, &permit, stream, peer, implicit) {
                    eprintln!("connection from {peer} ended: {e}");
                }
            })
            .map_err(|e| eprintln!("cannot start a thread: {e}"))
            .ok()
    }
}

/// One connection, from greeting to close.
fn serve(
    shared: &Shared,
    permit: &Permit,
    mut stream: TcpStream,
    peer: IpAddr,
    implicit: bool,
) -> io::Result<()> {
    let Ok(mut server) = Server::new(shared.config(implicit)) else {
        return Ok(());
    };
    let mut accounts: Vec<Account> = Vec::new();
    let mut buffer = vec![0u8; 16 * 1024];
    // When the current wait began: the last reply for a command, the last octets for data.
    let mut waiting_since = Instant::now();
    let mut clock = Clock::default();
    let mut counted = 0;
    let mut tls = if implicit {
        Some(new_session(shared)?)
    } else {
        None
    };
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            server.shutdown();
        }
        let suite = tls.as_ref().and_then(Session::suite);
        let start_tls = answer_events(
            shared,
            permit,
            &mut server,
            peer,
            suite.as_deref(),
            &mut accounts,
        );
        while counted < server.commands_received() {
            counted += 1;
            if permit.command(Instant::now()).is_err() {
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

/// Answer everything the server asks. `true` when it asks for the TLS handshake to start.
fn answer_events(
    shared: &Shared,
    permit: &Permit,
    server: &mut Server,
    peer: IpAddr,
    cipher: Option<&str>,
    accounts: &mut Vec<Account>,
) -> bool {
    let mut start_tls = false;
    while let Some(event) = server.poll() {
        if event == Event::StartTls {
            start_tls = true;
        } else {
            answer(shared, permit, server, event, peer, cipher, accounts);
        }
    }
    start_tls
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

fn refusal(code: u16, text: &str) -> Option<Reply> {
    Reply::new(code, text).ok()
}

/// Decide what one event asks. Leaving a decision unmade refuses it, so every early return is a refusal.
fn answer(
    shared: &Shared,
    permit: &Permit,
    server: &mut Server,
    event: Event,
    peer: IpAddr,
    cipher: Option<&str>,
    accounts: &mut Vec<Account>,
) {
    match event {
        Event::Mail(_) => {
            accounts.clear();
            // A decision is pending, so accepting cannot fail.
            let _ = server.accept();
        }
        Event::Recipient(to) => match shared.settings.policy.resolve(&to) {
            Some(account) => {
                if !accounts.contains(&account) {
                    accounts.push(account);
                }
                let _ = server.accept();
            }
            None => {
                if let Some(reply) = refusal(550, "5.1.1 No such mailbox here, and no relaying") {
                    let _ = server.reject(&reply);
                }
            }
        },
        Event::Message(message) => {
            let verdict = take_message(shared, permit, server, &message, peer, cipher, accounts);
            accounts.clear();
            match verdict {
                Ok(()) => {
                    let _ = server.accept();
                }
                Err((code, text)) => {
                    if let Some(reply) = refusal(code, text) {
                        let _ = server.reject(&reply);
                    }
                }
            }
        }
        // `StartTls` is handled by the caller; `AUTH` is not offered, so it does not arrive.
        Event::StartTls | Event::Auth { .. } | Event::AuthResponse(_) => server.shutdown(),
    }
}

/// Check and store one message. `Ok` means it is durable and 250 may be said.
fn take_message(
    shared: &Shared,
    permit: &Permit,
    server: &Server,
    message: &Message,
    peer: IpAddr,
    cipher: Option<&str>,
    accounts: &[Account],
) -> Result<(), (u16, &'static str)> {
    if too_many_hops(&message.content) {
        return Err((554, "5.4.6 Too many hops, or an unreadable header section"));
    }
    if permit
        .message(message.content.len() as u64, Instant::now())
        .is_err()
    {
        return Err((451, "4.7.0 Too much mail from you, try later"));
    }
    if accounts.is_empty() {
        return Err((451, "4.3.0 Local error"));
    }
    let now = SystemTime::now();
    let id = shared.next_id(now);
    // `None` writes the null path of a delivery report.
    let return_path = message.mail.from.as_ref().map(ToString::to_string);
    let recipient = match message.recipients.as_slice() {
        [only] => Some(only.to_string()),
        _ => None,
    };
    let helo = server.helo().map_or_else(String::new, ToString::to_string);
    let trace = trace_fields(&TraceInfo {
        helo: &helo,
        peer,
        hostname: shared.settings.hostname.as_str(),
        extended: server.is_extended(),
        tls: server.is_tls(),
        cipher,
        id: &id,
        return_path: return_path.as_deref(),
        recipient: recipient.as_deref(),
        now,
    });
    match shared
        .delivery
        .deliver(accounts, &[&trace, &message.content], now)
    {
        Ok(_) => {
            eprintln!(
                "stored {id} from {peer}: {} octets, {} mailbox(es)",
                message.content.len(),
                accounts.len()
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("could not store {id} from {peer}: {e}");
            Err((451, "4.3.0 Message not stored, try later"))
        }
    }
}
