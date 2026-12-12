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
use crate::trace::{TraceInfo, too_many_hops, trace_fields};

/// How often a blocked read wakes to look at the clock and the stop flag.
const TICK: Duration = Duration::from_millis(100);
/// How long one write may block before the peer is given up on.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Why the server could not start.
#[derive(Debug)]
pub enum StartError {
    /// A listener could not be bound or prepared.
    Io(io::Error),
    /// The settings make no usable protocol server.
    Config(ConfigError),
    /// No listen address was given.
    NoListener,
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot listen: {e}"),
            Self::Config(e) => write!(f, "bad settings: {e}"),
            Self::NoListener => f.write_str("no listen address"),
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
}

impl Shared {
    fn config(&self) -> Config {
        let mut config = Config::new(self.settings.hostname.clone());
        config.max_message_size = self.settings.max_message_size;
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
    listeners: Vec<TcpListener>,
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
        let limiter = Limiter::new(settings.limits.clone());
        let shared = Arc::new(Shared {
            settings,
            delivery,
            stop: Arc::new(AtomicBool::new(false)),
            sequence: AtomicU64::new(0),
        });
        // Fail now, not on the first connection.
        Server::new(shared.config()).map_err(StartError::Config)?;
        let mut listeners = Vec::new();
        for address in &shared.settings.listen {
            let listener = TcpListener::bind(address)?;
            listener.set_nonblocking(true)?;
            listeners.push(listener);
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
        self.listeners.iter().map(TcpListener::local_addr).collect()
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
            for listener in &self.listeners {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        idle = false;
                        threads.extend(self.start(stream, peer.ip()));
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

    fn start(&self, mut stream: TcpStream, peer: IpAddr) -> Option<JoinHandle<()>> {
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
            if let Ok(mut server) = Server::new(self.shared.config()) {
                let _ = server.take_output();
                server.shutdown();
                let _ = stream.write_all(&server.take_output());
            }
            eprintln!("refused {peer}: connection limit");
            return None;
        };
        let shared = Arc::clone(&self.shared);
        thread::Builder::new()
            .name("smtp-connection".into())
            .spawn(move || {
                if let Err(e) = serve(&shared, &permit, stream, peer) {
                    eprintln!("connection from {peer} ended: {e}");
                }
            })
            .map_err(|e| eprintln!("cannot start a thread: {e}"))
            .ok()
    }
}

/// One connection, from greeting to close.
fn serve(shared: &Shared, permit: &Permit, mut stream: TcpStream, peer: IpAddr) -> io::Result<()> {
    let limits = &shared.settings.limits;
    let Ok(mut server) = Server::new(shared.config()) else {
        return Ok(());
    };
    let mut accounts: Vec<Account> = Vec::new();
    let mut buffer = vec![0u8; 16 * 1024];
    // When the current wait began: the last reply for a command, the last octets for data.
    let mut waiting_since = Instant::now();
    let mut floor: Option<RateFloor> = None;
    let mut counted = 0;
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            server.shutdown();
        }
        while let Some(event) = server.poll() {
            answer(shared, permit, &mut server, event, peer, &mut accounts);
        }
        while counted < server.commands_received() {
            counted += 1;
            if permit.command(Instant::now()).is_err() {
                server.shutdown();
                break;
            }
        }
        let output = server.take_output();
        if !output.is_empty() {
            stream.write_all(&output)?;
            waiting_since = Instant::now();
        }
        if server.is_closed() {
            return Ok(());
        }
        let now = Instant::now();
        if server.is_receiving_data() {
            let floor = floor.get_or_insert_with(|| RateFloor::new(limits, now));
            if now.duration_since(waiting_since) > limits.data_timeout || floor.too_slow(now) {
                server.shutdown();
                continue;
            }
            floor.checkpoint(now);
        } else {
            floor = None;
            if now.duration_since(waiting_since) > limits.command_timeout {
                server.shutdown();
                continue;
            }
        }
        match stream.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if server.is_receiving_data() {
                    waiting_since = Instant::now();
                    if let Some(floor) = &mut floor {
                        floor.record(n as u64);
                    }
                }
                server.receive(&buffer[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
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
            let verdict = take_message(shared, permit, server, &message, peer, accounts);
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
        // Neither is offered in the settings, so neither arrives; polling again would refuse them.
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
