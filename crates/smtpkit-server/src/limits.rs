//! Connection and rate limits (RFC 5321 section 7.8). No clock is read here: the caller passes the time.
//!
//! # Who a peer is
//!
//! An IPv4 address is one peer. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, RFC 4291 section 2.5.5.2) is the
//! IPv4 peer it holds, so a dual-stack listener cannot hand one host two budgets. Every other IPv6 address is
//! grouped by its first 64 bits: the interface identifier of a unicast address is 64 bits long (RFC 4291 section
//! 2.5.1), so one host can usually choose any address within its /64.
//!
//! # Memory
//!
//! The limiter remembers at most [`LimitsConfig::max_tracked_peers`] peers (or `max_connections`, if that is
//! more). A peer with a connection open is never forgotten. When the table is full, a new peer takes the place of
//! the idle one that has used the least of its budgets, so a flood of addresses that each do little does not
//! erase the record of a heavy sender. It does erase the records of other light ones: an attacker with many
//! addresses has a fresh budget at each of them anyway, and only the connection limit holds it.
//!
//! # Windows
//!
//! A peer's window starts at the first thing counted and ends `window` later, when every count returns to zero.
//! Up to twice a limit can therefore pass in a short time around the end of a window.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The bounds one server enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsConfig {
    /// Connections open at once, all peers together.
    pub max_connections: usize,
    /// Connections open at once from one peer.
    pub max_per_peer: usize,
    /// Messages accepted from one peer within `window`.
    pub messages_per_window: u32,
    /// Message octets accepted from one peer within `window`.
    pub octets_per_window: u64,
    /// Commands taken from one peer within `window`.
    pub commands_per_window: u32,
    /// Failed authentications from one peer within `window`, after which its passwords are not looked at.
    pub auth_failures_per_window: u32,
    /// Peers whose counts are remembered.
    pub max_tracked_peers: usize,
    /// The span the per-peer counts above are measured over.
    pub window: Duration,
    /// How long to wait for the next command.
    pub command_timeout: Duration,
    /// How long to wait for more message data.
    pub data_timeout: Duration,
    /// Fewest octets per second a message may arrive at, after `data_grace`.
    pub min_data_rate: u64,
    /// How long a data transfer runs before `min_data_rate` applies.
    pub data_grace: Duration,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 100,
            max_per_peer: 10,
            messages_per_window: 100,
            octets_per_window: 200 << 20,
            commands_per_window: 2000,
            auth_failures_per_window: 10,
            max_tracked_peers: 10_000,
            window: Duration::from_secs(3600),
            command_timeout: Duration::from_secs(300),
            data_timeout: Duration::from_secs(180),
            min_data_rate: 100,
            data_grace: Duration::from_secs(60),
        }
    }
}

/// Which limit was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `max_connections` are open.
    ServerFull,
    /// The peer has `max_per_peer` connections open.
    PeerConnections,
    /// The peer's `messages_per_window` is used up.
    Messages,
    /// The message would take the peer past `octets_per_window`.
    Octets,
    /// The peer's `commands_per_window` is used up.
    Commands,
    /// The peer's `auth_failures_per_window` is used up.
    Authentication,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ServerFull => "too many connections",
            Self::PeerConnections => "too many connections from this address",
            Self::Messages => "too many messages from this address",
            Self::Octets => "too much message data from this address",
            Self::Commands => "too many commands from this address",
            Self::Authentication => "too many failed authentications from this address",
        })
    }
}

impl std::error::Error for Refusal {}

#[derive(Debug, Clone, Copy)]
struct Usage {
    since: Instant,
    messages: u32,
    commands: u32,
    auth_failures: u32,
    octets: u64,
}

impl Usage {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            messages: 0,
            commands: 0,
            auth_failures: 0,
            octets: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.messages == 0 && self.commands == 0 && self.auth_failures == 0 && self.octets == 0
    }

    fn expired(&self, now: Instant, window: Duration) -> bool {
        now.saturating_duration_since(self.since) >= window
    }

    /// Starts a new window if the old one is over or nothing was counted in it.
    fn roll(&mut self, now: Instant, window: Duration) {
        if self.is_empty() || self.expired(now, window) {
            *self = Self::new(now);
        }
    }

    /// The largest share of any budget used, in millionths.
    fn share(&self, config: &LimitsConfig) -> u128 {
        let of = |used: u64, limit: u64| u128::from(used) * 1_000_000 / u128::from(limit.max(1));
        of(self.messages.into(), config.messages_per_window.into())
            .max(of(self.commands.into(), config.commands_per_window.into()))
            .max(of(
                self.auth_failures.into(),
                config.auth_failures_per_window.into(),
            ))
            .max(of(self.octets, config.octets_per_window))
    }
}

#[derive(Debug)]
struct Peer {
    open: usize,
    usage: Usage,
}

#[derive(Debug, Default)]
struct Table {
    open: usize,
    peers: HashMap<IpAddr, Peer>,
}

/// The counts for one server, shared by its connection threads.
pub struct Limiter {
    config: LimitsConfig,
    table: Mutex<Table>,
}

impl fmt::Debug for Limiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let table = self.table();
        f.debug_struct("Limiter")
            .field("open", &table.open)
            .field("tracked_peers", &table.peers.len())
            .finish_non_exhaustive()
    }
}

/// The address a peer is counted under (see the module documentation).
fn key(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Limiter {
    /// A limiter with nothing counted.
    #[must_use]
    pub fn new(config: LimitsConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            table: Mutex::default(),
        })
    }

    /// Counts a new connection from `peer`; dropping the permit ends it.
    ///
    /// # Errors
    ///
    /// [`Refusal::ServerFull`] or [`Refusal::PeerConnections`].
    pub fn connect(self: &Arc<Self>, peer: IpAddr, now: Instant) -> Result<Permit, Refusal> {
        let key = key(peer);
        let mut table = self.table();
        if table.open >= self.config.max_connections {
            return Err(Refusal::ServerFull);
        }
        let open_from_peer = table.peers.get(&key).map_or(0, |p| p.open);
        if open_from_peer >= self.config.max_per_peer {
            return Err(Refusal::PeerConnections);
        }
        if !table.peers.contains_key(&key) {
            self.make_room(&mut table, now);
        }
        table
            .peers
            .entry(key)
            .or_insert_with(|| Peer {
                open: 0,
                usage: Usage::new(now),
            })
            .open += 1;
        table.open += 1;
        Ok(Permit {
            limiter: Arc::clone(self),
            key,
        })
    }

    /// Connections open now.
    #[must_use]
    pub fn open_connections(&self) -> usize {
        self.table().open
    }

    /// Peers remembered now, with a connection open or a count to keep.
    #[must_use]
    pub fn tracked_peers(&self) -> usize {
        self.table().peers.len()
    }

    /// Nothing done under the lock can panic half way through a change, so a poisoned table is still good.
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Frees a place for one more peer if the table is full. The caller has checked `max_connections`, so a full
    /// table holds at least one idle peer.
    fn make_room(&self, table: &mut Table, now: Instant) {
        let capacity = self
            .config
            .max_tracked_peers
            .max(self.config.max_connections);
        if table.peers.len() < capacity {
            return;
        }
        let window = self.config.window;
        table
            .peers
            .retain(|_, p| p.open > 0 || !p.usage.expired(now, window));
        if table.peers.len() < capacity {
            return;
        }
        let least = table
            .peers
            .iter()
            .filter(|(_, p)| p.open == 0)
            .min_by_key(|(_, p)| (p.usage.share(&self.config), p.usage.since))
            .map(|(k, _)| *k);
        if let Some(least) = least {
            table.peers.remove(&least);
        }
    }
}

/// One open connection.
#[derive(Debug)]
pub struct Permit {
    limiter: Arc<Limiter>,
    key: IpAddr,
}

impl Permit {
    /// Counts a command against the peer's window.
    ///
    /// # Errors
    ///
    /// [`Refusal::Commands`]; the command is not counted.
    pub fn command(&self, now: Instant) -> Result<(), Refusal> {
        self.count(now, |usage, config| {
            if usage.commands >= config.commands_per_window {
                return Err(Refusal::Commands);
            }
            usage.commands += 1;
            Ok(())
        })
    }

    /// Counts a password about to be checked, as a failure until [`auth_succeeded`](Self::auth_succeeded) says
    /// otherwise, so that connections checking at once cannot pass the limit together.
    ///
    /// # Errors
    ///
    /// [`Refusal::Authentication`]; the password should not be checked.
    pub fn auth_attempt(&self, now: Instant) -> Result<(), Refusal> {
        self.count(now, |usage, config| {
            if usage.auth_failures >= config.auth_failures_per_window {
                return Err(Refusal::Authentication);
            }
            usage.auth_failures += 1;
            Ok(())
        })
    }

    /// Takes back the last [`auth_attempt`](Self::auth_attempt): it did not fail.
    pub fn auth_succeeded(&self) {
        let mut table = self.limiter.table();
        if let Some(peer) = table.peers.get_mut(&self.key) {
            peer.usage.auth_failures = peer.usage.auth_failures.saturating_sub(1);
        }
    }

    /// Counts an accepted message of `octets` against the peer's window.
    ///
    /// # Errors
    ///
    /// [`Refusal::Messages`] or [`Refusal::Octets`]; the message is not counted and should not be accepted.
    pub fn message(&self, octets: u64, now: Instant) -> Result<(), Refusal> {
        self.count(now, |usage, config| {
            if usage.messages >= config.messages_per_window {
                return Err(Refusal::Messages);
            }
            let total = usage
                .octets
                .checked_add(octets)
                .filter(|&total| total <= config.octets_per_window)
                .ok_or(Refusal::Octets)?;
            usage.messages += 1;
            usage.octets = total;
            Ok(())
        })
    }

    fn count(
        &self,
        now: Instant,
        add: impl FnOnce(&mut Usage, &LimitsConfig) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let config = &self.limiter.config;
        let mut table = self.limiter.table();
        // A peer with a permit is never evicted, so it is there.
        let Some(peer) = table.peers.get_mut(&self.key) else {
            return Ok(());
        };
        peer.usage.roll(now, config.window);
        add(&mut peer.usage, config)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut table = self.limiter.table();
        table.open = table.open.saturating_sub(1);
        if let Some(peer) = table.peers.get_mut(&self.key) {
            peer.open = peer.open.saturating_sub(1);
            if peer.open == 0 && peer.usage.is_empty() {
                table.peers.remove(&self.key);
            }
        }
    }
}

/// The minimum data rate of one message transfer.
///
/// The rate is an average over a period that starts with the transfer, and nothing is asked of it for the first
/// `data_grace`. Without [`RateFloor::checkpoint`] the period is the whole transfer, and a fast start buys a long
/// trickle. With it, a period that has lasted `data_grace` and kept the rate is closed and the next one starts
/// from nothing, so a peer that slows down is found within about twice `data_grace`.
#[derive(Debug, Clone)]
pub struct RateFloor {
    rate: u64,
    grace: Duration,
    since: Instant,
    octets: u64,
}

impl RateFloor {
    /// A transfer that begins at `start`. A `data_grace` under one second counts as one second.
    #[must_use]
    pub fn new(config: &LimitsConfig, start: Instant) -> Self {
        Self {
            rate: config.min_data_rate,
            grace: config.data_grace.max(Duration::from_secs(1)),
            since: start,
            octets: 0,
        }
    }

    /// Adds octets that arrived.
    pub fn record(&mut self, octets: u64) {
        self.octets = self.octets.saturating_add(octets);
    }

    /// Whether the transfer is below the floor at `now`.
    #[must_use]
    pub fn too_slow(&self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.since);
        elapsed > self.grace && !self.kept(elapsed)
    }

    /// Closes the period if it is long enough and kept the rate. Call it after recording what arrived.
    pub fn checkpoint(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.since);
        if elapsed >= self.grace && self.kept(elapsed) {
            self.since = now;
            self.octets = 0;
        }
    }

    fn kept(&self, elapsed: Duration) -> bool {
        let had = u128::from(self.octets) * 1_000_000_000;
        had >= u128::from(self.rate).saturating_mul(elapsed.as_nanos())
    }
}
