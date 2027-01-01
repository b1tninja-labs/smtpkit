//! The configuration file, and who the server accepts mail for.
//!
//! [`Policy`] is the server's own [`Directory`]; a program may supply another (see [`crate::directory`]).
//!
//! The format is described in `docs/config.md`.
//!
//! **Case.** RFC 5321 section 2.4 makes a local part case sensitive and section 4.1.2 asks a receiving host not to
//! rely on that. These are this host's own mailboxes, and [`Account`] keeps them in lower case, so a recipient
//! matches whatever its ASCII case. `postmaster` has to (section 4.5.1). The envelope keeps what the client wrote.
//!
//! **Relaying.** A recipient resolves to a configured local account or to nothing. Where mail is sent on
//! ([`RelaySettings`]), through a smarthost or directly, an authenticated submitter may also name mailboxes in other
//! domains; nobody else may.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use smtpkit::lookup::ascii_form;
use smtpkit::{Domain, Recipient};

use crate::Account;
use crate::directory::{Directory, Resolution, SendAs};
use crate::extras::{self, Extras};
use crate::limits::LimitsConfig;
use crate::sendlimit::SendLimits;

/// Longest configuration text, in octets. It bounds every list the text can build.
const MAX_CONFIG: usize = 1 << 20;
/// Most `listen` lines.
const MAX_LISTEN: usize = 64;
/// Most `resolver` lines.
const MAX_RESOLVERS: usize = 8;
/// The most domains with a signing key.
const MAX_DKIM_KEYS: usize = 64;
/// Well inside the ten minutes a client waits for the answer to the data (RFC 5321 section 4.5.3.2.6).
const CHECK_BUDGET: Duration = Duration::from_secs(60);
/// RFC 5321 section 4.5.3.1.7: a message of at least this many octets must be receivable.
const MIN_MESSAGE_SIZE: u64 = 64 * 1024;
/// A long message is written to disk as it arrives: this bounds what one can take there, not in memory.
const MAX_MESSAGE_SIZE: u64 = 1 << 30;
/// The largest byte quota that can be set, as `imapkit-server` has it.
const MAX_ACCOUNT_BYTES: u64 = 1 << 60;
const DEFAULT_MESSAGE_SIZE: usize = 10 << 20;
const MAX_CONNECTIONS: u64 = 100_000;
/// The most peers the limiter may be told to remember.
const MAX_TRACKED_PEERS: u64 = 1_000_000;
/// Thirty days: long enough for any window, short enough to add to a clock reading.
const MAX_SECONDS: u64 = 30 * 86_400;
const MAX_STORE_PATH: usize = 4096;
/// RFC 5321 section 4.5.4.1: a retry interval of at least 30 minutes, and give up after 4 to 5 days or more.
const DEFAULT_RETRY: Duration = Duration::from_secs(30 * 60);
const DEFAULT_EXPIRE: Duration = Duration::from_secs(5 * 86_400);
/// A few attempts have been made by then, with the default `relay-retry`.
const DEFAULT_DELAY_NOTICE: Duration = Duration::from_secs(4 * 3600);

/// Everything the server is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The name in the greeting and in trace fields.
    pub hostname: Domain,
    /// The addresses to listen on.
    pub listen: Vec<SocketAddr>,
    /// Addresses that speak TLS from the first octet (RFC 8314 section 3.3).
    pub listen_tls: Vec<SocketAddr>,
    /// Submission addresses that offer `STARTTLS` (port 587, RFC 6409).
    pub listen_submission: Vec<SocketAddr>,
    /// Submission addresses that speak TLS from the first octet (port 465, RFC 8314 section 3.3).
    pub listen_submissions: Vec<SocketAddr>,
    /// LMTP addresses (RFC 2033), for a mail server on this host that hands over mail: loopback only, never port 25.
    pub listen_lmtp: Vec<SocketAddr>,
    /// The users file of the accounts that may submit ([`crate::auth::Users`]).
    pub users: Option<PathBuf>,
    /// The PEM certificate chain and private key; without them no TLS is offered.
    pub tls: Option<(PathBuf, PathBuf)>,
    /// The directory of the delivery store.
    pub store: PathBuf,
    /// Offer `BINARYMIME` (RFC 3030): a message's body may then hold any octets, bare CR and LF included.
    pub binary_mime: bool,
    /// Largest message accepted, in octets.
    pub max_message_size: usize,
    /// The most octets of messages one mailbox may hold; `None` is no quota. The binary gives it to
    /// [`DirStore::with_byte_quota`](crate::store::DirStore::with_byte_quota); a program that makes its own store
    /// does that itself.
    pub max_account_bytes: Option<u64>,
    /// Who mail is accepted for.
    pub policy: Policy,
    /// Connection and rate limits.
    pub limits: LimitsConfig,
    /// What submitters may send in a period.
    pub send_limits: SendLimits,
    /// Where submitted mail for other domains goes; without it, nothing is sent on.
    pub relay: Option<RelaySettings>,
    /// How senders of arriving mail are checked; without it, they are not.
    pub checks: Option<CheckSettings>,
    /// The keys that sign submitted mail, at most one a domain.
    pub dkim: Vec<DkimSettings>,
    /// What is done about the mail of this host's users once it has left (`extras.rs`).
    pub extras: Extras,
}

/// The DKIM key that signs what is submitted from one local domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimSettings {
    /// The domain, lower case: `d=`.
    pub domain: String,
    /// The selector under which the public key is published: `s=`.
    pub selector: String,
    /// The PEM file of the unencrypted RSA private key.
    pub key: PathBuf,
}

/// SPF, DKIM, DMARC and ARC on mail that arrives from elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSettings {
    /// The recursive resolvers to ask, in the order to try them.
    pub resolvers: Vec<SocketAddr>,
    /// Refuse what a `p=reject` policy fails, and a message without one `From` domain, instead of only recording.
    pub reject: bool,
    /// The longest the checks of one message may take.
    pub budget: Duration,
}

/// The most `direct-address` lines.
const MAX_OWN_ADDRESSES: usize = 16;

/// What the revocation status of a certificate that has to be verified, the smarthost's or an `MX` host's, is asked
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Revocation {
    /// Every certificate of its path below the anchor must be known not to be revoked. Where that cannot be
    /// established nothing is sent, and the message waits.
    #[default]
    Require,
    /// A certificate known to be revoked is refused; one whose status cannot be had is accepted, and the log says so.
    IfAvailable,
    /// Nothing is fetched.
    Off,
}

/// How submitted mail for other domains is sent on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySettings {
    /// Through a smarthost, or to each domain's own mail exchangers.
    pub route: Route,
    /// The port connected to: of a smarthost 587, or 465 with implicit TLS, and of a mail exchanger 25, unless
    /// another is given.
    pub port: u16,
    /// The PEM certificates trusted to have issued a certificate that has to be verified.
    pub ca: PathBuf,
    /// The directory of the queue.
    pub queue: PathBuf,
    /// The first wait before trying again; later waits are longer.
    pub retry: Duration,
    /// How long a message is tried before it is given up on.
    pub expire: Duration,
    /// How long a message waits before its submitter is told so, once; zero tells nothing.
    pub delay_notice: Duration,
    /// What is asked about revocation.
    pub revocation: Revocation,
    /// Fetch revocation status from addresses that are not public too, for an authority inside one's own network.
    pub revocation_private: bool,
}

/// Where the mail goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// To the one configured server.
    Smarthost(Smarthost),
    /// To the mail exchangers each recipient's domain names (RFC 5321 section 5).
    Direct(DirectSettings),
}

/// The one server that submitted mail for other domains is sent through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Smarthost {
    /// Its domain name or IP address, which its certificate must name.
    pub host: String,
    /// TLS from the first octet instead of `STARTTLS`.
    pub implicit_tls: bool,
    /// A file holding the user name and the password, a line each.
    pub credentials: Option<PathBuf>,
}

/// What sending straight to the recipients' mail exchangers needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectSettings {
    /// The recursive resolvers the exchangers are looked up with: those of the `resolver` lines.
    pub resolvers: Vec<SocketAddr>,
    /// Connect to addresses that are not public too. A stranger's DNS can then name hosts inside one's network.
    pub private: bool,
    /// Further addresses this host is reached at, for telling that an exchanger is this host.
    pub own: Vec<IpAddr>,
    /// MTA-STS policies (RFC 8461) are honoured, fetched from this port.
    pub mta_sts: Option<u16>,
    /// DANE (RFC 7672) is applied: the resolvers, which are on this host, are believed when they say they validated
    /// an answer.
    pub dane: bool,
}

/// The local addresses, and the account each delivers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Local domains, lower case.
    domains: HashSet<String>,
    /// Every mailbox (to itself) and alias (to its target).
    routes: HashMap<Account, Account>,
    /// Takes `<Postmaster>`, and the postmaster of a domain that names no other.
    postmaster: Account,
}

impl Policy {
    /// This host's own domains, lower case.
    pub fn domains(&self) -> impl Iterator<Item = &str> {
        self.domains.iter().map(String::as_str)
    }

    /// Whether `domain` is one of this host's own.
    #[must_use]
    pub fn serves(&self, domain: &str) -> bool {
        self.domains
            .contains(&ascii_form(domain).to_ascii_lowercase())
    }

    /// The account that takes the postmaster's mail.
    #[must_use]
    pub fn postmaster(&self) -> &Account {
        &self.postmaster
    }

    /// Whether `account` is a configured mailbox.
    #[must_use]
    pub fn is_mailbox(&self, account: &Account) -> bool {
        self.routes.get(account) == Some(account)
    }

    /// The account that mail for `to` is delivered to; `None` means the recipient is refused.
    ///
    /// Quoting is removed first (RFC 5321 section 4.1.2: all quoted forms are equivalent). A domain that is not
    /// configured, address literals included, is refused whatever its local part.
    #[must_use]
    pub fn resolve(&self, to: &Recipient) -> Option<Account> {
        let Some(mailbox) = to.mailbox() else {
            return Some(self.postmaster.clone());
        };
        self.resolve_address(&mailbox.local_unquoted(), mailbox.domain().as_str())
    }

    /// As [`resolve`](Self::resolve), for an address given as its unquoted local part and its domain.
    #[must_use]
    pub fn resolve_address(&self, local: &str, domain: &str) -> Option<Account> {
        // A domain written with U-labels is the one its A-labels name (RFC 6531 section 3.2).
        let wanted = Account::new(local, &ascii_form(domain)).ok()?;
        if let Some(account) = self.routes.get(&wanted) {
            return Some(account.clone());
        }
        (wanted.local() == "postmaster" && self.domains.contains(wanted.domain()))
            .then(|| self.postmaster.clone())
    }
}

/// The routing table of the configuration file: each mailbox to itself, each alias to its mailbox.
impl Directory for Policy {
    fn resolve(&self, local: &str, domain: &str) -> Resolution {
        self.resolve_address(local, domain)
            .map_or(Resolution::Unknown, |a| Resolution::Deliver(vec![a]))
    }

    fn may_send_as(&self, user: &Account, local: &str, domain: &str) -> SendAs {
        if self.resolve_address(local, domain).as_ref() == Some(user) {
            SendAs::Allowed
        } else {
            SendAs::Refused
        }
    }
}

/// What is wrong with a configuration. No variant carries text from the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// The text is longer than 1 MiB.
    TooLong,
    /// The line starts with a word that is no key.
    UnknownKey,
    /// A key that may occur once occurs again, or an entry is given twice.
    Repeated,
    /// The value is missing, malformed, out of range or followed by something else.
    BadValue,
    /// A mailbox or alias is in a domain that no `domain` line names.
    UnknownDomain,
    /// An alias or `postmaster` points at something that is not a `mailbox`.
    UnknownTarget,
    /// A required key is absent.
    Missing(&'static str),
    /// A key is given together with another that it rules out.
    Conflict(&'static str),
    /// A key that trusts what the resolvers say is given with a resolver that is not on this host.
    Untrusted(&'static str),
}

/// A configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsError {
    /// The line at fault, counted from 1; `None` when something is absent from the whole text.
    pub line: Option<usize>,
    /// What is wrong.
    pub problem: Problem,
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        match self.problem {
            Problem::TooLong => f.write_str("configuration longer than 1 MiB"),
            Problem::UnknownKey => f.write_str("unknown key"),
            Problem::Repeated => f.write_str("repeated key or entry"),
            Problem::BadValue => f.write_str("bad value"),
            Problem::UnknownDomain => f.write_str("domain is not configured"),
            Problem::UnknownTarget => f.write_str("target is not a configured mailbox"),
            Problem::Missing(key) => write!(f, "missing `{key}`"),
            Problem::Conflict(key) => write!(f, "settings of a smarthost do not go with `{key}`"),
            Problem::Untrusted(key) => {
                write!(
                    f,
                    "`{key}` needs every `resolver` to be on this host (a loopback address)"
                )
            }
        }
    }
}

impl std::error::Error for SettingsError {}

/// What the lines said, before the cross-references are checked.
#[derive(Default)]
struct Draft {
    /// Single-valued keys already given.
    seen: HashSet<String>,
    hostname: Option<Domain>,
    listen: Vec<SocketAddr>,
    listen_tls: Vec<SocketAddr>,
    listen_submission: Vec<SocketAddr>,
    listen_submissions: Vec<SocketAddr>,
    listen_lmtp: Vec<SocketAddr>,
    users: Option<PathBuf>,
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
    store: Option<PathBuf>,
    binary_mime: bool,
    max_message_size: Option<usize>,
    max_account_bytes: Option<u64>,
    limits: LimitsConfig,
    send_limits: SendLimits,
    domains: HashSet<String>,
    mailboxes: Vec<(usize, Account)>,
    aliases: Vec<(usize, Account, Account)>,
    postmaster: Option<(usize, Account)>,
    relay: RelayDraft,
    resolvers: Vec<SocketAddr>,
    dkim: Vec<(usize, DkimSettings)>,
    reject: Option<bool>,
    extras: extras::Draft,
}

/// The `relay-` and `direct` keys and `queue`, as given.
#[derive(Default)]
struct RelayDraft {
    host: Option<String>,
    port: Option<u16>,
    implicit_tls: Option<bool>,
    ca: Option<PathBuf>,
    credentials: Option<PathBuf>,
    queue: Option<PathBuf>,
    retry: Option<Duration>,
    expire: Option<Duration>,
    delay_notice: Option<Duration>,
    revocation: Option<Revocation>,
    revocation_private: Option<bool>,
    direct: Option<bool>,
    direct_private: Option<bool>,
    own: Vec<IpAddr>,
    mta_sts: Option<bool>,
    mta_sts_port: Option<u16>,
    dane: Option<bool>,
}

fn switch(value: &str) -> Result<bool, Problem> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(Problem::BadValue),
    }
}

impl RelayDraft {
    fn line(&mut self, key: &str, value: &str) -> Result<(), Problem> {
        match key {
            "relay-host" => {
                if value.parse::<IpAddr>().is_err() {
                    domain_name(value)?;
                }
                self.host = Some(value.to_owned());
            }
            "relay-port" => self.port = Some(integer(value, 1, u16::MAX.into())?),
            "relay-tls" => {
                self.implicit_tls = Some(match value {
                    "starttls" => false,
                    "implicit" => true,
                    _ => return Err(Problem::BadValue),
                });
            }
            "relay-ca" => self.ca = Some(path(value)?),
            "relay-credentials" => self.credentials = Some(path(value)?),
            "queue" => self.queue = Some(path(value)?),
            "relay-retry" => self.retry = Some(seconds(value, 1)?),
            "relay-expire" => self.expire = Some(seconds(value, 1)?),
            "relay-delay-notice" => self.delay_notice = Some(seconds(value, 0)?),
            "relay-revocation" => {
                self.revocation = Some(match value {
                    "require" => Revocation::Require,
                    "if-available" => Revocation::IfAvailable,
                    "off" => Revocation::Off,
                    _ => return Err(Problem::BadValue),
                });
            }
            "relay-revocation-private" => self.revocation_private = Some(switch(value)?),
            "direct" => self.direct = Some(switch(value)?),
            "direct-private" => self.direct_private = Some(switch(value)?),
            "dane" => self.dane = Some(switch(value)?),
            "mta-sts" => self.mta_sts = Some(switch(value)?),
            "mta-sts-port" => self.mta_sts_port = Some(integer(value, 1, 65535)?),
            "direct-address" => {
                let address: IpAddr = value.parse().map_err(|_| Problem::BadValue)?;
                if self.own.contains(&address) {
                    return Err(Problem::Repeated);
                }
                if self.own.len() >= MAX_OWN_ADDRESSES {
                    return Err(Problem::BadValue);
                }
                self.own.push(address);
            }
            _ => return Err(Problem::UnknownKey),
        }
        Ok(())
    }

    /// `None` when nothing is to be sent on.
    fn finish(self, resolvers: &[SocketAddr]) -> Result<Option<RelaySettings>, Problem> {
        let direct = self.direct == Some(true);
        let belongs_to_direct = self.direct_private.is_some()
            || !self.own.is_empty()
            || self.mta_sts.is_some()
            || self.mta_sts_port.is_some()
            || self.dane.is_some();
        if !direct && belongs_to_direct {
            return Err(Problem::Missing("direct"));
        }
        let mta_sts = (self.mta_sts == Some(true)).then(|| self.mta_sts_port.unwrap_or(443));
        if mta_sts.is_none() && self.mta_sts_port.is_some() {
            return Err(Problem::Missing("mta-sts"));
        }
        let unused = self.port.is_none()
            && self.implicit_tls.is_none()
            && self.ca.is_none()
            && self.credentials.is_none()
            && self.queue.is_none()
            && self.retry.is_none()
            && self.expire.is_none()
            && self.delay_notice.is_none()
            && self.revocation.is_none()
            && self.revocation_private.is_none();
        let route = if direct {
            // What belongs to a smarthost does not apply, and must not seem to.
            if self.host.is_some() || self.implicit_tls.is_some() || self.credentials.is_some() {
                return Err(Problem::Conflict("direct"));
            }
            if resolvers.is_empty() {
                return Err(Problem::Missing("resolver"));
            }
            let dane = self.dane == Some(true);
            // RFC 7672 section 2.1.3: the AD bit means something only from a resolver trusted, over a path that is.
            let here = |r: &SocketAddr| r.ip().to_canonical().is_loopback();
            if dane && !resolvers.iter().all(here) {
                return Err(Problem::Untrusted("dane"));
            }
            Route::Direct(DirectSettings {
                dane,
                resolvers: resolvers.to_vec(),
                private: self.direct_private.unwrap_or(false),
                own: self.own,
                mta_sts,
            })
        } else {
            let Some(host) = self.host else {
                return if unused {
                    Ok(None)
                } else {
                    Err(Problem::Missing("relay-host"))
                };
            };
            Route::Smarthost(Smarthost {
                host,
                implicit_tls: self.implicit_tls.unwrap_or(false),
                credentials: self.credentials,
            })
        };
        let port = self.port.unwrap_or(match &route {
            Route::Smarthost(smarthost) if smarthost.implicit_tls => 465,
            Route::Smarthost(_) => 587,
            Route::Direct(_) => 25,
        });
        Ok(Some(RelaySettings {
            route,
            port,
            ca: self.ca.ok_or(Problem::Missing("relay-ca"))?,
            queue: self.queue.ok_or(Problem::Missing("queue"))?,
            retry: self.retry.unwrap_or(DEFAULT_RETRY),
            expire: self.expire.unwrap_or(DEFAULT_EXPIRE),
            delay_notice: self.delay_notice.unwrap_or(DEFAULT_DELAY_NOTICE),
            revocation: self.revocation.unwrap_or_default(),
            revocation_private: self.revocation_private.unwrap_or(false),
        }))
    }
}

impl Draft {
    fn line(&mut self, number: usize, key: &str, value: &str) -> Result<(), Problem> {
        match key {
            "domain" => {
                let domain = domain_name(value)?;
                // The same rules as the domain of a mailbox, so that every domain can have a postmaster.
                let probe = Account::new("postmaster", domain.as_str());
                let probe = probe.map_err(|_| Problem::BadValue)?;
                if !self.domains.insert(probe.domain().to_owned()) {
                    return Err(Problem::Repeated);
                }
            }
            "mailbox" => self.mailboxes.push((number, account(value)?)),
            "alias" => {
                let mut words = value.split_whitespace();
                let (Some(from), Some(to), None) = (words.next(), words.next(), words.next())
                else {
                    return Err(Problem::BadValue);
                };
                self.aliases.push((number, account(from)?, account(to)?));
            }
            "dkim" => {
                let (domain, rest) = value.split_once([' ', '\t']).ok_or(Problem::BadValue)?;
                let rest = rest.trim_start();
                let (selector, file) = rest.split_once([' ', '\t']).ok_or(Problem::BadValue)?;
                let domain = domain.to_ascii_lowercase();
                if self.dkim.iter().any(|(_, k)| k.domain == domain) {
                    return Err(Problem::Repeated);
                }
                if self.dkim.len() >= MAX_DKIM_KEYS {
                    return Err(Problem::BadValue);
                }
                let key = path(file.trim_start())?;
                let selector = selector.to_owned();
                self.dkim.push((
                    number,
                    DkimSettings {
                        domain,
                        selector,
                        key,
                    },
                ));
            }
            "resolver" => {
                address(&mut self.resolvers, value)?;
                let bad = |a: &SocketAddr| a.port() == 0 || a.ip().is_unspecified();
                if self.resolvers.len() > MAX_RESOLVERS || self.resolvers.iter().any(bad) {
                    return Err(Problem::BadValue);
                }
            }
            "listen" => address(&mut self.listen, value)?,
            "listen-tls" => address(&mut self.listen_tls, value)?,
            "listen-submission" => address(&mut self.listen_submission, value)?,
            "listen-submissions" => address(&mut self.listen_submissions, value)?,
            "listen-lmtp" => {
                address(&mut self.listen_lmtp, value)?;
                // RFC 2033 section 5: never on port 25, and not over a wide area. Nobody is authenticated and no
                // sender is checked here, so it is held to this host.
                let open = |a: &SocketAddr| a.port() == 25 || !a.ip().to_canonical().is_loopback();
                if self.listen_lmtp.iter().any(open) {
                    return Err(Problem::BadValue);
                }
            }
            "direct-address" => self.relay.line(key, value)?,
            "seal-key"
            | "unsubscribe"
            | "feedback"
            | "feedback-reporter"
            | "dmarc-report"
            | "tls-report"
            | "tls-report-stop-wait" => {
                self.extras.line(number, key, value)?;
            }
            _ => self.single(number, key, value)?,
        }
        Ok(())
    }

    /// A key that may be given once.
    fn single(&mut self, number: usize, key: &str, value: &str) -> Result<(), Problem> {
        let limits = &mut self.limits;
        match key {
            "hostname" => self.hostname = Some(domain_name(value)?),
            "store" => {
                self.store = Some(path(value)?);
            }
            "binarymime" => {
                self.binary_mime = match value {
                    "off" => false,
                    "on" => true,
                    _ => return Err(Problem::BadValue),
                };
            }
            "tls-certificate" => self.certificate = Some(path(value)?),
            "tls-key" => self.key = Some(path(value)?),
            "users" => self.users = Some(path(value)?),
            "postmaster" => self.postmaster = Some((number, account(value)?)),
            "max-message-size" => {
                let size = integer(value, MIN_MESSAGE_SIZE, MAX_MESSAGE_SIZE)?;
                self.max_message_size = Some(size);
            }
            "max-account-bytes" => {
                self.max_account_bytes = Some(integer(value, 1, MAX_ACCOUNT_BYTES)?);
            }
            "max-connections" => limits.max_connections = integer(value, 1, MAX_CONNECTIONS)?,
            "max-per-peer" => limits.max_per_peer = integer(value, 1, MAX_CONNECTIONS)?,
            "messages-per-window" => {
                limits.messages_per_window = integer(value, 1, u32::MAX.into())?;
            }
            "octets-per-window" => limits.octets_per_window = integer(value, 1, u64::MAX)?,
            "commands-per-window" => {
                limits.commands_per_window = integer(value, 1, u32::MAX.into())?;
            }
            "auth-failures-per-window" => {
                limits.auth_failures_per_window = integer(value, 1, u32::MAX.into())?;
            }
            "dmarc" => {
                self.reject = Some(match value {
                    "record" => false,
                    "reject" => true,
                    _ => return Err(Problem::BadValue),
                });
            }
            "queue" | "dane" | "direct" | "direct-private" | "mta-sts" | "mta-sts-port" => {
                self.relay.line(key, value)?;
            }
            _ if key.starts_with("relay-") => self.relay.line(key, value)?,
            "account-messages-per-period" => {
                self.send_limits.account_messages = Some(integer(value, 1, u64::MAX)?);
            }
            "account-recipients-per-period" => {
                self.send_limits.account_recipients = Some(integer(value, 1, u64::MAX)?);
            }
            "server-messages-per-period" => {
                self.send_limits.server_messages = Some(integer(value, 1, u64::MAX)?);
            }
            "server-recipients-per-period" => {
                self.send_limits.server_recipients = Some(integer(value, 1, u64::MAX)?);
            }
            "send-period" => self.send_limits.period = seconds(value, 1)?,
            "max-tracked-peers" => limits.max_tracked_peers = integer(value, 1, MAX_TRACKED_PEERS)?,
            "window" => limits.window = seconds(value, 1)?,
            "command-timeout" => limits.command_timeout = seconds(value, 1)?,
            "data-timeout" => limits.data_timeout = seconds(value, 1)?,
            "min-data-rate" => limits.min_data_rate = integer(value, 0, u64::MAX)?,
            "data-grace" => limits.data_grace = seconds(value, 0)?,
            _ => return Err(Problem::UnknownKey),
        }
        if self.seen.insert(key.to_owned()) {
            Ok(())
        } else {
            Err(Problem::Repeated)
        }
    }

    /// Check what refers to what and put the settings together.
    #[allow(clippy::too_many_lines)] // One check after another.
    fn finish(self) -> Result<Settings, SettingsError> {
        let at = |line, problem| SettingsError {
            line: Some(line),
            problem,
        };
        let missing = |key| SettingsError {
            line: None,
            problem: Problem::Missing(key),
        };
        let hostname = self.hostname.ok_or_else(|| missing("hostname"))?;
        if self.listen.is_empty() && self.listen_lmtp.is_empty() {
            return Err(missing("listen"));
        }
        let store = self.store.ok_or_else(|| missing("store"))?;
        let tls = match (self.certificate, self.key) {
            (Some(certificate), Some(key)) => Some((certificate, key)),
            (None, None)
                if self.listen_tls.is_empty()
                    && self.listen_submission.is_empty()
                    && self.listen_submissions.is_empty() =>
            {
                None
            }
            (None, _) => return Err(missing("tls-certificate")),
            (_, None) => return Err(missing("tls-key")),
        };
        let submits = !self.listen_submission.is_empty() || !self.listen_submissions.is_empty();
        if submits && self.users.is_none() {
            return Err(missing("users"));
        }
        let relay = self
            .relay
            .finish(&self.resolvers)
            .map_err(|problem| SettingsError {
                line: None,
                problem,
            })?;
        // Only a submitter may have mail sent on.
        if relay.is_some() && !submits {
            return Err(missing("listen-submission"));
        }
        // Only what is submitted is signed.
        if !self.dkim.is_empty() && !submits {
            return Err(missing("listen-submission"));
        }
        if let Some((line, _)) = self
            .dkim
            .iter()
            .find(|(_, k)| !self.domains.contains(&k.domain))
        {
            return Err(at(*line, Problem::UnknownDomain));
        }
        if self.reject.is_some() && self.resolvers.is_empty() {
            return Err(missing("resolver"));
        }
        let checks = (!self.resolvers.is_empty()).then(|| CheckSettings {
            resolvers: self.resolvers,
            reject: self.reject.unwrap_or(false),
            budget: CHECK_BUDGET,
        });
        if self.domains.is_empty() {
            return Err(missing("domain"));
        }
        let (postmaster_line, postmaster) = self.postmaster.ok_or_else(|| missing("postmaster"))?;

        let mut routes = HashMap::new();
        for (line, mailbox) in self.mailboxes {
            if !self.domains.contains(mailbox.domain()) {
                return Err(at(line, Problem::UnknownDomain));
            }
            if routes.insert(mailbox.clone(), mailbox).is_some() {
                return Err(at(line, Problem::Repeated));
            }
        }
        // Targets are looked up among the mailboxes alone, so there are no chains and no loops.
        let mailboxes: HashSet<Account> = routes.keys().cloned().collect();
        for (line, from, to) in self.aliases {
            if !self.domains.contains(from.domain()) {
                return Err(at(line, Problem::UnknownDomain));
            }
            if !mailboxes.contains(&to) {
                return Err(at(line, Problem::UnknownTarget));
            }
            if routes.insert(from, to).is_some() {
                return Err(at(line, Problem::Repeated));
            }
        }
        if !mailboxes.contains(&postmaster) {
            return Err(at(postmaster_line, Problem::UnknownTarget));
        }

        let delivers = |a: &Account| routes.contains_key(a);
        let signed = |domain: &str| self.dkim.iter().any(|(_, k)| k.domain == domain);
        let extras = self
            .extras
            .finish(
                delivers,
                signed,
                relay.is_some(),
                relay
                    .as_ref()
                    .is_some_and(|r| matches!(r.route, Route::Direct(_))),
                checks.is_some(),
            )
            .map_err(|(line, problem)| SettingsError { line, problem })?;

        Ok(Settings {
            hostname,
            listen: self.listen,
            listen_tls: self.listen_tls,
            listen_submission: self.listen_submission,
            listen_submissions: self.listen_submissions,
            listen_lmtp: self.listen_lmtp,
            users: self.users,
            tls,
            store,
            binary_mime: self.binary_mime,
            max_message_size: self.max_message_size.unwrap_or(DEFAULT_MESSAGE_SIZE),
            max_account_bytes: self.max_account_bytes,
            policy: Policy {
                domains: self.domains,
                routes,
                postmaster,
            },
            limits: self.limits,
            send_limits: self.send_limits,
            relay,
            checks,
            dkim: self.dkim.into_iter().map(|(_, k)| k).collect(),
            extras,
        })
    }
}

/// One more listen address.
fn address(list: &mut Vec<SocketAddr>, value: &str) -> Result<(), Problem> {
    let address = value.parse().map_err(|_| Problem::BadValue)?;
    if list.contains(&address) {
        return Err(Problem::Repeated);
    }
    if list.len() >= MAX_LISTEN {
        return Err(Problem::BadValue);
    }
    list.push(address);
    Ok(())
}

/// The rest of a line as a path.
pub(crate) fn path(value: &str) -> Result<PathBuf, Problem> {
    if value.is_empty() || value.len() > MAX_STORE_PATH || value.contains('\0') {
        return Err(Problem::BadValue);
    }
    Ok(PathBuf::from(value))
}

/// A domain name, not an address literal.
pub(crate) fn domain_name(value: &str) -> Result<Domain, Problem> {
    Domain::parse(value)
        .ok()
        .filter(|d| !d.is_literal())
        .ok_or(Problem::BadValue)
}

/// `local@domain` as an account.
pub(crate) fn account(value: &str) -> Result<Account, Problem> {
    let (local, domain) = value.split_once('@').ok_or(Problem::BadValue)?;
    Account::new(local, domain).map_err(|_| Problem::BadValue)
}

/// Decimal digits only, within the bounds and the type.
fn integer<T: TryFrom<u64>>(value: &str, min: u64, max: u64) -> Result<T, Problem> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Problem::BadValue);
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .and_then(|n| T::try_from(n).ok())
        .ok_or(Problem::BadValue)
}

fn seconds(value: &str, min: u64) -> Result<Duration, Problem> {
    integer(value, min, MAX_SECONDS).map(Duration::from_secs)
}

impl Settings {
    /// Read a configuration.
    ///
    /// # Errors
    ///
    /// [`SettingsError`], with the line at fault when there is one.
    pub fn parse(text: &str) -> Result<Self, SettingsError> {
        if text.len() > MAX_CONFIG {
            return Err(SettingsError {
                line: None,
                problem: Problem::TooLong,
            });
        }
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut draft = Draft::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            draft
                .line(index + 1, key, value.trim_start())
                .map_err(|problem| SettingsError {
                    line: Some(index + 1),
                    problem,
                })?;
        }
        draft.finish()
    }
}
