//! Final delivery to a directory store. The layout is a contract other programs read: `docs/store.md`.
//!
//! A receiver that answers 250 has taken responsibility for the message (RFC 5321 sections 4.2.5 and 6.1), so
//! [`Delivery::deliver`] returns `Ok` only once every recipient's copy is written, flushed and in place.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Account;
use crate::durable::{self, sync_dir};
use crate::spool::Joined;

/// The most accounts one delivery takes.
pub const MAX_RECIPIENTS: usize = 1000;

/// Names tried before a delivery gives up.
const NAME_ATTEMPTS: u32 = 1000;

/// Shared by every store of the process, so two stores on one directory do not repeat each other.
static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Held from the look at the mailboxes to the renames into them, where there is a quota, so that two deliveries of
/// this process do not both find the same room. Shared by every store, as [`COUNTER`] is.
static QUOTA: Mutex<()> = Mutex::new(());

/// Why a message was not stored. It holds no message text, no path and no account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// No recipient was given, so nothing would have been kept.
    NoRecipients,
    /// More than [`MAX_RECIPIENTS`].
    TooManyRecipients,
    /// Something other than a directory, a symbolic link included, is where the store needs a directory.
    NotADirectory,
    /// Every name tried was already taken.
    NoFreeName,
    /// The message would take a mailbox past its byte quota; its owner can make room. No recipient has a copy.
    OverQuota,
    /// The message, as it would be stored, is larger than the whole byte quota. No recipient has a copy.
    LargerThanQuota,
    /// The file system refused. No recipient has a copy.
    Io(io::ErrorKind),
    /// The file system refused, and a copy already placed could not be removed. A retry will duplicate it.
    LeftBehind(io::ErrorKind),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRecipients => f.write_str("no recipient to store the message for"),
            Self::TooManyRecipients => f.write_str("too many recipients for one delivery"),
            Self::NotADirectory => {
                f.write_str("the store has something else where a directory goes")
            }
            Self::NoFreeName => f.write_str("no free message name"),
            Self::OverQuota => f.write_str("a mailbox is full"),
            Self::LargerThanQuota => f.write_str("the message is larger than a mailbox may hold"),
            Self::Io(kind) => write!(f, "storing failed: {kind}"),
            Self::LeftBehind(kind) => {
                write!(f, "storing failed and a placed copy remains: {kind}")
            }
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// A message that is not held in memory, and can be written out as often as needed.
pub trait Source {
    /// Writes the whole of it to `out`.
    ///
    /// # Errors
    ///
    /// Of reading what it is made from, and of `out`.
    fn write_to(&self, out: &mut dyn Write) -> io::Result<()>;
}

/// The byte quota of one mailbox, and what it holds now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    /// The most octets of messages the mailbox may hold; it may reach this and not pass it.
    pub limit: u64,
    /// The octets it holds.
    pub used: u64,
}

/// Where accepted messages go.
pub trait Delivery: Send + Sync {
    /// Stores the concatenation of `parts` (trace fields, then content) once for each account of `to`, and returns
    /// the message's name, the same for all of them. `now` only goes into the name.
    ///
    /// # Errors
    ///
    /// [`StoreError`]. The message must then not be acknowledged.
    fn deliver(
        &self,
        to: &[Account],
        parts: &[&[u8]],
        now: SystemTime,
    ) -> Result<String, StoreError>;

    /// [`deliver`](Self::deliver) for a message that is not held in memory; the server hands every received
    /// message to this.
    ///
    /// As given here it reads all of `message` into memory and calls [`deliver`](Self::deliver). A store that is
    /// to take large messages in bounded memory must define it, as [`DirStore`] does.
    ///
    /// # Errors
    ///
    /// [`StoreError`]. The message must then not be acknowledged.
    fn deliver_from(
        &self,
        to: &[Account],
        message: &dyn Source,
        now: SystemTime,
    ) -> Result<String, StoreError> {
        let mut all = Vec::new();
        message.write_to(&mut all)?;
        self.deliver(to, &[&all], now)
    }

    /// The quota of `account`, so that a full mailbox or too large a message is refused before the message is sent;
    /// `None` where there is none, which is what is answered as given here. It is what was so when it was asked:
    /// a store that has a quota checks it again when it delivers, and answers [`StoreError::OverQuota`] or
    /// [`StoreError::LargerThanQuota`].
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn quota(&self, account: &Account) -> Result<Option<Quota>, StoreError> {
        let _ = account;
        Ok(None)
    }

    /// [`deliver_from`](Self::deliver_from) for a notice the server itself writes to its own users: a delivery status
    /// notification or a report. A quota does not refuse it, since a notice that is lost, or that holds its queue
    /// entry back, costs more than the room it takes. As given here it is `deliver_from`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn deliver_notice_from(
        &self,
        to: &[Account],
        message: &dyn Source,
        now: SystemTime,
    ) -> Result<String, StoreError> {
        self.deliver_from(to, message, now)
    }
}

/// The store `docs/store.md` describes: `<root>/<domain>/<local>/{tmp,new}/<name>`.
#[derive(Debug, Clone)]
pub struct DirStore {
    root: PathBuf,
    byte_quota: Option<u64>,
}

struct Mailbox {
    tmp: PathBuf,
    new: PathBuf,
}

impl DirStore {
    /// Opens the store at `root`, creating the directory if it is missing. `root` itself may be a link the operator
    /// made; it is resolved once, here.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotADirectory`] or [`StoreError::Io`].
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        if let Err(error) = durable::create_dirs(&root, &mut dir_builder()) {
            return Err(if root.is_file() {
                StoreError::NotADirectory
            } else {
                error.into()
            });
        }
        let root = fs::canonicalize(root)?;
        if !fs::metadata(&root)?.is_dir() {
            return Err(StoreError::NotADirectory);
        }
        Ok(Self {
            root,
            byte_quota: None,
        })
    }

    /// Give every mailbox a quota of `bytes` octets of messages; `u64::MAX` is no quota, which is the default.
    ///
    /// What a mailbox holds is the size of every regular file of its `new` that has a message name, trace fields
    /// included, whoever wrote it; `tmp` is not counted. A delivery that would take a mailbox past the quota is
    /// refused, for all of its recipients; reaching it exactly is allowed. [`Delivery::deliver_notice_from`] is not
    /// refused. The check and the renames are one step for the deliveries of this process only: another process
    /// that writes the same store is counted by what it has written, and is not held off.
    #[must_use]
    pub fn with_byte_quota(mut self, bytes: u64) -> Self {
        self.byte_quota = (bytes != u64::MAX).then_some(bytes);
        self
    }

    /// The octets the mailbox of `account` holds; none when it has no `new` directory. A link is not followed.
    fn used(&self, account: &Account) -> Result<u64, StoreError> {
        // A store that has gone, such as a disk not mounted, is not an empty one.
        if !fs::metadata(&self.root)?.is_dir() {
            return Err(StoreError::NotADirectory);
        }
        let mut path = self.root.clone();
        for name in [account.domain(), account.local(), "new"] {
            path.push(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Ok(0),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(octets_in(&path)?)
    }

    /// The directories of one account, made if missing. Only an [`Account`] ever names them.
    fn mailbox(&self, account: &Account) -> Result<Mailbox, StoreError> {
        let domain = self.root.join(account.domain());
        ensure_dir(&domain, &self.root)?;
        let local = domain.join(account.local());
        ensure_dir(&local, &domain)?;
        let mailbox = Mailbox {
            tmp: local.join("tmp"),
            new: local.join("new"),
        };
        ensure_dir(&mailbox.tmp, &local)?;
        ensure_dir(&mailbox.new, &local)?;
        Ok(mailbox)
    }
}

impl Delivery for DirStore {
    fn deliver(
        &self,
        to: &[Account],
        parts: &[&[u8]],
        now: SystemTime,
    ) -> Result<String, StoreError> {
        let message = Joined {
            before: parts,
            file: None,
            after: &[],
        };
        self.deliver_from(to, &message, now)
    }

    fn deliver_from(
        &self,
        to: &[Account],
        message: &dyn Source,
        now: SystemTime,
    ) -> Result<String, StoreError> {
        self.store(to, message, now, self.byte_quota)
    }

    fn quota(&self, account: &Account) -> Result<Option<Quota>, StoreError> {
        let Some(limit) = self.byte_quota else {
            return Ok(None);
        };
        let used = self.used(account)?;
        Ok(Some(Quota { limit, used }))
    }

    fn deliver_notice_from(
        &self,
        to: &[Account],
        message: &dyn Source,
        now: SystemTime,
    ) -> Result<String, StoreError> {
        self.store(to, message, now, None)
    }
}

impl DirStore {
    fn store(
        &self,
        to: &[Account],
        message: &dyn Source,
        now: SystemTime,
        quota: Option<u64>,
    ) -> Result<String, StoreError> {
        if to.is_empty() {
            return Err(StoreError::NoRecipients);
        }
        if to.len() > MAX_RECIPIENTS {
            return Err(StoreError::TooManyRecipients);
        }
        let mut seen = HashSet::new();
        let mailboxes = to
            .iter()
            .filter(|account| seen.insert(*account))
            .map(|account| self.mailbox(account))
            .collect::<Result<Vec<_>, _>>()?;
        for _ in 0..NAME_ATTEMPTS {
            let name = next_name(now);
            if stage(&mailboxes, &name, message)? {
                // Staged first, which gives the size as stored; the lock is not held while that is written.
                let _held = quota.map(|_| QUOTA.lock().unwrap_or_else(PoisonError::into_inner));
                if let Some(limit) = quota {
                    if let Err(e) = fits(&mailboxes, &name, limit) {
                        for mailbox in &mailboxes {
                            let _ = fs::remove_file(mailbox.tmp.join(&name));
                        }
                        return Err(e);
                    }
                }
                publish(&mailboxes, &name)?;
                return Ok(name);
            }
        }
        Err(StoreError::NoFreeName)
    }
}

/// Whether the message staged as `name` leaves every mailbox within `limit` octets.
fn fits(mailboxes: &[Mailbox], name: &str, limit: u64) -> Result<(), StoreError> {
    let Some(first) = mailboxes.first() else {
        return Ok(());
    };
    let size = fs::symlink_metadata(first.tmp.join(name))?.len();
    if size > limit {
        return Err(StoreError::LargerThanQuota);
    }
    for mailbox in mailboxes {
        if octets_in(&mailbox.new)? > limit - size {
            return Err(StoreError::OverQuota);
        }
    }
    Ok(())
}

/// The octets of the regular files of `new` that have a message name (`docs/store.md`). One that goes while it is
/// looked at counts for nothing.
fn octets_in(new: &Path) -> io::Result<u64> {
    let mut octets = 0_u64;
    for entry in fs::read_dir(new)? {
        let entry = entry?;
        if !entry.file_name().to_str().is_some_and(is_message_name) {
            continue;
        }
        // Neither call follows a link.
        match entry.file_type().and_then(|t| {
            if t.is_file() {
                entry.metadata().map(|m| m.len())
            } else {
                Ok(0)
            }
        }) {
            Ok(size) => octets = octets.saturating_add(size),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(octets)
}

/// The names [`next_name`] makes, and those other writers of the store make in the same form.
fn is_message_name(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut parts = name.split('.');
    name.len() <= 255
        && parts.next().is_some_and(|s| s.len() >= 12 && digits(s))
        && parts.next().is_some_and(|s| s.len() == 9 && digits(s))
        && parts.next().is_some_and(digits)
        && parts.next().is_some_and(digits)
        && parts.next().is_none()
}

/// `seconds.nanoseconds.process.counter`. Uniqueness does not rest on these differing: [`stage`] checks.
fn next_name(now: SystemTime) -> String {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    format!(
        "{:012}.{:09}.{}.{}",
        since.as_secs(),
        since.subsec_nanos(),
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Writes `tmp/name` in every mailbox. `false` when the name is taken somewhere; nothing of it is then left.
fn stage(mailboxes: &[Mailbox], name: &str, message: &dyn Source) -> Result<bool, StoreError> {
    for (index, mailbox) in mailboxes.iter().enumerate() {
        let staged = stage_one(mailbox, name, message);
        if !matches!(staged, Ok(true)) {
            // A temporary file that stays is ignored by readers and never reused.
            for earlier in &mailboxes[..index] {
                let _ = fs::remove_file(earlier.tmp.join(name));
            }
            return staged.map_err(StoreError::from);
        }
    }
    Ok(true)
}

/// Holding `tmp/name`, created exclusively, is what reserves a name: every writer takes it before looking at
/// `new/name`, so the later rename, which would replace a file, cannot meet one.
fn stage_one(mailbox: &Mailbox, name: &str, message: &dyn Source) -> io::Result<bool> {
    let tmp = mailbox.tmp.join(name);
    let mut file = match file_options().write(true).create_new(true).open(&tmp) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(error),
    };
    let written = match fs::symlink_metadata(mailbox.new.join(name)) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => message
            .write_to(&mut file)
            .and_then(|()| file.sync_all())
            .map(|()| true),
        Err(error) => Err(error),
    };
    drop(file);
    if !matches!(written, Ok(true)) {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Renames every staged file into `new`. On a failure, takes back those already there.
fn publish(mailboxes: &[Mailbox], name: &str) -> Result<(), StoreError> {
    for (index, mailbox) in mailboxes.iter().enumerate() {
        let (moved, outcome) = durable::rename(&mailbox.tmp.join(name), &mailbox.new.join(name));
        let placed = index + usize::from(moved);
        if let Err(error) = outcome {
            let mut left = false;
            for done in &mailboxes[..placed] {
                match fs::remove_file(done.new.join(name)) {
                    Ok(()) => left |= sync_dir(&done.new).is_err(),
                    // A reader got there first.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => left = true,
                }
            }
            for waiting in &mailboxes[placed..] {
                let _ = fs::remove_file(waiting.tmp.join(name));
            }
            return Err(if left {
                StoreError::LeftBehind(error.kind())
            } else {
                error.into()
            });
        }
    }
    Ok(())
}

/// Makes `path` a directory and its entry in `parent` durable. A link is refused, not followed.
fn ensure_dir(path: &Path, parent: &Path) -> Result<(), StoreError> {
    match dir_builder().create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(StoreError::NotADirectory);
    }
    // Also when it was there already: whoever made it a moment ago may not have flushed it yet.
    sync_dir(parent)?;
    Ok(())
}

fn dir_builder() -> DirBuilder {
    #[allow(unused_mut)]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o770);
    builder
}

fn file_options() -> OpenOptions {
    #[allow(unused_mut)]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o640);
    options
}
