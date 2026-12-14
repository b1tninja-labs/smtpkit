//! Mail waiting to be sent on, on disk (RFC 5321 section 4.5.4.1: what cannot be sent at once MUST be queued).
//!
//! One entry is two files in the queue directory: `<id>.msg`, the message as it will be sent, and `<id>.env`, its
//! envelope and delivery state. The envelope is the commit point: it is written last, through a temporary file and a
//! rename, so an entry either has both or does not exist. The layout is this program's own.
//!
//! An envelope is lines of `key value`; no value holds CR or LF. It names accounts and addresses, so the directory
//! must be readable by the server alone.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use smtpkit::{EnvelopeId, MailDsn, Notify, OriginalRecipient, RcptDsn, Return};

use crate::durable::{self, sync_dir};
use crate::spool::Joined;
use crate::store::Source;

/// Most messages waiting at once. One more is refused with a temporary failure.
pub const MAX_QUEUED: usize = 10_000;
/// Largest envelope file read.
const MAX_ENVELOPE: u64 = 1 << 20;
const VERSION: &str = "smtpkit-queue 1";

/// One recipient still to be delivered.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Queued {
    /// The address, without angle brackets.
    pub address: String,
    /// What was asked of reports about it.
    pub dsn: RcptDsn,
}

/// The envelope of one queued message and where its delivery stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The reverse path without angle brackets; `None` for `<>`.
    pub from: Option<String>,
    /// The local account that submitted the message, who is told when it cannot be sent: `local@domain`.
    pub owner: String,
    /// When it was accepted.
    pub queued: SystemTime,
    /// Delivery attempts made.
    pub attempts: u32,
    /// Not before this is the next attempt made.
    pub next: SystemTime,
    /// What the submitter asked of reports for the whole message (RFC 3461).
    pub dsn: MailDsn,
    /// The recipients still to be delivered.
    pub recipients: Vec<Queued>,
    /// The submitter has been told that the message is waiting.
    pub delayed: bool,
    /// The message was tagged `REQUIRETLS` (RFC 8689 section 4.1) and may only be sent on as that allows.
    pub requiretls: bool,
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn time(seconds: &str) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds.parse().ok()?))
}

impl Envelope {
    fn write(&self) -> io::Result<String> {
        let values = self
            .from
            .iter()
            .chain([&self.owner])
            .chain(self.recipients.iter().map(|r| &r.address));
        if values.into_iter().any(|v| v.contains(['\r', '\n'])) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut out = format!(
            "{VERSION}\nfrom {}\nowner {}\nqueued {}\nattempts {}\nnext {}\n",
            self.from.as_deref().unwrap_or(""),
            self.owner,
            seconds(self.queued),
            self.attempts,
            seconds(self.next),
        );
        if self.delayed {
            out.push_str("delayed\n");
        }
        if self.requiretls {
            out.push_str("requiretls\n");
        }
        // The values of RFC 3461 hold no CR or LF: their types see to that.
        if let Some(ret) = self.dsn.ret {
            let _ = writeln!(out, "ret {}", ret.as_str());
        }
        if let Some(envid) = &self.dsn.envid {
            let _ = writeln!(out, "envid {}", envid.as_str());
        }
        for recipient in &self.recipients {
            let _ = writeln!(out, "rcpt {}", recipient.address);
            if let Some(notify) = recipient.dsn.notify {
                let _ = writeln!(out, "notify {notify}");
            }
            if let Some(orcpt) = &recipient.dsn.orcpt {
                let _ = writeln!(out, "orcpt {}", orcpt.as_str());
            }
        }
        Ok(out)
    }

    fn read(text: &str) -> Option<Self> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != VERSION {
            return None;
        }
        let mut value = |key: &str| lines.next()?.strip_prefix(key)?.strip_prefix(' ');
        let from = value("from")?;
        let owner = value("owner")?.to_owned();
        let queued = time(value("queued")?)?;
        let attempts = value("attempts")?.parse().ok()?;
        let next = time(value("next")?)?;
        let mut lines = lines.peekable();
        let delayed = lines.next_if_eq(&"delayed").is_some();
        let requiretls = lines.next_if_eq(&"requiretls").is_some();
        let mut dsn = MailDsn::default();
        if let Some(value) = lines.peek().and_then(|l| l.strip_prefix("ret ")) {
            dsn.ret = Some(Return::parse(value)?);
            lines.next();
        }
        if let Some(value) = lines.peek().and_then(|l| l.strip_prefix("envid ")) {
            dsn.envid = Some(EnvelopeId::parse(value)?);
            lines.next();
        }
        let mut recipients = Vec::new();
        while let Some(line) = lines.next() {
            let mut recipient = Queued {
                address: line.strip_prefix("rcpt ")?.to_owned(),
                dsn: RcptDsn::default(),
            };
            if let Some(value) = lines.peek().and_then(|l| l.strip_prefix("notify ")) {
                recipient.dsn.notify = Some(Notify::parse(value)?);
                lines.next();
            }
            if let Some(value) = lines.peek().and_then(|l| l.strip_prefix("orcpt ")) {
                recipient.dsn.orcpt = Some(OriginalRecipient::parse(value)?);
                lines.next();
            }
            recipients.push(recipient);
        }
        Some(Self {
            from: (!from.is_empty()).then(|| from.to_owned()),
            owner,
            queued,
            attempts,
            next,
            dsn,
            recipients,
            delayed,
            requiretls,
        })
    }
}

/// The queue directory.
#[derive(Debug, Clone)]
pub struct Queue {
    directory: PathBuf,
}

/// A message written to the queue and not yet committed. Dropped without [`Staged::commit`], it is removed.
#[derive(Debug)]
pub struct Staged {
    queue: Queue,
    id: String,
    committed: bool,
}

impl Staged {
    /// Make the entry exist. When this returns `Ok`, the message is the queue's responsibility.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn commit(mut self, envelope: &Envelope) -> io::Result<()> {
        self.queue.update(&self.id, envelope)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(self.queue.path(&self.id, "msg"));
        }
    }
}

impl Queue {
    /// Open the queue at `directory`, creating it if missing.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn open(directory: impl Into<PathBuf>) -> io::Result<Self> {
        let directory = directory.into();
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&directory)?;
        // Make the directory's own name last. The parent may be one this process cannot flush.
        if let Some(parent) = directory.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = sync_dir(parent);
        }
        Ok(Self { directory })
    }

    /// Remove what an interrupted write left: a temporary envelope, or a message without one. Only for the start of
    /// the one server that owns the queue, before anything is staged.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn sweep(&self) -> io::Result<()> {
        for entry in fs::read_dir(&self.directory)? {
            let path = entry?.path();
            let orphan = match path.extension().and_then(|e| e.to_str()) {
                Some("tmp") => true,
                Some("msg") => !path.with_extension("env").exists(),
                _ => false,
            };
            if orphan {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    fn path(&self, id: &str, kind: &str) -> PathBuf {
        self.directory.join(format!("{id}.{kind}"))
    }

    /// Write the message of a new entry, the concatenation of `parts`. `id` must be letters, digits and hyphens,
    /// and unused.
    ///
    /// # Errors
    ///
    /// The file system's, [`io::ErrorKind::QuotaExceeded`] when [`MAX_QUEUED`] wait, and
    /// [`io::ErrorKind::InvalidInput`] for another `id`.
    pub fn stage(&self, id: &str, parts: &[&[u8]]) -> io::Result<Staged> {
        let message = Joined {
            before: parts,
            file: None,
            after: &[],
        };
        self.stage_from(id, &message)
    }

    /// [`stage`](Self::stage) for a message that is not held in memory.
    ///
    /// # Errors
    ///
    /// As [`stage`](Self::stage), and those of reading `message`.
    pub fn stage_from(&self, id: &str, message: &dyn Source) -> io::Result<Staged> {
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.ids()?.len() >= MAX_QUEUED {
            return Err(io::ErrorKind::QuotaExceeded.into());
        }
        let path = self.path(id, "msg");
        let mut file = new_file(&path)?;
        let staged = Staged {
            queue: self.clone(),
            id: id.to_owned(),
            committed: false,
        };
        message.write_to(&mut file)?;
        file.sync_all()?;
        Ok(staged)
    }

    /// Replace the envelope of an entry, all of it or none.
    ///
    /// # Errors
    ///
    /// The file system's, and [`io::ErrorKind::InvalidInput`] for a value holding CR or LF.
    pub fn update(&self, id: &str, envelope: &Envelope) -> io::Result<()> {
        let text = envelope.write()?;
        let temporary = self.path(id, "tmp");
        let _ = fs::remove_file(&temporary);
        let mut file = new_file(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        durable::rename(&temporary, &self.path(id, "env")).1
    }

    /// The committed entries, oldest name first.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn ids(&self) -> io::Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let name = entry?.file_name();
            if let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".env")) {
                ids.push(id.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// The envelope of an entry.
    ///
    /// # Errors
    ///
    /// The file system's, and [`io::ErrorKind::InvalidData`] for a file this program did not write.
    pub fn envelope(&self, id: &str) -> io::Result<Envelope> {
        use std::io::Read;
        let mut text = String::new();
        fs::File::open(self.path(id, "env"))?
            .take(MAX_ENVELOPE)
            .read_to_string(&mut text)?;
        Envelope::read(&text).ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    /// The message of an entry.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn message(&self, id: &str) -> io::Result<Vec<u8>> {
        fs::read(self.path(id, "msg"))
    }

    /// The message of an entry, to be read a piece at a time.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn open_message(&self, id: &str) -> io::Result<fs::File> {
        fs::File::open(self.path(id, "msg"))
    }

    /// Forget an entry: the envelope first, so that it stops existing before its message goes.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn remove(&self, id: &str) -> io::Result<()> {
        fs::remove_file(self.path(id, "env"))?;
        sync_dir(&self.directory)?;
        fs::remove_file(self.path(id, "msg"))
    }
}

fn new_file(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.write(true).create_new(true).open(path)
}
