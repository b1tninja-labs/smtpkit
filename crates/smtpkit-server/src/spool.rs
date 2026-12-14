//! A message being received or sent on, without being held in memory: its beginning here, the rest in a file.
//!
//! The beginning is [`HEAD`] octets, so it holds any header section this server takes. The file has no name by the
//! time anything is written to it (Unix), or is deleted by the system when it is closed (Windows), so a message
//! that is refused, or a server that dies, leaves nothing behind.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::store::Source;

/// The longest header section taken, in octets.
pub(crate) const MAX_HEADER: usize = 1 << 20;
/// How much of a message stays in memory: the header section and the empty line that ends it.
const HEAD: usize = MAX_HEADER + 4;
/// How much of the file is read at a time.
const PIECE: usize = 64 * 1024;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A message as it is collected.
#[derive(Debug)]
pub(crate) struct Spool {
    directory: PathBuf,
    head: Vec<u8>,
    rest: Option<File>,
    length: u64,
}

impl Spool {
    /// An empty message. `directory` is made, and a file in it, only for a message longer than the head.
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            head: Vec::new(),
            rest: None,
            length: 0,
        }
    }

    /// The next octets.
    pub(crate) fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let room = (HEAD - self.head.len()).min(data.len());
        let (first, rest) = data.split_at(room);
        self.head.extend_from_slice(first);
        if !rest.is_empty() {
            let file = match &mut self.rest {
                Some(file) => file,
                none => none.insert(unnamed_file(&self.directory)?),
            };
            file.write_all(rest)?;
        }
        self.length += data.len() as u64;
        Ok(())
    }

    /// The length of the whole message.
    pub(crate) fn len(&self) -> u64 {
        self.length
    }

    /// The beginning of the message: all of it when it is short.
    pub(crate) fn head(&self) -> &[u8] {
        &self.head
    }

    /// What follows the head.
    pub(crate) fn rest(&self) -> Option<&File> {
        self.rest.as_ref()
    }

    /// Whether the header section, up to the empty line, is at most [`MAX_HEADER`] octets.
    pub(crate) fn header_fits(&self) -> bool {
        self.length <= MAX_HEADER as u64
            || self.head.starts_with(b"\r\n")
            || self.head[..self.head.len().min(MAX_HEADER + 2)]
                .windows(4)
                .any(|w| w == b"\r\n\r\n")
    }
}

/// Give what `file` holds, from its start, to `take`, a piece at a time.
pub(crate) fn pieces(
    mut file: &File,
    mut take: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut buffer = vec![0; PIECE];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => take(&buffer[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Octets to be written out: some held, then what a file holds, then some more held.
#[derive(Clone, Copy)]
pub(crate) struct Joined<'a> {
    pub before: &'a [&'a [u8]],
    pub file: Option<&'a File>,
    pub after: &'a [u8],
}

impl Source for Joined<'_> {
    fn write_to(&self, out: &mut dyn Write) -> io::Result<()> {
        for part in self.before {
            out.write_all(part)?;
        }
        if let Some(file) = self.file {
            pieces(file, |piece| out.write_all(piece))?;
        }
        out.write_all(self.after)
    }
}

/// A file for this process alone that goes away with its handle.
fn unnamed_file(directory: &Path) -> io::Result<File> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(directory)?;
    loop {
        let path = directory.join(format!(
            "{}.{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // `GENERIC_READ | GENERIC_WRITE | DELETE`, and `FILE_FLAG_DELETE_ON_CLOSE`.
            options.access_mode(0x8000_0000 | 0x4000_0000 | 0x0001_0000);
            options.custom_flags(0x0400_0000);
        }
        match options.open(&path) {
            Ok(file) => {
                #[cfg(unix)]
                std::fs::remove_file(&path)?;
                return Ok(file);
            }
            // Left by an earlier process with the same number.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("smtpkit-spool-{name}-{}", std::process::id()))
    }

    #[test]
    fn a_long_message_is_read_back_and_leaves_no_file() {
        let directory = scratch("long");
        let data: Vec<u8> = (0..HEAD + 3 * PIECE + 7)
            .map(|i| (i % 251).to_le_bytes()[0])
            .collect();
        let mut spool = Spool::new(directory.clone());
        for part in data.chunks(60_000) {
            spool.write(part).unwrap();
        }
        assert_eq!(spool.len(), data.len() as u64);
        assert_eq!(spool.head().len(), HEAD);
        for _ in 0..2 {
            let mut out = Vec::new();
            Joined {
                before: &[b"ab", spool.head()],
                file: spool.rest(),
                after: b"z",
            }
            .write_to(&mut out)
            .unwrap();
            assert!(out == [&b"ab"[..], &data, b"z"].concat());
        }
        drop(spool);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn a_short_message_touches_no_disk() {
        let directory = scratch("short");
        let mut spool = Spool::new(directory.clone());
        spool.write(&vec![b'a'; HEAD]).unwrap();
        assert!(spool.rest().is_none() && !directory.exists());
    }

    #[test]
    fn the_header_section_is_bounded() {
        let fits = |header: usize, body: usize| {
            let mut spool = Spool::new(scratch("header"));
            // A header section of `header` octets, the empty line and a body.
            let mut message = vec![b'h'; header - 2];
            message.extend_from_slice(b"\r\n\r\n");
            message.resize(message.len() + body, b'b');
            spool.write(&message).unwrap();
            spool.header_fits()
        };
        assert!(fits(MAX_HEADER, 10));
        assert!(!fits(MAX_HEADER + 1, 10));
        assert!(fits(10, 2 * MAX_HEADER));
        let _ = std::fs::remove_dir(scratch("header"));
    }
}
