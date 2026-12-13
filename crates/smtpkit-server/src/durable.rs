//! Making a new name in a directory last: a rename, or a directory that was just made.
//!
//! On Unix that is `fsync` of the directory. On Windows a directory is opened with write access and
//! `FILE_FLAG_BACKUP_SEMANTICS`, which is how a directory is opened at all, and flushed like a file; and a file that
//! is renamed is flushed again afterwards, since "to store any metadata changes to disk, the file must either be
//! flushed or be opened with `FILE_FLAG_WRITE_THROUGH`" (Microsoft, "File Caching"). `docs/store.md` says how far
//! this is documented.

use std::fs;
use std::io;
use std::path::Path;

/// Flush the directory `path`.
#[cfg(unix)]
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    flushed(fs::File::open(path)?.sync_all())
}

/// Flush the directory `path`.
#[cfg(windows)]
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let directory = fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    flushed(directory.sync_all())
}

/// The standard library offers no way to flush a directory here.
#[cfg(not(any(unix, windows)))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// A file system that cannot flush a directory says so this way; there is nothing more to ask of it.
#[cfg(any(unix, windows))]
fn flushed(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

/// Rename `from` to `to`, replacing what is there. The flag says whether the file is at `to` now, which it can be
/// although the flush that should have followed failed.
pub(crate) fn rename(from: &Path, to: &Path) -> (bool, io::Result<()>) {
    // Held across the rename, so that what is flushed is the file and not whatever has the name by then.
    #[cfg(windows)]
    let file = match fs::OpenOptions::new().write(true).open(from) {
        Ok(file) => file,
        Err(error) => return (false, Err(error)),
    };
    if let Err(error) = fs::rename(from, to) {
        return (false, Err(error));
    }
    #[cfg(windows)]
    if let Err(error) = file.sync_all() {
        return (true, Err(error));
    }
    let directory = to.parent().unwrap_or(Path::new("."));
    (true, sync_dir(directory))
}
