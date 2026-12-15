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
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    tests::FLUSHED.with(|log| log.borrow_mut().push(path.to_owned()));
    flush_dir(path)
}

/// Make `path` a directory, and every missing level above it, with the mode `builder` carries; then make the name
/// of each level that was made last by flushing the directory it is in. The first level's parent may be one this
/// process cannot flush, so that one is best effort; a failure on the others is returned.
pub(crate) fn create_dirs(path: &Path, builder: &mut fs::DirBuilder) -> io::Result<()> {
    let mut made = Vec::new();
    let mut level = Some(path);
    while let Some(dir) = level.filter(|d| !d.as_os_str().is_empty() && !d.exists()) {
        made.push(dir);
        level = dir.parent();
    }
    builder.recursive(true).create(path)?;
    if made.is_empty() {
        // Whoever made it a moment ago may not have flushed it yet.
        let _ = sync_dir(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        );
    }
    // `made` runs from the deepest level to the first.
    for (index, dir) in made.iter().enumerate() {
        let parent = dir.parent().filter(|p| !p.as_os_str().is_empty());
        let result = sync_dir(parent.unwrap_or(Path::new(".")));
        if index + 1 < made.len() {
            result?;
        }
    }
    Ok(())
}

/// Flush the directory `path`.
#[cfg(unix)]
fn flush_dir(path: &Path) -> io::Result<()> {
    flushed(fs::File::open(path)?.sync_all())
}

/// Flush the directory `path`.
#[cfg(windows)]
fn flush_dir(path: &Path) -> io::Result<()> {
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
fn flush_dir(_path: &Path) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::time::SystemTime;

    use smtpkit::{MailDsn, RcptDsn};

    use super::*;
    use crate::Account;
    use crate::queue::{Envelope, Queue, Queued};
    use crate::store::{Delivery, DirStore};

    thread_local! {
        /// Every directory `sync_dir` was asked to flush on this thread, in order.
        pub(super) static FLUSHED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    fn flushed() -> Vec<PathBuf> {
        FLUSHED.with(|log| log.borrow().clone())
    }

    fn forget() {
        FLUSHED.with(|log| log.borrow_mut().clear());
    }

    /// A fresh directory that is removed when it goes out of scope.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("smtpkit-dur-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn envelope() -> Envelope {
        Envelope {
            from: Some("alice@example.org".into()),
            owner: "alice@example.org".into(),
            queued: SystemTime::now(),
            attempts: 0,
            next: SystemTime::now(),
            dsn: MailDsn::default(),
            recipients: vec![Queued {
                address: "carol@far.example".into(),
                dsn: RcptDsn::default(),
            }],
            delayed: false,
            requiretls: false,
        }
    }

    #[test]
    fn a_directory_that_is_not_there_cannot_be_flushed() {
        // The flush really opens the directory: a no-op would say `Ok` here.
        let scratch = Scratch::new("missing");
        assert!(sync_dir(&scratch.0.join("absent")).is_err());
        assert!(sync_dir(&scratch.0).is_ok());
    }

    #[test]
    fn every_level_made_is_flushed_in_the_directory_it_is_in() {
        let scratch = Scratch::new("levels");
        let deep = scratch.0.join("a").join("b").join("c");
        forget();
        create_dirs(&deep, &mut fs::DirBuilder::new()).unwrap();
        let log = flushed();
        for parent in [
            scratch.0.clone(),
            scratch.0.join("a"),
            scratch.0.join("a").join("b"),
        ] {
            assert!(
                log.contains(&parent),
                "{} was not flushed: {log:?}",
                parent.display()
            );
        }
    }

    #[test]
    fn a_directory_that_was_there_has_only_its_own_parent_flushed() {
        let scratch = Scratch::new("there");
        forget();
        create_dirs(&scratch.0, &mut fs::DirBuilder::new()).unwrap();
        assert_eq!(flushed(), [scratch.0.parent().unwrap().to_owned()]);
    }

    #[test]
    fn the_queue_flushes_each_level_it_makes() {
        let scratch = Scratch::new("queue-levels");
        forget();
        Queue::open(scratch.0.join("x").join("queue")).unwrap();
        let log = flushed();
        assert!(log.contains(&scratch.0), "{log:?}");
        assert!(log.contains(&scratch.0.join("x")), "{log:?}");
    }

    #[test]
    fn the_store_flushes_each_level_it_makes() {
        let scratch = Scratch::new("store-levels");
        forget();
        DirStore::open(scratch.0.join("x").join("mail")).unwrap();
        let log = flushed();
        let inner = fs::canonicalize(&scratch.0).unwrap();
        let seen = |dir: &Path| {
            log.iter()
                .any(|l| fs::canonicalize(l).is_ok_and(|l| l == dir))
        };
        assert!(seen(&inner), "{log:?}");
        assert!(seen(&inner.join("x")), "{log:?}");
    }

    #[test]
    fn a_queued_envelope_is_flushed_into_the_queue_directory() {
        let scratch = Scratch::new("queue-commit");
        let queue = Queue::open(scratch.0.join("q")).unwrap();
        let staged = queue.stage("one", &[b"x"]).unwrap();
        forget();
        staged.commit(&envelope()).unwrap();
        assert!(flushed().contains(&scratch.0.join("q")), "{:?}", flushed());
        forget();
        queue.remove("one").unwrap();
        assert!(flushed().contains(&scratch.0.join("q")), "{:?}", flushed());
    }

    #[test]
    fn a_delivered_message_is_flushed_into_new() {
        let scratch = Scratch::new("deliver");
        let store = DirStore::open(scratch.0.join("mail")).unwrap();
        let alice = Account::new("alice", "example.org").unwrap();
        forget();
        store
            .deliver(
                std::slice::from_ref(&alice),
                &[b"Subject: x\r\n\r\n"],
                SystemTime::now(),
            )
            .unwrap();
        let new = fs::canonicalize(scratch.0.join("mail"))
            .unwrap()
            .join("example.org")
            .join("alice")
            .join("new");
        assert!(flushed().contains(&new), "{:?}", flushed());
    }

    #[cfg(unix)]
    mod modes {
        use std::os::unix::fs::PermissionsExt;

        use super::*;
        use crate::spool::Spool;

        fn mode(path: &Path) -> u32 {
            fs::metadata(path).unwrap().permissions().mode() & 0o777
        }

        /// Root, or anyone with the capability, reads a file whatever its mode, so a mode test says nothing there.
        fn is_privileged(scratch: &Scratch) -> bool {
            let probe = scratch.0.join("probe");
            fs::write(&probe, b"x").unwrap();
            fs::set_permissions(&probe, fs::Permissions::from_mode(0o000)).unwrap();
            let reads = fs::File::open(&probe).is_ok();
            let _ = fs::set_permissions(&probe, fs::Permissions::from_mode(0o600));
            reads
        }

        #[test]
        fn queue_directories_and_files_are_for_the_owner_alone() {
            let scratch = Scratch::new("queue-mode");
            if is_privileged(&scratch) {
                return;
            }
            let queue = Queue::open(scratch.0.join("x").join("queue")).unwrap();
            for dir in [scratch.0.join("x"), scratch.0.join("x").join("queue")] {
                assert_eq!(mode(&dir) & 0o077, 0, "{}", dir.display());
            }
            queue
                .stage("one", &[b"x"])
                .unwrap()
                .commit(&envelope())
                .unwrap();
            for kind in ["msg", "env"] {
                let file = scratch
                    .0
                    .join("x")
                    .join("queue")
                    .join(format!("one.{kind}"));
                assert_eq!(mode(&file) & 0o177, 0, "{}", file.display());
            }
        }

        #[test]
        fn store_directories_and_files_are_closed_to_everyone_else() {
            let scratch = Scratch::new("store-mode");
            if is_privileged(&scratch) {
                return;
            }
            let store = DirStore::open(scratch.0.join("x").join("mail")).unwrap();
            let alice = Account::new("alice", "example.org").unwrap();
            store
                .deliver(
                    std::slice::from_ref(&alice),
                    &[b"Subject: x\r\n\r\n"],
                    SystemTime::now(),
                )
                .unwrap();
            let root = fs::canonicalize(scratch.0.join("x").join("mail")).unwrap();
            let local = root.join("example.org").join("alice");
            for dir in [
                root.clone(),
                root.join("example.org"),
                local.clone(),
                local.join("tmp"),
                local.join("new"),
            ] {
                assert_eq!(mode(&dir) & 0o007, 0, "{}", dir.display());
            }
            for entry in fs::read_dir(local.join("new")).unwrap() {
                let file = entry.unwrap().path();
                assert_eq!(mode(&file) & 0o137, 0, "{}", file.display());
            }
        }

        #[test]
        fn the_spool_is_for_the_owner_alone() {
            let scratch = Scratch::new("spool-mode");
            if is_privileged(&scratch) {
                return;
            }
            let directory = scratch.0.join("x").join("spool");
            let mut spool = Spool::new(directory.clone());
            spool
                .write(&vec![b'a'; crate::spool::MAX_HEADER + 100])
                .unwrap();
            assert_eq!(mode(&directory) & 0o077, 0);
            let file = spool.rest().expect("the spool holds a file");
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o177, 0);
        }
    }
}
