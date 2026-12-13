//! The delivery store, checked against `docs/store.md`: paths here are built from the document, not from the crate.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use smtpkit_server::Account;
use smtpkit_server::store::{Delivery, DirStore, MAX_RECIPIENTS, StoreError};

const NONE: [&str; 0] = [];

/// A directory of its own, removed when the test ends.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "smtpkit-store-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn account(local: &str) -> Account {
    Account::new(local, "example.org").unwrap()
}

fn mailbox(root: &Path, local: &str) -> PathBuf {
    root.join("example.org").join(local)
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

/// The pattern of the contract.
fn is_message_name(name: &str) -> bool {
    let fields: Vec<&str> = name.split('.').collect();
    fields.len() == 4
        && fields[0].len() >= 12
        && fields[1].len() == 9
        && fields
            .iter()
            .all(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

#[test]
fn a_reader_following_the_document_finds_the_message() {
    let temp = Temp::new();
    let store = DirStore::open(temp.0.join("mail")).unwrap();
    let to = [account("Alice"), account("bob"), account("alice")];
    let parts: [&[u8]; 3] = [b"Received: x\r\n", b"Subject: hi\r\n\r\n", b"\xc3\xa9\r\n"];
    let name = store.deliver(&to, &parts, at(1_800_000_000)).unwrap();

    assert!(is_message_name(&name), "{name}");
    assert!(name.starts_with("001800000000.000000000."), "{name}");
    for local in ["alice", "bob"] {
        let mailbox = mailbox(&temp.0.join("mail"), local);
        assert_eq!(names(&mailbox.join("new")), std::slice::from_ref(&name));
        assert_eq!(names(&mailbox.join("tmp")), NONE);
        assert_eq!(
            fs::read(mailbox.join("new").join(&name)).unwrap(),
            parts.concat()
        );
    }
    // A reader deletes; the next delivery goes on.
    fs::remove_file(mailbox(&temp.0.join("mail"), "bob").join("new").join(&name)).unwrap();
    let next = store.deliver(&to, &parts, at(1_800_000_000)).unwrap();
    assert_ne!(next, name);
    // A clock before 1970 still gives a name of the documented shape.
    let early = store
        .deliver(&to, &[], UNIX_EPOCH - Duration::from_secs(5))
        .unwrap();
    assert!(is_message_name(&early), "{early}");
}

#[test]
fn threads_and_two_stores_never_share_a_name() {
    let temp = Temp::new();
    let root = &temp.0;
    let all: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(move || {
                    let store = DirStore::open(root).unwrap();
                    (0..20)
                        .map(|_| store.deliver(&[account("alice")], &[b"x"], at(7)).unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    assert_eq!(all.iter().collect::<HashSet<_>>().len(), 160);
    assert_eq!(names(&mailbox(root, "alice").join("new")).len(), 160);
}

/// What an earlier run with the same process id and clock would have left: every name this process could try next.
fn occupy(dir: &Path, counters: std::ops::Range<u32>) {
    fs::create_dir_all(dir).unwrap();
    for counter in counters {
        let name = format!("000000000009.000000000.{}.{counter}", std::process::id());
        fs::write(dir.join(name), b"old").unwrap();
    }
}

#[test]
fn an_existing_message_is_never_replaced() {
    let temp = Temp::new();
    let store = DirStore::open(&temp.0).unwrap();
    let new = mailbox(&temp.0, "bob").join("new");
    occupy(&new, 0..600);
    let to = [account("alice"), account("bob")];
    let name = store.deliver(&to, &[b"new"], at(9)).unwrap();
    assert_eq!(fs::read(new.join(&name)).unwrap(), b"new");
    let kept = names(&new)
        .iter()
        .filter(|n| fs::read(new.join(n)).unwrap() == b"old")
        .count();
    assert_eq!(kept, 600);
    assert_eq!(names(&mailbox(&temp.0, "alice").join("new")), [name]);
    for local in ["alice", "bob"] {
        assert_eq!(names(&mailbox(&temp.0, local).join("tmp")), NONE);
    }
}

#[test]
fn no_free_name_is_a_failure_that_leaves_nothing() {
    let temp = Temp::new();
    let store = DirStore::open(&temp.0).unwrap();
    // More than every counter the whole test binary and one delivery's attempts can reach.
    occupy(&mailbox(&temp.0, "bob").join("new"), 0..3000);
    let to = [account("alice"), account("bob")];
    assert_eq!(
        store.deliver(&to, &[b"new"], at(9)),
        Err(StoreError::NoFreeName)
    );
    for local in ["alice", "bob"] {
        assert_eq!(names(&mailbox(&temp.0, local).join("tmp")), NONE);
    }
    assert_eq!(names(&mailbox(&temp.0, "alice").join("new")), NONE);
}

/// Lets nothing be moved into `dir`, or lifts that again.
fn set_refusing(dir: &Path, refuse: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if refuse { 0o500 } else { 0o700 };
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        // S-1-1-0 is Everyone; WD on a directory is "add file".
        let args: &[&str] = if refuse {
            &["/deny", "*S-1-1-0:(WD)"]
        } else {
            &["/remove:d", "*S-1-1-0"]
        };
        let output = std::process::Command::new("icacls")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "icacls failed");
    }
}

#[test]
fn a_failed_rename_takes_back_what_was_placed() {
    let temp = Temp::new();
    let store = DirStore::open(&temp.0).unwrap();
    let to = [account("alice"), account("bob"), account("carol")];
    let first = store.deliver(&to, &[b"first"], at(1)).unwrap();
    let new = mailbox(&temp.0, "bob").join("new");
    set_refusing(&new, true);
    // The superuser is not stopped by permissions, and then there is nothing to see here.
    let probe = new.join("probe");
    if fs::write(&probe, b"").is_ok() {
        fs::remove_file(probe).unwrap();
        set_refusing(&new, false);
        return;
    }
    let result = store.deliver(&to, &[b"second"], at(2));
    set_refusing(&new, false);

    assert_eq!(
        result,
        Err(StoreError::Io(std::io::ErrorKind::PermissionDenied))
    );
    for local in ["alice", "bob", "carol"] {
        let mailbox = mailbox(&temp.0, local);
        assert_eq!(
            names(&mailbox.join("new")),
            std::slice::from_ref(&first),
            "{local}"
        );
        assert_eq!(names(&mailbox.join("tmp")), NONE, "{local}");
    }
}

#[test]
fn a_file_where_a_directory_goes_is_refused() {
    let temp = Temp::new();
    fs::write(temp.0.join("root-file"), b"").unwrap();
    assert_eq!(
        DirStore::open(temp.0.join("root-file")).err(),
        Some(StoreError::NotADirectory)
    );

    let store = DirStore::open(&temp.0).unwrap();
    fs::create_dir_all(mailbox(&temp.0, "bob")).unwrap();
    fs::write(mailbox(&temp.0, "bob").join("new"), b"").unwrap();
    let to = [account("alice"), account("bob")];
    assert_eq!(
        store.deliver(&to, &[b"x"], at(1)),
        Err(StoreError::NotADirectory)
    );
    assert_eq!(names(&mailbox(&temp.0, "alice").join("new")), NONE);
    assert_eq!(names(&mailbox(&temp.0, "alice").join("tmp")), NONE);
}

/// A symbolic link to a directory; on Windows a junction, which needs no privilege.
fn link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(output.status.success(), "mklink failed");
    }
}

#[test]
fn a_link_inside_the_store_is_not_followed() {
    for depth in 0..4 {
        let temp = Temp::new();
        let outside = temp.0.join("outside");
        let root = temp.0.join("mail");
        fs::create_dir(&outside).unwrap();
        let store = DirStore::open(&root).unwrap();
        let link = [
            root.join("example.org"),
            mailbox(&root, "bob"),
            mailbox(&root, "bob").join("tmp"),
            mailbox(&root, "bob").join("new"),
        ][depth]
            .clone();
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        link_dir(&outside, &link);
        assert_eq!(
            store.deliver(&[account("bob")], &[b"x"], at(1)),
            Err(StoreError::NotADirectory),
            "depth {depth}"
        );
        assert_eq!(names(&outside), NONE, "depth {depth}");
    }
}

#[test]
fn recipient_count_is_bounded() {
    let temp = Temp::new();
    let store = DirStore::open(&temp.0).unwrap();
    assert_eq!(
        store.deliver(&[], &[b"x"], at(1)),
        Err(StoreError::NoRecipients)
    );
    let many = vec![account("alice"); MAX_RECIPIENTS + 1];
    assert_eq!(
        store.deliver(&many, &[b"x"], at(1)),
        Err(StoreError::TooManyRecipients)
    );
    assert_eq!(names(&temp.0), NONE);
}

/// A handle on `dir` that lets nobody else open it for writing, which is what flushing it takes.
#[cfg(windows)]
fn hold(dir: &Path) -> fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_SHARE_READ: u32 = 1;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .unwrap()
}

/// A delivery that cannot flush a directory it changed is not reported as done: the flush is asked for, and heeded.
#[cfg(windows)]
#[test]
fn delivery_windows() {
    let temp = Temp::new();
    let store = DirStore::open(&temp.0).unwrap();
    let now = SystemTime::now();
    let alice = [account("alice")];
    store.deliver(&alice, &[b"one\r\n"], now).unwrap();
    let new = mailbox(&temp.0, "alice").join("new");

    // The rename into `new`.
    let held = hold(&new);
    store.deliver(&alice, &[b"two\r\n"], now).unwrap_err();
    assert_eq!(names(&new).len(), 1, "nothing of the failed delivery stays");
    drop(held);

    // A new directory's name in the one above it.
    let held = hold(&temp.0);
    let other = [Account::new("bob", "example.net").unwrap()];
    store.deliver(&other, &[b"three\r\n"], now).unwrap_err();
    drop(held);

    store.deliver(&other, &[b"three\r\n"], now).unwrap();
    store.deliver(&alice, &[b"two\r\n"], now).unwrap();
    assert_eq!(names(&new).len(), 2);
}
