//! Which queue entries are worked on at once, and which destinations they hold while they are.
//!
//! **A server that takes a connection and says nothing holds a session for minutes**: RFC 5321 section 4.5.3.2 asks a
//! sender to wait five for a greeting. So no short timeout keeps silent destinations from using up sessions, and the
//! sessions are shared out instead:
//!
//! - there are many of them, and each is a thread, so their number is fixed;
//! - one account has only some of them at a time, so what one submitter sends cannot stop what others do;
//! - report mail, whose destinations strangers publish, and destinations that have just been slow to fail share a
//!   few of them, so that they never take the rest.
//!
//! A destination is held only while it is being sent to, so a message for a slow domain and a quick one does not keep
//! other mail from the quick one. Nothing here does I/O or looks at a clock.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// How many entries are worked on at once.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// In all.
    pub sessions: usize,
    /// Of those, for report mail and slow destinations.
    pub aside: usize,
    /// Of those, submitted by one account.
    pub account: usize,
}

/// Delivering to the recipients' exchangers.
pub(crate) const DIRECT: Limits = Limits {
    sessions: 32,
    aside: 8,
    account: 8,
};
/// One message and one connection at a time.
pub(crate) const SMARTHOST: Limits = Limits {
    sessions: 1,
    aside: 1,
    account: 1,
};

/// An attempt that took this long and delivered nothing marks its destination as slow,
const SLOW_AFTER: Duration = Duration::from_secs(60);
/// for this long, unless a quicker attempt comes first.
const SLOW_FOR: Duration = Duration::from_secs(6 * 3600);
/// The most destinations remembered as slow.
const MAX_SLOW: usize = 1000;

/// One entry being worked on.
struct Taken {
    owner: String,
    report: bool,
    /// It counts among the few for report mail and slow destinations.
    aside: bool,
    /// The destination it is sending to.
    held: Option<String>,
}

/// What the sending threads share.
#[derive(Default)]
pub(crate) struct Schedule {
    busy: HashMap<String, Taken>,
    /// The destinations being sent to.
    destinations: HashSet<String>,
    /// Until when a destination counts as slow.
    slow: HashMap<String, Instant>,
    /// Until when a destination is left alone, and why.
    pub down: HashMap<String, (Instant, Option<String>)>,
    /// Entries whose state could not be written: left alone for a while, so that nothing is sent over and over.
    pub stuck: HashMap<String, Instant>,
}

impl Schedule {
    /// Whether no further entry can be taken.
    pub(crate) fn is_full(&self, limits: Limits) -> bool {
        self.busy.len() >= limits.sessions
    }

    /// Whether the entry `id` is being worked on, or is to be left alone at `now`.
    pub(crate) fn passes_over(&mut self, id: &str, now: Instant) -> bool {
        self.stuck.retain(|_, until| now < *until);
        self.down.retain(|_, (until, _)| now < *until);
        self.busy.contains_key(id) || self.stuck.contains_key(id)
    }

    fn aside(&self) -> usize {
        self.busy.values().filter(|t| t.aside).count()
    }

    /// Take the entry `id` that `owner` submitted, if there is room for it and one of its `destinations` can be sent to
    /// now, which it then holds.
    pub(crate) fn take<'a>(
        &mut self,
        limits: Limits,
        id: &str,
        owner: &str,
        report: bool,
        destinations: impl Iterator<Item = &'a str>,
        now: Instant,
    ) -> bool {
        let theirs = self.busy.values().filter(|t| t.owner == owner).count();
        let no_room = theirs >= limits.account || report && self.aside() >= limits.aside;
        if self.is_full(limits) || no_room {
            return false;
        }
        let taken = Taken {
            owner: owner.to_owned(),
            report,
            aside: report,
            held: None,
        };
        self.busy.insert(id.to_owned(), taken);
        // An entry with nobody left to send to is taken too, to be removed.
        let mut destinations = destinations.peekable();
        let any =
            destinations.peek().is_none() || destinations.any(|d| self.hold(limits, id, d, now));
        if !any {
            self.busy.remove(id);
        }
        any
    }

    /// Have the entry `id`, already taken, send to `destination`: not while another entry does, and not to a slow one
    /// without room among the few. A destination that is left alone is not connected to, so nothing is held for it.
    pub(crate) fn hold(
        &mut self,
        limits: Limits,
        id: &str,
        destination: &str,
        now: Instant,
    ) -> bool {
        let few = self.aside();
        let slow = self.is_slow(destination, now);
        let report = self.busy.get(id).is_some_and(|t| t.report);
        if !report && self.down.get(destination).is_some_and(|(u, _)| now < *u) {
            return true;
        }
        let Some(taken) = self.busy.get_mut(id) else {
            return false;
        };
        if taken.held.as_deref() == Some(destination) {
            return true;
        }
        if self.destinations.contains(destination) || slow && !taken.aside && few >= limits.aside {
            return false;
        }
        taken.aside |= slow;
        if let Some(before) = taken.held.replace(destination.to_owned()) {
            self.destinations.remove(&before);
        }
        self.destinations.insert(destination.to_owned());
        true
    }

    /// The entry `id` has done with the destination it holds.
    pub(crate) fn release(&mut self, id: &str) {
        if let Some(held) = self.busy.get_mut(id).and_then(|t| t.held.take()) {
            self.destinations.remove(&held);
        }
    }

    /// The entry `id` is done with.
    pub(crate) fn finish(&mut self, id: &str) {
        self.release(id);
        self.busy.remove(id);
    }

    pub(crate) fn is_slow(&self, destination: &str, now: Instant) -> bool {
        self.slow.get(destination).is_some_and(|until| now < *until)
    }

    /// An attempt at `destination` that ended at `now` took `took`; `unserved` when it delivered nothing and left
    /// recipients waiting.
    pub(crate) fn note(&mut self, destination: &str, took: Duration, unserved: bool, now: Instant) {
        if took < SLOW_AFTER {
            self.slow.remove(destination);
        } else if unserved {
            self.slow.retain(|_, until| now < *until);
            if self.slow.len() < MAX_SLOW || self.slow.contains_key(destination) {
                self.slow.insert(destination.to_owned(), now + SLOW_FOR);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        sessions: 6,
        aside: 2,
        account: 3,
    };

    fn take(s: &mut Schedule, id: &str, owner: &str, report: bool, to: &[&str]) -> bool {
        let now = Instant::now();
        s.take(LIMITS, id, owner, report, to.iter().copied(), now)
    }

    #[test]
    fn one_account_has_only_some_of_the_sessions() {
        let mut s = Schedule::default();
        for i in 0..3 {
            assert!(take(
                &mut s,
                &format!("a{i}"),
                "a",
                false,
                &[&format!("d{i}")]
            ));
        }
        assert!(!take(&mut s, "a3", "a", false, &["d3"]));
        assert!(take(&mut s, "b0", "b", false, &["d3"]));
        s.finish("a0");
        assert!(take(&mut s, "a3", "a", false, &["d0"]));
        // Nobody to send to: it still has to be taken, or it would stay for good.
        assert!(take(&mut s, "empty", "c", false, &[]));
    }

    #[test]
    fn a_destination_has_one_session_and_is_given_back() {
        let mut s = Schedule::default();
        assert!(take(&mut s, "one", "a", false, &["x", "y"]));
        // `x` is held and `y` is not yet.
        assert!(!take(&mut s, "two", "b", false, &["x"]));
        assert!(take(&mut s, "two", "b", false, &["x", "y"]));
        s.release("two");
        s.release("one");
        assert!(s.hold(LIMITS, "one", "y", Instant::now()));
        assert!(!s.hold(LIMITS, "two", "y", Instant::now()));
    }

    #[test]
    fn reports_and_slow_destinations_share_a_few_sessions() {
        let now = Instant::now();
        let mut s = Schedule::default();
        for d in ["s1", "s2", "s3"] {
            s.note(d, SLOW_AFTER, true, now);
        }
        assert!(take(&mut s, "r", "reports", true, &["r1"]));
        assert!(take(&mut s, "a", "a", false, &["s1"]));
        assert!(!take(&mut s, "b", "b", false, &["s2"]));
        assert!(!take(&mut s, "r2", "reports", true, &["r2"]));
        // The rest is for everybody else, and a slow domain beside a quick one waits alone.
        assert!(take(&mut s, "c", "c", false, &["s3", "quick"]));
        s.release("c");
        assert!(!s.hold(LIMITS, "c", "s3", now));
    }

    #[test]
    fn a_destination_is_slow_until_it_is_quick_or_long_after() {
        let now = Instant::now();
        let mut s = Schedule::default();
        s.note("d", SLOW_AFTER, false, now);
        assert!(
            !s.is_slow("d", now),
            "what delivered is not held against it"
        );
        s.note("d", SLOW_AFTER, true, now);
        assert!(s.is_slow("d", now));
        assert!(!s.is_slow("d", now + SLOW_FOR));
        s.note("d", Duration::from_secs(1), true, now);
        assert!(!s.is_slow("d", now));
    }
}
