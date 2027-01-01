//! Who this host's addresses belong to.
//!
//! A [`Directory`] is what a program may supply in place of the table of the configuration file
//! ([`Policy`], the one the binary uses), with [`Host::bind_with_directory`](crate::driver::Host::bind_with_directory).
//!
//! It only chooses among what the server allows. The server keeps these for itself, whatever a directory answers:
//!
//! - A directory is asked only about the domains of the `domain` lines. It cannot add one, so it cannot open a relay.
//! - **Postmaster** (RFC 5321 section 4.5.1). `<Postmaster>` goes to the account of the `postmaster` line and the
//!   directory is not asked. `postmaster` at a local domain goes where the directory says only when it names accounts;
//!   otherwise, [`TryLater`](Resolution::TryLater) included, it goes to that same account.
//! - An [`Account`] is safe as a path component by construction. An address gets at most [`MAX_ACCOUNTS`] of them; an
//!   answer with more, or with none, is taken as [`TryLater`](Resolution::TryLater) rather than cut short.

use smtpkit::Recipient;
use smtpkit::lookup::ascii_form;

use crate::Account;
use crate::policy::Policy;

/// The most accounts one address is delivered to.
pub const MAX_ACCOUNTS: usize = 100;

/// The accounts behind this host's addresses.
///
/// Both methods are called on the thread of a connection, or of the reports, and from several at once. The server sets
/// no deadline on them: an implementation that asks something elsewhere bounds that itself and answers `TryLater`.
///
/// `local` is the local part with its quoting removed, in the case the client wrote. `domain` is one of the local
/// domains, lower case, in A-labels. A stranger chose `local`, which may hold any character SMTP allows: escape it
/// before it goes into a query.
pub trait Directory: Send + Sync {
    /// Where mail for `local@domain` goes. Asked for each recipient of a local domain.
    fn resolve(&self, local: &str, domain: &str) -> Resolution;

    /// Whether the authenticated submitter `user` may send as `local@domain`: asked for the envelope sender, and for
    /// the `From` address before a DKIM signature is made for it (RFC 6409 section 6.1).
    fn may_send_as(&self, user: &Account, local: &str, domain: &str) -> SendAs;
}

/// What a [`Directory`] says of an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// One mailbox, or several for a group: 1 to [`MAX_ACCOUNTS`].
    Deliver(Vec<Account>),
    /// There is no such address. It is refused for good.
    Unknown,
    /// It cannot be said now. A client is told to try again.
    TryLater,
}

/// What a [`Directory`] says of a submitter and a sender address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendAs {
    /// It is theirs.
    Allowed,
    /// It is not theirs. The message is refused for good.
    Refused,
    /// It cannot be said now. A client is told to try again.
    TryLater,
}

/// The directory together with what the server does not leave to it.
#[derive(Clone, Copy)]
pub(crate) struct Addresses<'a> {
    pub policy: &'a Policy,
    pub directory: &'a dyn Directory,
}

impl Addresses<'_> {
    /// The domain as a directory is given it, when it is one of this host's own.
    fn local_domain(&self, domain: &str) -> Option<String> {
        self.policy
            .serves(domain)
            .then(|| ascii_form(domain).to_ascii_lowercase())
    }

    /// Where mail for `to` goes. A `Deliver` holds 1 to [`MAX_ACCOUNTS`] accounts, none twice.
    pub(crate) fn recipient(&self, to: &Recipient) -> Resolution {
        match to.mailbox() {
            Some(mailbox) => self.resolve(&mailbox.local_unquoted(), mailbox.domain().as_str()),
            None => Resolution::Deliver(vec![self.policy.postmaster().clone()]),
        }
    }

    /// As [`recipient`](Self::recipient), for an address given as its unquoted local part and its domain.
    pub(crate) fn resolve(&self, local: &str, domain: &str) -> Resolution {
        let Some(domain) = self.local_domain(domain) else {
            return Resolution::Unknown;
        };
        let found = bounded(self.directory.resolve(local, &domain));
        if local.eq_ignore_ascii_case("postmaster") && !matches!(found, Resolution::Deliver(_)) {
            return Resolution::Deliver(vec![self.policy.postmaster().clone()]);
        }
        found
    }

    /// Whether `user` may send as `local@domain`. No address outside the local domains is anyone's.
    pub(crate) fn may_send_as(&self, user: &Account, local: &str, domain: &str) -> SendAs {
        self.local_domain(domain).map_or(SendAs::Refused, |domain| {
            self.directory.may_send_as(user, local, &domain)
        })
    }
}

/// What the types do not promise of an answer.
fn bounded(found: Resolution) -> Resolution {
    let Resolution::Deliver(accounts) = found else {
        return found;
    };
    if accounts.is_empty() || accounts.len() > MAX_ACCOUNTS {
        eprintln!(
            "the directory named {} accounts for one address",
            accounts.len()
        );
        return Resolution::TryLater;
    }
    let mut once = Vec::with_capacity(accounts.len());
    for account in accounts {
        if !once.contains(&account) {
            once.push(account);
        }
    }
    Resolution::Deliver(once)
}
