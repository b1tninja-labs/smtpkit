//! What submitters may send in a period: each account by itself and all of them together (RFC 6409 section 6.1
//! leaves such policy to the server). Unlike [`crate::limits`] this counts by account, so that another address or
//! connection brings no new budget. No clock is read here: the caller passes the time.
//!
//! A period starts with the first message counted in it, for an account and for the server each, and ends `period`
//! later, when the counts return to zero. The counts are in memory: a restart starts afresh.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::account::Account;

/// The sending limits. `None` is no limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendLimits {
    /// Messages one account may submit in a period.
    pub account_messages: Option<u64>,
    /// Recipients of the messages one account submits in a period.
    pub account_recipients: Option<u64>,
    /// Messages all accounts together may submit in a period.
    pub server_messages: Option<u64>,
    /// Recipients of the messages all accounts together submit in a period.
    pub server_recipients: Option<u64>,
    /// The span the four counts are measured over.
    pub period: Duration,
}

impl Default for SendLimits {
    fn default() -> Self {
        Self {
            account_messages: None,
            account_recipients: None,
            server_messages: None,
            server_recipients: None,
            period: Duration::from_secs(86_400),
        }
    }
}

/// Whose limit was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exceeded {
    Account,
    Server,
}

impl Exceeded {
    /// The reply. It is temporary, and its text is used for nothing else, so that a program can tell it.
    pub(crate) fn reply(self) -> (u16, &'static str) {
        match self {
            Self::Account => (
                451,
                "4.7.0 Sending limit of this account reached, try later",
            ),
            Self::Server => (451, "4.7.0 Sending limit of this server reached, try later"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Count {
    since: Instant,
    messages: u64,
    recipients: u64,
}

impl Count {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            messages: 0,
            recipients: 0,
        }
    }

    fn roll(&mut self, now: Instant, period: Duration) {
        let unused = self.messages == 0 && self.recipients == 0;
        if unused || now.saturating_duration_since(self.since) >= period {
            *self = Self::new(now);
        }
    }

    fn fits(
        &self,
        recipients: u64,
        messages_limit: Option<u64>,
        recipients_limit: Option<u64>,
    ) -> bool {
        messages_limit.is_none_or(|limit| self.messages < limit)
            && recipients_limit
                .is_none_or(|limit| self.recipients.saturating_add(recipients) <= limit)
    }
}

#[derive(Debug, Default)]
struct Counts {
    server: Option<Count>,
    accounts: HashMap<Account, Count>,
}

/// The counts of one server, shared by its connection threads.
#[derive(Debug)]
pub(crate) struct Ledger {
    limits: SendLimits,
    counts: Mutex<Counts>,
}

impl Ledger {
    pub(crate) fn new(limits: SendLimits) -> Self {
        Self {
            limits,
            counts: Mutex::default(),
        }
    }

    /// Whether a message of `account` to `recipients` would be within the limits now. Nothing is counted.
    pub(crate) fn check(
        &self,
        account: &Account,
        recipients: u64,
        now: Instant,
    ) -> Result<(), Exceeded> {
        self.judge(&mut self.counts(), account, recipients, now)
            .map(drop)
    }

    /// Counts a message of `account` to `recipients`, or says whose limit it would pass. Both are looked at and
    /// counted under one lock, so sessions at once cannot pass a limit together.
    pub(crate) fn charge(
        &self,
        account: &Account,
        recipients: u64,
        now: Instant,
    ) -> Result<Charge<'_>, Exceeded> {
        let mut counts = self.counts();
        let (mut own, mut all) = self.judge(&mut counts, account, recipients, now)?;
        for count in [&mut own, &mut all] {
            count.messages += 1;
            count.recipients = count.recipients.saturating_add(recipients);
        }
        counts.server = Some(all);
        // Only an account that has logged in gets here, and a finished period is forgotten.
        let period = self.limits.period;
        counts
            .accounts
            .retain(|_, c| now.saturating_duration_since(c.since) < period);
        counts.accounts.insert(account.clone(), own);
        Ok(Charge {
            ledger: self,
            account: account.clone(),
            recipients,
            kept: false,
        })
    }

    /// The counts of the account and of the server as they stand at `now`, if one more message fits both.
    fn judge(
        &self,
        counts: &mut Counts,
        account: &Account,
        recipients: u64,
        now: Instant,
    ) -> Result<(Count, Count), Exceeded> {
        let limits = &self.limits;
        let mut own = counts
            .accounts
            .get(account)
            .copied()
            .unwrap_or_else(|| Count::new(now));
        own.roll(now, limits.period);
        if !own.fits(
            recipients,
            limits.account_messages,
            limits.account_recipients,
        ) {
            return Err(Exceeded::Account);
        }
        let mut all = counts.server.unwrap_or_else(|| Count::new(now));
        all.roll(now, limits.period);
        if !all.fits(recipients, limits.server_messages, limits.server_recipients) {
            return Err(Exceeded::Server);
        }
        Ok((own, all))
    }

    /// Nothing done under the lock can panic half way through a change, so a poisoned lock is still good.
    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A message counted and not yet kept: dropped without [`keep`](Self::keep), the count is taken back.
#[derive(Debug)]
pub(crate) struct Charge<'a> {
    ledger: &'a Ledger,
    account: Account,
    recipients: u64,
    kept: bool,
}

impl Charge<'_> {
    pub(crate) fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        let mut counts = self.ledger.counts();
        let counts = &mut *counts;
        for count in [
            counts.accounts.get_mut(&self.account),
            counts.server.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            count.messages = count.messages.saturating_sub(1);
            count.recipients = count.recipients.saturating_sub(self.recipients);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_period_starts_the_counts_again() {
        let ledger = Ledger::new(SendLimits {
            account_messages: Some(1),
            period: Duration::from_secs(60),
            ..SendLimits::default()
        });
        let account = Account::new("alice", "example.org").unwrap();
        let start = Instant::now();
        ledger.charge(&account, 1, start).unwrap().keep();
        let early = start + Duration::from_secs(59);
        assert_eq!(ledger.check(&account, 1, early), Err(Exceeded::Account));
        assert_eq!(
            ledger.check(&account, 1, start + Duration::from_secs(60)),
            Ok(())
        );
    }
}
