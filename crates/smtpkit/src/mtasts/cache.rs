//! Keeping a policy: what a cached one and a record say to do next (§3.3, §5.1).

use alloc::string::String;

use crate::mtasts::policy::Policy;
use crate::mtasts::record::StsRecord;

/// A policy is fetched again after this long even if the record has not changed, in seconds (§3.3, once a day).
pub const REFRESH_AFTER: u64 = 86_400;
/// How long to leave a policy host alone after a fetch of one `id` failed, in seconds (§3.3).
pub const RETRY_FETCH_AFTER: u64 = 300;

/// A policy as it was fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedPolicy {
    /// The policy.
    pub policy: Policy,
    /// The `id` of the record that was published when it was fetched.
    pub id: String,
    /// When it was fetched, in seconds of the caller's clock.
    pub fetched: u64,
}

impl CachedPolicy {
    /// Whether `max_age` has not yet passed since the fetch.
    #[must_use]
    pub fn is_valid(&self, now: u64) -> bool {
        now.saturating_sub(self.fetched) <= u64::from(self.policy.max_age)
    }

    /// Whether it is due to be fetched again.
    #[must_use]
    pub fn needs_refresh(&self, now: u64) -> bool {
        now.saturating_sub(self.fetched) >= REFRESH_AFTER
    }
}

/// What to do before sending to a Policy Domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// Apply this policy.
    Apply(&'a CachedPolicy),
    /// Fetch the policy. If that fails, apply `fallback`, or deliver as if the domain had no policy (§3.3).
    Fetch {
        /// The policy still valid.
        fallback: Option<&'a CachedPolicy>,
    },
    /// The domain has no policy.
    NoPolicy,
}

/// Choose, from the cached policy and the record now published (`None` if there is none or it could not be asked
/// for). A valid cached policy is applied whatever became of the record (§3.3).
#[must_use]
pub fn next_step<'a>(
    cached: Option<&'a CachedPolicy>,
    record: Option<&StsRecord>,
    now: u64,
) -> Step<'a> {
    let valid = cached.filter(|c| c.is_valid(now));
    match (valid, record) {
        (Some(cached), None) => Step::Apply(cached),
        (Some(cached), Some(record)) if cached.id == record.id && !cached.needs_refresh(now) => {
            Step::Apply(cached)
        }
        (fallback, Some(_)) => Step::Fetch { fallback },
        (None, None) => Step::NoPolicy,
    }
}

/// Whether a message that an `enforce` policy has held up may now be given up on: only after asking for the record
/// again and finding no newer policy (§5). `fresh` is that answer; a new `id` means fetch and try again.
#[must_use]
pub fn may_fail_permanently(applied: &CachedPolicy, fresh: Option<&StsRecord>) -> bool {
    fresh.is_none_or(|record| record.id == applied.id)
}
