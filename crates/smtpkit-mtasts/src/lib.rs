//! SMTP MTA Strict Transport Security (RFC 8461), with no I/O: the `_mta-sts` record, the policy file, what a cached
//! policy and a record say to do next, which MX names a policy allows and what a failed check means for delivery.
//!
//! The caller fetches. It asks DNS through [`smtpkit_lookup::Lookup`], gets
//! `https://mta-sts.<domain>/.well-known/mta-sts.txt` with a verified certificate for that host and without following
//! redirects or using an HTTP cache (§3.3), and keeps the [`CachedPolicy`]. It also verifies the MX host's certificate
//! (§4.2) and runs `STARTTLS`. Mail sent through a smarthost takes the smarthost's domain as the Policy Domain, and a
//! subdomain never takes its parent's (§3.4).

#![no_std]

extern crate alloc;

mod cache;
mod policy;
mod record;

pub use cache::{
    CachedPolicy, REFRESH_AFTER, RETRY_FETCH_AFTER, Step, may_fail_permanently, next_step,
};
pub use policy::{
    Action, Failure, FetchError, MAX_AGE, MAX_MX, MAX_POLICY, Mode, Policy, PolicyError,
};
pub use record::{MAX_RECORD, StsRecord, discover, policy_host, policy_url, record_name};
