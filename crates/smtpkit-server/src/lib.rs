//! The hosted SMTP server around the sans-I/O [`smtpkit`] core: the only crate here that does I/O.

pub mod account;
mod aggregate;
pub mod auth;
mod checks;
mod dane;
mod direct;
pub mod directory;
pub mod driver;
mod durable;
pub mod extras;
mod feedback;
pub mod limits;
pub mod policy;
pub mod queue;
pub mod relay;
mod report;
mod revocation;
mod schedule;
mod seal;
pub mod sendlimit;
mod signing;
mod spool;
pub mod store;
mod sts;
pub mod submit;
pub mod tls;
mod tlsreport;
pub mod trace;
mod unsubscribe;
mod verify;

pub use account::{Account, AccountError};
pub use aggregate::{MAX_MESSAGES, MAX_PER_DESTINATION};
pub use unsubscribe::unsubscribe_address;
