//! The hosted SMTP server around the sans-I/O [`smtpkit`] core: the only crate here that does I/O.

pub mod account;
pub mod auth;
pub mod driver;
pub mod limits;
pub mod policy;
pub mod store;
pub mod tls;
pub mod trace;

pub use account::{Account, AccountError};
