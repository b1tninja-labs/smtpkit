//! What the TLS report (RFC 8460) and the DMARC aggregate report (RFC 9990) share, with no I/O: gzip, the address of
//! a `mailto` URI, the two date formats and the message that carries a report.
//!
//! Nothing here reads a clock or makes a random number: the time, the message identifier and the MIME boundary are
//! the caller's.

#![no_std]

extern crate alloc;

mod address;
mod gzip;
mod mail;
mod time;

pub use address::{Address, is_dot_atom, is_host_name};
pub use gzip::{crc32, gzip};
pub use mail::{Attachment, ComposeError, ReportMail};
pub use time::{rfc3339, rfc5322_date};
