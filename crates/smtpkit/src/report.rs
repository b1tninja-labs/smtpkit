//! What the TLS report (RFC 8460) and the DMARC aggregate report (RFC 9990) share, with no I/O: gzip, the address of
//! a `mailto` URI, the two date formats and the message that carries a report.
//!
//! Nothing here reads a clock or makes a random number: the time, the message identifier and the MIME boundary are
//! the caller's.

mod address;
mod gzip;
mod mail;
mod time;

pub use address::{Address, is_dot_atom, is_host_name};
#[cfg(test)]
pub use gzip::crc32;
pub use gzip::gzip;
pub use mail::{Attachment, ComposeError, ReportMail};
#[cfg(any(test, feature = "tlsrpt"))]
pub use time::rfc3339;
#[cfg(test)]
pub use time::rfc5322_date;

#[cfg(test)]
mod tests;
