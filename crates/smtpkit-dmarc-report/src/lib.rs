//! DMARC aggregate reports (RFC 9990), with no I/O: collecting what [`smtpkit_dmarc::evaluate`] found, writing the XML
//! of one Policy Domain and one period, choosing where it may be sent and composing the message that carries it.
//!
//! The caller keeps an [`Aggregator`] for a period, usually a UTC day, and at its end takes a [`Report`] for each of
//! [`Aggregator::domains`], asks [`destinations`] about the record's `rua`, and sends [`Report::message`]. The message
//! has to pass DMARC itself (§3.5.2), so it is the caller's to sign, and to send over TLS (§3.5).
//!
//! Failure reports (RFC 9991), which carry message data, are not made here.

#![no_std]

extern crate alloc;

mod aggregate;
mod destination;
mod report;
mod xml;

pub use aggregate::{
    Aggregator, Disposition, Dkim, DkimResult, MAX_BYTES, MAX_DKIM, MAX_DOMAINS, MAX_REASONS,
    MAX_ROWS, Observation, ObserveError, OverrideType, Reason, Spf,
};
pub use destination::{Destinations, MAX_DESTINATIONS, MAX_URIS, destinations};
pub use report::{Metadata, Report, ReportError};
pub use smtpkit_report::{Address, ComposeError};
