//! SMTP TLS Reporting (RFC 8460), with no I/O: the `_smtp._tls` record, the counting of what happened on outgoing
//! connections, the JSON report, its gzip form and the message that carries it.
//!
//! The caller keeps one [`Collector`] for a recipient domain and a day, tells it about every session, and at the end
//! makes a [`Report`] for each destination the record names. Sending is the caller's: a report sent by mail has to
//! carry a DKIM signature of the reporting domain without `l=`, over [`SIGNED_FIELDS`] at least, and is delivered
//! whatever MTA-STS or DANE say (§3, §5.3).

#![no_std]

extern crate alloc;

mod json;
mod record;
mod report;

pub use record::{Destination, MAX_RECORD, MAX_RUA, TlsRptRecord, discover, record_name};
pub use report::{
    Collector, FailureDetail, MAX_DETAILS, MAX_POLICIES, MEDIA_TYPE_GZIP, MEDIA_TYPE_JSON,
    Metadata, Policy, PolicyType, Report, ReportError, ResultType, SIGNED_FIELDS,
};
pub use smtpkit_report::{Address, ComposeError};
