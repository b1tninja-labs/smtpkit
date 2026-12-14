//! Reading email feedback reports, the Abuse Reporting Format of RFC 5965, with no I/O.
//!
//! [`FeedbackReport::parse`] takes a whole message as received and gives what the reporter says about one message it
//! got, with that message or its header section. A message that claims to be a report and deviates from the format
//! is an error, which §4 says to ignore or reject. Unknown fields are passed over, and an unknown `Feedback-Type` is
//! not an error (RFC 6650 §4.5).
//!
//! **A report is a claim, not evidence.** Anyone can write one, naming any sender, recipient or address. Verify the
//! sender of the report, for instance by DKIM, and that the reported message really came from here, before acting on
//! it automatically (§8.2). The reported message is hostile data (§8.7).

#![no_std]

extern crate alloc;

mod fields;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;

use mxkit_message::header::{Header, HeaderError, Limits};
use mxkit_message::multipart::{Entity, EntityLimits};

/// The longest message read.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
/// The most octets of the `message/feedback-report` part.
pub const MAX_FIELDS_PART: usize = 64 * 1024;
/// The most fields in it.
pub const MAX_FIELDS: usize = 200;

/// The registered feedback types of §7.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedbackType {
    /// Unsolicited mail or other abuse.
    Abuse,
    /// Fraud or phishing.
    Fraud,
    /// A virus in the message.
    Virus,
    /// Something else.
    Other,
    /// A type this crate does not know: set the report aside for a person.
    Unrecognized,
}

/// Why a message is not a feedback report that can be read. It holds nothing of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedbackError {
    /// Longer than [`MAX_MESSAGE`].
    TooLong,
    /// The MIME structure cannot be read.
    Mime,
    /// Not `multipart/report` with `report-type=feedback-report`: some other message, not a broken report.
    NotFeedbackReport,
    /// Not the three parts of §2: a text, `message/feedback-report`, and the message or its header section.
    Parts,
    /// The report part has a transfer encoding, or a part an unknown one.
    Encoding,
    /// The report part is not a block of header fields within the limits.
    Fields,
    /// A required field is absent.
    Missing(&'static str),
    /// A field that may appear once appears twice, or both `Arrival-Date` and `Received-Date` appear.
    Repeated(&'static str),
    /// A field's value does not follow its syntax.
    Invalid(&'static str),
}

impl fmt::Display for FeedbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("message too long for a feedback report"),
            Self::Mime => f.write_str("unreadable MIME structure"),
            Self::NotFeedbackReport => f.write_str("not a feedback report"),
            Self::Parts => f.write_str("a feedback report needs its three parts"),
            Self::Encoding => f.write_str("unusable transfer encoding in a feedback report"),
            Self::Fields => f.write_str("unreadable feedback report fields"),
            Self::Missing(name) => write!(f, "feedback report without {name}"),
            Self::Repeated(name) => write!(f, "feedback report with two of {name}"),
            Self::Invalid(name) => write!(f, "invalid {name} in a feedback report"),
        }
    }
}

impl core::error::Error for FeedbackError {}

/// What a report says. Text is as the reporter wrote it, unfolded; it holds no CR, LF or NUL.
#[derive(Clone, PartialEq, Eq)]
pub struct FeedbackReport {
    /// The kind of report.
    pub kind: FeedbackType,
    /// The `Feedback-Type` token itself.
    pub type_name: String,
    /// The software that made the report.
    pub user_agent: String,
    /// The `Version` of the format.
    pub version: u32,
    /// The `MAIL FROM` path of the reported message, without its angle brackets; empty for the null path.
    pub original_mail_from: Option<String>,
    /// The `RCPT TO` paths, without their angle brackets.
    pub original_rcpt_to: Vec<String>,
    /// The envelope identifier of the reported message.
    pub original_envelope_id: Option<String>,
    /// When the reported message arrived, in seconds since 1970 UTC.
    pub arrival_date: Option<i64>,
    /// The name of the reporting MTA.
    pub reporting_mta: Option<String>,
    /// The address the reported message came from.
    pub source_ip: Option<IpAddr>,
    /// How many incidents the report stands for: 1 unless it says otherwise.
    pub incidents: u32,
    /// Domains the reporter thinks matter.
    pub reported_domains: Vec<String>,
    /// URIs the reporter thinks matter. They may be dangerous to open.
    pub reported_uris: Vec<String>,
    /// The reporter's `Authentication-Results` values.
    pub authentication_results: Vec<String>,
    /// Whether [`Self::original`] is only the header section (`text/rfc822-headers`).
    pub headers_only: bool,
    /// The reported message, or its header section, as the report carries it.
    pub original: Vec<u8>,
}

/// Neither the reported message nor any address is shown.
impl fmt::Debug for FeedbackReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FeedbackReport")
            .field("kind", &self.kind)
            .field("version", &self.version)
            .field("incidents", &self.incidents)
            .field("recipients", &self.original_rcpt_to.len())
            .field("headers_only", &self.headers_only)
            .field("original_octets", &self.original.len())
            .finish_non_exhaustive()
    }
}

impl FeedbackReport {
    /// Read a message.
    ///
    /// # Errors
    ///
    /// See [`FeedbackError`].
    pub fn parse(message: &[u8]) -> Result<Self, FeedbackError> {
        if message.len() > MAX_MESSAGE {
            return Err(FeedbackError::TooLong);
        }
        let limits = EntityLimits {
            header: Limits::default(),
            max_depth: 4,
            max_parts: 32,
        };
        let entity = Entity::parse(message, &limits).map_err(|_| FeedbackError::Mime)?;
        let report_type = entity.content_type.parameters.get("report-type");
        if entity.content_type.essence() != "multipart/report"
            || !report_type.is_some_and(|p| p.value.eq_ignore_ascii_case(b"feedback-report"))
        {
            return Err(FeedbackError::NotFeedbackReport);
        }
        let [_, report, original] = entity.parts.as_slice() else {
            return Err(FeedbackError::Parts);
        };
        if !entity.closed || report.content_type.essence() != "message/feedback-report" {
            return Err(FeedbackError::Parts);
        }
        let headers_only = match original.content_type.essence().as_str() {
            "message/rfc822" => false,
            "text/rfc822-headers" => true,
            _ => return Err(FeedbackError::Parts),
        };
        if !report.encoding.is_identity() {
            return Err(FeedbackError::Encoding);
        }
        let original = original
            .decoded_body()
            .map_err(|_| FeedbackError::Encoding)?
            .data;
        fields::read(report.body, headers_only, original)
    }

    /// The header section of the reported message, to look for this host's signature, `Message-ID` or trace fields.
    ///
    /// # Errors
    ///
    /// [`HeaderError`] when the reporter's copy cannot be read as one.
    pub fn original_header(&self) -> Result<Header, HeaderError> {
        mxkit_message::header::parse(&self.original, &Limits::default()).map(|(header, _)| header)
    }
}
