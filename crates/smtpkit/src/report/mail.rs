//! The message a report travels in: a human readable part and the report as an attachment.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use mxkit::message::header::{Text, write_field};
use mxkit::message::mime::compose_content_type;
use mxkit::message::multipart::compose;
use mxkit::message::transfer::encode_base64;

use crate::report::address::{Address, is_dot_atom};
use crate::report::time::rfc5322_date;

/// The most recipients of one message.
const MAX_TO: usize = 32;

/// Why a message could not be composed. It holds nothing of what was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComposeError {
    /// There is no recipient, or there are too many.
    Recipients,
    /// The date is past the year 9999.
    Date,
    /// The message identifier is not `dot-atom@dot-atom`.
    MessageId,
    /// The file name holds more than letters, digits, `.`, `-`, `_` and `!`.
    FileName,
    /// The MIME boundary is not one the grammar allows, or occurs in a part.
    Boundary,
    /// A header field value holds a control character or cannot be folded.
    Field,
}

impl fmt::Display for ComposeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Recipients => "no recipient, or too many",
            Self::Date => "date out of range",
            Self::MessageId => "invalid message identifier",
            Self::FileName => "invalid attachment file name",
            Self::Boundary => "unusable MIME boundary",
            Self::Field => "invalid header field value",
        })
    }
}

impl core::error::Error for ComposeError {}

/// The report itself.
#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    /// The media type, such as `application/gzip`.
    pub media_type: &'a str,
    /// The file name.
    pub file_name: &'a str,
    /// The octets, sent in base64.
    pub content: &'a [u8],
}

/// A report message.
pub struct ReportMail<'a> {
    /// The author.
    pub from: &'a Address,
    /// Who it goes to.
    pub to: &'a [Address],
    /// Now, in seconds since 1970 UTC.
    pub date: u64,
    /// The message identifier, without angle brackets; unique, and the caller's.
    pub message_id: &'a str,
    /// The `Subject`.
    pub subject: &'a str,
    /// Further header fields, such as `TLS-Report-Domain`.
    pub fields: &'a [(&'a str, &'a str)],
    /// The `report-type` of a `multipart/report`; without one the message is `multipart/mixed`.
    pub report_type: Option<&'a str>,
    /// The text of the first part: US-ASCII lines ending with CRLF.
    pub explanation: &'a str,
    /// The report.
    pub attachment: Attachment<'a>,
    /// A MIME boundary that nothing else uses; a random one.
    pub boundary: &'a str,
}

fn field(out: &mut Vec<u8>, name: &str, value: &str) -> Result<(), ComposeError> {
    write_field(out, name, value, Text::Ascii).map_err(|_| ComposeError::Field)
}

fn content_type(media_type: &str, parameters: &[(&str, &str)]) -> Result<String, ComposeError> {
    compose_content_type(media_type, parameters).map_err(|_| ComposeError::Field)
}

impl ReportMail<'_> {
    /// The whole message, with CRLF line ends. Signing it is the sender's part, and a report that is not signed is
    /// ignored (RFC 8460 §3) or not trusted (RFC 9990 §3.5.2).
    ///
    /// # Errors
    ///
    /// See [`ComposeError`].
    pub fn compose(&self) -> Result<Vec<u8>, ComposeError> {
        if self.to.is_empty() || self.to.len() > MAX_TO {
            return Err(ComposeError::Recipients);
        }
        let date = rfc5322_date(self.date).ok_or(ComposeError::Date)?;
        let (left, right) = self
            .message_id
            .split_once('@')
            .ok_or(ComposeError::MessageId)?;
        if !is_dot_atom(left) || !is_dot_atom(right) || self.message_id.len() > 900 {
            return Err(ComposeError::MessageId);
        }
        let name = self.attachment.file_name;
        if name.is_empty()
            || name.len() > 900
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_!".contains(&b))
        {
            return Err(ComposeError::FileName);
        }

        let mut text = Vec::new();
        field(&mut text, "Content-Type", "text/plain; charset=us-ascii")?;
        field(&mut text, "Content-Transfer-Encoding", "7bit")?;
        text.extend_from_slice(b"\r\n");
        text.extend_from_slice(self.explanation.as_bytes());

        let mut attached = Vec::new();
        let media_type = content_type(self.attachment.media_type, &[])?;
        field(&mut attached, "Content-Type", &media_type)?;
        field(&mut attached, "Content-Transfer-Encoding", "base64")?;
        // Written plainly rather than in RFC 2231 sections: a long name stays within one line of 998 octets.
        let disposition = format!("attachment; filename=\"{name}\"");
        field(&mut attached, "Content-Disposition", &disposition)?;
        attached.extend_from_slice(b"\r\n");
        attached.extend_from_slice(&encode_base64(self.attachment.content));

        let body =
            compose(&[&text, &attached], self.boundary).map_err(|_| ComposeError::Boundary)?;
        let outer = match self.report_type {
            Some(report_type) => content_type(
                "multipart/report",
                &[("report-type", report_type), ("boundary", self.boundary)],
            )?,
            None => content_type("multipart/mixed", &[("boundary", self.boundary)])?,
        };

        let mut out = Vec::with_capacity(body.len() + 1024);
        field(&mut out, "From", self.from.as_str())?;
        let to: Vec<&str> = self.to.iter().map(Address::as_str).collect();
        field(&mut out, "To", &to.join(", "))?;
        field(&mut out, "Date", &date)?;
        field(&mut out, "Message-ID", &format!("<{}>", self.message_id))?;
        field(&mut out, "Subject", self.subject)?;
        for (name, value) in self.fields {
            field(&mut out, name, value)?;
        }
        field(&mut out, "MIME-Version", "1.0")?;
        field(&mut out, "Content-Type", &outer)?;
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&body);
        Ok(out)
    }
}
