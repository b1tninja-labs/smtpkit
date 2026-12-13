//! Delivery status notifications for mail that could not be sent on (RFC 3464 in the `multipart/report` of RFC
//! 6522). RFC 5321 section 6.1: a failure after acceptance MUST be reported, to the return path, from `<>`.
//!
//! The report returns the header section of the message, not its body. Text from the other server is reduced to
//! printable ASCII before it is quoted.

use std::fmt::Write;
use std::time::SystemTime;

use crate::trace::date_time;

/// Most octets of the original header section returned.
const MAX_HEADERS: usize = 64 * 1024;
/// Most characters quoted from the other server.
const MAX_DIAGNOSTIC: usize = 500;

/// Why one recipient was given up on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// The address, without angle brackets.
    pub recipient: String,
    /// The status of RFC 3463, such as `5.1.1`.
    pub status: String,
    /// The reply of the other server, when it gave one.
    pub diagnostic: Option<String>,
}

/// What a report is written from. Every string that is not a [`Failed::diagnostic`] comes from this server's own
/// settings or from an address it parsed.
#[derive(Debug, Clone, Copy)]
pub struct Report<'a> {
    /// This server.
    pub hostname: &'a str,
    /// Who a reply to the report reaches: the postmaster.
    pub postmaster: &'a str,
    /// The return path of the original message, which the report is addressed to.
    pub to: &'a str,
    /// The server the mail was to go through.
    pub smarthost: &'a str,
    /// A name for this report, unique and an atom.
    pub id: &'a str,
    /// The original message.
    pub original: &'a [u8],
    /// When the report is made.
    pub now: SystemTime,
}

fn printable(text: &str) -> String {
    text.chars()
        .take(MAX_DIAGNOSTIC)
        .map(|c| if matches!(c, ' '..='~') { c } else { '?' })
        .collect()
}

/// The header section of `content`, at most [`MAX_HEADERS`] octets, cut at a line end.
fn headers(content: &[u8]) -> &[u8] {
    let end = content
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(content.len(), |at| at + 2);
    let section = &content[..end];
    if section.len() <= MAX_HEADERS {
        return section;
    }
    let cut = &section[..MAX_HEADERS];
    cut.iter()
        .rposition(|&b| b == b'\n')
        .map_or(&[], |at| &cut[..=at])
}

impl Report<'_> {
    /// The report, a whole message with CRLF line ends, for `failed`.
    #[must_use]
    pub fn write(&self, failed: &[Failed]) -> Vec<u8> {
        let Self {
            hostname,
            postmaster,
            to,
            smarthost,
            id,
            ..
        } = *self;
        let boundary = format!("report-{id}");
        let date = date_time(self.now);
        let mut text = format!(
            "From: Mail Delivery <{postmaster}>\r\n\
             To: <{to}>\r\n\
             Subject: Your message could not be delivered\r\n\
             Date: {date}\r\n\
             Message-ID: <{id}@{hostname}>\r\n\
             Auto-Submitted: auto-replied\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=delivery-status;\r\n\
             \tboundary=\"{boundary}\"\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: text/plain; charset=us-ascii\r\n\
             \r\n\
             The mail server {hostname} could not deliver your message.\r\n\
             It has given up on these recipients:\r\n\r\n"
        );
        for f in failed {
            let why = f.diagnostic.as_deref().map(printable);
            let why = why.unwrap_or_else(|| "it could not be sent in time".into());
            let _ = write!(text, "  {}\r\n    {why}\r\n", printable(&f.recipient));
        }
        let _ = write!(
            text,
            "\r\n--{boundary}\r\n\
             Content-Type: message/delivery-status\r\n\
             \r\n\
             Reporting-MTA: dns; {hostname}\r\n"
        );
        for f in failed {
            let _ = write!(
                text,
                "\r\nFinal-Recipient: rfc822; {}\r\nAction: failed\r\nStatus: {}\r\n",
                printable(&f.recipient),
                f.status,
            );
            if let Some(diagnostic) = &f.diagnostic {
                let _ = write!(
                    text,
                    "Remote-MTA: dns; {smarthost}\r\nDiagnostic-Code: smtp; {}\r\n",
                    printable(diagnostic)
                );
            }
        }
        let _ = write!(
            text,
            "\r\n--{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n"
        );
        let mut out = text.into_bytes();
        out.extend_from_slice(headers(self.original));
        out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        out
    }
}
