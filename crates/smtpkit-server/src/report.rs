//! Delivery status notifications for mail that could not be sent on, or not yet (RFC 3464 in the `multipart/report`
//! of RFC 6522). RFC 5321 section 6.1: a failure after acceptance MUST be reported, to the return path, from `<>`.
//!
//! **No report leaves this host.** A report is put in the mailbox of the account that submitted the message, so a
//! forged return path reflects nothing, and nothing answers a report automatically from there.
//!
//! The report returns the header section of the message, or the whole message when a report of failure answers
//! `RET=FULL` (RFC 3461 section 4.3). Text from the other server is reduced to printable ASCII before it is
//! quoted.
//!
//! **Internationalised mail** (RFC 6533). A part that holds UTF-8 takes the media type made for it: the status part
//! `message/global-delivery-status` when an address in it is not ASCII, the returned part `message/global` or
//! `message/global-headers` when the header section of the message is UTF-8. A report of ASCII mail is as
//! RFC 3464 has it. The parts are sent 8 bit: a report is only ever put in a mailbox here.

use std::fmt::Write;
use std::fs::File;
use std::io;
use std::time::SystemTime;

use smtpkit::{ContentScan, MAX_TEXT_LINE, MailDsn, OriginalRecipient, Return};

use crate::spool;
use crate::trace::date_time;

/// Most octets of the original header section returned.
pub(crate) const MAX_HEADERS: usize = 64 * 1024;
/// Largest message returned whole; of a larger one the header section is (RFC 3461 section 6.2).
const MAX_FULL: usize = 10 << 20;
/// Most characters quoted from the other server.
const MAX_DIAGNOSTIC: usize = 500;

/// What happened to the recipients of one report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Given up on.
    Failed,
    /// Still being tried, and given up on at `until`.
    Delayed { until: SystemTime },
    /// Put in the mailbox here, as asked to be told.
    Delivered,
    /// Taken by a server that will not tell of its delivery, though that was asked for.
    Relayed,
}

/// What became of one recipient, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// The address, without angle brackets.
    pub recipient: String,
    /// The status of RFC 3463, such as `5.1.1`.
    pub status: String,
    /// The reply of the other server, or why there is none.
    pub diagnostic: Option<String>,
    /// `ORCPT`, when it was given.
    pub orcpt: Option<OriginalRecipient>,
}

/// Whether `text` starts as an SMTP reply does, which is what a `smtp` diagnostic code is (RFC 3461 section 9.2).
fn is_reply(text: &str) -> bool {
    matches!(
        text.as_bytes(),
        [b'2'..=b'5', b'0'..=b'9', b'0'..=b'9', b' ', ..]
    )
}

/// `text` on one line, its characters outside ASCII kept.
fn visible(text: &str) -> String {
    text.chars()
        .take(MAX_DIAGNOSTIC)
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// The `Original-Recipient` value, as the status part it goes into takes it: with `global`, a `utf-8` address is
/// written in UTF-8, and otherwise in its 7 bit form (RFC 6533 sections 3 and 4.1).
fn original_recipient(orcpt: &OriginalRecipient, global: bool) -> String {
    let kind = orcpt.address_type();
    if !kind.eq_ignore_ascii_case("utf-8") {
        format!("{kind}; {}", orcpt.address())
    } else if global {
        format!("{kind}; {}", visible(&orcpt.address()))
    } else {
        orcpt.ascii().replacen(';', "; ", 1)
    }
}

/// Whether the report of `failed` cannot be written in ASCII.
fn needs_global(failed: &[Failed]) -> bool {
    failed.iter().any(|f| {
        !f.recipient.is_ascii() || f.orcpt.as_ref().is_some_and(|o| !o.address().is_ascii())
    })
}

/// What a report is written from. Every string that is not a [`Failed::diagnostic`] comes from this server's own
/// settings or from an address it parsed.
#[derive(Debug, Clone, Copy)]
pub struct Report<'a> {
    /// This server.
    pub hostname: &'a str,
    /// Who a reply to the report reaches: the postmaster.
    pub postmaster: &'a str,
    /// What `MAIL` asked for.
    pub dsn: &'a MailDsn,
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

/// What has to be known of a message before it is returned whole, found a piece at a time.
struct Look {
    scan: ContentScan,
    boundary: Vec<u8>,
    /// The end of what has been looked at, where a boundary cut in two would start.
    tail: Vec<u8>,
    ascii: bool,
    holds: bool,
}

/// What is known of a message that goes back whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Whole {
    ascii: bool,
    /// Its header section is UTF-8 that is not all ASCII.
    utf8_header: bool,
}

impl Look {
    fn new(boundary: &str) -> Self {
        Self {
            scan: ContentScan::new(MAX_TEXT_LINE),
            boundary: boundary.into(),
            tail: Vec::new(),
            ascii: true,
            holds: false,
        }
    }

    fn push(&mut self, piece: &[u8]) {
        self.scan.push(piece);
        self.ascii &= piece.is_ascii();
        if !self.holds {
            self.tail.extend_from_slice(piece);
            let length = self.boundary.len();
            self.holds = self.tail.windows(length).any(|w| w == self.boundary);
            let keep = self.tail.len().min(length - 1);
            self.tail.drain(..self.tail.len() - keep);
        }
    }

    /// What it is, when it may be returned: it is text, and the boundary is not in it.
    fn finish(self) -> Option<Whole> {
        let info = self.scan.finish();
        (info.text.is_ok() && !self.holds).then_some(Whole {
            ascii: self.ascii,
            utf8_header: info.utf8_header,
        })
    }
}

/// The subject, the opening sentence, the `Action` value and the reason given where there is none.
fn wording(action: Action, hostname: &str) -> (&'static str, String, &'static str, &'static str) {
    match action {
        Action::Failed => (
            "Your message could not be delivered",
            format!(
                "The mail server {hostname} could not deliver your message.\r\n\
                 It has given up on these recipients:"
            ),
            "failed",
            "it could not be sent in time",
        ),
        Action::Delivered => (
            "Your message was delivered",
            format!("The mail server {hostname} delivered your message to these recipients:"),
            "delivered",
            "delivered",
        ),
        Action::Relayed => (
            "Your message was passed on",
            format!(
                "The mail server {hostname} passed your message on. You asked to be told when it is delivered,\r\n\
                 and the next server does not tell, for these recipients:"
            ),
            "relayed",
            "passed on",
        ),
        Action::Delayed { until } => (
            "Your message is still waiting to be delivered",
            format!(
                "The mail server {hostname} has not yet delivered your message. You need not send it again:\r\n\
                 it is tried until {}, for these recipients:",
                date_time(until)
            ),
            "delayed",
            "no answer yet",
        ),
    }
}

impl Report<'_> {
    fn boundary(&self) -> String {
        format!("report-{}", self.id)
    }

    /// Only a failure may bring the whole message back, and only when `RET=FULL` asks and it is not too long.
    fn asks_whole(&self, action: Action, length: u64) -> bool {
        action == Action::Failed && self.dsn.ret == Some(Return::Full) && length <= MAX_FULL as u64
    }

    /// Whether the original, in `file`, goes back whole; if so, what it is.
    pub(crate) fn whole(&self, action: Action, file: &File) -> io::Result<Option<Whole>> {
        if !self.asks_whole(action, file.metadata()?.len()) {
            return Ok(None);
        }
        let mut look = Look::new(&self.boundary());
        spool::pieces(file, |piece| {
            look.push(piece);
            Ok(())
        })?;
        Ok(look.finish())
    }

    /// The report, a whole message with CRLF line ends, saying that `action` befell each of `failed`.
    #[must_use]
    pub fn write(&self, action: Action, failed: &[Failed]) -> Vec<u8> {
        let whole = self
            .asks_whole(action, self.original.len() as u64)
            .then(|| {
                let mut look = Look::new(&self.boundary());
                look.push(self.original);
                look.finish()
            })
            .flatten();
        let (mut out, after) = self.around(action, failed, whole);
        if whole.is_some() {
            out.extend_from_slice(self.original);
        }
        out.extend_from_slice(&after);
        out
    }

    /// The fields of the status part that are about one recipient each, `word` being what `action` is called there.
    fn recipient_fields(&self, text: &mut String, action: Action, failed: &[Failed], global: bool) {
        let (.., word, _) = wording(action, self.hostname);
        let quoted = if global { visible } else { printable };
        for f in failed {
            text.push_str("\r\n");
            if let Some(orcpt) = &f.orcpt {
                let _ = write!(
                    text,
                    "Original-Recipient: {}\r\n",
                    original_recipient(orcpt, global)
                );
            }
            let kind = if f.recipient.is_ascii() {
                "rfc822"
            } else {
                "utf-8"
            };
            let _ = write!(
                text,
                "Final-Recipient: {kind}; {}\r\nAction: {word}\r\nStatus: {}\r\n",
                quoted(&f.recipient),
                f.status,
            );
            if let Some(diagnostic) = f.diagnostic.as_ref().filter(|d| is_reply(d)) {
                // Not every report knows which server said it.
                if !self.smarthost.is_empty() {
                    let _ = write!(text, "Remote-MTA: dns; {}\r\n", printable(self.smarthost));
                }
                let _ = write!(text, "Diagnostic-Code: smtp; {}\r\n", printable(diagnostic));
            }
            if let Action::Delayed { until } = action {
                let _ = write!(text, "Will-Retry-Until: {}\r\n", date_time(until));
            }
        }
    }

    /// The report cut where the whole original goes, when it is to: `whole` says so, and what it is.
    /// Otherwise the header section of `original` is returned, and is part of the first half.
    pub(crate) fn around(
        &self,
        action: Action,
        failed: &[Failed],
        whole: Option<Whole>,
    ) -> (Vec<u8>, Vec<u8>) {
        let Self {
            hostname,
            postmaster,
            to,
            id,
            ..
        } = *self;
        let boundary = self.boundary();
        let date = date_time(self.now);
        let (subject, said, _, none) = wording(action, hostname);
        let returned = if whole.is_none() {
            headers(self.original)
        } else {
            &[]
        };
        let utf8_header = whole.map_or_else(
            || {
                let mut scan = ContentScan::new(MAX_TEXT_LINE);
                scan.push(returned);
                scan.finish().utf8_header
            },
            |w| w.utf8_header,
        );
        let global = needs_global(failed);
        let encoding = "\r\nContent-Transfer-Encoding: 8bit";
        let report_encoding = if global || utf8_header { encoding } else { "" };
        let (charset, quoted): (_, fn(&str) -> String) = if global {
            ("utf-8", visible)
        } else {
            ("us-ascii", printable)
        };
        let text_encoding = if global { encoding } else { "" };
        let status_type = if global {
            "message/global-delivery-status"
        } else {
            "message/delivery-status"
        };
        let mut text = format!(
            "From: Mail Delivery <{postmaster}>\r\n\
             To: <{to}>\r\n\
             Subject: {subject}\r\n\
             Date: {date}\r\n\
             Message-ID: <{id}@{hostname}>\r\n\
             Auto-Submitted: auto-replied\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=delivery-status;\r\n\
             \tboundary=\"{boundary}\"{report_encoding}\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: text/plain; charset={charset}{text_encoding}\r\n\
             \r\n\
             {said}\r\n\r\n"
        );
        for f in failed {
            let why = f.diagnostic.as_deref().map(printable);
            let why = why.unwrap_or_else(|| none.into());
            let _ = write!(text, "  {}\r\n    {why}\r\n", quoted(&f.recipient));
        }
        let _ = write!(
            text,
            "\r\n--{boundary}\r\n\
             Content-Type: {status_type}{text_encoding}\r\n\
             \r\n\
             Reporting-MTA: dns; {hostname}\r\n"
        );
        if let Some(envid) = &self.dsn.envid {
            let _ = write!(text, "Original-Envelope-Id: {}\r\n", envid.decoded());
        }
        self.recipient_fields(&mut text, action, failed, global);
        let kind = match whole {
            None if utf8_header => "message/global-headers",
            None => "text/rfc822-headers",
            Some(_) if utf8_header => "message/global",
            Some(_) => "message/rfc822",
        };
        let eight_bit = if utf8_header || whole.is_some_and(|w| !w.ascii) {
            encoding
        } else {
            ""
        };
        let _ = write!(
            text,
            "\r\n--{boundary}\r\nContent-Type: {kind}{eight_bit}\r\n\r\n"
        );
        let mut before = text.into_bytes();
        before.extend_from_slice(returned);
        (before, format!("\r\n--{boundary}--\r\n").into_bytes())
    }
}
