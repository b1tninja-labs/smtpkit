//! Trace fields and loop detection (RFC 5321 sections 4.4 and 6.3). No clock is read: the caller passes the time.
//!
//! Dates are written in universal time with the offset `+0000`. Section 4.4 prefers local time "when feasible";
//! the standard library gives no local offset.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use mxkit::message::header::{self, Limits};
use smtpkit::dmarc::{AddressField, check_address_field};
use smtpkit::{Domain, Mailbox};

/// A message with this many `Received` fields is taken to be looping (RFC 5321 section 6.3).
const MAX_HOPS: usize = 100;
/// Longest mailbox inside a path of 256 octets (RFC 5321 section 4.5.3.1.3).
const MAX_MAILBOX: usize = 254;
/// Longest queue identifier written.
const MAX_ID: usize = 128;
/// Where a field is folded (RFC 5322 section 2.1.1).
const WIDTH: usize = 78;

/// 1900-01-01T00:00:00Z: RFC 5322 section 3.3 has no earlier year.
const EARLIEST: i64 = -2_208_988_800;
/// 9999-12-31T23:59:59Z.
const LATEST: i64 = 253_402_300_799;

/// What the trace fields of one received message say.
///
/// Every string may come from the client. One that does not have the syntax its place needs is left out or
/// replaced, never copied.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // Independent facts.
pub struct TraceInfo<'a> {
    /// The name given with `EHLO` or `HELO`.
    pub helo: &'a str,
    /// The address of the peer, from the connection.
    pub peer: IpAddr,
    /// This server's name.
    pub hostname: &'a str,
    /// The client greeted with `EHLO`.
    pub extended: bool,
    /// The message was handed over with LMTP (RFC 2033).
    pub lmtp: bool,
    /// The message arrived inside TLS.
    pub tls: bool,
    /// The client authenticated with `AUTH`.
    pub authenticated: bool,
    /// `MAIL` carried `SMTPUTF8` (RFC 6531).
    pub smtputf8: bool,
    /// The TLS cipher suite, as its registered name or `0x` and four hex digits (RFC 8314 section 4.3).
    pub cipher: Option<&'a str>,
    /// The queue identifier: an atom.
    pub id: &'a str,
    /// The reverse path without angle brackets; `None` is the null path `<>`.
    pub return_path: Option<&'a str>,
    /// The recipient, only when there is exactly one; without angle brackets.
    pub recipient: Option<&'a str>,
    /// When the message was received.
    pub now: SystemTime,
}

/// The `Return-Path` and `Received` fields to put in front of a message on final delivery, each line ended with
/// CRLF.
///
/// A return path that is not a mailbox is written as `<>`, so that nothing is ever sent to it.
#[must_use]
pub fn trace_fields(info: &TraceInfo) -> Vec<u8> {
    let mut out = String::new();
    let path = info.return_path.filter(|p| is_mailbox(p)).unwrap_or("");
    field(&mut out, "Return-Path:", &[format!("<{path}>")]);
    let mut out = out.into_bytes();
    out.extend_from_slice(&received_field(info));
    out
}

/// The `Received` field alone, for a message that is sent on: `Return-Path` belongs to final delivery only (RFC 5321
/// section 4.4).
#[must_use]
pub fn received_field(info: &TraceInfo) -> Vec<u8> {
    let mut out = String::new();
    // RFC 5321 section 4.1.3. A dual-stack listener reports an IPv4 peer as a mapped IPv6 address.
    let literal = match info.peer.to_canonical() {
        IpAddr::V4(a) => format!("[{a}]"),
        IpAddr::V6(a) => format!("[IPv6:{a}]"),
    };
    let helo = if Domain::parse(info.helo).is_ok() {
        info.helo
    } else {
        &literal
    };
    let hostname = if Domain::parse(info.hostname).is_ok() {
        info.hostname
    } else {
        "unknown.invalid"
    };
    // RFC 3848 section 1: S is added inside TLS and A after authentication. There is no such name for HELO.
    let protocol = match (info.lmtp, info.extended, info.tls, info.authenticated) {
        (true, _, false, false) => "LMTP",
        (true, _, true, false) => "LMTPS",
        (true, _, false, true) => "LMTPA",
        (true, _, true, true) => "LMTPSA",
        (false, false, ..) => "SMTP",
        (false, true, false, false) => "ESMTP",
        (false, true, true, false) => "ESMTPS",
        (false, true, false, true) => "ESMTPA",
        (false, true, true, true) => "ESMTPSA",
    };
    // RFC 6531 sections 3.7.3 and 4.3: the names of a transaction that used SMTPUTF8. It takes a parameter on
    // `MAIL`, so there is none after `HELO`.
    let utf8 = info.smtputf8 && (info.lmtp || info.extended);
    let protocol = match protocol.strip_prefix('E').unwrap_or(protocol) {
        rest if utf8 => format!("UTF8{rest}"),
        _ => protocol.into(),
    };

    let mut clauses = vec![
        format!("from {helo}"),
        format!("({literal})"),
        format!("by {hostname}"),
        format!("with {protocol}"),
    ];
    if is_atom(info.id) {
        clauses.push(format!("id {}", info.id));
    }
    if let Some(to) = info.recipient.filter(|r| is_mailbox(r)) {
        clauses.push(format!("for <{to}>"));
    }
    // RFC 8314 section 4.3: the suite, as an additional clause after `for`.
    if let Some(suite) = info.cipher.filter(|s| info.tls && is_atom(s)) {
        clauses.push(format!("tls {suite}"));
    }
    if let Some(last) = clauses.last_mut() {
        last.push(';');
    }
    clauses.push(date_time(info.now));
    field(&mut out, "Received:", &clauses);
    out.into_bytes()
}

/// Whether `text` is a mailbox that can stand in a header line. Under SMTPUTF8 the address syntax admits any
/// character above ASCII; the ones some readers take for a line break are refused here.
fn is_mailbox(text: &str) -> bool {
    text.len() <= MAX_MAILBOX
        && !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        && Mailbox::parse_with(text, true).is_ok()
}

/// `Atom` of RFC 5322 section 3.2.3.
fn is_atom(text: &str) -> bool {
    (1..=MAX_ID).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
}

/// Write a field, folding between pieces only, so that no piece is ever split.
fn field(out: &mut String, name: &str, pieces: &[String]) {
    out.push_str(name);
    let mut column = name.len();
    for (index, piece) in pieces.iter().enumerate() {
        if index > 0 && column + 1 + piece.len() > WIDTH {
            out.push_str("\r\n\t");
            column = 1;
        } else {
            out.push(' ');
            column += 1;
        }
        out.push_str(piece);
        column += piece.len();
    }
    out.push_str("\r\n");
}

/// `date-time` of RFC 5322 section 3.3, in universal time. A time outside years 1900 to 9999 is clamped.
pub(crate) fn date_time(now: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Whole seconds since 1970, rounded down on both sides of it.
    let seconds = match now.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => {
            let d = e.duration();
            let whole = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            -whole - i64::from(d.subsec_nanos() > 0)
        }
    }
    .clamp(EARLIEST, LATEST);
    let days = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);

    // The proleptic Gregorian calendar in eras of 400 years, counted from 1 March so that a leap day is last.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * from_march + 2) / 5 + 1;
    let month = if from_march < 10 {
        from_march + 3
    } else {
        from_march - 9
    };
    let year = era * 400 + year_of_era + i64::from(month <= 2);

    let index = |n: i64| usize::try_from(n).unwrap_or(0);
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} +0000",
        // 1 January 1970 was a Thursday.
        DAYS[index((days + 4).rem_euclid(7))],
        MONTHS[index(month - 1)],
        time / 3600,
        time / 60 % 60,
        time % 60,
    )
}

/// The `Message-ID` field a submission server adds to a message that has none (RFC 6409 section 8.3). `None` when
/// there is one, or when the header section cannot be read, since adding to it could then make it worse. `id` and
/// `hostname` must be an atom and a domain.
#[must_use]
pub fn missing_message_id(content: &[u8], id: &str, hostname: &str) -> Option<String> {
    let (header, _) = header::parse(content, &Limits::default()).ok()?;
    let has_one = header.get_all("Message-ID").next().is_some();
    (!has_one && is_atom(id) && Domain::parse(hostname).is_ok())
        .then(|| format!("Message-ID: <{id}@{hostname}>\r\n"))
}

/// The fields of RFC 5322 sections 3.6.2, 3.6.3, 3.6.6 and 4.5 that hold addresses, and
/// `Disposition-Notification-To`.
const ADDRESS_FIELDS: [&str; 13] = [
    "From",
    "Sender",
    "Reply-To",
    "To",
    "Cc",
    "Bcc",
    "Resent-From",
    "Resent-Sender",
    "Resent-Reply-To",
    "Resent-To",
    "Resent-Cc",
    "Resent-Bcc",
    "Disposition-Notification-To",
];

/// Why the address fields of a submitted message do not let it be taken (RFC 6409 section 4.2), as the text of a 554
/// reply. A header section or an address field that cannot be read is refused too: whether its domains are qualified
/// cannot be told, and this server adds to what it submits.
#[must_use]
pub fn unqualified_address(content: &[u8]) -> Option<&'static str> {
    let Ok((header, _)) = header::parse(content, &Limits::default()) else {
        return Some("5.6.0 The header section cannot be read");
    };
    for field in header.fields() {
        if !ADDRESS_FIELDS.iter().any(|name| field.is(name)) {
            continue;
        }
        match check_address_field(&field.unfolded()) {
            AddressField::Qualified => {}
            AddressField::Unqualified => {
                return Some("5.6.0 Addresses in the header need fully qualified domains");
            }
            AddressField::Unreadable => return Some("5.6.0 An address field cannot be read"),
        }
    }
    None
}

/// Whether a message has already passed through so many servers that it is looping: 100 or more `Received`
/// fields in its header section (RFC 5321 section 6.3). `content` is the message as received, before this
/// server adds its own field.
///
/// A header section the parser refuses (no colon on a line, too long, too many fields) is neither refused nor
/// waved through: ordinary broken mail must not bounce as a loop, and one bad line must not hide a loop. Its
/// lines up to the first empty one are then counted directly.
#[must_use]
pub fn too_many_hops(content: &[u8]) -> bool {
    let hops = match header::parse(content, &Limits::default()) {
        Ok((header, _)) => header.get_all("Received").count(),
        Err(_) => content
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .take_while(|line| !line.is_empty())
            .filter(|line| is_received(line))
            .take(MAX_HOPS)
            .count(),
    };
    hops >= MAX_HOPS
}

/// Whether a line starts a `Received` field; white space may precede the colon (RFC 5322 section 4.5.8).
fn is_received(line: &[u8]) -> bool {
    line.split_at_checked(8).is_some_and(|(name, rest)| {
        name.eq_ignore_ascii_case(b"received")
            && rest.iter().find(|&&b| b != b' ' && b != b'\t') == Some(&b':')
    })
}
