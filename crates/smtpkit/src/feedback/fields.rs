//! The fields of the `message/feedback-report` part (§3).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mxkit::message::date::parse_date_time;
use mxkit::message::header::{Header, Limits, parse};

use crate::feedback::{FeedbackError, FeedbackReport, FeedbackType, MAX_FIELDS, MAX_FIELDS_PART};

/// A value as text, with no control character but tab.
fn text(value: Vec<u8>, name: &'static str) -> Result<String, FeedbackError> {
    String::from_utf8(value)
        .ok()
        .filter(|v| !v.chars().any(|c| c.is_control() && c != '\t'))
        .ok_or(FeedbackError::Invalid(name))
}

/// Every value of a field.
fn all(header: &Header, name: &'static str) -> Result<Vec<String>, FeedbackError> {
    header
        .get_all(name)
        .map(|field| text(field.value(), name))
        .collect()
}

/// The value of a field that may appear once.
fn once(header: &Header, name: &'static str) -> Result<Option<String>, FeedbackError> {
    header
        .get_unique(name)
        .map_err(|_| FeedbackError::Repeated(name))?
        .map(|field| text(field.value(), name))
        .transpose()
}

fn required(header: &Header, name: &'static str) -> Result<String, FeedbackError> {
    once(header, name)?.ok_or(FeedbackError::Missing(name))
}

/// The value without its comments (RFC 5322 §3.2.2) and the white space around it.
fn uncommented(value: &str, name: &'static str) -> Result<String, FeedbackError> {
    let mut out = String::new();
    let (mut depth, mut quoted, mut escaped) = (0_usize, false, false);
    for c in value.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' && (quoted || depth > 0) {
            escaped = true;
        } else if c == '"' && depth == 0 {
            quoted = !quoted;
        } else if c == '(' && !quoted {
            depth += 1;
            continue;
        } else if c == ')' && !quoted {
            depth = depth.checked_sub(1).ok_or(FeedbackError::Invalid(name))?;
            if depth == 0 {
                out.push(' ');
            }
            continue;
        }
        if depth == 0 {
            out.push(c);
        }
    }
    if depth > 0 || quoted || escaped {
        return Err(FeedbackError::Invalid(name));
    }
    Ok(out.trim_matches([' ', '\t']).into())
}

/// A reverse or forward path. The angle brackets of RFC 5321 §4.1.2 are taken off where they are there.
fn path(value: &str, name: &'static str) -> Result<String, FeedbackError> {
    let value = uncommented(value, name)?;
    match value.strip_prefix('<') {
        Some(rest) => rest
            .strip_suffix('>')
            .map(String::from)
            .ok_or(FeedbackError::Invalid(name)),
        None if value.is_empty() => Err(FeedbackError::Invalid(name)),
        None => Ok(value),
    }
}

/// A decimal number of digits only that fits 32 bits.
fn number(value: &str, name: &'static str) -> Result<u32, FeedbackError> {
    let value = uncommented(value, name)?;
    Some(value)
        .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse().ok())
        .ok_or(FeedbackError::Invalid(name))
}

/// An address literal of RFC 5321 §4.1.3 without brackets; an IPv6 address without its tag is taken too.
fn address(value: &str) -> Result<IpAddr, FeedbackError> {
    let value = uncommented(value, "Source-IP")?;
    let parsed = match value.get(..5) {
        Some(tag) if tag.eq_ignore_ascii_case("IPv6:") => {
            value[5..].parse::<Ipv6Addr>().map(IpAddr::V6).ok()
        }
        _ => value
            .parse::<Ipv4Addr>()
            .map(IpAddr::V4)
            .or_else(|_| value.parse::<Ipv6Addr>().map(IpAddr::V6))
            .ok(),
    };
    parsed.ok_or(FeedbackError::Invalid("Source-IP"))
}

/// A MIME `token` (RFC 2045 §5.1).
fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

pub(crate) fn read(
    body: &[u8],
    headers_only: bool,
    original: Vec<u8>,
) -> Result<FeedbackReport, FeedbackError> {
    let limits = Limits {
        max_section: MAX_FIELDS_PART,
        max_fields: MAX_FIELDS,
        ..Limits::default()
    };
    if body.len() > MAX_FIELDS_PART {
        return Err(FeedbackError::Fields);
    }
    let (header, rest) = parse(body, &limits).map_err(|_| FeedbackError::Fields)?;
    // The fields are one block: only empty lines may follow it.
    if !rest.iter().all(|&b| b == b'\r' || b == b'\n') {
        return Err(FeedbackError::Fields);
    }

    let type_name = uncommented(&required(&header, "Feedback-Type")?, "Feedback-Type")?;
    if !is_token(&type_name) {
        return Err(FeedbackError::Invalid("Feedback-Type"));
    }
    let kind = match type_name.to_ascii_lowercase().as_str() {
        "abuse" => FeedbackType::Abuse,
        "fraud" => FeedbackType::Fraud,
        "virus" => FeedbackType::Virus,
        "other" => FeedbackType::Other,
        _ => FeedbackType::Unrecognized,
    };
    let user_agent = required(&header, "User-Agent")?;
    if user_agent.is_empty() {
        return Err(FeedbackError::Invalid("User-Agent"));
    }
    let version = number(&required(&header, "Version")?, "Version")?;
    if version == 0 {
        return Err(FeedbackError::Invalid("Version"));
    }

    let arrived = once(&header, "Arrival-Date")?;
    let received = once(&header, "Received-Date")?;
    if arrived.is_some() && received.is_some() {
        return Err(FeedbackError::Repeated("Arrival-Date"));
    }
    let arrival_date = arrived
        .or(received)
        .map(|v| {
            parse_date_time(v.as_bytes())
                .map(|d| d.unix_seconds())
                .map_err(|_| FeedbackError::Invalid("Arrival-Date"))
        })
        .transpose()?;
    let reporting_mta = once(&header, "Reporting-MTA")?
        .map(|v| {
            let v = uncommented(&v, "Reporting-MTA")?;
            v.split_once(';')
                .map(|(_, name)| String::from(name.trim_matches([' ', '\t'])))
                .filter(|name| !name.is_empty())
                .ok_or(FeedbackError::Invalid("Reporting-MTA"))
        })
        .transpose()?;

    Ok(FeedbackReport {
        kind,
        type_name,
        user_agent,
        version,
        original_mail_from: once(&header, "Original-Mail-From")?
            .map(|v| path(&v, "Original-Mail-From"))
            .transpose()?,
        original_rcpt_to: all(&header, "Original-Rcpt-To")?
            .iter()
            .map(|v| path(v, "Original-Rcpt-To"))
            .collect::<Result<_, _>>()?,
        original_envelope_id: once(&header, "Original-Envelope-Id")?,
        arrival_date,
        reporting_mta,
        source_ip: once(&header, "Source-IP")?
            .map(|v| address(&v))
            .transpose()?,
        incidents: once(&header, "Incidents")?
            .map(|v| number(&v, "Incidents"))
            .transpose()?
            .unwrap_or(1),
        reported_domains: all(&header, "Reported-Domain")?
            .iter()
            .map(|v| uncommented(v, "Reported-Domain"))
            .collect::<Result<_, _>>()?,
        reported_uris: all(&header, "Reported-URI")?,
        authentication_results: all(&header, "Authentication-Results")?,
        headers_only,
        original,
    })
}
