//! Presentation-format names to and from wire names.

use std::net::IpAddr;

use dnskit::wire::{MAX_NAME_LEN, Name};
use smtpkit_lookup::LookupError;

/// Read a presentation-format name, with the `\X` and `\DDD` escapes of RFC 1035 5.1. The empty string, a control
/// character, a non-ASCII character (a caller converts to A-labels first), an empty label and anything over the wire
/// limits are refused.
pub(crate) fn parse(text: &str) -> Result<Name, LookupError> {
    if text == "." {
        return Ok(Name::root());
    }
    // Every octet of a name takes at most four characters, so nothing longer can fit and nothing is allocated for it.
    if text.len() > 4 * MAX_NAME_LEN {
        return Err(LookupError::BadName);
    }
    let mut labels = Vec::new();
    let mut label = Vec::new();
    let mut octets = text.bytes();
    while let Some(octet) = octets.next() {
        match octet {
            b'.' => labels.push(std::mem::take(&mut label)),
            b'\\' => label.push(escaped(&mut octets)?),
            0x20..=0x7e => label.push(octet),
            _ => return Err(LookupError::BadName),
        }
    }
    // A trailing dot has already closed the last label.
    if !label.is_empty() {
        labels.push(label);
    }
    if labels.is_empty() {
        return Err(LookupError::BadName);
    }
    Name::from_labels(labels).map_err(|_| LookupError::BadName)
}

fn escaped(octets: &mut impl Iterator<Item = u8>) -> Result<u8, LookupError> {
    let first = octets.next().ok_or(LookupError::BadName)?;
    if !first.is_ascii_digit() {
        return match first {
            0x20..=0x7e => Ok(first),
            _ => Err(LookupError::BadName),
        };
    }
    let mut value = u32::from(first - b'0');
    for _ in 0..2 {
        let digit = octets
            .next()
            .filter(u8::is_ascii_digit)
            .ok_or(LookupError::BadName)?;
        value = value * 10 + u32::from(digit - b'0');
    }
    u8::try_from(value).map_err(|_| LookupError::BadName)
}

/// A wire name as text, without the trailing dot except for the root.
pub(crate) fn text(name: &Name) -> String {
    let mut text = name.to_string();
    if !name.is_root() {
        text.pop();
    }
    text
}

/// The name under `in-addr.arpa` (RFC 1035 3.5) or `ip6.arpa` (RFC 3596 2.5) that holds an address's `PTR` records.
pub(crate) fn reverse(address: IpAddr) -> Result<Name, LookupError> {
    let labels: Vec<String> = match address {
        IpAddr::V4(v4) => v4
            .octets()
            .iter()
            .rev()
            .map(ToString::to_string)
            .chain(["in-addr".into(), "arpa".into()])
            .collect(),
        IpAddr::V6(v6) => v6
            .octets()
            .iter()
            .rev()
            .flat_map(|octet| [octet & 0x0f, octet >> 4])
            .map(|nibble| format!("{nibble:x}"))
            .chain(["ip6".into(), "arpa".into()])
            .collect(),
    };
    Name::from_labels(labels).map_err(|_| LookupError::BadName)
}
