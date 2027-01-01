//! Presentation-format names to and from wire names.

use std::net::IpAddr;

use dnskit::wire::{MAX_NAME_LEN, Name};
use smtpkit::lookup::LookupError;

/// Read a presentation-format name, with the `\X` and `\DDD` escapes of RFC 1035 5.1. The empty string, a control
/// character, a non-ASCII character (a caller converts to A-labels first), an empty label and anything over the wire
/// limits are refused.
pub(crate) fn parse(text: &str) -> Result<Name, LookupError> {
    // Every octet of a name takes at most four characters, so nothing longer can fit and nothing is allocated for it.
    if text.is_empty() || text.len() > 4 * MAX_NAME_LEN {
        return Err(LookupError::BadName);
    }
    if !text.bytes().all(|b| matches!(b, 0x20..=0x7e)) {
        return Err(LookupError::BadName);
    }
    Name::from_presentation(text).map_err(|_| LookupError::BadName)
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
