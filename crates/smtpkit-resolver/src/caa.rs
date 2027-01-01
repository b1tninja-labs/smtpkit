//! `CAA` RDATA (RFC 8659 section 4.1), which dnskit carries as opaque octets.

use dnskit::wire::{Rdata, Type};
use smtpkit::lookup::Caa;

/// The `CAA` type code (the IANA registry of DNS resource record types).
pub(crate) const TYPE: Type = Type(257);

/// A flags octet, a tag length of at least one, the tag of ASCII letters and digits, and the value, which is the rest.
/// `None` for anything else.
pub(crate) fn decode(rdata: &Rdata) -> Option<Caa> {
    let Rdata::Unknown { rtype: TYPE, data } = rdata else {
        return None;
    };
    let [flags, length, rest @ ..] = data.as_slice() else {
        return None;
    };
    let (tag, value) = rest.split_at_checked(usize::from(*length))?;
    if tag.is_empty() || !tag.iter().all(u8::is_ascii_alphanumeric) {
        return None;
    }
    Some(Caa {
        flags: *flags,
        tag: tag.iter().copied().map(char::from).collect(),
        value: value.to_vec(),
    })
}
