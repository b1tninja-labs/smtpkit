//! Domain names as DMARC compares them: lower-case A-labels with no trailing dot.

use alloc::string::String;

/// The longest name, in presentation format without the trailing dot.
pub(crate) const MAX_NAME: usize = 253;

/// The comparable form of a domain name, or `None` if it is not one. A U-label is converted to its A-label
/// (RFC 9989 §5.3.1, RFC 8616 §6).
pub(crate) fn normalize(domain: &str) -> Option<String> {
    smtpkit_lookup::to_ascii(domain)
}

/// The number of labels in a normalized name.
pub(crate) fn labels(name: &str) -> usize {
    name.split('.').count()
}

/// The last `count` labels of a normalized name, or all of it if it has no more than that.
pub(crate) fn suffix(name: &str, count: usize) -> &str {
    match name.rmatch_indices('.').nth(count.saturating_sub(1)) {
        Some((dot, _)) => &name[dot + 1..],
        None => name,
    }
}

/// Whether `name` is `ancestor` or a name below it.
pub(crate) fn is_within(name: &str, ancestor: &str) -> bool {
    name.strip_suffix(ancestor)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}
