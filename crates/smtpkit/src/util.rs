//! What a caller handling authentication needs and would otherwise name another crate for.

use alloc::string::String;
use alloc::vec::Vec;

/// Base64 (RFC 4648 section 4), as `AUTH` carries it.
#[must_use]
pub fn base64_encode(data: &[u8]) -> String {
    mxkit_core::base64::encode(data)
}

/// Canonical base64 only; `None` for anything else.
#[must_use]
pub fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    mxkit_core::base64::decode(text).ok()
}

/// Compare two secrets without stopping at the first difference. Their lengths are not hidden.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    cryptokit::ct::eq(a, b)
}
