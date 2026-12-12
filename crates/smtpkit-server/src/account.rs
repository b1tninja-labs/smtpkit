//! A configured local mailbox, and the only thing a path in the store is ever built from.

use std::fmt;

/// The name is not one this server will keep mail under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountError;

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a usable local mailbox name")
    }
}

impl std::error::Error for AccountError {}

/// A local mailbox whose two names are safe to use as directory names on every system.
///
/// Both are kept in lower case, so two accounts never differ only by case, which some file systems cannot tell
/// apart. Construct one from configuration, never directly from what a client sent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Account {
    local: String,
    domain: String,
}

impl Account {
    /// The local part: 1 to 64 of `a-z 0-9 . _ + -`, starting and ending with a letter or digit, without `..`.
    /// The domain: dot-separated labels of `a-z 0-9 -`, at most 255 octets. Upper case is folded.
    ///
    /// Names that Windows reserves for devices are refused.
    ///
    /// # Errors
    ///
    /// [`AccountError`].
    pub fn new(local: &str, domain: &str) -> Result<Self, AccountError> {
        let local = local.to_ascii_lowercase();
        let domain = domain.to_ascii_lowercase();
        let edge = |s: &str| {
            s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
                && s.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
        };
        let local_ok = local.len() <= 64
            && edge(&local)
            && !local.contains("..")
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            && !is_device(&local);
        let domain_ok = domain.len() <= 255
            && domain.split('.').all(|label| {
                label.len() <= 63
                    && edge(label)
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !is_device(label)
            });
        if local_ok && domain_ok {
            Ok(Self { local, domain })
        } else {
            Err(AccountError)
        }
    }

    /// The local part, lower case.
    #[must_use]
    pub fn local(&self) -> &str {
        &self.local
    }

    /// The domain, lower case.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }
}

/// Whether Windows would open a device for this name, with or without an extension.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(stem, "con" | "prn" | "aux" | "nul")
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.as_bytes()[3].is_ascii_digit())
}

impl fmt::Display for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local, self.domain)
    }
}
