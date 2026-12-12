//! Domains, address literals, mailboxes and paths (RFC 5321 sections 4.1.2, 4.1.3 and 4.5.3.1), with the
//! internationalised forms of RFC 6531 section 3.3 when the caller allows them.

use alloc::string::String;
use core::fmt;
use core::net::Ipv6Addr;

/// Longest local part, in octets, as written (RFC 5321 section 4.5.3.1.1).
pub const MAX_LOCAL_PART: usize = 64;
/// Longest domain name or address literal, in octets (RFC 5321 section 4.5.3.1.2).
pub const MAX_DOMAIN: usize = 255;
/// Longest path, angle brackets and source route included (RFC 5321 section 4.5.3.1.3).
pub const MAX_PATH: usize = 256;
/// Longest ASCII label of a domain name (RFC 1035 section 2.3.4).
pub const MAX_LABEL: usize = 63;

/// Why an address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    /// Not the syntax of RFC 5321, or non-ASCII where it was not allowed.
    Syntax,
    /// The local part is longer than [`MAX_LOCAL_PART`].
    LocalPartTooLong,
    /// The domain or one of its labels is too long.
    DomainTooLong,
    /// The path is longer than [`MAX_PATH`].
    PathTooLong,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "bad address syntax",
            Self::LocalPartTooLong => "local part too long",
            Self::DomainTooLong => "domain too long",
            Self::PathTooLong => "path too long",
        })
    }
}

impl core::error::Error for AddressError {}

/// A domain name or an address literal that passed the syntax check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain(String);

impl Domain {
    /// Parse an ASCII domain name or an address literal such as `[192.0.2.1]` or `[IPv6:2001:db8::1]`.
    ///
    /// # Errors
    ///
    /// [`AddressError`] when the text is neither.
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        Self::parse_with(text, false)
    }

    /// As [`parse`](Self::parse), also allowing non-ASCII labels (U-labels) when `utf8` is set.
    ///
    /// A U-label is not checked against IDNA; a caller that looks the name up converts and checks it.
    ///
    /// # Errors
    ///
    /// [`AddressError`] when the text is neither a domain name nor an address literal.
    pub fn parse_with(text: &str, utf8: bool) -> Result<Self, AddressError> {
        if text.len() > MAX_DOMAIN {
            return Err(AddressError::DomainTooLong);
        }
        match text.strip_prefix('[') {
            Some(rest) => check_literal(rest.strip_suffix(']').ok_or(AddressError::Syntax)?)?,
            None => check_name(text, utf8)?,
        }
        Ok(Self(text.into()))
    }

    /// The text, brackets included for a literal.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is an address literal.
    #[must_use]
    pub fn is_literal(&self) -> bool {
        self.0.starts_with('[')
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn check_name(text: &str, utf8: bool) -> Result<(), AddressError> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '-' || (utf8 && !c.is_ascii());
    for label in text.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(allowed)
        {
            return Err(AddressError::Syntax);
        }
        if label.is_ascii() && label.len() > MAX_LABEL {
            return Err(AddressError::DomainTooLong);
        }
    }
    Ok(())
}

fn is_snum(s: &str) -> bool {
    (1..=3).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u16>().is_ok_and(|n| n <= 255)
}

fn is_ipv4(s: &str) -> bool {
    s.split('.').count() == 4 && s.split('.').all(is_snum)
}

/// The inside of the brackets (RFC 5321 section 4.1.3).
fn check_literal(inner: &str) -> Result<(), AddressError> {
    if is_ipv4(inner) {
        return Ok(());
    }
    let (tag, rest) = inner.split_once(':').ok_or(AddressError::Syntax)?;
    if tag.eq_ignore_ascii_case("IPv6") {
        rest.parse::<Ipv6Addr>().map_err(|_| AddressError::Syntax)?;
        // "::" stands for at least two groups, so fewer may be written out than `core` accepts.
        if rest.contains("::") {
            let v4 = rest.contains('.');
            let groups = rest.split(':').filter(|g| !g.is_empty()).count();
            if groups - usize::from(v4) > if v4 { 4 } else { 6 } {
                return Err(AddressError::Syntax);
            }
        }
        return Ok(());
    }
    let tag_ok = !tag.is_empty()
        && !tag.ends_with('-')
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let content_ok = !rest.is_empty() && rest.bytes().all(|b| matches!(b, 33..=90 | 94..=126));
    if tag_ok && content_ok {
        Ok(())
    } else {
        Err(AddressError::Syntax)
    }
}

/// `atext` of RFC 5322 section 3.2.3.
fn is_atext(c: char, utf8: bool) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c) || (utf8 && !c.is_ascii())
}

/// The octet length of the local part at the front of `text`.
fn local_len(text: &str, utf8: bool) -> Result<usize, AddressError> {
    let len = if let Some(rest) = text.strip_prefix('"') {
        let mut chars = rest.char_indices();
        loop {
            let (i, c) = chars.next().ok_or(AddressError::Syntax)?;
            match c {
                '"' => break i + 2,
                '\\' => match chars.next() {
                    Some((_, ' '..='~')) => {}
                    _ => return Err(AddressError::Syntax),
                },
                ' '..='~' => {}
                c if utf8 && !c.is_ascii() => {}
                _ => return Err(AddressError::Syntax),
            }
        }
    } else {
        let end = text
            .find(|c| c != '.' && !is_atext(c, utf8))
            .unwrap_or(text.len());
        if text[..end].split('.').any(str::is_empty) {
            return Err(AddressError::Syntax);
        }
        end
    };
    if len > MAX_LOCAL_PART {
        return Err(AddressError::LocalPartTooLong);
    }
    Ok(len)
}

/// A mailbox: `local-part@domain`, the local part kept as it was written because it is case sensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    local: String,
    domain: Domain,
}

impl Mailbox {
    /// Parse an ASCII mailbox, without angle brackets.
    ///
    /// # Errors
    ///
    /// [`AddressError`].
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        Self::parse_with(text, false)
    }

    /// As [`parse`](Self::parse), also allowing UTF-8 (RFC 6531) when `utf8` is set.
    ///
    /// # Errors
    ///
    /// [`AddressError`].
    pub fn parse_with(text: &str, utf8: bool) -> Result<Self, AddressError> {
        let len = local_len(text, utf8)?;
        let domain = text[len..].strip_prefix('@').ok_or(AddressError::Syntax)?;
        Ok(Self {
            local: text[..len].into(),
            domain: Domain::parse_with(domain, utf8)?,
        })
    }

    /// The local part as written, quotes and backslashes included.
    #[must_use]
    pub fn local_part(&self) -> &str {
        &self.local
    }

    /// The local part with quoting removed. Quoted and unquoted forms of one name are equivalent
    /// (RFC 5321 section 4.1.2), so compare these.
    #[must_use]
    pub fn local_unquoted(&self) -> String {
        let quoted = self
            .local
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'));
        let Some(inner) = quoted else {
            return self.local.clone();
        };
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for c in inner.chars() {
            if c == '\\' && !escaped {
                escaped = true;
            } else {
                escaped = false;
                out.push(c);
            }
        }
        out
    }

    /// The domain or address literal.
    #[must_use]
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    /// Whether the mailbox can be sent without SMTPUTF8.
    #[must_use]
    pub fn is_ascii(&self) -> bool {
        self.local.is_ascii() && self.domain.0.is_ascii()
    }
}

impl fmt::Display for Mailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local, self.domain)
    }
}

/// The forward path of a `RCPT` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recipient {
    /// An ordinary mailbox.
    Mailbox(Mailbox),
    /// The domainless `<Postmaster>` (RFC 5321 section 4.1.1.3).
    Postmaster,
}

impl Recipient {
    /// Whether this names a postmaster, with or without a domain. RFC 5321 section 4.5.1 requires a receiver
    /// to accept it for its own domains; the library does not know which those are, so the caller accepts it.
    #[must_use]
    pub fn is_postmaster(&self) -> bool {
        match self {
            Self::Postmaster => true,
            Self::Mailbox(m) => m.local_unquoted().eq_ignore_ascii_case("postmaster"),
        }
    }

    /// The mailbox, unless this is the domainless postmaster.
    #[must_use]
    pub fn mailbox(&self) -> Option<&Mailbox> {
        match self {
            Self::Mailbox(m) => Some(m),
            Self::Postmaster => None,
        }
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mailbox(m) => m.fmt(f),
            Self::Postmaster => f.write_str("Postmaster"),
        }
    }
}

/// What stands between the angle brackets.
pub(crate) enum PathArg {
    Null,
    Postmaster,
    Mailbox(Mailbox),
}

/// Take a `<...>` path from the front of `text`; returns it and what follows. A source route is checked and
/// dropped (RFC 5321 section 4.1.2: accept, ignore, never generate).
pub(crate) fn take_path(text: &str, utf8: bool) -> Result<(PathArg, &str), AddressError> {
    let mut rest = text.strip_prefix('<').ok_or(AddressError::Syntax)?;
    if let Some(after) = rest.strip_prefix('>') {
        return Ok((PathArg::Null, after));
    }
    let postmaster = rest
        .get(..11)
        .is_some_and(|s| s.eq_ignore_ascii_case("postmaster>"));
    if postmaster {
        return Ok((PathArg::Postmaster, &rest[11..]));
    }
    if rest.starts_with('@') {
        let (route, after) = rest.split_once(':').ok_or(AddressError::Syntax)?;
        for hop in route.split(',') {
            check_name(hop.strip_prefix('@').ok_or(AddressError::Syntax)?, utf8)?;
        }
        rest = after;
    }
    let len = local_len(rest, utf8)?;
    let after_at = rest[len..].strip_prefix('@').ok_or(AddressError::Syntax)?;
    // A literal may hold '>' (dcontent), a domain name cannot.
    let from = if after_at.starts_with('[') {
        after_at.find(']').ok_or(AddressError::Syntax)?
    } else {
        0
    };
    let close = from + after_at[from..].find('>').ok_or(AddressError::Syntax)?;
    let mailbox = Mailbox {
        local: rest[..len].into(),
        domain: Domain::parse_with(&after_at[..close], utf8)?,
    };
    let after = &after_at[close + 1..];
    if text.len() - after.len() > MAX_PATH {
        return Err(AddressError::PathTooLong);
    }
    Ok((PathArg::Mailbox(mailbox), after))
}
