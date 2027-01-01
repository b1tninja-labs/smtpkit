//! The policy file (§3.2), the MX names it allows (§4.1) and what it asks of delivery (§5).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// The longest policy body read: the 64 KiB §3.3 suggests.
pub const MAX_POLICY: usize = 64 * 1024;
/// The most `mx` patterns read.
pub const MAX_MX: usize = 512;
/// The longest a policy is kept, in seconds; a larger `max_age` is cut to it.
pub const MAX_AGE: u32 = 31_557_600;

/// What a Sending MTA does about a failed check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Do not deliver to a host that fails.
    Enforce,
    /// Deliver, and report the failure.
    Testing,
    /// As if there were no policy.
    None,
}

impl Mode {
    /// The word used in the policy file.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Testing => "testing",
            Self::None => "none",
        }
    }
}

/// Why a body is not a policy. It holds nothing of the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Longer than [`MAX_POLICY`].
    TooLong,
    /// Not UTF-8, or a line that is not `name: value`, a bare CR or another control character.
    Syntax,
    /// `version` is missing or is not `STSv1`.
    Version,
    /// `mode` is missing or unknown.
    Mode,
    /// `max_age` is missing or is not 1 to 10 digits.
    MaxAge,
    /// An `mx` is not a domain name or `*.` and one, there is none though the mode asks for one, or there are more
    /// than [`MAX_MX`].
    Mx,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "MTA-STS policy too long",
            Self::Syntax => "MTA-STS policy is not key and value lines",
            Self::Version => "MTA-STS policy version is not STSv1",
            Self::Mode => "MTA-STS policy mode is missing or unknown",
            Self::MaxAge => "MTA-STS policy max_age is missing or invalid",
            Self::Mx => "MTA-STS policy mx is missing or invalid",
        })
    }
}

impl core::error::Error for PolicyError {}

/// Why an HTTPS answer gave no policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The status is not 200; a redirect is not followed (§3.3).
    Status(u16),
    /// The media type is absent or is not `text/plain` (§3.2).
    MediaType,
    /// The body is not a policy.
    Policy(PolicyError),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "MTA-STS policy host answered {status}"),
            Self::MediaType => f.write_str("MTA-STS policy is not text/plain"),
            Self::Policy(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for FetchError {}

/// How a connection to an MX host fell short of the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No `mx` pattern matches the name of the host.
    MxNotListed,
    /// The host does not offer `STARTTLS`, or refused it.
    NoStartTls,
    /// The certificate is expired, not trusted or for another name, or the handshake failed.
    Certificate,
}

/// What to do with a connection (§5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Deliver.
    Deliver,
    /// Deliver, and count the failure in a TLS report: `testing`.
    DeliverAndReport,
    /// Do not deliver to this host: try the next, and if none will do keep the message and try later. Count the
    /// failure in a TLS report. Never fail the message on this alone ([`crate::mtasts::may_fail_permanently`]).
    TryLater,
}

/// A policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The mode.
    pub mode: Mode,
    /// How long it may be kept, in seconds.
    pub max_age: u32,
    /// The allowed MX patterns, in lower case.
    pub mx: Vec<String>,
    /// The lines of the body that are not empty, as a TLS report quotes them (RFC 8460 §4.5).
    pub lines: Vec<String>,
}

fn is_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 32
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

/// A `Domain` of RFC 5321 §4.1.2.
fn is_domain(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Policy {
    /// Read the body of an answer. Lines end with LF or CRLF; unknown fields are ignored, and of a repeated field
    /// other than `mx` only the first counts (§3.2). Empty lines are passed over.
    ///
    /// # Errors
    ///
    /// See [`PolicyError`].
    pub fn parse(body: &[u8]) -> Result<Self, PolicyError> {
        if body.len() > MAX_POLICY {
            return Err(PolicyError::TooLong);
        }
        let text = core::str::from_utf8(body).map_err(|_| PolicyError::Syntax)?;
        let (mut version, mut mode, mut max_age) = (None, None, None);
        let mut mx = Vec::new();
        let mut lines = Vec::new();
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let line = line.trim_end_matches([' ', '\t']);
            if line.is_empty() {
                continue;
            }
            let (name, value) = line.split_once(':').ok_or(PolicyError::Syntax)?;
            let value = value.trim_start_matches([' ', '\t']);
            if !is_name(name) || value.is_empty() || value.chars().any(|c| c < ' ' || c == '\x7f') {
                return Err(PolicyError::Syntax);
            }
            lines.push(String::from(line));
            match name {
                "version" => {
                    version.get_or_insert(value);
                }
                "mode" => {
                    mode.get_or_insert(value);
                }
                "max_age" => {
                    max_age.get_or_insert(value);
                }
                "mx" => {
                    let domain = value.strip_prefix("*.").unwrap_or(value);
                    if !is_domain(domain) || mx.len() >= MAX_MX {
                        return Err(PolicyError::Mx);
                    }
                    mx.push(value.to_ascii_lowercase());
                }
                _ => {}
            }
        }
        if version != Some("STSv1") {
            return Err(PolicyError::Version);
        }
        let mode = match mode {
            Some("enforce") => Mode::Enforce,
            Some("testing") => Mode::Testing,
            Some("none") => Mode::None,
            _ => return Err(PolicyError::Mode),
        };
        let max_age = max_age
            .filter(|v| v.len() <= 10 && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(PolicyError::MaxAge)?;
        let max_age = u32::try_from(max_age).unwrap_or(MAX_AGE).min(MAX_AGE);
        if mx.is_empty() && mode != Mode::None {
            return Err(PolicyError::Mx);
        }
        Ok(Self {
            mode,
            max_age,
            mx,
            lines,
        })
    }

    /// Read an HTTPS answer: its status, its `Content-Type` and its body. The caller reads no more than
    /// [`MAX_POLICY`] and one octet more, and has verified the certificate.
    ///
    /// # Errors
    ///
    /// See [`FetchError`].
    pub fn from_response(
        status: u16,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Self, FetchError> {
        if status != 200 {
            return Err(FetchError::Status(status));
        }
        let essence = content_type
            .and_then(|t| t.split(';').next())
            .map(|t| t.trim_matches([' ', '\t']));
        if !essence.is_some_and(|t| t.eq_ignore_ascii_case("text/plain")) {
            return Err(FetchError::MediaType);
        }
        Self::parse(body).map_err(FetchError::Policy)
    }

    /// Whether an MX host of this name is allowed: a pattern is the name, or `*.` for exactly one label more (§4.1).
    /// The name is the one in the MX record, in A-labels.
    #[must_use]
    pub fn matches_mx(&self, host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        let parent = host.split_once('.').filter(|(label, _)| !label.is_empty());
        self.mx
            .iter()
            .any(|pattern| match pattern.strip_prefix("*.") {
                Some(suffix) => parent.is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix)),
                None => host.eq_ignore_ascii_case(pattern),
            })
    }

    /// What to do about a failure, or about none.
    #[must_use]
    pub fn action(&self, failure: Option<Failure>) -> Action {
        match (failure, self.mode) {
            (None, _) | (_, Mode::None) => Action::Deliver,
            (Some(_), Mode::Testing) => Action::DeliverAndReport,
            (Some(_), Mode::Enforce) => Action::TryLater,
        }
    }

    /// Check a connection to `host` in the order it is made: the name, `STARTTLS`, the certificate (§4).
    #[must_use]
    pub fn check(&self, host: &str, starttls: bool, certificate_valid: bool) -> Option<Failure> {
        if !self.matches_mx(host) {
            Some(Failure::MxNotListed)
        } else if !starttls {
            Some(Failure::NoStartTls)
        } else if !certificate_valid {
            Some(Failure::Certificate)
        } else {
            None
        }
    }
}
