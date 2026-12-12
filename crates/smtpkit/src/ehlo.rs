//! The extensions an `EHLO` reply announces (RFC 5321 section 4.1.1.1).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::command::is_mechanism;
use crate::reply::Reply;

/// Most mechanisms and most unknown keywords kept from one reply.
const MAX_KEPT: usize = 64;

/// The extensions of one server, as announced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // Each is one independent keyword.
pub struct Extensions {
    /// `PIPELINING` (RFC 2920).
    pub pipelining: bool,
    /// `8BITMIME` (RFC 6152).
    pub eight_bit_mime: bool,
    /// `SIZE` (RFC 1870); `Some(0)` when no fixed maximum is stated.
    pub size: Option<u64>,
    /// `STARTTLS` (RFC 3207).
    pub starttls: bool,
    /// `AUTH` mechanisms (RFC 4954); empty when `AUTH` is not offered.
    pub auth: Vec<String>,
    /// `ENHANCEDSTATUSCODES` (RFC 2034).
    pub enhanced_status_codes: bool,
    /// `DSN` (RFC 3461).
    pub dsn: bool,
    /// `CHUNKING` (RFC 3030).
    pub chunking: bool,
    /// `BINARYMIME` (RFC 3030).
    pub binary_mime: bool,
    /// `SMTPUTF8` (RFC 6531).
    pub smtputf8: bool,
    /// `REQUIRETLS` (RFC 8689).
    pub require_tls: bool,
    /// Keywords not listed above, upper case, with their parameters.
    pub other: Vec<(String, Vec<String>)>,
}

impl Extensions {
    /// Read the lines after the first of a 250 reply to `EHLO`. A line that is not a keyword is skipped;
    /// parameters of keywords that take none are ignored.
    #[must_use]
    pub fn from_reply(reply: &Reply) -> Self {
        let mut out = Self::default();
        for line in reply.lines().iter().skip(1) {
            let mut words = line.split(' ').filter(|w| !w.is_empty());
            let Some(keyword) = words.next() else {
                continue;
            };
            let valid = keyword.starts_with(|c: char| c.is_ascii_alphanumeric())
                && keyword
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !valid {
                continue;
            }
            let keyword = keyword.to_ascii_uppercase();
            match keyword.as_str() {
                "PIPELINING" => out.pipelining = true,
                "8BITMIME" => out.eight_bit_mime = true,
                // A value that does not parse conveys nothing.
                "SIZE" => out.size = Some(words.next().and_then(|w| w.parse().ok()).unwrap_or(0)),
                "STARTTLS" => out.starttls = true,
                "AUTH" => {
                    out.auth = words
                        .map(str::to_ascii_uppercase)
                        .filter(|m| is_mechanism(m))
                        .take(MAX_KEPT)
                        .collect();
                }
                "ENHANCEDSTATUSCODES" => out.enhanced_status_codes = true,
                "DSN" => out.dsn = true,
                "CHUNKING" => out.chunking = true,
                "BINARYMIME" => out.binary_mime = true,
                "SMTPUTF8" => out.smtputf8 = true,
                "REQUIRETLS" => out.require_tls = true,
                _ if out.other.len() < MAX_KEPT => {
                    out.other.push((keyword, words.map(String::from).collect()));
                }
                _ => {}
            }
        }
        out
    }

    /// The keyword lines a server sends for the known extensions.
    pub(crate) fn to_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut flag = |on: bool, keyword: &str| {
            if on {
                out.push(String::from(keyword));
            }
        };
        flag(self.pipelining, "PIPELINING");
        flag(self.eight_bit_mime, "8BITMIME");
        flag(self.enhanced_status_codes, "ENHANCEDSTATUSCODES");
        flag(self.dsn, "DSN");
        flag(self.chunking, "CHUNKING");
        flag(self.binary_mime, "BINARYMIME");
        flag(self.smtputf8, "SMTPUTF8");
        flag(self.require_tls, "REQUIRETLS");
        flag(self.starttls, "STARTTLS");
        if let Some(n) = self.size {
            out.push(format!("SIZE {n}"));
        }
        if !self.auth.is_empty() {
            out.push(format!("AUTH {}", self.auth.join(" ")));
        }
        out
    }
}
