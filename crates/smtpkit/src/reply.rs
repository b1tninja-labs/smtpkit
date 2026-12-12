//! Replies (RFC 5321 section 4.2) with enhanced status codes (RFC 2034, RFC 3463).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use mailkit_core::{LineBuffer, LineError};

/// Longest reply line, code and CRLF included (RFC 5321 section 4.5.3.1.5).
pub const MAX_REPLY_LINE: usize = 512;
/// Most lines of one reply.
const MAX_REPLY_LINES: usize = 128;

/// An enhanced status code `class.subject.detail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnhancedCode {
    /// 2, 4 or 5.
    pub class: u8,
    /// 0 to 999.
    pub subject: u16,
    /// 0 to 999.
    pub detail: u16,
}

impl EnhancedCode {
    /// Build a code.
    #[must_use]
    pub fn new(class: u8, subject: u16, detail: u16) -> Self {
        Self {
            class,
            subject,
            detail,
        }
    }

    /// Parse the whole of `text`, refusing leading zeros (RFC 3463 section 2).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let mut number = || {
            let p = parts.next()?;
            let ok = (1..=3).contains(&p.len())
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'));
            if ok { p.parse::<u16>().ok() } else { None }
        };
        let (class, subject, detail) = (number()?, number()?, number()?);
        if parts.next().is_some() || !matches!(class, 2 | 4 | 5) {
            return None;
        }
        Some(Self::new(u8::try_from(class).ok()?, subject, detail))
    }
}

impl fmt::Display for EnhancedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.class, self.subject, self.detail)
    }
}

/// Why a reply was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    /// The line framing failed.
    Line(LineError),
    /// Not a three digit reply code followed by `-`, a space or nothing.
    Code,
    /// The lines of one reply carry different codes.
    Mismatch,
    /// More lines than accepted.
    TooManyLines,
    /// Text to be written holds a character that cannot be sent, or a line is too long.
    Text,
    /// The enhanced code's class differs from the reply code's first digit.
    Class,
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line(e) => e.fmt(f),
            Self::Code => f.write_str("bad reply code"),
            Self::Mismatch => f.write_str("reply codes differ between lines"),
            Self::TooManyLines => f.write_str("too many reply lines"),
            Self::Text => f.write_str("bad reply text"),
            Self::Class => f.write_str("enhanced code class differs from reply code"),
        }
    }
}

impl core::error::Error for ReplyError {}

/// A reply: a code, an optional enhanced code and one or more lines of text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    code: u16,
    enhanced: Option<EnhancedCode>,
    lines: Vec<String>,
}

impl Reply {
    /// A one line reply.
    ///
    /// # Errors
    ///
    /// [`ReplyError`] when the code is not of the form of RFC 5321 section 4.2 or the text cannot be sent.
    pub fn new(code: u16, text: &str) -> Result<Self, ReplyError> {
        Self::multiline(code, [text])
    }

    /// A reply with one line per item; no items give one empty line.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn multiline<'a>(
        code: u16,
        lines: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, ReplyError> {
        if !(200..600).contains(&code) || code / 10 % 10 > 5 {
            return Err(ReplyError::Code);
        }
        let mut out = Vec::new();
        for line in lines {
            if out.len() == MAX_REPLY_LINES {
                return Err(ReplyError::TooManyLines);
            }
            if !line.bytes().all(|b| b == b'\t' || matches!(b, 32..=126)) {
                return Err(ReplyError::Text);
            }
            out.push(String::from(line));
        }
        if out.is_empty() {
            out.push(String::new());
        }
        let reply = Self {
            code,
            enhanced: None,
            lines: out,
        };
        reply.check_length()?;
        Ok(reply)
    }

    /// Put an enhanced code at the front of every line.
    ///
    /// # Errors
    ///
    /// [`ReplyError::Class`] when the class differs from the first digit of the reply code, or
    /// [`ReplyError::Text`] when a line becomes too long.
    pub fn with_enhanced(mut self, code: EnhancedCode) -> Result<Self, ReplyError> {
        if u16::from(code.class) != self.code / 100 || code.subject > 999 || code.detail > 999 {
            return Err(ReplyError::Class);
        }
        self.enhanced = Some(code);
        self.check_length()?;
        Ok(self)
    }

    /// A reply from text this crate wrote, which needs no check. The class is the code's first digit.
    pub(crate) fn fixed(code: u16, enhanced: Option<(u16, u16)>, text: &str) -> Self {
        let class = u8::try_from(code / 100).unwrap_or(5);
        Self {
            code,
            enhanced: enhanced.map(|(s, d)| EnhancedCode::new(class, s, d)),
            lines: [String::from(text)].into(),
        }
    }

    fn check_length(&self) -> Result<(), ReplyError> {
        let prefix = 4 + self.enhanced.map_or(0, |e| format!("{e} ").len()) + 2;
        if self.lines.iter().any(|l| l.len() + prefix > MAX_REPLY_LINE) {
            return Err(ReplyError::Text);
        }
        Ok(())
    }

    /// The three digit code.
    #[must_use]
    pub fn code(&self) -> u16 {
        self.code
    }

    /// The enhanced status code, if the reply carries one.
    #[must_use]
    pub fn enhanced(&self) -> Option<EnhancedCode> {
        self.enhanced
    }

    /// The text lines, without code and enhanced code.
    #[must_use]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// 2yz.
    #[must_use]
    pub fn is_positive(&self) -> bool {
        self.code / 100 == 2
    }

    /// 3yz.
    #[must_use]
    pub fn is_intermediate(&self) -> bool {
        self.code / 100 == 3
    }

    /// 4yz.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        self.code / 100 == 4
    }

    /// 5yz.
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        self.code / 100 == 5
    }

    /// Append the reply, with CRLF after each line, to `out`.
    pub fn write(&self, out: &mut Vec<u8>) {
        for (i, line) in self.lines.iter().enumerate() {
            let sep = if i + 1 == self.lines.len() { ' ' } else { '-' };
            let head = match self.enhanced {
                Some(e) if line.is_empty() => format!("{}{sep}{e}", self.code),
                Some(e) => format!("{}{sep}{e} ", self.code),
                None => format!("{}{sep}", self.code),
            };
            out.extend_from_slice(head.as_bytes());
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
}

/// Take an enhanced code that every line starts with and whose class matches `code`.
fn strip_enhanced(code: u16, lines: &mut [String]) -> Option<EnhancedCode> {
    let first = String::from(lines.first()?.split(' ').next()?);
    let enhanced = EnhancedCode::parse(&first)?;
    let same = lines.iter().all(|l| l.split(' ').next() == Some(&first));
    if u16::from(enhanced.class) != code / 100 || !same {
        return None;
    }
    for line in lines {
        let skip = (first.len() + 1).min(line.len());
        line.drain(..skip);
    }
    Some(enhanced)
}

/// An incremental reply reader. Push what arrived, then call [`next_reply`](Self::next_reply) until it returns
/// `Ok(None)`.
#[derive(Debug, Clone, Default)]
pub struct ReplyParser {
    input: LineBuffer,
    code: u16,
    lines: Vec<String>,
    failed: Option<ReplyError>,
    line_limit: Option<usize>,
}

impl ReplyParser {
    /// A parser that accepts lines up to [`MAX_REPLY_LINE`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept longer lines, as an authentication exchange needs (RFC 4954 section 4).
    pub fn set_line_limit(&mut self, limit: usize) {
        self.line_limit = Some(limit);
    }

    /// Append octets received from the transport.
    pub fn push(&mut self, data: &[u8]) {
        self.input.push(data);
    }

    /// Octets waiting that are not yet part of a line that was read.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.input.len()
    }

    /// The next complete reply. Control characters in the text are replaced by `?`.
    ///
    /// # Errors
    ///
    /// [`ReplyError`]; it is permanent.
    pub fn next_reply(&mut self) -> Result<Option<Reply>, ReplyError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let result = self.advance();
        if let Err(e) = result {
            self.failed = Some(e);
            self.input = LineBuffer::new();
            self.lines.clear();
        }
        result
    }

    fn advance(&mut self) -> Result<Option<Reply>, ReplyError> {
        let limit = self.line_limit.unwrap_or(MAX_REPLY_LINE);
        while let Some(line) = self.input.next_line(limit).map_err(ReplyError::Line)? {
            let (digits, rest) = line.split_at_checked(3).ok_or(ReplyError::Code)?;
            if !matches!(digits[0], b'2'..=b'5') || !digits.iter().all(u8::is_ascii_digit) {
                return Err(ReplyError::Code);
            }
            let code = digits.iter().fold(0, |n, d| n * 10 + u16::from(d - b'0'));
            let (last, text) = match rest.split_first() {
                None => (true, rest),
                Some((b' ', t)) => (true, t),
                Some((b'-', t)) => (false, t),
                Some(_) => return Err(ReplyError::Code),
            };
            if !self.lines.is_empty() && code != self.code {
                return Err(ReplyError::Mismatch);
            }
            if self.lines.len() == MAX_REPLY_LINES {
                return Err(ReplyError::TooManyLines);
            }
            self.code = code;
            self.lines.push(
                String::from_utf8_lossy(text)
                    .chars()
                    .map(|c| if c.is_control() && c != '\t' { '?' } else { c })
                    .collect(),
            );
            if last {
                let mut lines = core::mem::take(&mut self.lines);
                let enhanced = strip_enhanced(code, &mut lines);
                return Ok(Some(Reply {
                    code,
                    enhanced,
                    lines,
                }));
            }
        }
        Ok(None)
    }
}
