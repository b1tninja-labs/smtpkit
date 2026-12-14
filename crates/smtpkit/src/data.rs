//! Message data: the dot-stuffed block after `DATA` (RFC 5321 sections 4.5.2 and 4.5.3.1.6).

use alloc::vec::Vec;
use core::fmt;

use mxkit_core::dot::{self, DotLine};
use mxkit_core::{LineBuffer, LineError};

/// Longest line of message text, CRLF included and the stuffed dot not counted (RFC 5321 section 4.5.3.1.6).
pub const MAX_TEXT_LINE: usize = 1000;

/// Why message data was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataError {
    /// Larger than the size limit.
    TooLarge,
    /// A line longer than the line limit.
    LineTooLong,
    /// A bare CR or LF. Such data is never sent and never accepted.
    Framing(LineError),
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("message too large"),
            Self::LineTooLong => f.write_str("text line too long"),
            Self::Framing(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for DataError {}

/// Collects one message from the lines that follow a 354 reply.
pub struct DataReader {
    content: Vec<u8>,
    /// Octets of the message kept so far, those already handed out included.
    size: usize,
    max_size: usize,
    max_line: usize,
    refused: Option<DataError>,
    /// The terminating line has been read and its answer is still owed.
    ended: bool,
}

impl fmt::Debug for DataReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataReader")
            .field("octets", &self.size)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

/// What [`DataReader::read_piece`] has for the caller. `Debug` shows the length of the content only.
#[derive(Clone, PartialEq, Eq)]
pub enum DataPiece {
    /// More input is needed.
    Wait,
    /// The next octets of the message.
    Octets(Vec<u8>),
    /// The terminating line: the message is complete, or why it was refused. A refused message's pieces, those
    /// already handed out included, are to be thrown away.
    End(Result<(), DataError>),
}

impl fmt::Debug for DataPiece {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wait => f.write_str("Wait"),
            Self::Octets(octets) => write!(f, "Octets({} octets)", octets.len()),
            Self::End(result) => write!(f, "End({result:?})"),
        }
    }
}

impl DataReader {
    /// `max_size` counts the message as RFC 1870 section 5 does: CRLF pairs, not the stuffed dots or the
    /// terminating line. `max_line` is usually [`MAX_TEXT_LINE`].
    #[must_use]
    pub fn new(max_size: usize, max_line: usize) -> Self {
        Self {
            content: Vec::new(),
            size: 0,
            max_size,
            max_line,
            refused: None,
            ended: false,
        }
    }

    /// Consume waiting lines. `Ok(None)` means the terminating line has not arrived. A message over a limit is
    /// still read to its end, without being kept, so that the dialogue stays in step.
    ///
    /// Only `<CRLF>.<CRLF>` ends the data (RFC 5321 section 4.1.1.4).
    ///
    /// # Errors
    ///
    /// [`LineError`] for a bare CR or LF, or a line too long to buffer. There is no safe place to resume:
    /// close the connection and drop the message.
    pub fn read(
        &mut self,
        input: &mut LineBuffer,
    ) -> Result<Option<Result<Vec<u8>, DataError>>, LineError> {
        if !self.lines(input, usize::MAX)? {
            return Ok(None);
        }
        let content = core::mem::take(&mut self.content);
        self.size = 0;
        Ok(Some(self.refused.take().map_or(Ok(content), Err)))
    }

    /// As [`read`](Self::read), but hand the message out as it arrives, so that no more of it is held than `piece`
    /// octets and one line. The pieces put together are what `read` would have given. Call until it says
    /// [`DataPiece::Wait`] or [`DataPiece::End`].
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn read_piece(
        &mut self,
        input: &mut LineBuffer,
        piece: usize,
    ) -> Result<DataPiece, LineError> {
        if !self.ended {
            self.ended = self.lines(input, piece.max(1))?;
        }
        if !self.content.is_empty() {
            return Ok(DataPiece::Octets(core::mem::take(&mut self.content)));
        }
        Ok(if self.ended {
            DataPiece::End(self.refused.map_or(Ok(()), Err))
        } else {
            DataPiece::Wait
        })
    }

    /// Why the message will be refused, as soon as that is known.
    #[must_use]
    pub fn refusal(&self) -> Option<DataError> {
        self.refused
    }

    /// How many octets of the message have been kept, those handed out included.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// How many octets are held here now.
    #[must_use]
    pub fn held(&self) -> usize {
        self.content.len()
    }

    /// Take lines until the terminating one (`true`), until `stop` octets are held, or until no whole line waits.
    fn lines(&mut self, input: &mut LineBuffer, stop: usize) -> Result<bool, LineError> {
        while self.content.len() < stop {
            // One more than the text limit, for a stuffed dot.
            let Some(line) = input.next_line(self.max_line.saturating_add(1))? else {
                break;
            };
            let text = match dot::unstuff(&line) {
                DotLine::End => return Ok(true),
                DotLine::Data(text) => text,
            };
            if self.refused.is_some() {
                continue;
            }
            if text.len() + 2 > self.max_line {
                self.refuse(DataError::LineTooLong);
            } else if self.size + text.len() + 2 > self.max_size {
                self.refuse(DataError::TooLarge);
            } else {
                self.size += text.len() + 2;
                self.content.extend_from_slice(text);
                self.content.extend_from_slice(b"\r\n");
            }
        }
        Ok(false)
    }

    fn refuse(&mut self, why: DataError) {
        self.refused = Some(why);
        self.content = Vec::new();
    }
}

/// The rules of message text checked on a message that arrives in pieces: no bare CR or LF, and no line over the
/// limit. However the message is cut, the verdict is the same.
#[derive(Debug, Clone)]
pub struct TextCheck {
    max_line: usize,
    /// Stop looking after the first empty line.
    header_only: bool,
    /// Octets of the current line, its CRLF apart.
    line: usize,
    /// The last octet was a CR.
    cr: bool,
    /// The empty line has passed and nothing more is looked at.
    done: bool,
    failure: Option<DataError>,
}

impl TextCheck {
    /// Check all of a message. `max_line` counts the CRLF and is usually [`MAX_TEXT_LINE`].
    #[must_use]
    pub fn new(max_line: usize) -> Self {
        Self {
            max_line,
            header_only: false,
            line: 0,
            cr: false,
            done: false,
            failure: None,
        }
    }

    /// Check the header section alone, as of a `BINARYMIME` message: up to the first empty line, or everything
    /// when there is none.
    #[must_use]
    pub fn header_section(max_line: usize) -> Self {
        Self {
            header_only: true,
            ..Self::new(max_line)
        }
    }

    /// The next octets of the message.
    ///
    /// # Errors
    ///
    /// The first fault found so far, which stays.
    pub fn push(&mut self, piece: &[u8]) -> Result<(), DataError> {
        let mut rest = piece;
        while self.failure.is_none() && !self.done {
            let Some((&byte, after)) = rest.split_first() else {
                break;
            };
            if self.cr {
                self.cr = false;
                if byte == b'\n' {
                    self.done = self.header_only && self.line == 0;
                    self.line = 0;
                } else {
                    self.failure = Some(DataError::Framing(LineError::BareCr));
                }
                rest = after;
            } else if byte == b'\r' {
                self.cr = true;
                rest = after;
            } else if byte == b'\n' {
                self.failure = Some(DataError::Framing(LineError::BareLf));
            } else {
                let run = rest
                    .iter()
                    .position(|&b| b == b'\r' || b == b'\n')
                    .unwrap_or(rest.len());
                self.line = self.line.saturating_add(run);
                if self.line.saturating_add(2) > self.max_line {
                    self.failure = Some(DataError::LineTooLong);
                }
                rest = &rest[run..];
            }
        }
        self.failure.map_or(Ok(()), Err)
    }

    /// The verdict at the end of the message. A last line without CRLF is allowed.
    ///
    /// # Errors
    ///
    /// The first fault.
    pub fn finish(&self) -> Result<(), DataError> {
        match self.failure {
            Some(why) => Err(why),
            None if self.cr => Err(DataError::Framing(LineError::BareCr)),
            None => Ok(()),
        }
    }
}

/// What a sender has to know about a message before it says `MAIL`, gathered from the message in pieces.
#[derive(Debug, Clone)]
pub struct ContentScan {
    check: TextCheck,
    length: u64,
    eight_bit: bool,
    last: [u8; 2],
    header: HeaderText,
}

/// Whether the header section, the lines before the first empty one, is UTF-8 that is not all ASCII.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // Independent facts.
struct HeaderText {
    /// The empty line has been seen.
    done: bool,
    line_start: bool,
    non_ascii: bool,
    invalid: bool,
    /// The start of a character that a piece cut in two, and how much of it there is.
    cut: [u8; 4],
    cut_len: usize,
}

impl HeaderText {
    fn push(&mut self, piece: &[u8]) {
        if self.done {
            return;
        }
        let mut end = piece.len();
        for (at, &b) in piece.iter().enumerate() {
            if self.line_start && b == b'\r' {
                self.done = true;
                end = at;
                break;
            }
            self.line_start = b == b'\n';
        }
        let mut rest = &piece[..end];
        self.non_ascii |= !rest.is_ascii();
        // Finish a character the last piece ended in the middle of.
        while self.cut_len > 0 {
            let Some((&b, after)) = rest.split_first() else {
                return;
            };
            self.cut[self.cut_len] = b;
            self.cut_len += 1;
            rest = after;
            match core::str::from_utf8(&self.cut[..self.cut_len]) {
                Ok(_) => self.cut_len = 0,
                Err(e) if e.error_len().is_none() => {}
                Err(_) => {
                    self.invalid = true;
                    self.cut_len = 0;
                }
            }
        }
        while let Err(e) = core::str::from_utf8(rest) {
            let Some(bad) = e.error_len() else {
                let tail = &rest[e.valid_up_to()..];
                self.cut[..tail.len()].copy_from_slice(tail);
                self.cut_len = tail.len();
                return;
            };
            self.invalid = true;
            rest = &rest[e.valid_up_to() + bad..];
        }
    }

    fn international(&self) -> bool {
        self.non_ascii && !self.invalid && self.cut_len == 0
    }
}

/// What [`ContentScan`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentInfo {
    /// Octets of the message.
    pub length: u64,
    /// Some octet is above 127.
    pub eight_bit: bool,
    /// The message ends with CRLF.
    pub ends_with_crlf: bool,
    /// The header section is UTF-8 that is not all ASCII: an internationalised message, which only a server that
    /// offers `SMTPUTF8` may be given (RFC 6531 section 3.2). The header fields of body parts are not looked at.
    pub utf8_header: bool,
    /// Whether the message may go with `DATA`, and if not why: a bare CR or LF, or a line that is too long.
    pub text: Result<(), DataError>,
}

impl ContentScan {
    /// With the line limit of the text, usually [`MAX_TEXT_LINE`].
    #[must_use]
    pub fn new(max_line: usize) -> Self {
        Self {
            check: TextCheck::new(max_line),
            length: 0,
            eight_bit: false,
            last: [0; 2],
            header: HeaderText {
                done: false,
                line_start: true,
                non_ascii: false,
                invalid: false,
                cut: [0; 4],
                cut_len: 0,
            },
        }
    }

    /// The next octets of the message.
    pub fn push(&mut self, piece: &[u8]) {
        // The verdict is read at the end.
        let _ = self.check.push(piece);
        self.length = self.length.saturating_add(piece.len() as u64);
        self.eight_bit |= !piece.is_ascii();
        self.header.push(piece);
        match piece {
            [.., a, b] => self.last = [*a, *b],
            [b] => self.last = [self.last[1], *b],
            [] => {}
        }
    }

    /// What the whole message is.
    #[must_use]
    pub fn finish(&self) -> ContentInfo {
        ContentInfo {
            length: self.length,
            eight_bit: self.eight_bit,
            ends_with_crlf: self.length >= 2 && self.last == *b"\r\n",
            utf8_header: self.header.international(),
            text: self.check.finish(),
        }
    }
}

/// Writes the data block of a `DATA` command from a message that comes in pieces; the octets are those
/// [`write_data`] writes for the whole.
#[derive(Debug, Clone)]
pub struct DataWriter {
    check: TextCheck,
    /// The next octet starts a line.
    start: bool,
    empty: bool,
}

impl DataWriter {
    /// With the line limit of the text, usually [`MAX_TEXT_LINE`].
    #[must_use]
    pub fn new(max_line: usize) -> Self {
        Self {
            check: TextCheck::new(max_line),
            start: true,
            empty: true,
        }
    }

    /// Append the next piece, dot-stuffed, to `out`.
    ///
    /// # Errors
    ///
    /// [`DataError`]; `out` is unchanged, and the block cannot be finished: what was written before must not be
    /// completed with a terminating line, so drop the connection.
    pub fn push(&mut self, piece: &[u8], out: &mut Vec<u8>) -> Result<(), DataError> {
        self.check.push(piece)?;
        for line in piece.split_inclusive(|&b| b == b'\n') {
            if self.start && line.first() == Some(&b'.') {
                out.push(b'.');
            }
            out.extend_from_slice(line);
            self.start = line.ends_with(b"\n");
            self.empty = false;
        }
        Ok(())
    }

    /// End the block: the CRLF a last line lacks, and the terminating line.
    ///
    /// # Errors
    ///
    /// [`DataError`]; nothing is written.
    pub fn finish(&self, out: &mut Vec<u8>) -> Result<(), DataError> {
        self.check.finish()?;
        if !self.empty && !self.start {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b".\r\n");
        Ok(())
    }
}

/// Write `message` as the data block of a `DATA` command, the terminating line included.
///
/// # Errors
///
/// [`DataError::Framing`] for a bare CR or LF, [`DataError::LineTooLong`] for a line over `max_line`; `out` is
/// unchanged.
pub fn write_data(message: &[u8], max_line: usize, out: &mut Vec<u8>) -> Result<(), DataError> {
    let long = message.split_inclusive(|&b| b == b'\n').any(|line| {
        let text = line.strip_suffix(b"\r\n").unwrap_or(line);
        text.len() + 2 > max_line
    });
    if long {
        return Err(DataError::LineTooLong);
    }
    dot::stuff(message, out).map_err(DataError::Framing)
}
