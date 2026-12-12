//! Message data: the dot-stuffed block after `DATA` (RFC 5321 sections 4.5.2 and 4.5.3.1.6).

use alloc::vec::Vec;
use core::fmt;

use mailkit_core::dot::{self, DotLine};
use mailkit_core::{LineBuffer, LineError};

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
    max_size: usize,
    max_line: usize,
    refused: Option<DataError>,
}

impl fmt::Debug for DataReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataReader")
            .field("octets", &self.content.len())
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

impl DataReader {
    /// `max_size` counts the message as RFC 1870 section 5 does: CRLF pairs, not the stuffed dots or the
    /// terminating line. `max_line` is usually [`MAX_TEXT_LINE`].
    #[must_use]
    pub fn new(max_size: usize, max_line: usize) -> Self {
        Self {
            content: Vec::new(),
            max_size,
            max_line,
            refused: None,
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
        // One more than the text limit, for a stuffed dot.
        while let Some(line) = input.next_line(self.max_line.saturating_add(1))? {
            let text = match dot::unstuff(&line) {
                DotLine::End => {
                    let content = core::mem::take(&mut self.content);
                    return Ok(Some(self.refused.take().map_or(Ok(content), Err)));
                }
                DotLine::Data(text) => text,
            };
            if self.refused.is_some() {
                continue;
            }
            if text.len() + 2 > self.max_line {
                self.refuse(DataError::LineTooLong);
            } else if self.content.len() + text.len() + 2 > self.max_size {
                self.refuse(DataError::TooLarge);
            } else {
                self.content.extend_from_slice(text);
                self.content.extend_from_slice(b"\r\n");
            }
        }
        Ok(None)
    }

    fn refuse(&mut self, why: DataError) {
        self.refused = Some(why);
        self.content = Vec::new();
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
