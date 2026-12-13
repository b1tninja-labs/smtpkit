//! The message as DKIM sees it: header fields, body, and the two canonicalizations (RFC 6376 section 3.4).

use alloc::vec::Vec;
use core::fmt;
use cryptokit::hash::Hash;
use cryptokit::sha2::Sha256;

/// Why a message cannot be processed at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageError {
    /// A CR without LF, or an LF without CR. It is never repaired.
    BareCrOrLf,
    /// The header block is larger than the limit.
    HeaderTooLarge,
    /// The header block has more fields than the limit.
    TooManyHeaderFields,
    /// A header line is neither a field nor a continuation of one.
    MalformedHeader,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BareCrOrLf => "bare CR or LF in the message",
            Self::HeaderTooLarge => "header block too large",
            Self::TooManyHeaderFields => "too many header fields",
            Self::MalformedHeader => "malformed header field",
        })
    }
}

impl core::error::Error for MessageError {}

/// A canonicalization algorithm, for the header or for the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Canonicalization {
    /// RFC 6376 sections 3.4.1 and 3.4.3.
    Simple,
    /// RFC 6376 sections 3.4.2 and 3.4.4.
    Relaxed,
}

impl Canonicalization {
    pub(crate) fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"simple" => Some(Self::Simple),
            b"relaxed" => Some(Self::Relaxed),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Relaxed => "relaxed",
        }
    }
}

/// One header field, with its folding and its final CRLF.
pub(crate) struct Field<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) raw: &'a [u8],
}

impl<'a> Field<'a> {
    /// Where the value starts in `raw`: after the colon.
    pub(crate) fn value_start(&self) -> usize {
        self.raw
            .iter()
            .position(|&b| b == b':')
            .map_or(self.raw.len(), |i| i + 1)
    }

    /// What follows the colon, without the final CRLF.
    pub(crate) fn value(&self) -> &'a [u8] {
        let raw = self.raw.strip_suffix(b"\r\n").unwrap_or(self.raw);
        raw.get(self.value_start()..).unwrap_or_default()
    }

    pub(crate) fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }
}

pub(crate) struct Message<'a> {
    pub(crate) fields: Vec<Field<'a>>,
    body: &'a [u8],
}

pub(crate) fn is_wsp(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// A field name of RFC 5322 section 3.6.8: printable US-ASCII without the colon.
pub(crate) fn is_field_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| b.is_ascii_graphic() && b != b':')
}

fn has_bare_cr_or_lf(data: &[u8]) -> bool {
    let mut previous = 0;
    for &b in data {
        if (previous == b'\r') != (b == b'\n') {
            return true;
        }
        previous = b;
    }
    previous == b'\r'
}

impl<'a> Message<'a> {
    pub(crate) fn parse(
        data: &'a [u8],
        max_bytes: usize,
        max_fields: usize,
    ) -> Result<Self, MessageError> {
        if has_bare_cr_or_lf(data) {
            return Err(MessageError::BareCrOrLf);
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut body: &[u8] = &[];
        let mut pos = 0;
        while pos < data.len() {
            let next = data[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(data.len(), |i| pos + i + 1);
            if &data[pos..next] == b"\r\n" {
                body = &data[next..];
                break;
            }
            if next > max_bytes {
                return Err(MessageError::HeaderTooLarge);
            }
            if is_wsp(data[pos]) {
                spans.last_mut().ok_or(MessageError::MalformedHeader)?.1 = next;
            } else {
                if spans.len() >= max_fields {
                    return Err(MessageError::TooManyHeaderFields);
                }
                spans.push((pos, next));
            }
            pos = next;
        }
        let mut fields = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            let raw = &data[start..end];
            let colon = raw
                .iter()
                .position(|&b| b == b':')
                .ok_or(MessageError::MalformedHeader)?;
            // The obsolete syntax allows white space before the colon.
            let mut name = &raw[..colon];
            while let [rest @ .., b' ' | b'\t'] = name {
                name = rest;
            }
            if !is_field_name(name) {
                return Err(MessageError::MalformedHeader);
            }
            fields.push(Field { name, raw });
        }
        Ok(Self { fields, body })
    }

    /// The data hash of RFC 6376 section 3.7 step 2 (errata 5252 and 8998: the body hash is not added again): the
    /// fields named by `names`, then the signature field with an empty `b=`, without its CRLF. A name takes the
    /// lowest instance not yet taken (section 5.4.2); a name with none left adds nothing. `skip` is the signature
    /// being verified, which is never one of the named fields.
    pub(crate) fn header_hash(
        &self,
        names: &[&[u8]],
        signature: &[u8],
        canon: Canonicalization,
        skip: Option<usize>,
    ) -> [u8; 32] {
        let mut used = alloc::vec![false; self.fields.len()];
        let mut data = Vec::new();
        for name in names {
            let found = (0..self.fields.len()).rev().find(|&i| {
                !used[i] && Some(i) != skip && self.fields[i].name.eq_ignore_ascii_case(name)
            });
            if let Some(i) = found {
                used[i] = true;
                canonical_field(self.fields[i].raw, canon, &mut data);
            }
        }
        canonical_field(signature, canon, &mut data);
        data.truncate(data.len() - 2);
        cryptokit::sha2::sha256(&data)
    }

    /// The hash of the canonical body cut to `limit` octets, and the length of the whole canonical body.
    pub(crate) fn body_hash(&self, canon: Canonicalization, limit: Option<u64>) -> ([u8; 32], u64) {
        let mut sink = Sink {
            hasher: Sha256::new(),
            limit: limit.unwrap_or(u64::MAX),
            length: 0,
        };
        match canon {
            Canonicalization::Simple => simple_body(self.body, &mut sink),
            Canonicalization::Relaxed => relaxed_body(self.body, &mut sink),
        }
        let mut digest = [0; 32];
        digest.copy_from_slice(sink.hasher.finalize().as_bytes());
        (digest, sink.length)
    }
}

/// Append one header field in canonical form, ending in CRLF.
pub(crate) fn canonical_field(raw: &[u8], canon: Canonicalization, out: &mut Vec<u8>) {
    let raw = raw.strip_suffix(b"\r\n").unwrap_or(raw);
    match canon {
        Canonicalization::Simple => out.extend_from_slice(raw),
        Canonicalization::Relaxed => {
            let colon = raw.iter().position(|&b| b == b':').unwrap_or(raw.len());
            let name = raw[..colon].iter().filter(|&&b| !is_wsp(b));
            out.extend(name.map(u8::to_ascii_lowercase));
            out.push(b':');
            let start = out.len();
            let mut space = false;
            for &b in raw.get(colon + 1..).unwrap_or_default() {
                match b {
                    // Unfolding: every CRLF here is followed by WSP.
                    b'\r' | b'\n' => {}
                    b' ' | b'\t' => space = true,
                    _ => {
                        if space && out.len() > start {
                            out.push(b' ');
                        }
                        space = false;
                        out.push(b);
                    }
                }
            }
        }
    }
    out.extend_from_slice(b"\r\n");
}

struct Sink {
    hasher: Sha256,
    limit: u64,
    length: u64,
}

impl Sink {
    fn write(&mut self, data: &[u8]) {
        let left = self.limit.saturating_sub(self.length);
        let take = usize::try_from(left).map_or(data.len(), |left| left.min(data.len()));
        self.hasher.update(&data[..take]);
        self.length += data.len() as u64;
    }
}

fn simple_body(mut body: &[u8], sink: &mut Sink) {
    while let Some(rest) = body.strip_suffix(b"\r\n") {
        body = rest;
    }
    sink.write(body);
    sink.write(b"\r\n");
}

fn relaxed_body(body: &[u8], sink: &mut Sink) {
    let mut empty_lines = 0usize;
    for line in body.split_inclusive(|&b| b == b'\n') {
        let mut line = line.strip_suffix(b"\r\n").unwrap_or(line);
        while let [rest @ .., b' ' | b'\t'] = line {
            line = rest;
        }
        if line.is_empty() {
            empty_lines += 1;
            continue;
        }
        for _ in 0..empty_lines {
            sink.write(b"\r\n");
        }
        empty_lines = 0;
        let mut space = false;
        for word in line.split_inclusive(|&b| is_wsp(b)) {
            let (text, ends_in_wsp) = match word {
                [text @ .., b' ' | b'\t'] => (text, true),
                _ => (word, false),
            };
            if !text.is_empty() {
                if space {
                    sink.write(b" ");
                }
                sink.write(text);
                space = false;
            }
            space |= ends_in_wsp;
        }
        sink.write(b"\r\n");
    }
}
