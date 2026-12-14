//! The message as DKIM sees it: header fields, body, and the two canonicalizations (RFC 6376 section 3.4).

use alloc::collections::BTreeMap;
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
    /// `None` when the body went past in pieces: its hashes are then all that is known of it.
    body: Option<&'a [u8]>,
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
        Ok(Self {
            fields,
            body: Some(body),
        })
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

    /// The hash of the canonical body cut to `limit` octets, and the length of the whole canonical body. `None`
    /// for a message whose body is not here.
    pub(crate) fn body_hash(
        &self,
        canon: Canonicalization,
        limit: Option<u64>,
    ) -> Option<BodyHash> {
        let mut bodies = Bodies::new([(canon, limit)]);
        bodies.update(self.body?);
        bodies.finish().remove(&(canon, limit))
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

/// A body hash and the length of the whole canonical body.
pub(crate) type BodyHash = ([u8; 32], u64);

/// The `l=` limits and canonicalizations whose hashes are wanted, and what they are.
pub(crate) type BodyHashes = BTreeMap<(Canonicalization, Option<u64>), BodyHash>;

/// One canonicalization of a body that arrives in pieces (RFC 6376 sections 3.4.3 and 3.4.4). The body holds no
/// bare CR or LF: a message that does is refused whatever its hash.
struct Canonical {
    canon: Canonicalization,
    /// Line ends seen with no text after them yet: empty lines that count only if text follows.
    breaks: u64,
    /// `relaxed`: text has been written on the current line.
    text: bool,
    /// `relaxed`: white space waits to be written as one space, if text follows it.
    space: bool,
    sinks: Vec<(Option<u64>, Sink)>,
}

impl Canonical {
    fn write(&mut self, data: &[u8]) {
        for (_, sink) in &mut self.sinks {
            sink.write(data);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        let relaxed = self.canon == Canonicalization::Relaxed;
        let special = |b: &u8| matches!(b, b'\r' | b'\n') || (relaxed && is_wsp(*b));
        while let Some((&byte, rest)) = data.split_first() {
            if byte == b'\n' {
                if !relaxed {
                    self.breaks += 1;
                } else if self.text {
                    self.write(b"\r\n");
                } else {
                    self.breaks += 1;
                }
                self.text = false;
                self.space = false;
                data = rest;
            } else if byte == b'\r' {
                // Its LF does the work.
                data = rest;
            } else if relaxed && is_wsp(byte) {
                self.space = true;
                data = rest;
            } else {
                let run = data.iter().position(special).unwrap_or(data.len());
                // With `relaxed` a line that has text ends as soon as its LF arrives.
                while self.breaks > 0 {
                    self.write(b"\r\n");
                    self.breaks -= 1;
                }
                if self.space {
                    self.write(b" ");
                    self.space = false;
                }
                self.write(&data[..run]);
                self.text = true;
                data = &data[run..];
            }
        }
    }

    fn end(&mut self) {
        match self.canon {
            // One CRLF, however many the body ended with.
            Canonicalization::Simple => self.write(b"\r\n"),
            // A last line without its CRLF gets one.
            Canonicalization::Relaxed => {
                if self.text {
                    self.write(b"\r\n");
                }
            }
        }
    }
}

/// The body hashes of a message whose body arrives in pieces.
pub(crate) struct Bodies(Vec<Canonical>);

impl Bodies {
    pub(crate) fn new(wanted: impl IntoIterator<Item = (Canonicalization, Option<u64>)>) -> Self {
        let mut all: Vec<Canonical> = Vec::new();
        for (canon, limit) in wanted {
            let at = all
                .iter()
                .position(|c| c.canon == canon)
                .unwrap_or_else(|| {
                    all.push(Canonical {
                        canon,
                        breaks: 0,
                        text: false,
                        space: false,
                        sinks: Vec::new(),
                    });
                    all.len() - 1
                });
            if !all[at].sinks.iter().any(|(l, _)| *l == limit) {
                all[at].sinks.push((
                    limit,
                    Sink {
                        hasher: Sha256::new(),
                        limit: limit.unwrap_or(u64::MAX),
                        length: 0,
                    },
                ));
            }
        }
        Self(all)
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        for canonical in &mut self.0 {
            canonical.update(data);
        }
    }

    pub(crate) fn finish(self) -> BodyHashes {
        let mut out = BodyHashes::new();
        for mut canonical in self.0 {
            canonical.end();
            for (limit, sink) in canonical.sinks {
                let mut digest = [0; 32];
                digest.copy_from_slice(sink.hasher.finalize().as_bytes());
                out.insert((canonical.canon, limit), (digest, sink.length));
            }
        }
        out
    }
}

/// A message that arrives in pieces, cut into its header section, which is kept, and its body, which goes past.
pub(crate) struct Split {
    max_header: usize,
    /// The header section with the empty line that ends it; no more than a few octets past the limit.
    header: Vec<u8>,
    in_body: bool,
    previous: u8,
    bare: bool,
}

impl Split {
    pub(crate) fn new(max_header: usize) -> Self {
        Self {
            max_header,
            header: Vec::new(),
            in_body: false,
            previous: 0,
            bare: false,
        }
    }

    /// Take the next piece. What is returned is body; the flag says that the header section ended in this piece.
    pub(crate) fn push<'a>(&mut self, data: &'a [u8]) -> (bool, &'a [u8]) {
        for &b in data {
            self.bare |= (self.previous == b'\r') != (b == b'\n');
            self.previous = b;
        }
        if self.in_body {
            return (false, data);
        }
        let room = self.max_header.saturating_add(3);
        let mut rest = data;
        while !rest.is_empty() && self.header.len() < room {
            let line = rest
                .iter()
                .position(|&b| b == b'\n')
                .map_or(rest.len(), |at| at + 1);
            let line = line.min(room - self.header.len());
            self.header.extend_from_slice(&rest[..line]);
            rest = &rest[line..];
            if self.header == b"\r\n" || self.header.ends_with(b"\n\r\n") {
                self.in_body = true;
                return (true, rest);
            }
        }
        // Past the limit there is nothing left to find out but whether a bare CR or LF follows.
        (false, &[])
    }

    /// The fields of the header section, as [`Message::parse`] would give them for the whole message. The body is
    /// not looked at here, a bare CR or LF in it included: ask [`Split::bare`] first.
    pub(crate) fn fields(&self, max_fields: usize) -> Result<Message<'_>, MessageError> {
        let mut header = self.header.as_slice();
        // A section cut at the limit may end between a CR and its LF; it is too large either way.
        if header.len() > self.max_header {
            header = header.strip_suffix(b"\r").unwrap_or(header);
        }
        let mut message = Message::parse(header, self.max_header, max_fields)?;
        message.body = None;
        Ok(message)
    }

    /// Whether a bare CR or LF has passed, one at the very end included.
    pub(crate) fn bare(&self) -> bool {
        self.bare || self.previous == b'\r'
    }
}

/// Chooses, from the fields of a message, the body hashes that will be asked for.
pub(crate) type Wanted = Vec<(Canonicalization, Option<u64>)>;

/// A message going past in pieces: its header section is kept, and its body hashed as the header section says.
pub(crate) struct Passing {
    split: Split,
    max_fields: usize,
    bodies: Option<Bodies>,
}

impl Passing {
    pub(crate) fn new(max_header: usize, max_fields: usize) -> Self {
        Self {
            split: Split::new(max_header),
            max_fields,
            bodies: None,
        }
    }

    /// The next piece. `wanted` is asked once, when the header section ends.
    pub(crate) fn update(&mut self, data: &[u8], wanted: impl FnOnce(&Message<'_>) -> Wanted) {
        let (ended, body) = self.split.push(data);
        if ended {
            // A header section that cannot be read is reported at the end, and nothing is hashed.
            self.bodies = self
                .split
                .fields(self.max_fields)
                .ok()
                .map(|m| Bodies::new(wanted(&m)));
        }
        if let Some(bodies) = &mut self.bodies {
            bodies.update(body);
        }
    }

    /// The message is complete: its fields and the hashes of its body, or why it cannot be processed.
    pub(crate) fn finish(
        &mut self,
        wanted: impl FnOnce(&Message<'_>) -> Wanted,
    ) -> Result<(Message<'_>, BodyHashes), MessageError> {
        if self.split.bare() {
            return Err(MessageError::BareCrOrLf);
        }
        let message = self.split.fields(self.max_fields)?;
        // A message without the empty line has an empty body.
        let bodies = self
            .bodies
            .take()
            .unwrap_or_else(|| Bodies::new(wanted(&message)));
        Ok((message, bodies.finish()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6376 section 3.4.3, on a body held whole.
    fn simple(mut body: &[u8], sink: &mut Sink) {
        while let Some(rest) = body.strip_suffix(b"\r\n") {
            body = rest;
        }
        sink.write(body);
        sink.write(b"\r\n");
    }

    /// RFC 6376 section 3.4.4, on a body held whole.
    fn relaxed(body: &[u8], sink: &mut Sink) {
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

    fn reference(body: &[u8], canon: Canonicalization, limit: Option<u64>) -> BodyHash {
        let mut sink = Sink {
            hasher: Sha256::new(),
            limit: limit.unwrap_or(u64::MAX),
            length: 0,
        };
        match canon {
            Canonicalization::Simple => simple(body, &mut sink),
            Canonicalization::Relaxed => relaxed(body, &mut sink),
        }
        let mut digest = [0; 32];
        digest.copy_from_slice(sink.hasher.finalize().as_bytes());
        (digest, sink.length)
    }

    /// Every body of up to six of text, space, tab and CRLF, then CRLF-heavy longer ones, in pieces of every
    /// size, with limits inside and past the end.
    #[test]
    fn a_body_in_pieces_hashes_as_the_whole_does() {
        let atoms: [&[u8]; 5] = [b"a", b".", b" ", b"\t", b"\r\n"];
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        for length in 0..=6u32 {
            for n in 0..atoms.len().pow(length) {
                let mut body = Vec::new();
                for i in 0..length {
                    body.extend_from_slice(atoms[n / atoms.len().pow(i) % atoms.len()]);
                }
                bodies.push(body);
            }
        }
        bodies.push(b"a  b \r\n\r\n\r\n \t\r\nc\r\n\r\n \r\n\r\n".to_vec());
        let limits = [
            None,
            Some(0),
            Some(1),
            Some(2),
            Some(3),
            Some(5),
            Some(9),
            Some(100),
        ];
        for (at, body) in bodies.iter().enumerate() {
            let wanted: Vec<_> = [Canonicalization::Simple, Canonicalization::Relaxed]
                .into_iter()
                .flat_map(|c| limits.map(|l| (c, l)))
                .collect();
            // The long bodies are few: every size of piece for them, a turn of sizes for the rest.
            let sizes: &[usize] = if body.len() > 8 {
                &[1, 2, 3, 4, 5, 7, 11, 64]
            } else {
                &[[1, 2, 3, 64][at % 4], 1]
            };
            for &size in sizes {
                let mut hashes = Bodies::new(wanted.iter().copied());
                for piece in body.chunks(size) {
                    hashes.update(piece);
                }
                let hashes = hashes.finish();
                assert_eq!(hashes.len(), wanted.len());
                for &(canon, limit) in &wanted {
                    assert_eq!(
                        hashes[&(canon, limit)],
                        reference(body, canon, limit),
                        "{body:?} {canon:?} {limit:?} in {size}"
                    );
                }
            }
        }
    }
}
