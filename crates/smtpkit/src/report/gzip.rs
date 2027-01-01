//! A gzip writer (RFC 1952) over DEFLATE (RFC 1951) with the fixed Huffman codes of §3.2.6, or stored blocks where
//! those come out smaller. Reports repeat the same names many times, which the back references take care of. There is
//! no decompressor: nothing here reads compressed input.

use alloc::vec;
use alloc::vec::Vec;

const WINDOW: usize = 32 * 1024;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
/// How many earlier positions are tried for one match.
const MAX_CHAIN: usize = 64;

/// The first length of each length code from 257, and its number of extra bits (RFC 1951 §3.2.5).
const LENGTHS: [(u16, u8); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];

/// The first distance of each distance code, and its number of extra bits.
const DISTANCES: [(u16, u8); 30] = [
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 1),
    (7, 1),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 4),
    (49, 4),
    (65, 5),
    (97, 5),
    (129, 6),
    (193, 6),
    (257, 7),
    (385, 7),
    (513, 8),
    (769, 8),
    (1025, 9),
    (1537, 9),
    (2049, 10),
    (3073, 10),
    (4097, 11),
    (6145, 11),
    (8193, 12),
    (12289, 12),
    (16385, 13),
    (24577, 13),
];

#[allow(clippy::cast_possible_truncation)] // `n` is below 256.
const CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
};

/// The CRC-32 of RFC 1952 §8.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |c, &b| {
        CRC_TABLE[usize::from(c.to_le_bytes()[0] ^ b)] ^ (c >> 8)
    })
}

/// Bits packed from the least significant end of each octet (RFC 1951 §3.1.1).
struct Bits {
    out: Vec<u8>,
    pending: u32,
    count: u32,
}

impl Bits {
    fn put(&mut self, value: u32, count: u32) {
        self.pending |= value << self.count;
        self.count += count;
        while self.count >= 8 {
            self.out.push(self.pending.to_le_bytes()[0]);
            self.pending >>= 8;
            self.count -= 8;
        }
    }

    /// A Huffman code, which goes most significant bit first.
    fn code(&mut self, code: u32, count: u32) {
        self.put(code.reverse_bits() >> (32 - count), count);
    }

    /// A literal or length symbol of the fixed code.
    fn symbol(&mut self, symbol: u32) {
        match symbol {
            0..=143 => self.code(0x30 + symbol, 8),
            144..=255 => self.code(0x190 + symbol - 144, 9),
            256..=279 => self.code(symbol - 256, 7),
            _ => self.code(0xc0 + symbol - 280, 8),
        }
    }

    /// A back reference of `length` octets, `distance` back.
    fn reference(&mut self, length: usize, distance: usize) {
        let at = |table: &[(u16, u8)], value: usize| {
            let index = table.partition_point(|&(base, _)| usize::from(base) <= value) - 1;
            let (base, extra) = table[index];
            // Both fit: there are fewer than 30 codes and the remainder is below 2^13.
            let rest = u32::try_from(value - usize::from(base)).unwrap_or_default();
            (
                u32::try_from(index).unwrap_or_default(),
                rest,
                u32::from(extra),
            )
        };
        let (code, rest, extra) = at(&LENGTHS, length);
        self.symbol(257 + code);
        self.put(rest, extra);
        let (code, rest, extra) = at(&DISTANCES, distance);
        self.code(code, 5);
        self.put(rest, extra);
    }
}

/// Positions seen, chained by the hash of the three octets at each.
struct Seen {
    /// The latest position with a hash, plus one; 0 for none.
    head: Vec<usize>,
    previous: Vec<usize>,
}

impl Seen {
    fn hash(data: &[u8], at: usize) -> usize {
        let word =
            u32::from(data[at]) << 16 | u32::from(data[at + 1]) << 8 | u32::from(data[at + 2]);
        (word.wrapping_mul(0x9e37_79b1) >> 17) as usize
    }

    fn insert(&mut self, data: &[u8], at: usize) {
        if at + MIN_MATCH <= data.len() {
            let hash = Self::hash(data, at);
            self.previous[at % WINDOW] = self.head[hash];
            self.head[hash] = at + 1;
        }
    }

    /// The longest earlier repeat of what starts at `at`, as length and distance.
    fn longest(&self, data: &[u8], at: usize) -> Option<(usize, usize)> {
        if at + MIN_MATCH > data.len() {
            return None;
        }
        let limit = MAX_MATCH.min(data.len() - at);
        let mut best: Option<(usize, usize)> = None;
        let mut next = self.head[Self::hash(data, at)];
        for _ in 0..MAX_CHAIN {
            let Some(from) = next.checked_sub(1) else {
                break;
            };
            if from >= at || at - from > WINDOW {
                break;
            }
            let length = (0..limit)
                .take_while(|&i| data[from + i] == data[at + i])
                .count();
            if length >= MIN_MATCH && best.is_none_or(|(longest, _)| length > longest) {
                best = Some((length, at - from));
            }
            next = self.previous[from % WINDOW];
        }
        best
    }
}

/// One final block with the fixed codes.
fn fixed(data: &[u8], header: Vec<u8>) -> Vec<u8> {
    let mut bits = Bits {
        out: header,
        pending: 0,
        count: 0,
    };
    bits.put(1, 1); // BFINAL
    bits.put(1, 2); // BTYPE 01
    let mut seen = Seen {
        head: vec![0; WINDOW],
        previous: vec![0; WINDOW],
    };
    let mut at = 0;
    while at < data.len() {
        let found = seen.longest(data, at);
        let used = found.map_or(1, |(length, _)| length);
        match found {
            Some((length, distance)) => bits.reference(length, distance),
            None => bits.symbol(u32::from(data[at])),
        }
        for position in at..at + used {
            seen.insert(data, position);
        }
        at += used;
    }
    bits.symbol(256);
    bits.put(0, 7); // flush the last partial octet
    bits.out
}

/// Stored blocks (§3.2.4).
fn stored(data: &[u8], mut out: Vec<u8>) -> Vec<u8> {
    let mut blocks = data.chunks(usize::from(u16::MAX)).peekable();
    if blocks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(block) = blocks.next() {
        let length = u16::try_from(block.len()).unwrap_or(u16::MAX);
        out.push(u8::from(blocks.peek().is_none()));
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(block);
    }
    out
}

/// `data` as one gzip member, with no modification time, name or operating system (RFC 1952 §2.3.1.2). It takes
/// about 512 KiB beside the input and the output, whatever the input.
#[must_use]
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let header = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let mut out = fixed(data, header.clone());
    let stored_length = header.len() + data.len() + 5 * data.len().div_ceil(65_535).max(1);
    if out.len() > stored_length {
        out = stored(data, header);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    // ISIZE is the length modulo 2^32.
    let size = (data.len() as u64).to_le_bytes();
    out.extend_from_slice(&size[..4]);
    out
}
