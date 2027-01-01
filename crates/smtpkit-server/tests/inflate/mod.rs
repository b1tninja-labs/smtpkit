//! Enough of RFC 1951 to read a report's attachment, as `smtpkit::report`'s tests read it.

/// Bits from the least significant end of each octet.
struct Reader<'a> {
    data: &'a [u8],
    bit: usize,
}

impl Reader<'_> {
    fn take(&mut self, count: u32) -> u32 {
        let mut value = 0;
        for i in 0..count {
            let octet = self.data[self.bit / 8];
            value |= u32::from(octet >> (self.bit % 8) & 1) << i;
            self.bit += 1;
        }
        value
    }

    fn huffman(&mut self, count: u32) -> u32 {
        (0..count).fold(0, |code, _| code << 1 | self.take(1))
    }

    /// A literal or length symbol of the fixed code, RFC 1951 §3.2.6.
    fn symbol(&mut self) -> u32 {
        let mut code = self.huffman(7);
        if code <= 0x17 {
            return 256 + code;
        }
        code = code << 1 | self.take(1);
        match code {
            0x30..=0xbf => code - 0x30,
            0xc0..=0xc7 => 280 + code - 0xc0,
            _ => 144 + (code << 1 | self.take(1)) - 0x190,
        }
    }
}

/// What a gzip member of stored blocks or fixed-code blocks holds, its trailer checked.
pub fn gunzip(data: &[u8]) -> Vec<u8> {
    assert_eq!(data[..10], [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
    let mut reader = Reader {
        data: &data[10..data.len() - 8],
        bit: 0,
    };
    let mut out = Vec::new();
    loop {
        let last = reader.take(1) == 1;
        match reader.take(2) {
            0 => {
                reader.bit = reader.bit.div_ceil(8) * 8;
                let length = reader.take(16);
                assert_eq!(reader.take(16), length ^ 0xffff);
                out.extend((0..length).map(|_| u8::try_from(reader.take(8)).unwrap()));
            }
            1 => loop {
                let symbol = reader.symbol();
                match symbol {
                    0..=255 => out.push(u8::try_from(symbol).unwrap()),
                    256 => break,
                    _ => {
                        let code = symbol - 257;
                        let length = match code {
                            0..=7 => 3 + code,
                            28 => 258,
                            _ => {
                                let extra = code / 4 - 1;
                                3 + ((4 + code % 4) << extra) + reader.take(extra)
                            }
                        };
                        let code = reader.huffman(5);
                        let distance = if code < 4 {
                            1 + code
                        } else {
                            let extra = code / 2 - 1;
                            1 + ((2 + code % 2) << extra) + reader.take(extra)
                        };
                        let from = out.len() - distance as usize;
                        for at in from..from + length as usize {
                            out.push(out[at]);
                        }
                    }
                }
            },
            other => panic!("block type {other}"),
        }
        if last {
            break;
        }
    }
    out
}
