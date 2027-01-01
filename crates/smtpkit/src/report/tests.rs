//! gzip, addresses, dates and the report message.

use alloc::format;
use alloc::vec::Vec;

use super::{Address, Attachment, ComposeError, ReportMail, crc32, gzip, rfc3339, rfc5322_date};
use mxkit::message::multipart::{Entity, EntityLimits};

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
fn gunzip(data: &[u8]) -> Vec<u8> {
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
    let trailer = &data[data.len() - 8..];
    assert_eq!(trailer[..4], crc32(&out).to_le_bytes());
    assert_eq!(
        trailer[4..],
        u32::try_from(out.len()).unwrap().to_le_bytes()
    );
    out
}

fn noise(length: usize, mut state: u64) -> Vec<u8> {
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[3]
        })
        .collect()
}

#[test]
fn gzip_round_trips_and_compresses() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    let mut repeated = b"<record><count>1</count></record>".repeat(5000);
    repeated.extend(noise(100, 1));
    let all: Vec<u8> = (0..=255).cycle().take(70_000).collect();
    let inputs: [&[u8]; 6] = [b"", b"a", b"abcabcabcabc", &[0; 300], &repeated, &all];
    for input in inputs {
        assert_eq!(gunzip(&gzip(input)), input, "{} octets", input.len());
    }
    assert!(gzip(&repeated).len() < repeated.len() / 20);
    // Noise does not shrink, and grows only by the framing of stored blocks.
    let random = noise(200_000, 7);
    let packed = gzip(&random);
    assert!(packed.len() <= random.len() + 18 + 5 * 4);
    assert_eq!(gunzip(&packed), random);
    for seed in 1..200 {
        let short: Vec<u8> = noise(seed * 7, seed as u64).iter().map(|b| b % 5).collect();
        assert_eq!(gunzip(&gzip(&short)), short, "seed {seed}");
    }
}

#[test]
fn addresses_that_could_inject_are_refused() {
    let address = Address::new("reports@example.com").unwrap();
    assert_eq!(address.domain(), "example.com");
    assert_eq!(format!("{address:?}"), "Address(..@example.com)");
    let from = Address::from_mailto("MAILTO:a%2Bb@example.com?subject=x").unwrap();
    assert_eq!(from.as_str(), "a+b@example.com");
    for bad in [
        "",
        "@example.com",
        "a@",
        "a@b@c",
        "a b@example.com",
        "a@example.com\r\nRCPT TO:<x@y>",
        "a@exa mple.com",
        "a@[192.0.2.1]",
        "\"a\"@example.com",
        "a,b@example.com",
        "<a@example.com>",
        "é@example.com",
    ] {
        assert_eq!(Address::new(bad), None, "{bad:?}");
    }
    for bad in [
        "https://example.com/",
        "mailto:",
        "mailto:a@example.com,b@example.com",
        "mailto:a%2Cb@example.com",
        "mailto:a%0D%0A@example.com",
        "mailto:a%@example.com",
        "mailto:a%2@example.com",
        "mailto:?to=a@example.com",
        "mailto:é",
    ] {
        assert_eq!(Address::from_mailto(bad), None, "{bad:?}");
    }
    let long = format!("mailto:{}@example.com", "a".repeat(10_000));
    assert_eq!(Address::from_mailto(&long), None);
}

#[test]
fn dates() {
    assert_eq!(rfc3339(0).unwrap(), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339(951_827_696).unwrap(), "2000-02-29T12:34:56Z");
    assert_eq!(rfc3339(1_797_119_999).unwrap(), "2026-12-12T23:59:59Z");
    assert_eq!(rfc3339(253_402_300_799).unwrap(), "9999-12-31T23:59:59Z");
    assert_eq!(rfc3339(253_402_300_800), None);
    assert_eq!(rfc3339(u64::MAX), None);
    assert_eq!(
        rfc5322_date(1_797_120_000).unwrap(),
        "Sun, 13 Dec 2026 00:00:00 +0000"
    );
}

#[test]
fn a_report_message_reads_back() {
    let from = Address::new("dmarc@mx.example.net").unwrap();
    let to = [
        Address::new("a@example.com").unwrap(),
        Address::new("b@example.org").unwrap(),
    ];
    let name = format!("mx.example.net!{}.example!0!1.xml.gz", "long".repeat(15));
    let content = noise(1000, 3);
    let mail = ReportMail {
        from: &from,
        to: &to,
        date: 0,
        message_id: "1.2@mx.example.net",
        subject: "Report Domain: example.com",
        fields: &[("TLS-Report-Domain", "example.com")],
        report_type: Some("tlsrpt"),
        explanation: "A report.\r\n",
        attachment: Attachment {
            media_type: "application/gzip",
            file_name: &name,
            content: &content,
        },
        boundary: "=_b0undary",
    };
    let message = mail.compose().unwrap();
    assert!(message.split(|&b| b == b'\n').all(|line| line.len() <= 999));
    let parsed = Entity::parse(&message, &EntityLimits::default()).unwrap();
    assert_eq!(parsed.content_type.essence(), "multipart/report");
    let value = |name: &str| parsed.header.get_unique(name).unwrap().unwrap().value();
    assert_eq!(value("To"), b"a@example.com, b@example.org");
    assert_eq!(value("Message-ID"), b"<1.2@mx.example.net>");
    assert_eq!(value("TLS-Report-Domain"), b"example.com");
    assert_eq!(parsed.parts.len(), 2);
    assert_eq!(parsed.parts[0].body, b"A report.\r\n");
    let disposition = parsed.parts[1]
        .header
        .get_unique("Content-Disposition")
        .unwrap()
        .unwrap()
        .value();
    assert_eq!(
        disposition,
        format!("attachment; filename=\"{name}\"").as_bytes()
    );
    assert_eq!(parsed.parts[1].decoded_body().unwrap().data, content);

    let refused = |change: &dyn Fn(&mut ReportMail<'_>)| {
        let mut bad = ReportMail { ..mail };
        change(&mut bad);
        bad.compose().unwrap_err()
    };
    assert_eq!(refused(&|m| m.to = &[]), ComposeError::Recipients);
    assert_eq!(refused(&|m| m.date = u64::MAX), ComposeError::Date);
    assert_eq!(
        refused(&|m| m.message_id = "a@b>\r\nBcc: <c@d"),
        ComposeError::MessageId
    );
    assert_eq!(
        refused(&|m| m.subject = "x\r\nBcc: c@d"),
        ComposeError::Field
    );
    assert_eq!(
        refused(&|m| m.fields = &[("X", "y\nz")]),
        ComposeError::Field
    );
    assert_eq!(
        refused(&|m| m.attachment.file_name = "a\"; x=\""),
        ComposeError::FileName
    );
    assert_eq!(refused(&|m| m.boundary = "a\r\nb"), ComposeError::Boundary);
    assert_eq!(
        refused(&|m| {
            m.boundary = "x";
            m.explanation = "--x\r\n";
        }),
        ComposeError::Boundary
    );
}
