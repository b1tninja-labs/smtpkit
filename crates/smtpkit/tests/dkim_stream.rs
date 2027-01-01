//! `Verifier`, `Signer` and `arc::Validator`, given a message in pieces, say what `verify`, `sign` and
//! `arc::validate` say of it whole, however it is cut.

mod dkim_common;

use dkim_common::{BODY, FROM, NOW, RSA2048, body_hash, field, private, record};
use smtpkit::dkim::arc::{ChainStatus, SealOptions, ValidateOptions, Validator, seal, validate};
use smtpkit::dkim::{
    Canonicalization, MessageError, SignOptions, Signer, Verdict, Verifier, VerifyOptions, sign,
    verify,
};
use smtpkit::lookup::MemoryLookup;

const CANONICALIZATIONS: [Canonicalization; 2] =
    [Canonicalization::Simple, Canonicalization::Relaxed];

/// Bodies that canonicalize in the awkward ways: trailing empty lines, white space, no last CRLF.
const BODIES: [&str; 8] = [
    "",
    "\r\n",
    "\r\n\r\n\r\n",
    "a",
    "a  b \t\r\n\r\nc  \r\n\r\n\r\n",
    ".\r\n \r\n\t\r\n",
    "one\r\n\r\ntwo \r\n  ",
    "Hi.\r\nmore than was signed\r\n\r\n",
];

fn dns() -> MemoryLookup {
    let mut dns = dkim_common::dns(&record(RSA2048));
    for name in ["sel._domainkey.hop1.example", "sel._domainkey.hop2.example"] {
        dns.add_txt(name, record(RSA2048));
    }
    dns
}

fn header(extra: &str) -> String {
    format!("{FROM}To: <b@example.org>\r\nSubject:  a   subject\r\n{extra}\r\n")
}

fn signed_message(
    body: &str,
    header_canon: Canonicalization,
    body_canon: Canonicalization,
) -> String {
    let mut options = SignOptions::new("example.com", "sel");
    options.header = header_canon;
    options.body = body_canon;
    let message = header("") + body;
    let field = sign(message.as_bytes(), &private(RSA2048), &options).unwrap();
    field + &message
}

/// Signatures that leave part of the body out, which `sign` never makes.
fn with_lengths() -> Vec<String> {
    let tags = |extra: &str| {
        format!(
            "v=1; a=rsa-sha256; d=example.com; s=sel; h=From; bh={}; {extra}",
            body_hash(BODY)
        )
    };
    let one = field(&tags("l=5"));
    let relaxed = field(&tags("l=5; c=simple/relaxed"));
    let zero = field(&tags("l=0"));
    let long = field(&tags("l=600"));
    [BODIES[7], BODY, "Hi.\r\n\r\n\r\n", "H"]
        .iter()
        .map(|body| format!("{one}{relaxed}{zero}{long}{FROM}\r\n{body}"))
        .collect()
}

fn corpus() -> Vec<String> {
    let mut all = Vec::new();
    for body in BODIES {
        for header_canon in CANONICALIZATIONS {
            for body_canon in CANONICALIZATIONS {
                all.push(signed_message(body, header_canon, body_canon));
            }
        }
    }
    // Several signatures of several kinds on one message.
    all.push(
        signed_message(
            BODIES[4],
            Canonicalization::Simple,
            Canonicalization::Simple,
        )
        .replacen("DKIM-Signature", "X-Old: 1\r\nDKIM-Signature", 1),
    );
    all.extend(with_lengths());
    // Sealed twice.
    let mut chain = header("") + BODIES[4];
    for (at, domain) in ["hop1.example", "hop2.example"].into_iter().enumerate() {
        let status = if at == 0 {
            ChainStatus::None
        } else {
            ChainStatus::Pass
        };
        let results = format!("{domain}; arc={}", status.as_str());
        let options = SealOptions::new(domain, "sel", &results, status);
        let set = seal(chain.as_bytes(), &private(RSA2048), &options).unwrap();
        chain = set + &chain;
    }
    all.push(chain.clone());
    all.push(chain + "appended\r\n");
    // What cannot be processed, and what has no body at all.
    for bad in [
        "From: a\r\n\r\nbare\nline\r\n",
        "From: a\r\n\r\nends in a CR\r",
        "From: a\r\n\r\n\rx",
        "From: a\nTo: b\r\n\r\n",
        "no colon\r\n\r\nx",
        "no colon\r\n\r\nx\n",
        " folded first\r\n\r\n",
        "From: <a@example.com>\r\n",
        "From: <a@example.com>",
        "\r\nbody only\r\n",
        "",
    ] {
        all.push(bad.to_owned());
    }
    all
}

/// The pieces of `message`: several even sizes, then every cut in two.
fn cuts(message: &[u8]) -> Vec<Vec<&[u8]>> {
    let mut all: Vec<Vec<&[u8]>> = [1, 2, 3, 7, 64, message.len().max(1)]
        .iter()
        .map(|&size| message.chunks(size).collect())
        .collect();
    let step = (message.len() / 150).max(1);
    for at in (0..message.len()).step_by(step) {
        all.push(vec![&message[..at], &message[at..]]);
    }
    all
}

#[test]
fn a_verifier_in_pieces_reports_what_verify_reports() {
    let options = VerifyOptions::default();
    let mut passes = 0;
    for message in corpus() {
        let message = message.as_bytes();
        let expected = verify(message, NOW, &options, &mut dns());
        passes += expected.as_ref().map_or(0, |r| {
            r.signatures
                .iter()
                .filter(|s| s.verdict == Verdict::Pass)
                .count()
        });
        for pieces in cuts(message) {
            let mut verifier = Verifier::new(options.clone());
            for piece in &pieces {
                verifier.update(piece);
            }
            assert_eq!(
                verifier.finish(NOW, &mut dns()),
                expected,
                "{:?}",
                String::from_utf8_lossy(message)
            );
        }
    }
    // Every canonicalization of every body verifies, so the comparison is of more than failures.
    assert!(passes >= 8 * 4, "{passes}");
}

#[test]
fn a_validator_in_pieces_finds_what_validate_finds() {
    let options = ValidateOptions::default();
    let mut statuses = Vec::new();
    for message in corpus() {
        let message = message.as_bytes();
        let expected = validate(message, NOW, &options, &mut dns());
        statuses.extend(expected.as_ref().ok().map(|v| v.status));
        for pieces in cuts(message) {
            let mut validator = Validator::new(options.clone());
            for piece in &pieces {
                validator.update(piece);
            }
            assert_eq!(validator.finish(NOW, &mut dns()), expected);
        }
    }
    for status in [ChainStatus::None, ChainStatus::Pass, ChainStatus::Fail] {
        assert!(statuses.contains(&status), "{status:?}");
    }
}

#[test]
fn a_signer_in_pieces_signs_as_sign_signs() {
    let key = private(RSA2048);
    let mut messages: Vec<String> = BODIES.iter().map(|b| header("") + b).collect();
    messages.extend(corpus().into_iter().filter(|m| m.len() < 120));
    for body_canon in CANONICALIZATIONS {
        let mut options = SignOptions::new("example.com", "sel");
        options.body = body_canon;
        options.timestamp = Some(NOW);
        for message in &messages {
            let expected = sign(message.as_bytes(), &key, &options);
            for pieces in cuts(message.as_bytes()).into_iter().step_by(7) {
                let mut signer = Signer::new(&key, options.clone()).unwrap();
                for piece in pieces {
                    signer.update(piece);
                }
                assert_eq!(signer.finish(), expected, "{message:?}");
            }
        }
    }
}

#[test]
fn the_limits_of_the_header_section_are_the_same_in_pieces() {
    let message = header("X-A: 1\r\n") + BODY;
    let section = message.find("\r\n\r\n").unwrap() + 2;
    let fields = 4;
    let mut outcomes = Vec::new();
    for max_header_bytes in section - 5..=section + 5 {
        for max_header_fields in [fields - 1, fields] {
            let options = VerifyOptions {
                max_header_bytes,
                max_header_fields,
                ..VerifyOptions::default()
            };
            // With and without the end of the header section, and with a bare LF past it.
            for message in [&message[..], &message[..section], &(message.clone() + "\n")] {
                let expected = verify(message.as_bytes(), NOW, &options, &mut dns());
                outcomes.extend(expected.as_ref().err().copied());
                for pieces in cuts(message.as_bytes()) {
                    let mut verifier = Verifier::new(options.clone());
                    for piece in pieces {
                        verifier.update(piece);
                    }
                    assert_eq!(
                        verifier.finish(NOW, &mut dns()),
                        expected,
                        "{max_header_bytes} {max_header_fields} {message:?}"
                    );
                }
            }
        }
    }
    for expected in [
        MessageError::HeaderTooLarge,
        MessageError::TooManyHeaderFields,
        MessageError::BareCrOrLf,
    ] {
        assert!(outcomes.contains(&expected), "{expected:?}");
    }
}
