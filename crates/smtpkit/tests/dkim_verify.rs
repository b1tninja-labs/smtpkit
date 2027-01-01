//! Verifier actions. Every signature here is cryptographically good unless the test says otherwise, so that the
//! verdict comes from the rule under test.

mod dkim_common;

use dkim_common::*;
use smtpkit::dkim::{MessageError, PermFail, Verdict, VerifyOptions, verify};
use smtpkit::lookup::MemoryLookup;

fn fails(message: &str, reason: PermFail) {
    assert_eq!(verdict(message), Verdict::PermFail(reason), "{message}");
}

fn with(extra: &str) -> String {
    message(&format!("{}; {extra}", tags()))
}

#[test]
fn the_hand_built_signature_passes() {
    assert_eq!(verdict(&message(&tags())), Verdict::Pass);
    // Unknown tags are ignored but signed; a trailing `;` is allowed.
    assert_eq!(verdict(&with("zz=hello world")), Verdict::Pass);
    let altered = with("zz=hello").replace("zz=hello", "zz=HELLO");
    fails(&altered, PermFail::SignatureMismatch);
}

#[test]
fn rsa_sha1_never_verifies() {
    let message = message(&tags().replace("rsa-sha256", "rsa-sha1"));
    let mut lookup = dns(&record(RSA2048));
    assert_eq!(
        only(&message, &mut lookup),
        Verdict::PermFail(PermFail::Sha1)
    );
    assert_eq!(lookup.asked.len(), 0);
}

#[test]
fn unknown_algorithms_are_ignored() {
    for a in ["ed448-sha256", "rsa-sha512", "RSA-SHA256"] {
        fails(
            &message(&tags().replace("rsa-sha256", a)),
            PermFail::UnsupportedAlgorithm,
        );
    }
}

#[test]
fn rsa_keys_under_1024_bits_are_refused() {
    let good = message(&tags());
    assert_eq!(
        only(&good, &mut dns(&record(RSA768))),
        Verdict::PermFail(PermFail::KeyTooShort)
    );
    // 1024 bits is long enough: the key is used, and is simply not the one that signed.
    assert_eq!(
        only(&good, &mut dns(&record(RSA1024))),
        Verdict::PermFail(PermFail::SignatureMismatch)
    );
}

#[test]
fn oversized_keys_are_refused() {
    // SEQUENCE { INTEGER (a modulus of `octets` times 0xff), INTEGER (the exponent) }.
    let key = |octets: u16, exponent: &[u8]| {
        let integer = |content: &[u8]| {
            let length = u16::try_from(content.len()).unwrap().to_be_bytes();
            [&[0x02, 0x82][..], &length, content].concat()
        };
        let modulus = integer(&[&[0][..], &vec![0xff; usize::from(octets)]].concat());
        // A short length for the exponent.
        let length = u8::try_from(exponent.len()).unwrap();
        let body = [&modulus[..], &[0x02, length], exponent].concat();
        let length = u16::try_from(body.len()).unwrap().to_be_bytes();
        let der = [&[0x30, 0x82][..], &length, &body].concat();
        only(&message(&tags()), &mut dns(&format!("p={}", base64(&der))))
    };
    let too_large = Verdict::PermFail(PermFail::KeyTooLarge);
    // 4096 bits and a 32-bit exponent are used.
    assert_eq!(
        key(512, &[0x01, 0, 0, 1]),
        Verdict::PermFail(PermFail::SignatureMismatch)
    );
    assert_eq!(key(513, &[1, 0, 1]), too_large);
    assert_eq!(key(512, &[0x01, 0, 0, 0, 1]), too_large);
}

#[test]
fn key_record_tags() {
    let spki = value(RSA2048, "spki");
    let pkcs1 = value(RSA2048, "pkcs1");
    let good = message(&tags());
    let check = |record: String, expected: Verdict| {
        assert_eq!(only(&good, &mut dns(&record)), expected, "{record}");
    };
    let fail = |reason| Verdict::PermFail(reason);
    check(format!("p={spki}"), Verdict::Pass);
    check(format!("p={pkcs1}"), Verdict::Pass);
    check(
        format!("v=DKIM1; h=sha1:sha256; s=other : email; n=a=20note; x=1; p={spki};"),
        Verdict::Pass,
    );
    check(format!("s=*; t=s:z; p={spki}"), Verdict::Pass);
    let folded = format!("p={}\r\n {}", &spki[..50], &spki[50..]);
    check(folded, Verdict::Pass);
    check(format!("v=DKIM2; p={spki}"), fail(PermFail::KeySyntax));
    check(
        format!("k=rsa; v=DKIM1; p={spki}"),
        fail(PermFail::KeySyntax),
    );
    check(format!("p={spki}; p={spki}"), fail(PermFail::KeySyntax));
    check("v=DKIM1; k=rsa".into(), fail(PermFail::KeySyntax));
    check("v=DKIM1; p=".into(), fail(PermFail::KeyRevoked));
    check("p=AAAA".into(), fail(PermFail::KeySyntax));
    check("p=!!".into(), fail(PermFail::KeySyntax));
    check("nonsense".into(), fail(PermFail::KeySyntax));
    check(
        format!("p={spki}{}", "A".repeat(4096)),
        fail(PermFail::KeySyntax),
    );
    check(
        format!("h=sha1; p={spki}"),
        fail(PermFail::KeyHashNotAllowed),
    );
    check(format!("k=ed25519; p={spki}"), fail(PermFail::KeyType));
    check(format!("s=other; p={spki}"), fail(PermFail::ServiceType));
}

#[test]
fn truncated_and_padded_der_keys_are_refused() {
    let good = message(&tags());
    for name in ["spki", "pkcs1"] {
        let der = mxkit::base64::decode(value(RSA2048, name).as_bytes()).unwrap();
        let longer = [&der[..], &[0]].concat();
        let shorter = &der[..der.len() - 1];
        for bad in [&longer[..], shorter] {
            let record = format!("p={}", base64(bad));
            assert_eq!(
                only(&good, &mut dns(&record)),
                Verdict::PermFail(PermFail::KeySyntax)
            );
        }
    }
}

#[test]
fn key_lookup_failures() {
    let good = message(&tags());
    let mut absent = MemoryLookup::default();
    assert_eq!(only(&good, &mut absent), Verdict::PermFail(PermFail::NoKey));
    let mut empty = MemoryLookup::default();
    empty.add_txt(&format!("below.{NAME}"), "x");
    assert_eq!(only(&good, &mut empty), Verdict::PermFail(PermFail::NoKey));
    let mut failing = dns(&record(RSA2048));
    failing.fail(NAME);
    let report = run(&good, &mut failing);
    assert_eq!(report.signatures[0].verdict, Verdict::TempFail);
    assert_eq!(report.signatures[0].domain.as_deref(), Some("example.com"));
    assert!(report.has_temporary_failure());
    assert_eq!(report.passing_domains().count(), 0);
}

#[test]
fn several_key_records_are_tried_up_to_the_limit() {
    let mut lookup = dns("v=DKIM1; p=");
    lookup.add_txt(NAME, record(RSA1024));
    lookup.add_txt(NAME, record(RSA2048));
    let good = message(&tags());
    assert_eq!(only(&good, &mut lookup), Verdict::Pass);
    let options = VerifyOptions {
        max_key_records: 2,
        ..VerifyOptions::default()
    };
    let report = verify(good.as_bytes(), NOW, &options, &mut lookup).unwrap();
    assert_eq!(
        report.signatures[0].verdict,
        Verdict::PermFail(PermFail::SignatureMismatch)
    );
}

#[test]
fn testing_mode_keys_give_no_passing_domain() {
    let mut lookup = dns(&format!(
        "t=y; {}",
        record(RSA2048).replace("v=DKIM1; ", "")
    ));
    let report = run(&message(&tags()), &mut lookup);
    assert_eq!(report.signatures[0].verdict, Verdict::Pass);
    assert!(report.signatures[0].testing);
    assert_eq!(report.passing_domains().count(), 0);
    // The flag is reported even where the record's key is unusable.
    let report = run(&message(&tags()), &mut dns("t=y; p="));
    assert!(report.signatures[0].testing);
}

#[test]
fn identity_must_be_within_the_signing_domain() {
    let with_i = |i: &str| with(&format!("i={i}"));
    for good in [
        "user@example.com",
        "@sub.EXAMPLE.com",
        "a=40b=20c@example.com",
    ] {
        assert_eq!(verdict(&with_i(good)), Verdict::Pass, "{good}");
    }
    for bad in ["@example.net", "@badexample.com", "u@com"] {
        let reason = if bad == "u@com" {
            PermFail::Syntax
        } else {
            PermFail::DomainMismatch
        };
        fails(&with_i(bad), reason);
    }
    fails(&with_i("nobody"), PermFail::Syntax);
    fails(&with_i("=0D=0A@example.com"), PermFail::Syntax);
    // With `t=s` in the key record the two domains must be the same.
    let mut strict = dns(&format!("t=s; p={}", value(RSA2048, "spki")));
    assert_eq!(
        only(&with_i("@sub.example.com"), &mut strict),
        Verdict::PermFail(PermFail::DomainMismatch)
    );
    assert_eq!(only(&with_i("u@example.com"), &mut strict), Verdict::Pass);
}

#[test]
fn from_must_be_signed() {
    let tags = tags().replace("h=From", "h=Subject");
    fails(&message(&tags), PermFail::FromNotSigned);
}

#[test]
fn required_tags_and_syntax() {
    for name in [
        "v=1; ",
        "a=rsa-sha256; ",
        "d=example.com; ",
        "s=sel; ",
        "h=From; ",
    ] {
        fails(&message(&tags().replace(name, "")), PermFail::MissingTag);
    }
    let without_bh = tags().split("; bh=").next().unwrap().to_string();
    fails(&message(&without_bh), PermFail::MissingTag);
    let without_b = message(&tags()).replace("; b=", "; bb=");
    fails(&without_b, PermFail::MissingTag);
    fails(&message(&tags().replace("v=1", "v=2")), PermFail::Version);
    fails(&with("d=example.com"), PermFail::Syntax);
    fails(&with("novalue"), PermFail::Syntax);
    fails(&with(";"), PermFail::Syntax);
    fails(
        &message(&tags().replace("d=example.com", "d=com")),
        PermFail::Syntax,
    );
    fails(
        &message(&tags().replace("s=sel", "s=se l")),
        PermFail::Syntax,
    );
    fails(
        &message(&tags().replace("h=From", "h=From:")),
        PermFail::Syntax,
    );
    fails(
        &with("c=nowsp/simple"),
        PermFail::UnsupportedCanonicalization,
    );
    fails(&with("c=simple/"), PermFail::UnsupportedCanonicalization);
    fails(&with("q=http/get"), PermFail::UnsupportedQueryMethod);
    assert_eq!(verdict(&with("q=x/y : dns/txt")), Verdict::Pass);
    // No key is published for the A-label of a U-label `d=`.
    fails(
        &message(&tags().replace("d=example.com", "d=ex\u{e4}mple.com")),
        PermFail::NoKey,
    );
    for bad in [
        "d=ex\u{3002}com",
        "d=ex\u{e4}mple.com.",
        "d=ex\u{e4} mple.com",
    ] {
        fails(
            &message(&tags().replace("d=example.com", bad)),
            PermFail::Syntax,
        );
    }
    fails(&with("l=+1"), PermFail::Syntax);
    fails(&with("t=1234567890123"), PermFail::Syntax);
    fails(
        &with(&format!("zz={}", "a".repeat(17_000))),
        PermFail::Syntax,
    );
}

#[test]
fn timestamps_and_expiry() {
    let at = |extra: &str| verdict(&with(extra));
    assert_eq!(
        at(&format!("t={}; x={}", NOW - 100, NOW + 100)),
        Verdict::Pass
    );
    // Within the allowed skew of 300 seconds.
    assert_eq!(at(&format!("x={}", NOW - 300)), Verdict::Pass);
    assert_eq!(
        at(&format!("x={}", NOW - 301)),
        Verdict::PermFail(PermFail::Expired)
    );
    assert_eq!(at(&format!("t={}", NOW + 300)), Verdict::Pass);
    assert_eq!(
        at(&format!("t={}", NOW + 301)),
        Verdict::PermFail(PermFail::FutureTimestamp)
    );
    // `x=` must be after `t=`.
    assert_eq!(
        at(&format!("t={NOW}; x={NOW}")),
        Verdict::PermFail(PermFail::Syntax)
    );
}

#[test]
fn body_length_limits() {
    let signed = with("l=5");
    assert_eq!(verdict(&signed), Verdict::Pass);
    let appended = format!("{signed}Buy now.\r\n");
    fails(&appended, PermFail::UnsignedContent);
    let options = VerifyOptions {
        allow_unsigned_body: true,
        ..VerifyOptions::default()
    };
    let mut lookup = dns(&record(RSA2048));
    let report = verify(appended.as_bytes(), NOW, &options, &mut lookup).unwrap();
    assert_eq!(report.signatures[0].verdict, Verdict::Pass);
    assert_eq!(report.signatures[0].unsigned_body, 10);
    // Longer than the body, even though the hash of the whole body is right.
    fails(&with("l=6"), PermFail::BodyLengthTooLong);
    fails(
        &with(&format!("l={}", "9".repeat(76))),
        PermFail::BodyLengthTooLong,
    );
    fails(&with(&format!("l={}", "9".repeat(77))), PermFail::Syntax);
}

#[test]
fn signatures_and_lookups_are_bounded() {
    let one = field(&tags());
    let message = format!("{}{FROM}\r\n{BODY}", one.repeat(20));
    let mut lookup = dns(&record(RSA2048));
    let report = run(&message, &mut lookup);
    assert_eq!(report.signatures.len(), 8);
    assert_eq!(report.skipped, 12);
    assert!(report.signatures.iter().all(|s| s.verdict == Verdict::Pass));
    // One name, one question.
    assert_eq!(lookup.asked.len(), 1);
}

#[test]
fn too_many_signed_names() {
    let names = |n: usize| {
        let list = format!("h=From{}", ":a".repeat(n - 1));
        verdict(&message(&tags().replace("h=From", &list)))
    };
    assert_eq!(names(128), Verdict::Pass);
    assert_eq!(names(129), Verdict::PermFail(PermFail::Syntax));
}

#[test]
fn unreadable_messages_are_refused() {
    let good = message(&tags());
    let refused = |message: &str, options: &VerifyOptions| {
        verify(
            message.as_bytes(),
            NOW,
            options,
            &mut MemoryLookup::default(),
        )
        .unwrap_err()
    };
    let options = VerifyOptions::default();
    for bad in [
        format!("{good}a\nb"),
        format!("{good}a\rb"),
        format!("{good}a\r"),
        format!("\n{good}"),
    ] {
        assert_eq!(refused(&bad, &options), MessageError::BareCrOrLf);
    }
    for bad in [" folded\r\n", "no colon\r\n", "na me: x\r\n", ": x\r\n"] {
        assert_eq!(refused(bad, &options), MessageError::MalformedHeader);
    }
    let small = VerifyOptions {
        max_header_bytes: 100,
        ..VerifyOptions::default()
    };
    assert_eq!(refused(&good, &small), MessageError::HeaderTooLarge);
    let few = VerifyOptions {
        max_header_fields: 1,
        ..VerifyOptions::default()
    };
    assert_eq!(refused(&good, &few), MessageError::TooManyHeaderFields);
}

/// No octet string makes the verifier panic.
#[test]
fn hostile_input_does_not_panic() {
    let good = with("l=5; t=1; x=1800000000; i=a=40b@example.com; q=dns/txt; c=simple/simple");
    let mut lookup = dns(&record(RSA2048));
    let options = VerifyOptions::default();
    for cut in 0..good.len() {
        let _ = verify(&good.as_bytes()[..cut], NOW, &options, &mut lookup);
    }
    let end = good.find("\r\n").unwrap();
    for at in 0..end {
        for byte in [0, b' ', b';', b'=', b':', b'@', b'/', b'9', 0xff] {
            let mut bad = good.clone().into_bytes();
            bad[at] = byte;
            let _ = verify(&bad, NOW, &options, &mut lookup);
        }
    }
    let spki = record(RSA2048);
    for cut in 0..spki.len() {
        let mut lookup = dns(&spki[..cut]);
        let _ = verify(good.as_bytes(), NOW, &options, &mut lookup);
    }
}
