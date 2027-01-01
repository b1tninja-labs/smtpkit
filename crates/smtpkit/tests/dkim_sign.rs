//! Signer actions, and what a signature made here protects.

mod dkim_common;

use dkim_common::*;
use smtpkit::dkim::{
    Canonicalization, MessageError, PermFail, SignError, SignOptions, Verdict, sign,
};

const MESSAGE: &str = "Received: from a by b; Tue, 14 Nov 2023 22:13:20 +0000\r
From: Joe <joe@example.com>\r
To: <suzie@example.net>\r
Subject: Is  dinner\r
\tready?\r
List-Unsubscribe: <https://example.com/u>\r
List-Unsubscribe-Post: List-Unsubscribe=One-Click\r
\r
Hi.  \r
\r
Joe.\r
";

fn options() -> SignOptions<'static> {
    SignOptions::new("example.com", "sel")
}

fn signed_with(message: &str, options: &SignOptions<'_>) -> String {
    let field = sign(message.as_bytes(), &private(RSA2048), options).expect("signed");
    format!("{field}{message}")
}

fn signed() -> String {
    signed_with(MESSAGE, &options())
}

#[test]
fn round_trips_in_every_canonicalization() {
    use Canonicalization::{Relaxed, Simple};
    for file in [RSA2048, RSA1024] {
        for header in [Simple, Relaxed] {
            for body in [Simple, Relaxed] {
                let mut options = options();
                options.header = header;
                options.body = body;
                options.timestamp = Some(NOW);
                options.expiration = Some(NOW + 3600);
                options.identity = Some("j;oe =x@mail.example.com");
                let field = sign(MESSAGE.as_bytes(), &private(file), &options).expect("signed");
                assert!(field.starts_with("DKIM-Signature: v=1; a=rsa-sha256;"));
                assert!(field.ends_with("\r\n"));
                assert!(field.split("\r\n").all(|line| line.len() <= 76), "{field}");
                let message = format!("{field}{MESSAGE}");
                let report = run(&message, &mut dns(&record(file)));
                let result = &report.signatures[0];
                assert_eq!(result.verdict, Verdict::Pass, "{message}");
                assert_eq!(result.identity.as_deref(), options.identity);
                assert_eq!(result.expiration, Some(NOW + 3600));
                assert_eq!(result.unsigned_body, 0);
            }
        }
    }
}

#[test]
fn relaxed_survives_rewrapping_and_simple_does_not() {
    let rewrapped = |message: &str| {
        message
            .replace("Is  dinner\r\n\tready?", "Is dinner ready?")
            .replace("Hi.  \r\n", "Hi.\r\n")
            .replace("\r\nTo: ", "\r\nTO:   ")
    };
    assert_eq!(verdict(&rewrapped(&signed())), Verdict::Pass);
    let mut simple = options();
    simple.header = Canonicalization::Simple;
    assert_eq!(
        verdict(&rewrapped(&signed_with(MESSAGE, &simple))),
        Verdict::PermFail(PermFail::SignatureMismatch)
    );
    let mut simple = options();
    simple.body = Canonicalization::Simple;
    assert_eq!(
        verdict(&rewrapped(&signed_with(MESSAGE, &simple))),
        Verdict::PermFail(PermFail::BodyHashMismatch)
    );
    // Trailing empty lines are ignored by both.
    assert_eq!(verdict(&format!("{}\r\n\r\n", signed())), Verdict::Pass);
}

#[test]
fn from_is_oversigned() {
    let signed = signed();
    let at = signed.find("Received:").unwrap();
    let (signature, rest) = signed.split_at(at);
    for added in [
        "From: <eve@example.org>\r\n",
        "Subject: other\r\n",
        "Reply-To: <eve@example.org>\r\n",
        "Content-Type: text/html\r\n",
    ] {
        assert_eq!(
            verdict(&format!("{signature}{added}{rest}")),
            Verdict::PermFail(PermFail::SignatureMismatch),
            "{added}"
        );
    }
    // Trace fields are added in transit and are not signed.
    let traced = format!("{signature}Received: from c by d\r\n{rest}");
    assert_eq!(verdict(&traced), Verdict::Pass);
    // `From` is oversigned whatever the caller lists.
    let mut bare = options();
    bare.signed_fields = &[];
    bare.oversigned_fields = &[];
    let report = run(&signed_with(MESSAGE, &bare), &mut dns(&record(RSA2048)));
    assert_eq!(report.signatures[0].verdict, Verdict::Pass);
    assert_eq!(report.signatures[0].signed_fields, ["From", "From"]);
}

#[test]
fn default_fields_cover_one_click_unsubscribe() {
    let report = run(&signed(), &mut dns(&record(RSA2048)));
    let fields = &report.signatures[0].signed_fields;
    for name in [
        "From",
        "To",
        "Subject",
        "List-Unsubscribe",
        "List-Unsubscribe-Post",
    ] {
        assert!(fields.iter().any(|f| f == name), "{name}");
    }
    let count = |name: &str| fields.iter().filter(|f| *f == name).count();
    assert_eq!(count("From"), 2);
    assert_eq!(count("Date"), 1);
    assert_eq!(count("Received"), 0);
}

#[test]
fn repeated_fields_are_taken_from_the_bottom() {
    let message = format!("X-A: one\r\nX-A: two\r\n{FROM}\r\n{BODY}");
    let mut options = options();
    options.signed_fields = &["x-a"];
    options.oversigned_fields = &[];
    let signed = signed_with(&message, &options);
    let report = run(&signed, &mut dns(&record(RSA2048)));
    assert_eq!(
        report.signatures[0].signed_fields,
        ["From", "From", "x-a", "x-a"]
    );
    assert_eq!(report.signatures[0].verdict, Verdict::Pass);
    let swapped = signed.replace("X-A: one\r\nX-A: two", "X-A: two\r\nX-A: one");
    assert_eq!(
        verdict(&swapped),
        Verdict::PermFail(PermFail::SignatureMismatch)
    );
    // One name listed once takes the lowest instance, so another added above it is not covered.
    let one = format!("X-A: two\r\n{FROM}\r\n{BODY}");
    let tags = tags().replace("h=From", "h=From:X-A");
    let unsigned = format!("DKIM-Signature: {tags}; b=");
    let signature = signature_of(&format!("{FROM}X-A: two\r\n{unsigned}"));
    let message = format!("{unsigned}{signature}\r\nX-A: added\r\n{one}");
    assert_eq!(verdict(&message), Verdict::Pass);
}

#[test]
fn a_second_signature_leaves_the_first_valid() {
    let twice = signed_with(&signed(), &SignOptions::new("lists.example.com", "sel"));
    let mut lookup = dns(&record(RSA2048));
    lookup.add_txt("sel._domainkey.lists.example.com", record(RSA2048));
    let report = run(&twice, &mut lookup);
    assert_eq!(
        report.passing_domains().collect::<Vec<_>>(),
        ["lists.example.com", "example.com"]
    );
}

#[test]
fn what_the_signer_refuses() {
    let key = private(RSA2048);
    let refused = |message: &str, change: &dyn Fn(&mut SignOptions<'static>)| {
        let mut options = options();
        change(&mut options);
        sign(message.as_bytes(), &key, &options).unwrap_err()
    };
    let same = |_: &mut SignOptions<'static>| {};
    for domain in ["example", "a.com\r\nBcc: x@y", "a..com", "a.com;x=1", ""] {
        assert_eq!(refused(MESSAGE, &|o| o.domain = domain), SignError::Domain);
    }
    for selector in ["", "a b", "a;b", "a\r\n", "a_b"] {
        assert_eq!(
            refused(MESSAGE, &|o| o.selector = selector),
            SignError::Selector
        );
    }
    for identity in [
        "joe",
        "joe@example.net",
        "j\r\n@example.com",
        "j\0@example.com",
        "j@example.com\r\n",
    ] {
        assert_eq!(
            refused(MESSAGE, &|o| o.identity = Some(identity)),
            SignError::Identity
        );
    }
    for names in [&["a;b"][..], &["a:b"], &["a b"], &["x\r\ny"]] {
        assert_eq!(
            refused(MESSAGE, &|o| o.signed_fields = names),
            SignError::FieldName
        );
    }
    let time = refused(MESSAGE, &|o| o.timestamp = Some(1_000_000_000_000));
    assert_eq!(time, SignError::Time);
    let order = refused(MESSAGE, &|o| {
        o.timestamp = Some(5);
        o.expiration = Some(5);
    });
    assert_eq!(order, SignError::Time);
    assert_eq!(
        refused("To: <a@b.example>\r\n\r\n", &same),
        SignError::NoFrom
    );
    assert_eq!(
        refused(&format!("{FROM}{FROM}\r\n"), &same),
        SignError::MultipleFrom
    );
    assert_eq!(
        refused(&format!("{FROM}\r\nbare\n"), &same),
        SignError::Message(MessageError::BareCrOrLf)
    );
    let many = format!("{}{FROM}\r\n", "To: <a@b.example>\r\n".repeat(128));
    assert_eq!(refused(&many, &same), SignError::TooManyFields);
}
