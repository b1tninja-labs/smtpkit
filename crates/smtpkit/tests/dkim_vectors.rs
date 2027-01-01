//! Octets this crate did not produce: the signed message of RFC 8463 appendix A, the canonicalization examples of
//! RFC 6376 section 3.4.5 and a signature made by `openssl dgst` with a throwaway key.

mod dkim_common;

use dkim_common::*;
use smtpkit::dkim::{
    Canonicalization, PermFail, SignOptions, Verdict, VerifyOptions, sign, verify,
};
use smtpkit::lookup::MemoryLookup;

/// RFC 8463 appendix A.3, continuation lines of the signatures starting with one space.
const RFC8463: &str = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r
 d=football.example.com; i=@football.example.com;\r
 q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r
 subject : date : message-id : from : subject : date;\r
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r
 b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r
 Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r
 d=football.example.com; i=@football.example.com;\r
 q=dns/txt; s=test; t=1528637909; h=from : to : subject :\r
 date : message-id : from : subject : date;\r
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r
 b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3\r
 DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz\r
 dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=\r
From: Joe SixPack <joe@football.example.com>\r
To: Suzie Q <suzie@shopping.example.net>\r
Subject: Is dinner ready?\r
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r
Message-ID: <20030712040037.46341.5F8J@football.example.com>\r
\r
Hi.\r
\r
We lost the game.  Are you hungry yet?\r
\r
Joe.\r
";

/// Appendix A.2.
fn rfc8463_dns() -> MemoryLookup {
    let mut lookup = MemoryLookup::default();
    lookup.add_txt(
        "brisbane._domainkey.football.example.com",
        "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    );
    lookup.add_txt(
        "test._domainkey.football.example.com",
        "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR\
         iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC\
         DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3\
         Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
    );
    lookup
}

#[test]
fn rfc_8463_both_signatures_verify() {
    let mut lookup = rfc8463_dns();
    let report = run(RFC8463, &mut lookup);
    let [ed, rsa] = &report.signatures[..] else {
        panic!("two signatures");
    };
    assert_eq!(ed.verdict, Verdict::Pass);
    assert_eq!(ed.algorithm.as_deref(), Some("ed25519-sha256"));
    assert_eq!(ed.selector.as_deref(), Some("brisbane"));
    assert_eq!(rsa.verdict, Verdict::Pass);
    assert_eq!(rsa.domain.as_deref(), Some("football.example.com"));
    assert_eq!(rsa.selector.as_deref(), Some("test"));
    assert_eq!(rsa.identity.as_deref(), Some("@football.example.com"));
    assert_eq!(rsa.timestamp, Some(1_528_637_909));
    assert_eq!(rsa.signed_fields.len(), 8);
    assert_eq!(
        report.passing_domains().collect::<Vec<_>>(),
        ["football.example.com", "football.example.com"]
    );
    assert_eq!(
        lookup.asked,
        [
            "brisbane._domainkey.football.example.com",
            "test._domainkey.football.example.com"
        ]
    );
}

#[test]
fn rfc_8463_message_altered_does_not_verify() {
    let both = |message: &str| {
        let report = run(message, &mut rfc8463_dns());
        [report.signatures[0].verdict, report.signatures[1].verdict]
    };
    assert_eq!(
        both(&RFC8463.replace("hungry", "Hungry")),
        [Verdict::PermFail(PermFail::BodyHashMismatch); 2]
    );
    assert_eq!(
        both(&RFC8463.replace("Is dinner", "Is supper")),
        [Verdict::PermFail(PermFail::SignatureMismatch); 2]
    );
}

/// The Ed25519 key record of appendix A.2 put to other uses.
#[test]
fn rfc_8463_ed25519_key_and_signature_are_checked() {
    const KEY: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    let first = |message: &str, record: &str| {
        let mut lookup = MemoryLookup::default();
        lookup.add_txt("brisbane._domainkey.football.example.com", record);
        run(message, &mut lookup).signatures[0].verdict
    };
    let fail = Verdict::PermFail;
    let ed = |p: &str| first(RFC8463, &format!("v=DKIM1; k=ed25519; p={p}"));
    assert_eq!(ed(KEY), Verdict::Pass);
    assert_eq!(ed(""), fail(PermFail::KeyRevoked));
    // 31 and 33 octets.
    assert_eq!(ed(&"A".repeat(42)), fail(PermFail::KeySyntax));
    assert_eq!(ed(&"A".repeat(44)), fail(PermFail::KeySyntax));
    // Another key: RFC 8032 section 7.1, test 2.
    assert_eq!(
        ed("PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw="),
        fail(PermFail::SignatureMismatch)
    );
    // A record without `k=` holds an RSA key.
    assert_eq!(first(RFC8463, &format!("p={KEY}")), fail(PermFail::KeyType));
    // A signature shorter than 64 octets.
    let short = RFC8463.replace("Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==", "Fa3bT3FY5OsU7ZbnKELq");
    assert_eq!(
        first(&short, &format!("k=ed25519; p={KEY}")),
        fail(PermFail::SignatureMismatch)
    );
}

/// The message of RFC 6376 section 3.4.5.
const HEADERS: &str = "A: X\r\nB : Y\t\r\n\tZ  \r\n";
const EXAMPLE_BODY: &str = " C \r\nD \t E\r\n\r\n\r\n";

/// A signature over the example with `c=` as given, the canonical forms written out from the RFC.
fn example(c: &str, canonical_headers: &str, canonical_body: &str) -> String {
    let bh = body_hash(canonical_body);
    let unsigned = format!(
        "DKIM-Signature: v=1; a=rsa-sha256; c={c}; d=example.com; s=sel; h=a:b:from; bh={bh}; b="
    );
    let signed_field = if c.starts_with("relaxed") {
        unsigned.replacen("DKIM-Signature: ", "dkim-signature:", 1)
    } else {
        unsigned.clone()
    };
    let signature = signature_of(&format!("{canonical_headers}{signed_field}"));
    format!("{unsigned}{signature}\r\n{HEADERS}{FROM}\r\n{EXAMPLE_BODY}")
}

#[test]
fn rfc_6376_canonicalization_examples() {
    let relaxed_headers = "a:X\r\nb:Y Z\r\nfrom:<a@example.com>\r\n";
    let simple_headers = format!("{HEADERS}{FROM}");
    let relaxed_body = " C\r\nD E\r\n";
    let simple_body = " C \r\nD \t E\r\n";
    for (c, headers, body) in [
        ("relaxed/relaxed", relaxed_headers, relaxed_body),
        ("simple/simple", &simple_headers, simple_body),
        ("relaxed/simple", relaxed_headers, simple_body),
        ("relaxed", relaxed_headers, simple_body),
        ("simple/relaxed", &simple_headers, relaxed_body),
    ] {
        assert_eq!(verdict(&example(c, headers, body)), Verdict::Pass, "{c}");
    }
}

/// RFC 6376 sections 3.4.3 and 3.4.4 give the hashes of an empty body.
#[test]
fn rfc_6376_empty_body_hashes() {
    let key = private(RSA2048);
    for (body, hash) in [
        (
            Canonicalization::Simple,
            "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=",
        ),
        (
            Canonicalization::Relaxed,
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        ),
    ] {
        let mut options = SignOptions::new("example.com", "sel");
        options.body = body;
        for message in [
            FROM.to_string(),
            format!("{FROM}\r\n"),
            format!("{FROM}\r\n\r\n\r\n"),
        ] {
            let field = sign(message.as_bytes(), &key, &options).expect("signed");
            assert!(field.contains(&format!("bh={hash};")), "{field}");
            assert_eq!(verdict(&format!("{field}{message}")), Verdict::Pass);
        }
    }
}

/// `openssl dgst -sha256 -sign` over the `simple` form written out by hand, with folded tags and `h=` white space.
#[test]
fn openssl_signature_verifies() {
    let signature = "e1ruhv6LeOsL0SyMn2JIAmDbCf2fKoIx4JNKq72NE9P+64L/wEBKR3Uhyd68MeeF1xQpAGmYomDJpNDb\
        e2KG2GN+CyJ1amJZ58H/nCujPFIoth4LG+PfxfZLrMtyUQw+I9vSqIM99J+t+ZcLQN5l/qcQXraIjgB/8zp8ARRWhv4YQn1U\
        3mnNSiupU2gmMEDE4Kot7v/TDy1wBWHifgeLPXUs3aTyjxp7Pb4JH8rPV9FPDEJ4Jn+Hskl5TO4agdvASeYOShsoe4K5xFUu\
        ytZ0S+Kz0KHXp+eBLRpgIQ8dI1xcPb3VJDU2aZgnYU4s+UY4KRAEEdQlU3u2dGSYIWAklw==";
    let message = format!(
        "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel;\r\n\th=From : B; \
         bh=NOeivbQlDH9TmNKJUw7D53wZfsk8YMZ/hTuVVwTgi8s=;\r\n\tb={signature}\r\n{FROM}\
         B : Y\t\r\n\tZ  \r\n\r\n{EXAMPLE_BODY}"
    );
    let mut lookup = dns(&record(RSA2048));
    let report = verify(
        message.as_bytes(),
        NOW,
        &VerifyOptions::default(),
        &mut lookup,
    )
    .expect("a message");
    assert_eq!(report.signatures[0].verdict, Verdict::Pass);
}
