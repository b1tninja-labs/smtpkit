//! Throwaway keys, key records and signatures built by hand.

#![allow(dead_code)]

use cryptokit::rsa::{HashAlg, RsaPrivateKey};
use cryptokit::sha2::sha256;
use smtpkit_dkim::{Report, Verdict, VerifyOptions, verify};
use smtpkit_lookup::MemoryLookup;

pub const RSA2048: &str = include_str!("../data/throwaway-rsa2048.txt");
pub const RSA1024: &str = include_str!("../data/throwaway-rsa1024.txt");
pub const RSA768: &str = include_str!("../data/throwaway-rsa768.txt");

pub const NOW: u64 = 1_700_000_000;
pub const NAME: &str = "sel._domainkey.example.com";
pub const FROM: &str = "From: <a@example.com>\r\n";
pub const BODY: &str = "Hi.\r\n";

pub fn value<'a>(file: &'a str, name: &str) -> &'a str {
    file.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .expect("value in the key file")
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn private(file: &str) -> RsaPrivateKey {
    RsaPrivateKey::from_be_bytes(
        &hex(value(file, "n")),
        &hex(value(file, "e")),
        &hex(value(file, "d")),
    )
    .expect("throwaway key")
}

pub fn record(file: &str) -> String {
    format!("v=DKIM1; k=rsa; p={}", value(file, "spki"))
}

pub fn dns(record: &str) -> MemoryLookup {
    let mut lookup = MemoryLookup::default();
    lookup.add_txt(NAME, record);
    lookup
}

pub fn base64(data: &[u8]) -> String {
    mxkit_core::base64::encode(data)
}

pub fn body_hash(canonical_body: &str) -> String {
    base64(&sha256(canonical_body.as_bytes()))
}

/// The base64 signature of octets the test has canonicalized itself.
pub fn signature_of(canonical: &str) -> String {
    let signature = private(RSA2048)
        .sign_pkcs1_v15(HashAlg::Sha256, &sha256(canonical.as_bytes()))
        .expect("signed");
    base64(&signature)
}

/// The tags of a good `simple/simple` signature over [`FROM`] and [`BODY`], without `b=`.
pub fn tags() -> String {
    format!(
        "v=1; a=rsa-sha256; d=example.com; s=sel; h=From; bh={}",
        body_hash(BODY)
    )
}

/// A `DKIM-Signature` field with these tags and a signature that is good for [`FROM`] under `simple`.
pub fn field(tags: &str) -> String {
    let unsigned = format!("DKIM-Signature: {tags}; b=");
    let signature = signature_of(&format!("{FROM}{unsigned}"));
    format!("{unsigned}{signature}\r\n")
}

pub fn message(tags: &str) -> String {
    format!("{}{FROM}\r\n{BODY}", field(tags))
}

pub fn run(message: &str, lookup: &mut MemoryLookup) -> Report {
    verify(message.as_bytes(), NOW, &VerifyOptions::default(), lookup).expect("a message")
}

/// The verdict on the only signature of `message`, with the good key record.
pub fn verdict(message: &str) -> Verdict {
    only(message, &mut dns(&record(RSA2048)))
}

pub fn only(message: &str, lookup: &mut MemoryLookup) -> Verdict {
    let report = run(message, lookup);
    assert_eq!(report.signatures.len(), 1);
    report.signatures[0].verdict
}
