//! The four crates together: a message is signed, then SPF, DKIM and DMARC are checked with every record asked for
//! over loopback DNS.

mod common;

use common::{Server, record, zone};
use cryptokit::rsa::RsaPrivateKey;
use dnskit::wire::Rdata;
use smtpkit::dkim::{SignOptions, VerifyOptions, sign, verify};
use smtpkit::dmarc::{Author, DmarcResult, Identifiers, Spf};
use smtpkit::spf::{Client, SpfResult, check_mail_from};

const KEY: &str = include_str!("../../smtpkit/tests/data/throwaway-rsa2048.txt");
const BODY: &str = "Subject: hello\r\nFrom: <a@lab.test>\r\n\r\nHi.\r\n";

fn value(name: &str) -> &'static str {
    KEY.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .expect("value in the key file")
}

fn octets(name: &str) -> Vec<u8> {
    let text = value(name);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn txt(owner: &str, text: &str) -> dnskit::wire::Record {
    // A character string holds 255 octets at most, so the key record takes several.
    let strings = text.as_bytes().chunks(255).map(<[u8]>::to_vec).collect();
    record(owner, Rdata::Txt(strings))
}

fn server() -> Server {
    let key = format!("v=DKIM1; k=rsa; p={}", value("spki"));
    Server::zones(vec![zone(
        "test",
        &[
            txt("lab.test", "v=spf1 ip4:192.0.2.1 -all"),
            txt("sel._domainkey.lab.test", &key),
            txt("_dmarc.lab.test", "v=DMARC1; p=reject"),
        ],
    )])
}

/// What the three checks say of `message` received from `peer`.
fn check(peer: &str, message: &str) -> (SpfResult, Vec<String>, DmarcResult) {
    let server = server();
    let mut dns = server.resolver();
    let client = Client::new(peer.parse().unwrap(), "mail.lab.test");
    let spf = check_mail_from(&mut dns, &client, "a@lab.test").result;
    let report = verify(
        message.as_bytes(),
        1_700_000_000,
        &VerifyOptions::default(),
        &mut dns,
    )
    .unwrap();
    let signed: Vec<&str> = report.passing_domains().collect();
    let evaluation = smtpkit::dmarc::evaluate(
        &mut dns,
        Author::Domain("lab.test"),
        &Identifiers {
            spf: Some(Spf {
                result: match spf {
                    SpfResult::Pass => smtpkit::dmarc::SpfResult::Pass,
                    _ => smtpkit::dmarc::SpfResult::Fail,
                },
                domain: "lab.test",
            }),
            dkim_pass: &signed,
            dkim_temperror: &[],
        },
    );
    let signed = signed.into_iter().map(str::to_owned).collect();
    (spf, signed, evaluation.result)
}

fn signed_message() -> String {
    let key = RsaPrivateKey::from_be_bytes(&octets("n"), &octets("e"), &octets("d")).unwrap();
    let field = sign(BODY.as_bytes(), &key, &SignOptions::new("lab.test", "sel")).unwrap();
    format!("{field}{BODY}")
}

#[test]
fn a_signed_message_from_a_listed_address_passes_all_three() {
    let (spf, signed, dmarc) = check("192.0.2.1", &signed_message());
    assert_eq!(spf, SpfResult::Pass);
    assert_eq!(signed, ["lab.test"]);
    assert_eq!(dmarc, DmarcResult::Pass);
}

#[test]
fn the_signature_carries_dmarc_from_an_unlisted_address_until_the_body_changes() {
    let message = signed_message();
    let (spf, signed, dmarc) = check("192.0.2.9", &message);
    assert_eq!(spf, SpfResult::Fail);
    assert_eq!(signed, ["lab.test"]);
    assert_eq!(dmarc, DmarcResult::Pass);

    let (_, signed, dmarc) = check("192.0.2.9", &message.replace("Hi.", "Pay me."));
    assert_eq!(signed, Vec::<String>::new());
    assert_eq!(dmarc, DmarcResult::Fail);
}
