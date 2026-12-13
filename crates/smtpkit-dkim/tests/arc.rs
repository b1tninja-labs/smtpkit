//! ARC (RFC 8617): chains this library seals and chains built by hand here, validated; and chains that must fail.
//!
//! Nothing here was made by another implementation. The hand-built chains are canonicalized by the test, so they
//! check the library against a second reading of the text by the same author, not against anyone else's.

mod common;

use common::{NOW, RSA1024, RSA2048, base64, private, record};
use cryptokit::rsa::HashAlg;
use cryptokit::sha2::sha256;
use smtpkit_dkim::arc::{
    ChainStatus, Failure, MAX_SETS, SealError, SealOptions, Sealer, ValidateOptions, Validation,
    seal, validate,
};
use smtpkit_dkim::{Canonicalization, MessageError, PermFail, SignError};
use smtpkit_lookup::MemoryLookup;

const MESSAGE: &str = "From: Joe <joe@d1.example>\r
To: <list@lists.example>\r
Subject: hi\r
Date: Tue, 14 Nov 2023 22:13:20 +0000\r
\r
Hello.\r
";

fn domain(instance: usize) -> String {
    format!("d{instance}.example")
}

/// The key of `RSA2048` under `sel` of every domain used.
fn dns() -> MemoryLookup {
    let mut lookup = MemoryLookup::default();
    for i in 1..=4 {
        lookup.add_txt(&format!("sel._domainkey.{}", domain(i)), record(RSA2048));
    }
    lookup
}

fn check_with(message: &str, options: &ValidateOptions, lookup: &mut MemoryLookup) -> Validation {
    validate(message.as_bytes(), NOW, options, lookup).expect("a message")
}

fn check(message: &str) -> Validation {
    check_with(message, &ValidateOptions::default(), &mut dns())
}

fn failure(message: &str) -> Failure {
    let found = check(message);
    assert_eq!(found.status, ChainStatus::Fail, "{message}");
    assert_eq!(found.sealers, []);
    assert_eq!(found.oldest_pass, None);
    found.failure.expect("a reason")
}

fn results(domain: &str, chain: ChainStatus) -> String {
    format!("{domain}; arc={}", chain.as_str())
}

/// `message` sealed by `domain` with the status its arrival had.
fn sealed(message: &str, domain: &str, chain: ChainStatus) -> String {
    let results = results(domain, chain);
    let mut options = SealOptions::new(domain, "sel", &results, chain);
    options.timestamp = Some(NOW);
    let set = seal(message.as_bytes(), &private(RSA2048), &options).expect("sealed");
    assert!(set.split("\r\n").all(|line| line.len() <= 76), "{set}");
    format!("{set}{message}")
}

/// A chain of `sets` sets over `MESSAGE`, nothing changed on the way.
fn chain(sets: usize) -> String {
    (1..=sets).fold(MESSAGE.to_owned(), |message, i| {
        let status = if i == 1 {
            ChainStatus::None
        } else {
            ChainStatus::Pass
        };
        sealed(&message, &domain(i), status)
    })
}

/// The whole field of `message` that starts with `start`, its CRLF included.
fn field(message: &str, start: &str) -> String {
    let at = message.find(start).expect(start);
    let mut end = at;
    loop {
        end += message[end..].find("\r\n").expect("a line") + 2;
        if !message[end..].starts_with(['\t', ' ']) {
            return message[at..end].to_owned();
        }
    }
}

/// `message` with one change inside the field that starts with `start`.
fn in_field(message: &str, start: &str, from: &str, to: &str) -> String {
    let old = field(message, start);
    assert!(old.contains(from), "{old} lacks {from}");
    message.replacen(&old, &old.replacen(from, to, 1), 1)
}

/// `message` with a base64 character of the `b=` of one field changed.
fn broken_signature(message: &str, start: &str) -> String {
    let old = field(message, start);
    let at = old.find(" b=").or_else(|| old.find("\tb=")).expect("b=") + 3;
    let at = at
        + old[at..]
            .find(|c: char| c.is_ascii_alphanumeric())
            .expect("base64");
    let mut new = old.clone();
    let swap = if new.as_bytes()[at] == b'A' { "B" } else { "A" };
    new.replace_range(at..=at, swap);
    message.replacen(&old, &new, 1)
}

#[test]
fn a_message_without_a_chain_is_none() {
    let mut lookup = dns();
    let found = check_with(MESSAGE, &ValidateOptions::default(), &mut lookup);
    assert_eq!(found.status, ChainStatus::None);
    assert_eq!(found.failure, None);
    assert_eq!(found.oldest_pass, None);
    assert_eq!(lookup.asked.len(), 0);
}

#[test]
fn what_is_sealed_validates_hop_after_hop() {
    for sets in 1..=4 {
        let found = check(&chain(sets));
        assert_eq!(found.status, ChainStatus::Pass, "{sets}");
        assert_eq!(found.failure, None);
        assert_eq!(found.oldest_pass, Some(0));
        assert!(!found.testing);
        let sealers: Vec<Sealer> = (1..=sets)
            .map(|i| Sealer {
                instance: u8::try_from(i).unwrap(),
                domain: domain(i),
                selector: "sel".into(),
            })
            .collect();
        assert_eq!(found.sealers, sealers);
    }
}

#[test]
fn every_canonicalization_of_the_message_signature_round_trips() {
    use Canonicalization::{Relaxed, Simple};
    for header in [Simple, Relaxed] {
        for body in [Simple, Relaxed] {
            let results = "d1.example;\r\n\tspf=pass smtp.mailfrom=d1.example";
            let mut options = SealOptions::new("d1.example", "sel", results, ChainStatus::None);
            options.header = header;
            options.body = body;
            let set = seal(MESSAGE.as_bytes(), &private(RSA2048), &options).expect("sealed");
            assert!(
                set.starts_with("ARC-Seal: i=1; a=rsa-sha256; cv=none;"),
                "{set}"
            );
            assert!(
                set.ends_with(
                    "ARC-Authentication-Results: i=1; d1.example;\r\n\tspf=pass \
                     smtp.mailfrom=d1.example\r\n"
                ),
                "{set}"
            );
            assert_eq!(check(&format!("{set}{MESSAGE}")).status, ChainStatus::Pass);
        }
    }
}

#[test]
fn a_hop_that_changed_the_message_shows_as_oldest_pass() {
    let first = sealed(MESSAGE, "d1.example", ChainStatus::None);
    // A list appends a footer, having found the chain good on arrival.
    let second = sealed(
        &format!("{first}-- a list\r\n"),
        "d2.example",
        ChainStatus::Pass,
    );
    let found = check(&second);
    assert_eq!(found.status, ChainStatus::Pass);
    assert_eq!(found.oldest_pass, Some(2));

    let third = sealed(&second, "d3.example", ChainStatus::Pass);
    assert_eq!(check(&third).oldest_pass, Some(2));
    let changed = third.replace("Hello.\r\n", "Hello!\r\n");
    let fourth = sealed(&changed, "d4.example", ChainStatus::Pass);
    let found = check(&fourth);
    assert_eq!(found.status, ChainStatus::Pass);
    assert_eq!(found.oldest_pass, Some(4));

    let options = ValidateOptions {
        oldest_pass: false,
        ..ValidateOptions::default()
    };
    assert_eq!(check_with(&fourth, &options, &mut dns()).oldest_pass, None);
}

#[test]
fn a_change_after_the_last_seal_fails() {
    let good = chain(2);
    assert_eq!(
        failure(&good.replace("Hello.", "Hullo.")),
        Failure::MessageSignature(PermFail::BodyHashMismatch)
    );
    assert_eq!(
        failure(&good.replace("Subject: hi", "Subject: pay me")),
        Failure::MessageSignature(PermFail::SignatureMismatch)
    );
    // Oversigned fields cannot be added either.
    assert_eq!(
        failure(&format!("Reply-To: <x@evil.example>\r\n{good}")),
        Failure::MessageSignature(PermFail::SignatureMismatch)
    );
    // What a later hop may add without harm.
    let harmless = format!("Received: by x\r\nAuthentication-Results: x; none\r\n{good}");
    assert_eq!(check(&harmless).status, ChainStatus::Pass);
}

#[test]
fn a_change_to_any_earlier_field_breaks_a_seal() {
    let good = chain(3);
    for (start, from, to, instance) in [
        (
            "ARC-Authentication-Results: i=1;",
            "arc=none",
            "arc=pass",
            3,
        ),
        (
            "ARC-Authentication-Results: i=3;",
            "d3.example",
            "dx.example",
            3,
        ),
        (
            "ARC-Message-Signature: i=1;",
            "t=1700000000",
            "t=1700000001",
            3,
        ),
    ] {
        assert_eq!(
            failure(&in_field(&good, start, from, to)),
            Failure::Seal {
                instance,
                reason: PermFail::SignatureMismatch
            },
            "{start}"
        );
    }
    // Every seal covers the ones before it, so the newest to cover the change is the first to notice.
    assert_eq!(
        failure(&broken_signature(&good, "ARC-Seal: i=1;")),
        Failure::Seal {
            instance: 3,
            reason: PermFail::SignatureMismatch
        }
    );
    assert_eq!(
        failure(&broken_signature(&good, "ARC-Seal: i=3;")),
        Failure::Seal {
            instance: 3,
            reason: PermFail::SignatureMismatch
        }
    );
    assert_eq!(
        failure(&broken_signature(&good, "ARC-Message-Signature: i=3;")),
        Failure::MessageSignature(PermFail::SignatureMismatch)
    );
}

#[test]
fn an_incomplete_or_repeated_set_fails() {
    let good = chain(3);
    for start in [
        "ARC-Seal: i=2;",
        "ARC-Message-Signature: i=2;",
        "ARC-Authentication-Results: i=1;",
    ] {
        let one = field(&good, start);
        assert_eq!(
            failure(&good.replacen(&one, "", 1)),
            Failure::Structure,
            "without {start}"
        );
        assert_eq!(
            failure(&format!("{one}{good}")),
            Failure::Structure,
            "with two of {start}"
        );
    }
    // The whole of set 2 gone: a gap.
    let mut gap = good.clone();
    for name in [
        "ARC-Seal",
        "ARC-Message-Signature",
        "ARC-Authentication-Results",
    ] {
        gap = gap.replacen(&field(&gap, &format!("{name}: i=2;")), "", 1);
    }
    assert_eq!(failure(&gap), Failure::Structure);
    // The whole newest set gone leaves an older chain, whose message signature still holds: nothing shows it.
    let mut shorter = good;
    for name in [
        "ARC-Seal",
        "ARC-Message-Signature",
        "ARC-Authentication-Results",
    ] {
        shorter = shorter.replacen(&field(&shorter, &format!("{name}: i=3;")), "", 1);
    }
    assert_eq!(check(&shorter).sealers.len(), 2);
}

#[test]
fn instances_outside_1_to_50_and_unreadable_ones_fail() {
    for bad in [
        "i=0;",
        "i=51;",
        "i=100;",
        "i=x;",
        "a=1; i=1;",
        "i=1",
        "(i=1;",
        "",
    ] {
        for name in [
            "ARC-Seal",
            "ARC-Message-Signature",
            "ARC-Authentication-Results",
        ] {
            let message = format!("{name}: {bad}\r\n{MESSAGE}");
            assert_eq!(failure(&message), Failure::Instance, "{name}: {bad}");
        }
    }
    // One field is not a set.
    assert_eq!(
        failure(&format!("ARC-Seal: i=50; a=x\r\n{MESSAGE}")),
        Failure::Structure
    );
}

#[test]
fn a_flood_of_arc_fields_is_refused_before_any_lookup() {
    let flood = "ARC-Seal: i=1; a=rsa-sha256\r\n".repeat(3 * MAX_SETS + 1);
    let mut lookup = dns();
    let found = check_with(
        &format!("{flood}{MESSAGE}"),
        &ValidateOptions::default(),
        &mut lookup,
    );
    assert_eq!(found.failure, Some(Failure::TooManySets));
    assert_eq!(lookup.asked.len(), 0);

    let long = format!(
        "ARC-Authentication-Results: i=1; {}\r\n{MESSAGE}",
        "x".repeat(16 * 1024)
    );
    assert_eq!(failure(&long), Failure::FieldTooLong);

    let huge = format!("X: {}\r\n{MESSAGE}", "x".repeat(256 * 1024));
    let got = validate(
        huge.as_bytes(),
        NOW,
        &ValidateOptions::default(),
        &mut dns(),
    );
    assert_eq!(got, Err(MessageError::HeaderTooLarge));
    let bare = MESSAGE.replace("Hello.\r\n", "Hello.\n");
    let got = validate(
        bare.as_bytes(),
        NOW,
        &ValidateOptions::default(),
        &mut dns(),
    );
    assert_eq!(got, Err(MessageError::BareCrOrLf));
}

#[test]
fn keys_are_asked_once_and_no_more_than_allowed() {
    let good = chain(3);
    let options = ValidateOptions {
        max_lookups: 3,
        ..ValidateOptions::default()
    };
    let mut lookup = dns();
    assert_eq!(
        check_with(&good, &options, &mut lookup).status,
        ChainStatus::Pass
    );
    // Three message signatures and three seals, three names.
    assert_eq!(lookup.asked.len(), 3);

    let options = ValidateOptions {
        max_lookups: 2,
        ..ValidateOptions::default()
    };
    let mut lookup = dns();
    let found = check_with(&good, &options, &mut lookup);
    assert_eq!(found.failure, Some(Failure::LookupLimit));
    assert_eq!(lookup.asked.len(), 2);
}

#[test]
fn a_key_that_cannot_be_had_fails_the_chain() {
    let good = chain(2);
    let name = "sel._domainkey.d1.example";
    let mut lookup = dns();
    lookup.fail(name);
    let found = check_with(&good, &ValidateOptions::default(), &mut lookup);
    assert_eq!(found.failure, Some(Failure::KeyUnavailable));
    assert_eq!(found.status, ChainStatus::Fail);

    let found = check_with(
        &good,
        &ValidateOptions::default(),
        &mut MemoryLookup::default(),
    );
    assert_eq!(
        found.failure,
        Some(Failure::MessageSignature(PermFail::NoKey))
    );

    for (key, reason) in [
        (record(RSA1024), PermFail::SignatureMismatch),
        ("v=DKIM1; p=".to_owned(), PermFail::KeyRevoked),
        (record(common::RSA768), PermFail::KeyTooShort),
    ] {
        let mut lookup = MemoryLookup::default();
        lookup.add_txt("sel._domainkey.d2.example", record(RSA2048));
        lookup.add_txt(name, key);
        let found = check_with(&good, &ValidateOptions::default(), &mut lookup);
        assert_eq!(
            found.failure,
            Some(Failure::Seal {
                instance: 1,
                reason
            })
        );
    }
}

#[test]
fn a_testing_key_is_reported() {
    let mut lookup = MemoryLookup::default();
    lookup.add_txt(
        "sel._domainkey.d1.example",
        format!("{}; t=y", record(RSA2048)),
    );
    let found = check_with(&chain(1), &ValidateOptions::default(), &mut lookup);
    assert_eq!(found.status, ChainStatus::Pass);
    assert!(found.testing);
}

// Chains built here, field by field, each on one line so that `relaxed` is only a matter of the name's case and the
// space after the colon.

fn relaxed(field: &str) -> String {
    let (name, value) = field.split_once(':').expect("a field");
    format!("{}:{}", name.to_ascii_lowercase(), value.trim())
}

fn signature(input: &str) -> String {
    base64(
        &private(RSA2048)
            .sign_pkcs1_v15(HashAlg::Sha256, &sha256(input.as_bytes()))
            .expect("signed"),
    )
}

struct Hand {
    instance: usize,
    cv: &'static str,
    /// The domains of the message signature and of the seal.
    message_domain: &'static str,
    seal_domain: &'static str,
    /// Put into the tag list of the message signature, and of the seal.
    message_tags: &'static str,
    seal_tags: &'static str,
    /// What the message signature signs.
    names: &'static str,
}

impl Hand {
    fn new(instance: usize, cv: &'static str) -> Self {
        Self {
            instance,
            cv,
            message_domain: "d1.example",
            seal_domain: "d1.example",
            message_tags: "",
            seal_tags: "",
            names: "from",
        }
    }

    /// The set, newest field first, sealing over `before`, the sets already there, oldest first.
    fn set(&self, before: &[[String; 3]]) -> [String; 3] {
        let i = self.instance;
        let results = format!("ARC-Authentication-Results: i={i}; hand.example; none");
        let unsigned = format!(
            "ARC-Message-Signature: i={i}; a=rsa-sha256; c=relaxed/relaxed; d={}; s=sel; h={};{} bh={}; b=",
            self.message_domain,
            self.names,
            self.message_tags,
            base64(&sha256(b"Hello.\r\n"))
        );
        let from = relaxed("From: Joe <joe@d1.example>");
        let message = format!(
            "{unsigned}{}",
            signature(&format!("{from}\r\n{}", relaxed(&unsigned)))
        );
        let unsigned = format!(
            "ARC-Seal: i={i}; a=rsa-sha256; cv={}; d={}; s=sel;{} b=",
            self.cv, self.seal_domain, self.seal_tags
        );
        let mut input = String::new();
        for [r, m, s] in before {
            for f in [r, m, s] {
                input += &relaxed(f);
                input += "\r\n";
            }
        }
        input += &relaxed(&results);
        input += "\r\n";
        input += &relaxed(&message);
        input += "\r\n";
        input += &relaxed(&unsigned);
        let seal = format!("{unsigned}{}", signature(&input));
        [results, message, seal]
    }
}

fn assemble(sets: &[[String; 3]]) -> String {
    let mut out = String::new();
    for set in sets.iter().rev() {
        for field in set.iter().rev() {
            out += field;
            out += "\r\n";
        }
    }
    out + MESSAGE
}

fn built(hands: &[Hand]) -> String {
    let mut sets = Vec::new();
    for hand in hands {
        let set = hand.set(&sets);
        sets.push(set);
    }
    assemble(&sets)
}

#[test]
fn a_chain_built_by_hand_validates() {
    let message = built(&[
        Hand::new(1, "none"),
        Hand::new(2, "pass"),
        Hand::new(3, "pass"),
    ]);
    let found = check(&message);
    assert_eq!(found.status, ChainStatus::Pass, "{found:?}");
    assert_eq!(found.oldest_pass, Some(0));
}

#[test]
fn the_fields_of_a_set_may_stand_in_any_order() {
    let good = chain(2);
    let moved = field(&good, "ARC-Seal: i=2;");
    let message = good
        .replacen(&moved, "", 1)
        .replacen("\r\n\r\n", &format!("\r\n{moved}\r\n"), 1);
    assert_eq!(check(&message).status, ChainStatus::Pass, "{message}");
}

#[test]
fn the_status_in_each_seal_is_checked() {
    for (first, second, wanted) in [
        ("pass", "pass", Failure::SealStatus),
        ("fail", "pass", Failure::SealStatus),
        ("none", "none", Failure::SealStatus),
        ("none", "fail", Failure::SealedAsFailed),
        (
            "none",
            "maybe",
            Failure::Seal {
                instance: 2,
                reason: PermFail::Syntax,
            },
        ),
    ] {
        let message = built(&[Hand::new(1, first), Hand::new(2, second)]);
        let mut lookup = dns();
        let found = check_with(&message, &ValidateOptions::default(), &mut lookup);
        assert_eq!(found.failure, Some(wanted), "{first} {second}");
        assert_eq!(lookup.asked.len(), 0);
    }
}

#[test]
fn tags_that_arc_forbids_fail() {
    let syntax = |instance| Failure::Seal {
        instance,
        reason: PermFail::Syntax,
    };
    for tags in [" h=from;", " i=1;", " cv=none;"] {
        let hand = Hand {
            seal_tags: tags,
            ..Hand::new(1, "none")
        };
        assert_eq!(failure(&built(&[hand])), syntax(1), "seal{tags}");
    }
    for names in [
        "from:arc-seal",
        "from:ARC-Authentication-Results",
        "from:arc-message-signature",
    ] {
        let hand = Hand {
            names,
            ..Hand::new(1, "none")
        };
        assert_eq!(
            failure(&built(&[hand])),
            Failure::MessageSignature(PermFail::Syntax),
            "{names}"
        );
    }
    for (tags, reason) in [
        (" i=1;", PermFail::Syntax),
        (" l=3;", PermFail::UnsignedContent),
        (" l=300;", PermFail::BodyLengthTooLong),
        (" x=1600000000;", PermFail::Expired),
        (" t=1900000000;", PermFail::FutureTimestamp),
    ] {
        let hand = Hand {
            message_tags: tags,
            ..Hand::new(1, "none")
        };
        assert_eq!(
            failure(&built(&[hand])),
            Failure::MessageSignature(reason),
            "message{tags}"
        );
    }
    // A version tag is ignored (section 4.1.2), as are tags nobody knows.
    let hand = Hand {
        message_tags: " v=7; l=8; zz=1;",
        seal_tags: " zz=1;",
        ..Hand::new(1, "none")
    };
    assert_eq!(check(&built(&[hand])).status, ChainStatus::Pass);

    let message = built(&[Hand::new(1, "none")]);
    for (from, to, reason) in [
        ("rsa-sha256", "rsa-sha1", PermFail::Sha1),
        ("rsa-sha256", "rsa-sha512", PermFail::UnsupportedAlgorithm),
        (
            "d=d1.example",
            "d=b\u{fc}cher.example",
            PermFail::UnsupportedIdn,
        ),
        ("s=sel;", "", PermFail::MissingTag),
    ] {
        assert_eq!(
            failure(&in_field(&message, "ARC-Seal:", from, to)),
            Failure::Seal {
                instance: 1,
                reason
            },
            "{to}"
        );
    }
}

#[test]
fn the_older_message_signatures_do_not_take_lookups_the_status_needs() {
    // The first message signature is under a domain of its own, asked about only for `oldest-pass`.
    let first = Hand {
        message_domain: "d2.example",
        ..Hand::new(1, "none")
    };
    let message = built(&[first, Hand::new(2, "pass")]);
    assert_eq!(check(&message).oldest_pass, Some(0));
    let options = ValidateOptions {
        max_lookups: 1,
        ..ValidateOptions::default()
    };
    let found = check_with(&message, &options, &mut dns());
    assert_eq!(found.status, ChainStatus::Pass);
    assert_eq!(found.oldest_pass, None);
}

#[test]
fn a_chain_seen_to_fail_is_sealed_over_the_new_set_alone() {
    let broken = chain(2).replace("Hello.", "Hullo.");
    assert_eq!(check(&broken).status, ChainStatus::Fail);
    let results = results("d3.example", ChainStatus::Fail);
    let options = SealOptions::new("d3.example", "sel", &results, ChainStatus::Fail);
    let set = seal(broken.as_bytes(), &private(RSA2048), &options).expect("sealed");
    assert!(
        set.starts_with("ARC-Seal: i=3; a=rsa-sha256; cv=fail;"),
        "{set}"
    );

    // The seal signs the three new fields and nothing else: the test canonicalizes them and signs the same.
    let unfold = |text: &str| {
        let text = text.replace("\r\n\t", " ");
        let words: Vec<&str> = text.split_whitespace().collect();
        relaxed(&words.join(" "))
    };
    let seal_field = field(&set, "ARC-Seal:");
    let at = seal_field.find("b=").expect("b=") + 2;
    let input = format!(
        "{}\r\n{}\r\n{}",
        unfold(&field(&set, "ARC-Authentication-Results:")),
        unfold(&field(&set, "ARC-Message-Signature:")),
        unfold(&seal_field[..at]),
    );
    let written: String = seal_field[at..].split_whitespace().collect();
    assert_eq!(written, signature(&input));

    let message = format!("{set}{broken}");
    assert_eq!(failure(&message), Failure::SealedAsFailed);
    // And nothing more is added to it (section 5.1 step 2).
    for status in [ChainStatus::Pass, ChainStatus::Fail, ChainStatus::None] {
        let options = SealOptions::new("d4.example", "sel", "d4.example; none", status);
        assert_eq!(
            seal(message.as_bytes(), &private(RSA2048), &options),
            Err(SealError::ChainAlreadyFailed)
        );
    }
}

fn try_seal(message: &str, options: &SealOptions<'_>) -> Result<String, SealError> {
    seal(message.as_bytes(), &private(RSA2048), options)
}

fn options(status: ChainStatus) -> SealOptions<'static> {
    SealOptions::new("d1.example", "sel", "d1.example; none", status)
}

#[test]
fn the_status_given_must_fit_the_message() {
    let refused = |message: &str, status| {
        assert_eq!(
            try_seal(message, &options(status)),
            Err(SealError::ChainStatus),
            "{status:?}"
        );
    };
    refused(MESSAGE, ChainStatus::Pass);
    refused(MESSAGE, ChainStatus::Fail);
    refused(&chain(1), ChainStatus::None);
    let lone = format!("ARC-Seal: i=1; cv=none\r\n{MESSAGE}");
    refused(&lone, ChainStatus::Pass);
    refused(&built(&[Hand::new(1, "pass")]), ChainStatus::Pass);
    // A broken chain can be marked as such, the next instance after the highest there.
    let lone = format!("ARC-Seal: i=7; cv=none\r\n{MESSAGE}");
    let set = try_seal(&lone, &options(ChainStatus::Fail)).expect("sealed");
    assert!(set.starts_with("ARC-Seal: i=8;"), "{set}");
}

#[test]
fn what_cannot_be_put_in_a_header_is_refused() {
    let long = format!("a; {}", "x".repeat(1000));
    let many = format!("a;{}", "\r\n xxxxxxxx".repeat(2000));
    for results in [
        "",
        "no semicolon",
        "a; none\r\nBcc: x@evil.example",
        "a; none\r\n\r\n body",
        "a; none\n x",
        "a; none\r x",
        "a; none\r\n \r\n x",
        "\r\n a; none",
        "a; no\0ne",
        &long,
        &many,
    ] {
        let mut options = options(ChainStatus::None);
        options.results = results;
        assert_eq!(
            try_seal(MESSAGE, &options),
            Err(SealError::Results),
            "{results:?}"
        );
    }
}

#[test]
fn seal_refuses_what_it_cannot_sign() {
    let sign = |error| Err(SealError::Sign(error));
    let mut bad = options(ChainStatus::None);
    bad.domain = "d1.example;\r\n";
    assert_eq!(try_seal(MESSAGE, &bad), sign(SignError::Domain));
    let mut bad = options(ChainStatus::None);
    bad.selector = "a b";
    assert_eq!(try_seal(MESSAGE, &bad), sign(SignError::Selector));
    let mut bad = options(ChainStatus::None);
    bad.timestamp = Some(u64::MAX);
    assert_eq!(try_seal(MESSAGE, &bad), sign(SignError::Time));
    for name in ["Authentication-Results", "arc-seal", "bad name"] {
        let mut bad = options(ChainStatus::None);
        let names = [name];
        bad.signed_fields = &names;
        assert_eq!(
            try_seal(MESSAGE, &bad),
            sign(SignError::FieldName),
            "{name}"
        );
    }
    let two = format!("From: <b@evil.example>\r\n{MESSAGE}");
    assert_eq!(
        try_seal(&two, &options(ChainStatus::None)),
        sign(SignError::MultipleFrom)
    );
    let full = format!("X: {}\r\n{MESSAGE}", "x".repeat(256 * 1024 - 400));
    assert_eq!(
        try_seal(&full, &options(ChainStatus::None)),
        Err(SealError::TooLarge)
    );
}

#[test]
fn dkim_signatures_are_covered_whatever_the_list_says() {
    let signed = format!("DKIM-Signature: v=1; d=d1.example\r\n{MESSAGE}");
    let mut options = options(ChainStatus::None);
    options.signed_fields = &[];
    let set = try_seal(&signed, &options).expect("sealed");
    let message = format!("{set}{signed}");
    assert_eq!(check(&message).status, ChainStatus::Pass);
    assert_eq!(
        failure(&message.replace("v=1; d=d1.example", "v=1; d=dx.example")),
        Failure::MessageSignature(PermFail::SignatureMismatch)
    );
}

#[test]
fn fifty_sets_and_no_more() {
    let key = private(RSA1024);
    let mut lookup = MemoryLookup::default();
    lookup.add_txt("sel._domainkey.d1.example", record(RSA1024));
    let mut message = MESSAGE.to_owned();
    for i in 0..MAX_SETS {
        let status = if i == 0 {
            ChainStatus::None
        } else {
            ChainStatus::Pass
        };
        let set = seal(message.as_bytes(), &key, &options(status)).expect("sealed");
        message = format!("{set}{message}");
    }
    let found = check_with(&message, &ValidateOptions::default(), &mut lookup);
    assert_eq!(found.status, ChainStatus::Pass, "{:?}", found.failure);
    assert_eq!(found.sealers.len(), MAX_SETS);
    for status in [ChainStatus::Pass, ChainStatus::Fail] {
        assert_eq!(
            seal(message.as_bytes(), &key, &options(status)),
            Err(SealError::TooManySets)
        );
    }
}

#[test]
fn damage_anywhere_never_panics_and_a_changed_body_never_passes() {
    let good = chain(2);
    let body = good.find("\r\n\r\n").expect("a body") + 4;
    let mut lookup = dns();
    let mut run = |bytes: &[u8]| {
        validate(bytes, NOW, &ValidateOptions::default(), &mut lookup).map(|found| found.status)
    };
    for at in 0..good.len() {
        for with in *b"x;=( " {
            let mut bytes = good.clone().into_bytes();
            if bytes[at] == with {
                continue;
            }
            bytes[at] = with;
            let status = run(&bytes);
            // A space before a line end is nothing to `relaxed`.
            if at >= body && with != b' ' && !b"\r\n".contains(&good.as_bytes()[at]) {
                assert_ne!(status, Ok(ChainStatus::Pass), "{at} {with}");
            }
        }
        // Cut short, and a piece taken out.
        let _ = run(&good.as_bytes()[..at]);
        let mut bytes = good.clone().into_bytes();
        bytes.drain(at..bytes.len().min(at + 7));
        let _ = run(&bytes);
    }
}

#[test]
fn failures_say_nothing_of_the_message() {
    let text = Failure::Seal {
        instance: 2,
        reason: PermFail::NoKey,
    }
    .to_string();
    assert_eq!(text, "seal 2: no key for signature");
}
