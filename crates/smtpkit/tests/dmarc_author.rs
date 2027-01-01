//! The Author Domain: RFC 9989 §5.3.1 and §11.5.

mod dmarc_support;

use dmarc_support::zone;
use smtpkit::dmarc::{
    Author, AuthorError, DmarcResult, Identifiers, MAX_FROM, Problem, author_domain,
    author_mailboxes, evaluate,
};

fn value(text: &str) -> Result<String, AuthorError> {
    author_domain(Author::Fields(&[text.as_bytes()]))
}

fn header(text: &str) -> Result<String, AuthorError> {
    author_domain(Author::Header(text.as_bytes()))
}

#[test]
fn the_forms_of_a_from_field() {
    for text in [
        " sender@example.com",
        " <sender@Example.COM>",
        " Some One <sender@example.com>",
        " \"a@evil.example, <b@evil.example>\" <sender@example.com>",
        " =?utf-8?q?Some?= (b@evil.example \\) (nested)) <sender@example.com> (c)",
        " J. Q. Public <\"j q\"@example.com>",
        " <@relay.example,@[1.2.3.4]:sender@example.com>",
        " john . doe @ example . com",
        " Team: a@example.com, B <b@example.com>;",
        ", a@example.com,, b@EXAMPLE.com,",
        " Jos\u{e9} <jos\u{e9}@example.com>",
        " sender@example.com\r\n",
        " Some One\r\n <sender@example.com>",
    ] {
        assert_eq!(value(text).as_deref(), Ok("example.com"), "{text:?}");
    }
}

#[test]
fn a_u_label_becomes_an_a_label() {
    // RFC 3492 §7.1, samples (B) and (A).
    assert_eq!(
        value("a@\u{4ed6}\u{4eec}\u{4e3a}\u{4ec0}\u{4e48}\u{4e0d}\u{8bf4}\u{4e2d}\u{6587}.com"),
        Ok("xn--ihqwcrb4cv8a8dqg056pqjye.com".into())
    );
    let arabic: String = [
        0x644, 0x64a, 0x647, 0x645, 0x627, 0x628, 0x62a, 0x643, 0x644, 0x645, 0x648, 0x634, 0x639,
        0x631, 0x628, 0x64a, 0x61f,
    ]
    .into_iter()
    .filter_map(char::from_u32)
    .collect();
    assert_eq!(
        value(&format!("a@{arabic}.com")),
        Ok("xn--egbpdaj6bu4bxfgehfvwxn.com".into())
    );
    assert_eq!(
        value("a@B\u{dc}cher.example"),
        Ok("xn--bcher-kva.example".into())
    );
}

#[test]
fn malformed_from_fields() {
    for text in [
        "",
        " ",
        ",",
        " Some One",
        " sender@",
        " @example.com",
        " a b@example.com",
        " a@example.com b@evil.example",
        " a@good.example <b@evil.example>",
        " Doe, John <j@example.com>",
        " <a@example.com> <b@evil.example>",
        " <a@example.com",
        " a@example.com>",
        " a@@example.com",
        " a@example.com.",
        " a@example..com",
        " (open a@example.com",
        " \"open <a@example.com>",
        " Team: a@example.com",
        " Team: Sub: a@example.com;;",
        " a@example.com\r\nb@evil.example",
        " a@example.com\nFrom: b@evil.example",
        " a@exa\0mple.com",
    ] {
        assert_eq!(value(text), Err(AuthorError::Syntax), "{text:?}");
    }
    assert_eq!(value(" a@[192.0.2.1]"), Err(AuthorError::DomainLiteral));
    assert_eq!(value(" Nobody:;"), Err(AuthorError::NoDomain));
    assert_eq!(value(" a@exa!mple.com"), Err(AuthorError::InvalidDomain));
    let long = format!("a@{}.com", "b".repeat(64));
    assert_eq!(value(&long), Err(AuthorError::InvalidDomain));
}

#[test]
fn more_than_one_domain_is_listed() {
    assert_eq!(
        value("a@example.com, b@example.net, c@example.com"),
        Err(AuthorError::MultipleDomains(vec![
            "example.com".into(),
            "example.net".into()
        ]))
    );
}

#[test]
fn exactly_one_from_field_is_read_from_a_header() {
    assert_eq!(
        header("To: x@example.net\r\nfRoM: Some One\r\n\t<a@example.com>\r\nSubject: hi\r\n\r\n"),
        Ok("example.com".into())
    );
    // The body is not part of the header section.
    assert_eq!(
        header("From: a@example.com\r\n\r\nFrom: b@evil.example\r\n"),
        Ok("example.com".into())
    );
    assert_eq!(
        header("To: x@example.net\r\n"),
        Err(AuthorError::MissingFrom)
    );
    for second in ["From: b@evil.example", "FROM : b@evil.example", "from\t:"] {
        assert_eq!(
            header(&format!("From: a@example.com\r\n{second}\r\n")),
            Err(AuthorError::MultipleFromFields),
            "{second:?}"
        );
    }
    let two: [&[u8]; 2] = [b"a@example.com", b"a@example.com"];
    assert_eq!(
        author_domain(Author::Fields(&two)),
        Err(AuthorError::MultipleFromFields)
    );
    assert_eq!(
        author_domain(Author::Fields(&[])),
        Err(AuthorError::MissingFrom)
    );
}

#[test]
fn bare_line_ends_and_junk_lines_are_refused() {
    for text in [
        "From: a@example.com\nFrom: b@evil.example\r\n",
        "From: a@example.com\rFrom: b@evil.example\r\n",
        "Subject: x\nFrom: a@example.com\r\n",
        " From: a@example.com\r\n",
        "no colon here\r\nFrom: a@example.com\r\n",
        "Fr om: a@example.com\r\n",
    ] {
        assert_eq!(header(text), Err(AuthorError::MalformedHeader), "{text:?}");
    }
}

#[test]
fn an_oversized_from_field_is_refused() {
    let big = format!("From: a@example.com\r\n {}\r\n", "x".repeat(MAX_FROM));
    assert_eq!(header(&big), Err(AuthorError::TooLong));
    // The limit is applied while reading, not after the whole field has been collected.
    let more = format!("{big}\nbare line end");
    assert_eq!(header(&more), Err(AuthorError::TooLong));
    assert_eq!(value(&" ".repeat(MAX_FROM + 1)), Err(AuthorError::TooLong));
}

#[test]
fn deep_and_random_input_does_not_panic() {
    assert_eq!(value(&"(".repeat(8000)), Err(AuthorError::Syntax));
    assert_eq!(value(&"a:".repeat(4000)), Err(AuthorError::Syntax));
    let seed = b"From: \"a\\\" (b) <@c,:d@[e]>; f: g.h@i.\xc3\xa9, <>\r\n x\r\n\r\n";
    for end in 0..=seed.len() {
        for at in 0..end {
            let mut text = seed[..end].to_vec();
            text[at] = seed[(at * 11 + end) % seed.len()];
            let _ = author_domain(Author::Header(&text));
            let _ = author_domain(Author::Fields(&[&text]));
        }
    }
}

#[test]
fn a_message_without_one_author_domain_is_permerror_and_asks_nothing() {
    let mut dns = zone(&[("example.com", "v=DMARC1; p=reject")]);
    let found = evaluate(
        &mut dns,
        Author::Header(b"From: a@example.com, b@example.net\r\n"),
        &Identifiers::default(),
    );
    assert_eq!(found.result, DmarcResult::PermError);
    assert!(matches!(
        found.problem,
        Some(Problem::Author(AuthorError::MultipleDomains(_)))
    ));
    assert_eq!(found.author_domain, None);
    assert_eq!(dns.asked.len(), 0);
}

#[test]
fn every_address_is_given_with_its_local_part() {
    let read = |from: &str| {
        let header = format!("From: {from}\r\n\r\n");
        author_mailboxes(header.as_bytes()).map(|all| {
            all.into_iter()
                .map(|m| (m.local, m.domain))
                .collect::<Vec<_>>()
        })
    };
    let one = |local: &str, domain: &str| (local.to_owned(), domain.to_owned());
    assert_eq!(read("a.b@Example.ORG"), Ok(vec![one("a.b", "example.org")]));
    // The display name and what a comment or a route says are not the address.
    assert_eq!(
        read("\"x@evil.test\" (y@evil.test) <@r.test:\"j \\\"d\".e@example.org>"),
        Ok(vec![one("j \"d.e", "example.org")])
    );
    assert_eq!(
        read("a@one.test, g: b@two.test;, c@one.test"),
        Ok(vec![
            one("a", "one.test"),
            one("b", "two.test"),
            one("c", "one.test")
        ])
    );
    assert_eq!(read("undisclosed:;"), Ok(vec![]));
    assert_eq!(read("a@[192.0.2.1]"), Err(AuthorError::DomainLiteral));
}

#[test]
fn address_fields_are_bounded_and_nothing_hostile_is_qualified() {
    use smtpkit::dmarc::{AddressField, MAX_ADDRESS_FIELD, check_address_field};
    let one = "user@example.org, ";
    let long = one.repeat(MAX_ADDRESS_FIELD / one.len());
    assert_eq!(
        check_address_field(long.as_bytes()),
        AddressField::Qualified
    );
    let too_long = "a".repeat(MAX_ADDRESS_FIELD + 1);
    assert_eq!(
        check_address_field(too_long.as_bytes()),
        AddressField::Unreadable
    );
    // The one unqualified address at the end of a long list is seen.
    let last = format!("{}x@sales", one.repeat(100));
    assert_eq!(
        check_address_field(last.as_bytes()),
        AddressField::Unqualified
    );
    for bad in [
        "(".repeat(30_000).as_str(),
        "<".repeat(30_000).as_str(),
        "a:".repeat(20_000).as_str(),
        "x@",
        "x@sales.",
        "x@.org",
        "\"open",
        "x@[open",
        "x@example.org\0",
    ] {
        assert_eq!(
            check_address_field(bad.as_bytes()),
            AddressField::Unreadable,
            "{}",
            &bad[..bad.len().min(20)]
        );
    }
    assert_eq!(check_address_field(b"x@\xff.org"), AddressField::Unreadable);
}
