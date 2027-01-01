//! MTA-STS records, policies, matching and caching, on RFC 8461's examples and on hostile input.

use smtpkit::lookup::{LookupError, MemoryLookup};
use smtpkit::mtasts::{
    Action, CachedPolicy, Failure, FetchError, MAX_AGE, MAX_MX, MAX_POLICY, Mode, Policy,
    PolicyError, Step, StsRecord, discover, may_fail_permanently, next_step, policy_url,
    record_name,
};

const EXAMPLE: &[u8] =
    b"version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\n\
mx: backupmx.example.com\r\nmax_age: 604800\r\n";

#[test]
fn records() {
    let record = StsRecord::parse(b"v=STSv1; id=20160831085700Z;").unwrap();
    assert_eq!(record.id, "20160831085700Z");
    for good in [
        "v=STSv1;id=a",
        "v=STSv1 ;\tid=a ; x-y.z=1; ",
        "v=STSv1; ext=val; id=a",
        "v=STSv1; id=a; id=b-c",
    ] {
        assert_eq!(StsRecord::parse(good.as_bytes()).unwrap().id, "a", "{good}");
    }
    for bad in [
        "",
        "v=STSv1",
        "v=STSv1;",
        "v=stsv1; id=a",
        "v=STSv2; id=a",
        "id=a; v=STSv1",
        "v=STSv1; id=",
        "v=STSv1; id=a-b",
        "v=STSv1; id=a ",
        "v=STSv1; id=a;;",
        "v=STSv1; ID=a",
        "v=STSv1; id=a b",
        "v=STSv1; id=a; x",
        "v=STSv1; id=a; =b",
        "v=STSv1; id=a; x=\u{e9}",
        "v=STSv1; id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert_eq!(StsRecord::parse(bad.as_bytes()), None, "{bad:?}");
    }
    let long = format!("v=STSv1; id=a; x={}", "y".repeat(5000));
    assert_eq!(StsRecord::parse(long.as_bytes()), None);

    let one = |records: &[&str]| {
        let records: Vec<Vec<u8>> = records.iter().map(|r| r.as_bytes().to_vec()).collect();
        StsRecord::select(&records)
    };
    assert_eq!(one(&["v=spf1 -all", "v=STSv1; id=a"]).unwrap().id, "a");
    assert_eq!(one(&["v=STSv1; id=a", "v=STSv1; id=b"]), None);
    assert_eq!(one(&["v=STSv1 ; id=a"]), None);
}

#[test]
fn names_and_discovery() {
    assert_eq!(record_name("Example.COM.").unwrap(), "_mta-sts.example.com");
    assert_eq!(
        policy_url("example.com").unwrap(),
        "https://mta-sts.example.com/.well-known/mta-sts.txt"
    );
    for bad in ["", ".", "[192.0.2.1]", "a..b", "a/b", "a@b", "exämple.com"] {
        assert_eq!(policy_url(bad), None, "{bad}");
    }
    let mut dns = MemoryLookup::default();
    dns.add_txt("_mta-sts.example.com", "v=STSv1; id=1;");
    dns.fail("_mta-sts.broken.example");
    assert_eq!(discover(&mut dns, "example.com").unwrap().unwrap().id, "1");
    assert_eq!(discover(&mut dns, "other.example"), Ok(None));
    assert_eq!(
        discover(&mut dns, "broken.example"),
        Err(LookupError::Temporary)
    );
    assert_eq!(discover(&mut dns, "a b"), Err(LookupError::BadName));
}

#[test]
fn the_example_policy_and_its_matching() {
    let policy = Policy::from_response(200, Some("text/plain; charset=utf-8"), EXAMPLE).unwrap();
    assert_eq!(policy.mode, Mode::Enforce);
    assert_eq!(policy.max_age, 604_800);
    assert_eq!(policy.mx.len(), 3);
    assert_eq!(policy.lines.len(), 6);
    assert_eq!(policy.lines[0], "version: STSv1");
    for host in [
        "mail.example.com",
        "MAIL.EXAMPLE.COM.",
        "mail.example.net",
        "backupmx.example.com",
    ] {
        assert!(policy.matches_mx(host), "{host}");
    }
    for host in [
        "example.net",
        "foo.bar.example.net",
        ".example.net",
        "xexample.net",
        "other.example.com",
        "mail.example.com.evil.test",
        "",
    ] {
        assert!(!policy.matches_mx(host), "{host}");
    }
    assert_eq!(policy.check("mail.example.net", true, true), None);
    assert_eq!(
        policy.check("evil.test", true, true),
        Some(Failure::MxNotListed)
    );
    assert_eq!(
        policy.check("mail.example.net", false, false),
        Some(Failure::NoStartTls)
    );
    assert_eq!(
        policy.check("mail.example.net", true, false),
        Some(Failure::Certificate)
    );
    let failure = Some(Failure::Certificate);
    assert_eq!(policy.action(None), Action::Deliver);
    assert_eq!(policy.action(failure), Action::TryLater);
    let testing = Policy {
        mode: Mode::Testing,
        ..policy.clone()
    };
    assert_eq!(testing.action(failure), Action::DeliverAndReport);
    let none = Policy {
        mode: Mode::None,
        ..policy
    };
    assert_eq!(none.action(failure), Action::Deliver);
}

#[test]
fn what_parsers_must_accept() {
    let policy = Policy::parse(
        "mx:a.example \nx-note: caf\u{e9} au lait\nmax_age:\t99999999\nmode: testing\nmode: enforce\n\n\
         version: STSv1\nversion: STSv2"
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(policy.mode, Mode::Testing);
    assert_eq!(policy.max_age, MAX_AGE);
    assert_eq!(policy.mx, ["a.example"]);
    let none = Policy::parse(b"version: STSv1\nmode: none\nmax_age: 0").unwrap();
    assert_eq!(none.mx, [""; 0]);
}

#[test]
fn hostile_policies_are_refused() {
    let base = "version: STSv1\nmode: enforce\nmx: a.example\nmax_age: 1\n";
    let with = |from: &str, to: &str| Policy::parse(base.replace(from, to).as_bytes()).unwrap_err();
    assert_eq!(with("version: STSv1\n", ""), PolicyError::Version);
    assert_eq!(with("STSv1", "stsv1"), PolicyError::Version);
    assert_eq!(with("enforce", "Enforce"), PolicyError::Mode);
    assert_eq!(with("mode: enforce\n", ""), PolicyError::Mode);
    assert_eq!(with("max_age: 1\n", ""), PolicyError::MaxAge);
    assert_eq!(with("max_age: 1", "max_age: -1"), PolicyError::MaxAge);
    assert_eq!(
        with("max_age: 1", "max_age: 12345678901"),
        PolicyError::MaxAge
    );
    assert_eq!(with("mx: a.example\n", ""), PolicyError::Mx);
    for bad in [
        "*",
        "*.",
        "a.*.example",
        "a b",
        "-a.example",
        "a.example.",
        "é.example",
    ] {
        assert_eq!(with("a.example", bad), PolicyError::Mx, "{bad}");
    }
    for bad in [
        "mx : a.example",
        "mx a.example",
        ": a",
        "x:",
        " mx: a.example",
        "x: a\rb",
        "x: a\u{0}",
        "x: a\tb",
    ] {
        assert_eq!(with("mx: a.example", bad), PolicyError::Syntax, "{bad:?}");
    }
    assert_eq!(Policy::parse(b"\xff"), Err(PolicyError::Syntax));
    assert_eq!(
        Policy::parse(&vec![b'a'; MAX_POLICY + 1]),
        Err(PolicyError::TooLong)
    );
    let many = base.replace("mx: a.example\n", &"mx: a.example\n".repeat(MAX_MX + 1));
    assert_eq!(Policy::parse(many.as_bytes()), Err(PolicyError::Mx));

    let response = |status, kind| Policy::from_response(status, kind, base.as_bytes()).unwrap_err();
    assert_eq!(response(301, Some("text/plain")), FetchError::Status(301));
    assert_eq!(response(200, Some("text/html")), FetchError::MediaType);
    assert_eq!(response(200, None), FetchError::MediaType);
}

#[test]
fn no_input_panics() {
    let pieces: [&[u8]; 14] = [
        b"v=STSv1", b";", b"id=", b"a", b" ", b"\t", b"\r", b"\n", b":", b"version", b"mx", b"*.",
        b"\xc3", b"=",
    ];
    let mut state = 1u32;
    for _ in 0..20_000 {
        let mut input = Vec::new();
        for _ in 0..state % 12 {
            state = state.wrapping_mul(48_271) % 0x7fff_ffff;
            input.extend_from_slice(pieces[state as usize % pieces.len()]);
        }
        state = state.wrapping_mul(48_271) % 0x7fff_ffff;
        let _ = StsRecord::parse(&input);
        let _ = Policy::parse(&input);
    }
}

#[test]
fn a_cached_policy_is_applied_until_it_expires_or_is_replaced() {
    let cached = CachedPolicy {
        policy: Policy::parse(EXAMPLE).unwrap(),
        id: "1".into(),
        fetched: 1000,
    };
    let record = |id: &str| StsRecord { id: id.into() };
    let (same, newer) = (record("1"), record("2"));
    let fetch = Step::Fetch {
        fallback: Some(&cached),
    };
    assert_eq!(next_step(None, None, 0), Step::NoPolicy);
    assert_eq!(
        next_step(None, Some(&same), 0),
        Step::Fetch { fallback: None }
    );
    assert_eq!(
        next_step(Some(&cached), Some(&same), 1001),
        Step::Apply(&cached)
    );
    assert_eq!(next_step(Some(&cached), Some(&newer), 1001), fetch);
    // Once a day even if nothing seems to have changed.
    assert_eq!(next_step(Some(&cached), Some(&same), 1000 + 86_400), fetch);
    // The record gone, the policy stays while it is valid.
    assert_eq!(
        next_step(Some(&cached), None, 1000 + 604_800),
        Step::Apply(&cached)
    );
    assert_eq!(
        next_step(Some(&cached), None, 1000 + 604_801),
        Step::NoPolicy
    );
    assert_eq!(
        next_step(Some(&cached), Some(&same), u64::MAX),
        Step::Fetch { fallback: None }
    );
    assert!(may_fail_permanently(&cached, None));
    assert!(may_fail_permanently(&cached, Some(&same)));
    assert!(!may_fail_permanently(&cached, Some(&newer)));
}
