//! Configuration and recipient policy.

use std::time::Duration;

use smtpkit::{Config, Domain, Event, Mailbox, Recipient, Server};
use smtpkit_server::Account;
use smtpkit_server::directory::{Directory, Resolution, SendAs};
use smtpkit_server::policy::{Policy, Problem, Settings, SettingsError};

/// The example of `docs/config.md`.
fn example() -> &'static str {
    let doc = include_str!("../../../docs/config.md");
    let (_, rest) = doc.split_once("```text").expect("an example block");
    rest.split_once("```").expect("a closed block").0
}

fn settings() -> Settings {
    Settings::parse(example()).expect("the documented example parses")
}

fn resolve(policy: &Policy, address: &str) -> Option<String> {
    let to = Recipient::Mailbox(Mailbox::parse(address).expect("test address"));
    policy.resolve(&to).map(|a| a.to_string())
}

#[test]
fn documented_example_parses() {
    let s = settings();
    assert_eq!(s.hostname.as_str(), "mx.example.org");
    assert_eq!(
        s.listen,
        ["0.0.0.0:25".parse().unwrap(), "[::]:25".parse().unwrap()]
    );
    assert_eq!(s.store, std::path::Path::new("/var/spool/smtpkit"));
    assert_eq!(s.max_message_size, 26_214_400);
    assert_eq!(s.limits.max_connections, 200);
    assert_eq!(s.limits.command_timeout, Duration::from_secs(300));
}

#[test]
fn local_recipients_and_aliases_resolve() {
    let p = settings().policy;
    let alice = Some("alice@example.org".to_string());
    assert_eq!(resolve(&p, "alice@example.org"), alice);
    assert_eq!(resolve(&p, "ALICE@Example.ORG"), alice);
    assert_eq!(resolve(&p, "\"alice\"@example.org"), alice);
    assert_eq!(resolve(&p, "\"al\\ice\"@example.org"), alice);
    assert_eq!(resolve(&p, "info@example.net"), alice);
    assert_eq!(
        resolve(&p, "sales@example.org").as_deref(),
        Some("bob@example.org")
    );
}

#[test]
fn the_table_is_a_directory() {
    let p = settings().policy;
    let account = |local| Account::new(local, "example.org").unwrap();
    let (alice, bob) = (account("alice"), account("bob"));
    let resolve = |local| Directory::resolve(&p, local, "example.org");
    assert_eq!(resolve("SALES"), Resolution::Deliver(vec![bob.clone()]));
    assert_eq!(
        resolve("postmaster"),
        Resolution::Deliver(vec![alice.clone()])
    );
    assert_eq!(resolve("nobody"), Resolution::Unknown);
    for (user, local, answer) in [
        (&bob, "sales", SendAs::Allowed),
        (&alice, "sales", SendAs::Refused),
        (&alice, "nobody", SendAs::Refused),
    ] {
        assert_eq!(p.may_send_as(user, local, "example.org"), answer, "{local}");
    }
}

#[test]
fn every_domain_has_a_postmaster() {
    let p = settings().policy;
    let alice = Some("alice@example.org".to_string());
    assert_eq!(
        p.resolve(&Recipient::Postmaster).map(|a| a.to_string()),
        alice
    );
    assert_eq!(resolve(&p, "Postmaster@example.org"), alice);
    assert_eq!(resolve(&p, "\"PostMaster\"@EXAMPLE.ORG"), alice);
    // Its own mailbox wins over the fallback.
    assert_eq!(
        resolve(&p, "postmaster@example.net").as_deref(),
        Some("postmaster@example.net")
    );
}

#[test]
fn nothing_is_relayed() {
    let p = settings().policy;
    for address in [
        "alice@example.com",
        "postmaster@example.com",
        "alice@sub.example.org",
        "alice@example.net",
        "nobody@example.org",
        "sales@example.net",
        "alice%example.com@example.org",
        "\"alice@example.com\"@example.org",
        "\"../alice\"@example.org",
        "postmaster@[192.0.2.1]",
    ] {
        assert_eq!(resolve(&p, address), None, "{address}");
    }
}

/// The policy in front of the core: what is refused is answered 550 and never becomes a recipient.
#[test]
fn server_with_the_policy_relays_for_nobody() {
    let s = settings();
    let mut server = Server::new(Config::new(s.hostname.clone())).unwrap();
    let _ = server.take_output();
    server.receive(
        b"EHLO c.example.com\r\nMAIL FROM:<x@example.com>\r\nRCPT TO:<victim@example.com>\r\n\
          RCPT TO:<@example.org:victim@example.com>\r\nRCPT TO:<Postmaster>\r\n\
          RCPT TO:<alice@example.org>\r\n",
    );
    let mut accepted = Vec::new();
    while let Some(event) = server.poll() {
        match event {
            Event::Mail(_) => server.accept().unwrap(),
            Event::Recipient(to) => {
                if s.policy.resolve(&to).is_some() {
                    accepted.push(to.to_string());
                    server.accept().unwrap();
                }
                // Left undecided, the core refuses it.
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(accepted, ["Postmaster", "alice@example.org"]);
    let replies = String::from_utf8(server.take_output()).unwrap();
    assert_eq!(replies.matches("550 ").count(), 2, "{replies}");
    assert_eq!(
        server.helo(),
        Some(&Domain::parse("c.example.com").unwrap())
    );
}

const BASE: &str = "hostname mx.example.org\nlisten 127.0.0.1:2525\nstore mail\ndomain example.org\n\
                    mailbox alice@example.org\npostmaster alice@example.org\n";

fn refused(text: &str) -> SettingsError {
    Settings::parse(text).expect_err(text)
}

#[test]
fn a_domain_without_a_postmaster_is_refused() {
    let without = BASE.replace("postmaster alice@example.org\n", "");
    assert_eq!(
        refused(&without),
        SettingsError {
            line: None,
            problem: Problem::Missing("postmaster")
        }
    );
    // A postmaster mailbox in one domain does not stand in for the domainless form.
    let only_mailbox = format!("{without}mailbox postmaster@example.org\n");
    assert_eq!(
        refused(&only_mailbox).problem,
        Problem::Missing("postmaster")
    );
    let dangling = BASE.replace("postmaster alice", "postmaster nobody");
    assert_eq!(
        refused(&dangling),
        SettingsError {
            line: Some(6),
            problem: Problem::UnknownTarget
        }
    );
}

#[test]
fn required_keys() {
    for key in ["hostname", "listen", "store", "domain"] {
        let text: String = BASE
            .lines()
            .filter(|l| !l.starts_with(key))
            .flat_map(|l| [l, "\n"])
            .collect();
        assert_eq!(refused(&text).problem, Problem::Missing(key), "{key}");
    }
    assert!(Settings::parse(BASE).is_ok());
    assert!(Settings::parse(&format!("\u{feff}{}", BASE.replace('\n', "\r\n"))).is_ok());
}

#[test]
fn errors_name_the_line() {
    use Problem::{BadValue, Repeated, UnknownDomain, UnknownKey, UnknownTarget};
    // Each is line 7, after the six of `BASE`.
    let cases = [
        ("relay example.com", UnknownKey),
        ("Hostname mx.example.org", UnknownKey),
        ("hostname mx.example.net", Repeated),
        ("store elsewhere", Repeated),
        ("postmaster alice@example.org", Repeated),
        ("listen 127.0.0.1:2525", Repeated),
        ("domain EXAMPLE.org", Repeated),
        ("mailbox Alice@example.org", Repeated),
        ("alias alice@example.org alice@example.org", Repeated),
        ("mailbox bob@example.com", UnknownDomain),
        ("alias a@example.com alice@example.org", UnknownDomain),
        ("alias a@example.org bob@example.org", UnknownTarget),
        ("alias a@example.org alice@example.com", UnknownTarget),
        ("alias a@example.org", BadValue),
        (
            "alias a@example.org alice@example.org alice@example.org",
            BadValue,
        ),
        ("mailbox bob", BadValue),
        ("mailbox ../bob@example.org", BadValue),
        ("mailbox bob@example.org # Bob", BadValue),
        ("domain [192.0.2.1]", BadValue),
        ("listen localhost:25", BadValue),
        ("max-message-size 65535", BadValue),
        ("max-message-size 1073741825", BadValue),
        ("max-connections 0", BadValue),
        ("max-connections +5", BadValue),
        ("window 0", BadValue),
        ("data-timeout 99999999999999999999", BadValue),
        ("data-grace", BadValue),
        ("binarymime yes", BadValue),
        ("listen-lmtp 127.0.0.1:25", BadValue),
        ("listen-lmtp 0.0.0.0:2400", BadValue),
        ("listen-lmtp 192.0.2.1:2400", BadValue),
        ("listen-lmtp [::]:2400", BadValue),
    ];
    for (line, problem) in cases {
        let error = refused(&format!("{BASE}{line}\n"));
        assert_eq!(
            error,
            SettingsError {
                line: Some(7),
                problem
            },
            "{line}"
        );
        assert!(error.to_string().starts_with("line 7: "), "{error}");
    }
    let chain = "alias a@example.org alice@example.org\nalias b@example.org a@example.org\n";
    assert_eq!(
        refused(&format!("{BASE}{chain}")),
        SettingsError {
            line: Some(8),
            problem: UnknownTarget
        }
    );
    let twice = "max-per-peer 1\nmax-per-peer 2\n";
    assert_eq!(refused(&format!("{BASE}{twice}")).line, Some(8));
}

#[test]
fn every_limit_is_read() {
    let text = format!(
        "{BASE}max-connections 7\nmax-per-peer 3\nmessages-per-window 9\noctets-per-window 1000\n\
         window 60\ncommand-timeout 301\ndata-timeout 181\nmin-data-rate 0\ndata-grace 0\n"
    );
    let l = Settings::parse(&text).unwrap().limits;
    assert_eq!((l.max_connections, l.max_per_peer), (7, 3));
    assert_eq!((l.messages_per_window, l.octets_per_window), (9, 1000));
    assert_eq!(l.window, Duration::from_secs(60));
    assert_eq!(l.command_timeout, Duration::from_secs(301));
    assert_eq!(l.data_timeout, Duration::from_secs(181));
    assert_eq!((l.min_data_rate, l.data_grace), (0, Duration::ZERO));
}

#[test]
fn hostile_configuration_does_not_panic() {
    let long = "#".repeat((1 << 20) + 1);
    assert_eq!(refused(&long).problem, Problem::TooLong);
    let lines: Vec<String> = (0..65).map(|n| format!("listen 127.0.0.1:{n}\n")).collect();
    let many = lines.concat();
    assert_eq!(refused(&many).line, Some(65));
    for text in [
        "",
        "\0",
        "mailbox @",
        "alias",
        "store \0",
        "listen [",
        "\u{feff}",
    ] {
        assert!(Settings::parse(text).is_err(), "{text:?}");
    }
}
