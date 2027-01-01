//! Submission with `AUTH`, over loopback: the two submission listeners, the users file and who may send what.
//! No mail leaves this machine.
#![allow(
    clippy::similar_names,
    reason = "RFC 4616 names them authzid and authcid"
)]

mod common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use common::{Secured, clear_reply, connect, data, start_tls};
use smtpkit::dkim::{SignatureResult, Verdict as DkimVerdict, VerifyOptions, verify};
use smtpkit::lookup::MemoryLookup;
use smtpkit::sasl::PlainClient;
use smtpkit::{
    Client, ClientConfig, ClientEvent, Domain, Mailbox, Recipient, TlsPolicy, Transaction,
    base64_encode,
};
use smtpkit_server::Account;
use smtpkit_server::auth::{Credentials, Users, Verdict, check_plain, users_line};
use smtpkit_server::driver::{Host, Role, StartError, StopHandle};
use smtpkit_server::policy::{Problem, Settings};
use smtpkit_server::store::DirStore;

/// The lowest iteration count allowed, so that an unoptimised test build is quick.
const ITERATIONS: u32 = 4096;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "smtpkit-submission-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("users"), users_text()).unwrap();
        Self(path)
    }

    fn delivered(&self, local: &str) -> Vec<String> {
        let new = self.0.join("example.org").join(local).join("new");
        let Ok(entries) = std::fs::read_dir(new) else {
            return Vec::new();
        };
        entries
            .map(|e| String::from_utf8(std::fs::read(e.unwrap().path()).unwrap()).unwrap())
            .collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn account(local: &str) -> Account {
    Account::new(local, "example.org").unwrap()
}

/// Test passwords only.
fn users_text() -> String {
    let line = |local, password, salt: &[u8]| {
        users_line(&account(local), password, salt, ITERATIONS).unwrap()
    };
    format!(
        "# test accounts\n{}\n{}\n",
        line("alice", "alice test password", b"salt-for-alice"),
        line("bob", "bob test password", b"salt-for-bob"),
    )
}

fn base(store: &Path) -> String {
    format!(
        "hostname mx.example.org\nlisten 127.0.0.1:0\nstore {}\ndomain example.org\n\
         mailbox alice@example.org\nmailbox bob@example.org\nalias sales@example.org alice@example.org\n\
         postmaster alice@example.org\n",
        store.display()
    )
}

fn submission_text(store: &Path, extra: &str) -> String {
    format!(
        "{}listen-submission 127.0.0.1:0\nlisten-submissions 127.0.0.1:0\nusers {}\n\
         tls-certificate {}\ntls-key {}\n{extra}",
        base(store),
        store.join("users").display(),
        data("test-only-cert.pem"),
        data("test-only-key.pem")
    )
}

struct Running {
    incoming: SocketAddr,
    with_starttls: SocketAddr,
    with_tls: SocketAddr,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start(scratch: &Scratch, extra: &str) -> Self {
        let settings = Settings::parse(&submission_text(&scratch.0, extra)).unwrap();
        let store = Arc::new(DirStore::open(scratch.0.clone()).unwrap());
        let host = Host::bind(settings, store).unwrap();
        let addresses = host.local_addrs().unwrap();
        let role = |submission, implicit_tls| Role {
            lmtp: false,
            submission,
            implicit_tls,
        };
        assert_eq!(
            host.roles(),
            [role(false, false), role(true, false), role(true, true)]
        );
        let stop = host.stop_handle();
        Self {
            incoming: addresses[0],
            with_starttls: addresses[1],
            with_tls: addresses[2],
            stop,
            thread: Some(thread::spawn(move || host.run())),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

fn plain(authzid: &str, authcid: &str, password: &str) -> String {
    base64_encode(format!("{authzid}\0{authcid}\0{password}").as_bytes())
}

fn auth_line(local: &str, password: &str) -> String {
    format!(
        "AUTH PLAIN {}\r\n",
        plain("", &format!("{local}@example.org"), password)
    )
}

/// A greeted session on the implicit TLS submission port.
fn submissions(server: &Running) -> Secured {
    let mut peer = Secured::new(connect(server.with_tls));
    assert!(peer.reply().starts_with("220 "));
    peer.say("EHLO laptop.example.org\r\n", "250");
    peer
}

/// Drive the crate's own client over `tlskit` against the implicit TLS submission port.
fn send_with_client(server: &Running, password: &str) -> Result<usize, String> {
    let mailbox = |m: &str| Mailbox::parse_with(m, false).unwrap();
    let mut client = Client::new(
        ClientConfig {
            name: Domain::parse("laptop.example.org").unwrap(),
            tls: TlsPolicy::Active,
        },
        Transaction {
            from: Some(mailbox("sales@example.org")),
            recipients: vec![Recipient::Mailbox(mailbox("bob@example.org"))],
            content: b"Subject: from the client\r\n\r\nhello\r\n".to_vec(),
        },
    )
    .unwrap();
    let auth = PlainClient::new("", "alice@example.org", password).unwrap();
    client.authenticate(Box::new(auth));
    let mut tls = Secured::new(connect(server.with_tls));
    let mut accepted = 0;
    loop {
        let input: Vec<u8> = tls.take_received();
        client.receive(&input);
        let event = client.poll().map_err(|e| e.to_string());
        tls.send(&client.take_output());
        match event? {
            Some(ClientEvent::Delivered(outcome)) => accepted = outcome.accepted.len(),
            Some(ClientEvent::Closed) => return Ok(accepted),
            Some(other) => return Err(format!("{other:?}")),
            None => tls.pump(),
        }
    }
}

#[test]
fn the_client_authenticates_and_submits() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    assert_eq!(send_with_client(&server, "alice test password"), Ok(1));
    let got = scratch.delivered("bob");
    assert_eq!(got.len(), 1);
    let message = &got[0];
    assert!(
        message.starts_with("Return-Path: <sales@example.org>\r\n"),
        "{message}"
    );
    // RFC 3848: authenticated and inside TLS.
    assert!(message.contains("with ESMTPSA"), "{message}");
    assert!(message.contains("\r\nMessage-ID: <"), "{message}");
    assert!(message.replace("\r\n\t", " ").contains(" id "), "{message}");
    assert!(message.ends_with("Subject: from the client\r\n\r\nhello\r\n"));

    let refused = send_with_client(&server, "not the password").unwrap_err();
    assert!(refused.contains("535"), "{refused}");
    assert_eq!(scratch.delivered("bob").len(), 1);
}

#[test]
fn starttls_comes_before_auth() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut stream = connect(server.with_starttls);
    clear_reply(&mut stream);
    stream.write_all(b"EHLO laptop.example.org\r\n").unwrap();
    assert!(!clear_reply(&mut stream).contains("AUTH"));
    for (command, code) in [
        (auth_line("alice", "alice test password"), "504 "),
        ("MAIL FROM:<alice@example.org>\r\n".into(), "530 "),
    ] {
        stream.write_all(command.as_bytes()).unwrap();
        assert!(clear_reply(&mut stream).starts_with(code), "{command}");
    }

    let mut peer = start_tls(server.with_starttls);
    let ehlo = peer.say("EHLO laptop.example.org\r\n", "250");
    assert!(ehlo.contains("AUTH PLAIN"), "{ehlo}");
    // Without an initial response the challenge is empty.
    peer.say("AUTH PLAIN\r\n", "334 ");
    let response = plain("", "Alice@Example.ORG", "alice test password");
    peer.say(&format!("{response}\r\n"), "235");
    peer.say("MAIL FROM:<alice@example.org>\r\n", "250");
}

#[test]
fn a_port_for_incoming_mail_offers_no_auth() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut peer = start_tls(server.incoming);
    let ehlo = peer.say("EHLO laptop.example.org\r\n", "250");
    assert!(!ehlo.contains("AUTH"), "{ehlo}");
    peer.say(&auth_line("alice", "alice test password"), "502");
}

#[test]
fn a_submitter_sends_only_as_themselves_and_only_to_local_mailboxes() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut peer = submissions(&server);
    peer.say("MAIL FROM:<alice@example.org>\r\n", "530");
    peer.say(&auth_line("alice", "alice test password"), "235");
    for from in ["bob@example.org", "someone@example.com"] {
        peer.say(&format!("MAIL FROM:<{from}>\r\n"), "550 5.7.1");
    }
    peer.say("MAIL FROM:<sales@localhost>\r\n", "554 5.1.8");
    peer.say("MAIL FROM:<sales@example.org>\r\n", "250");
    peer.say("RCPT TO:<someone@example.com>\r\n", "550 5.7.1");
    peer.say("RCPT TO:<bob@example.org>\r\n", "250");
    peer.say("RSET\r\n", "250");
    // The null path of a report.
    peer.say("MAIL FROM:<>\r\n", "250");
    peer.say("RCPT TO:<bob@example.org>\r\n", "250");
    peer.say("DATA\r\n", "354");
    peer.say("Message-ID: <mine@example.org>\r\n\r\nbody\r\n.\r\n", "250");
    let got = scratch.delivered("bob");
    assert_eq!(got[0].matches("Message-ID:").count(), 1, "{}", got[0]);
}

#[test]
fn wrong_passwords_are_limited_for_a_peer() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "auth-failures-per-window 4\n");
    let wrong = auth_line("alice", "guess");
    let mut peer = submissions(&server);
    // A right password costs nothing of the budget.
    peer.say(&wrong, "535");
    peer.say(&wrong, "535");
    peer.say(&auth_line("alice", "alice test password"), "235");
    // An unknown name is answered as a wrong password is. The third failure closes the connection.
    let mut peer = submissions(&server);
    peer.say(&auth_line("nobody", "guess"), "535");
    peer.say(&wrong, "535");
    // The peer has now failed four times: the right password is not looked at.
    let mut peer = submissions(&server);
    peer.say(&auth_line("alice", "alice test password"), "454 4.7.0");
}

#[test]
fn three_failures_close_the_connection() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut peer = submissions(&server);
    let wrong = auth_line("alice", "guess");
    peer.say(&wrong, "535");
    peer.say(&wrong, "535");
    let last = peer.say(&wrong, "");
    assert!(last.starts_with("535 "), "{last}");
    assert!(peer.reply().starts_with("421 4.7.0"));
}

#[test]
fn plain_is_checked_against_the_stored_keys() {
    let users = Users::parse(&users_text()).unwrap();
    let alice = Verdict::Accepted(account("alice"));
    let check = |authzid: &str, authcid: &str, password: &str| {
        check_plain(
            &users,
            format!("{authzid}\0{authcid}\0{password}").as_bytes(),
        )
    };
    let password = "alice test password";
    assert_eq!(check("", "alice@example.org", password), alice);
    assert_eq!(
        check("alice@example.org", "alice@example.org", password),
        alice
    );
    for (authzid, authcid, password) in [
        ("bob@example.org", "alice@example.org", password),
        ("", "alice@example.org", "bob test password"),
        ("", "alice", password),
        ("", "carol@example.org", password),
        ("", "alice@example.org", "pässword"),
    ] {
        assert_eq!(
            check(authzid, authcid, password),
            Verdict::Refused,
            "{authcid}"
        );
    }
    assert_eq!(check_plain(&users, b"no separators"), Verdict::Refused);
    assert_eq!(users.check("alice@example.org", b"\xff"), Verdict::Refused);
    assert_eq!(format!("{users:?}"), "Users(2 accounts)");
    assert!(!users_text().contains("test password"));
    assert_eq!(users_line(&account("alice"), "", b"salt", ITERATIONS), None);

    let good = users_line(&account("alice"), password, b"salt", ITERATIONS).unwrap();
    for (bad, line) in [
        (format!("{good}\n{good}\n"), 2),
        (good.replace("4096", "1"), 1),
        (good.replace("SCRAM-SHA-256", "PLAIN"), 1),
        (format!("\n{good} more"), 2),
        ("alice@example.org secret".into(), 1),
    ] {
        assert_eq!(Users::parse(&bad).unwrap_err().line, line, "{bad}");
    }
}

#[test]
fn a_password_outside_ascii_is_prepared_the_same_way_both_times() {
    // U+00AD is mapped to nothing by SASLprep, so both spellings are one password.
    let line = users_line(&account("alice"), "gr\u{fc}\u{ad}n", b"salt", ITERATIONS).unwrap();
    let users = Users::parse(&line).unwrap();
    for right in ["gr\u{fc}n", "gru\u{308}n"] {
        assert!(matches!(
            users.check("alice@example.org", right.as_bytes()),
            Verdict::Accepted(_)
        ));
    }
    assert_eq!(users.check("alice@example.org", b"grun"), Verdict::Refused);
    // A character newer than Unicode 3.2 is refused, not compared unprepared.
    assert_eq!(
        users_line(&account("alice"), "\u{1f600}", b"salt", ITERATIONS),
        None
    );
}

#[test]
fn submission_needs_tls_and_users() {
    let scratch = Scratch::new();
    let full = submission_text(&scratch.0, "");
    let without = |key: &str| {
        full.lines()
            .filter(|l| !l.starts_with(key))
            .collect::<Vec<_>>()
            .join("\n")
    };
    for (key, missing) in [("users", "users"), ("tls-certificate", "tls-certificate")] {
        let error = Settings::parse(&without(key)).unwrap_err();
        assert_eq!(error.problem, Problem::Missing(missing));
    }

    // Settings put together in code are checked when bound.
    let store = Arc::new(DirStore::open(scratch.0.clone()).unwrap());
    let mut settings = Settings::parse(&full).unwrap();
    settings.tls = None;
    settings.listen_tls.clear();
    let error = Host::bind(settings, store.clone()).err().unwrap();
    assert!(matches!(error, StartError::Submission(_)), "{error}");
    let mut settings = Settings::parse(&full).unwrap();
    settings.users = None;
    let error = Host::bind(settings, store.clone()).err().unwrap();
    assert!(matches!(error, StartError::Submission(_)), "{error}");

    // A user who is not a mailbox of this host stops the start.
    let stranger = users_line(&account("carol"), "carol test", b"salt", ITERATIONS).unwrap();
    std::fs::write(scratch.0.join("users"), stranger).unwrap();
    let error = Host::bind(Settings::parse(&full).unwrap(), store)
        .err()
        .unwrap();
    assert!(matches!(error, StartError::Users(_)), "{error}");
}

#[test]
fn the_binary_writes_a_users_line_that_logs_in() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_smtpkit-server"))
        .args(["hash-password", "Alice@example.org"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"from the pipe\r\n").unwrap();
    drop(stdin);
    let mut line = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut line)
        .unwrap();
    assert!(child.wait().unwrap().success());
    assert!(!line.contains("from the pipe"));
    let users = Users::parse(&line).unwrap();
    assert_eq!(
        users.check("alice@example.org", b"from the pipe"),
        Verdict::Accepted(account("alice"))
    );
}

#[test]
fn what_a_submitter_sends_is_not_checked_as_arriving_mail_is() {
    let scratch = Scratch::new();
    // A resolver nothing listens on: a check would still write its `temperror` results.
    let server = Running::start(&scratch, "resolver 127.0.0.1:9\n");
    assert_eq!(send_with_client(&server, "alice test password"), Ok(1));
    let message = &scratch.delivered("bob")[0];
    assert!(!message.contains("Authentication-Results"), "{message}");
}

fn dkim_line() -> String {
    format!("dkim example.org sel {}\n", data("throwaway-dkim-key.pem"))
}

/// Submit, as alice and to bob, a message with this header section.
fn submit_header(server: &Running, header: &str) {
    let mut peer = submissions(server);
    peer.say(&auth_line("alice", "alice test password"), "235");
    peer.say("MAIL FROM:<alice@example.org>\r\n", "250");
    peer.say("RCPT TO:<bob@example.org>\r\n", "250");
    peer.say("DATA\r\n", "354");
    peer.say(&format!("{header}\r\nbody\r\n.\r\n"), "250");
}

/// The signatures of a message, checked against the public half of the test key.
fn signatures(message: &str) -> Vec<SignatureResult> {
    let mut dns = MemoryLookup::default();
    let key = include_str!("data/throwaway-dkim-key.pub").trim();
    dns.add_txt(
        "sel._domainkey.example.org",
        format!("v=DKIM1; k=rsa; p={key}"),
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    verify(
        message.as_bytes(),
        now.as_secs(),
        &VerifyOptions::default(),
        &mut dns,
    )
    .unwrap()
    .signatures
}

#[test]
fn what_a_submitter_sends_is_signed_for_their_from_domain() {
    for from in [
        "Alice <alice@example.org>",
        "\"alice\"@EXAMPLE.org",
        // An alias of hers.
        "sales@example.org",
    ] {
        let scratch = Scratch::new();
        let server = Running::start(&scratch, &dkim_line());
        submit_header(&server, &format!("From: {from}\r\nSubject: s\r\n"));
        let message = &scratch.delivered("bob")[0];
        let found = signatures(message);
        assert_eq!(found.len(), 1, "{message}");
        assert_eq!(found[0].verdict, DkimVerdict::Pass, "{found:?}");
        assert_eq!(found[0].domain.as_deref(), Some("example.org"));
        // The Message-ID this server added is under the signature, which stands below the trace fields.
        let covered = &found[0].signed_fields;
        assert!(covered.iter().any(|f| f.eq_ignore_ascii_case("Message-ID")));
        assert!(message.find("Received:") < message.find("DKIM-Signature:"));
    }
}

#[test]
fn a_from_that_is_not_the_submitters_own_is_not_signed() {
    for header in [
        "From: bob@example.org\r\n",
        "From: alice@example.org, bob@example.org\r\n",
        "From: alice@example.org\r\nFrom: bob@example.org\r\n",
        // No key for that domain.
        "From: alice@elsewhere.test\r\n",
        "Subject: no author\r\n",
    ] {
        let scratch = Scratch::new();
        let server = Running::start(&scratch, &dkim_line());
        submit_header(&server, header);
        let message = &scratch.delivered("bob")[0];
        assert!(!message.contains("DKIM-Signature"), "{header}: {message}");
    }
}

#[test]
fn mail_from_elsewhere_is_never_signed() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, &dkim_line());
    let mut stream = connect(server.incoming);
    clear_reply(&mut stream);
    for command in [
        "EHLO elsewhere.test\r\n",
        "MAIL FROM:<alice@example.org>\r\n",
        "RCPT TO:<bob@example.org>\r\n",
        "DATA\r\n",
        "From: alice@example.org\r\n\r\nbody\r\n.\r\n",
    ] {
        stream.write_all(command.as_bytes()).unwrap();
        let reply = clear_reply(&mut stream);
        assert!(reply.starts_with(['2', '3']), "{reply}");
    }
    assert!(!scratch.delivered("bob")[0].contains("DKIM-Signature"));
}

#[test]
fn a_key_that_cannot_sign_stops_the_start() {
    let scratch = Scratch::new();
    let key = data("throwaway-dkim-key.pem");
    for line in [
        format!(
            "dkim example.org sel {}\n",
            scratch.0.join("none").display()
        ),
        format!("dkim example.org sel {}\n", data("test-only-cert.pem")),
        format!("dkim example.org sel {}\n", data("test-only-key.pem")),
        format!("dkim example.org a..b {key}\n"),
    ] {
        let settings = Settings::parse(&submission_text(&scratch.0, &line)).unwrap();
        let store = Arc::new(DirStore::open(scratch.0.clone()).unwrap());
        let Err(StartError::Dkim(why)) = Host::bind(settings, store) else {
            panic!("{line}");
        };
        assert!(!why.contains("BEGIN"), "{why}");
    }
}

#[test]
fn dkim_settings() {
    let scratch = Scratch::new();
    let parse = |extra: &str| Settings::parse(&submission_text(&scratch.0, extra));
    let problem = |extra: &str| parse(extra).unwrap_err().problem;
    let keys = parse("dkim Example.ORG s1 a key file.pem\n").unwrap().dkim;
    assert_eq!(keys.len(), 1);
    assert_eq!(
        (keys[0].domain.as_str(), keys[0].selector.as_str()),
        ("example.org", "s1")
    );
    assert_eq!(keys[0].key, PathBuf::from("a key file.pem"));
    assert_eq!(problem("dkim example.org s1\n"), Problem::BadValue);
    assert_eq!(problem("dkim other.test s1 k\n"), Problem::UnknownDomain);
    assert_eq!(
        problem("dkim example.org s1 k\ndkim example.org s2 k\n"),
        Problem::Repeated
    );
    let incoming_only = format!("{}dkim example.org s1 k\n", base(&scratch.0));
    assert_eq!(
        Settings::parse(&incoming_only).unwrap_err().problem,
        Problem::Missing("listen-submission")
    );
}

/// Submit, as alice and to bob, on an authenticated connection, and give the answer to the message.
fn answer_to(peer: &mut Secured, header: &str) -> String {
    peer.say("MAIL FROM:<alice@example.org>\r\n", "250");
    peer.say("RCPT TO:<bob@example.org>\r\n", "250");
    peer.say("DATA\r\n", "354");
    peer.send(format!("{header}\r\nbody\r\n.\r\n").as_bytes());
    peer.reply()
}

#[test]
fn header_addresses_need_qualified_domains() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut peer = submissions(&server);
    peer.say(&auth_line("alice", "alice test password"), "235");
    for header in [
        "To: bob@sales\r\n",
        "To: bob\r\n",
        "From: <alice@localhost>\r\n",
        "Cc: a@example.org,\r\n b@squeaky\r\n",
        "Reply-To: team: a@example.org, b@sales;\r\n",
        "Sender: alice @ mail\r\n",
        "Resent-To: bob@sales\r\n",
        "Disposition-Notification-To: <alice@host>\r\n",
        // A second field, and the white space before the colon of the obsolete syntax.
        "To: bob@example.org\r\nTo : bob@sales\r\n",
        "Bcc: \"bob@example.org\" <bob@sales>\r\n",
        "To: not an address list @@\r\n",
        "From: <alice@example.org> <bob@example.org>\r\n",
        "no colon here\r\n",
    ] {
        let reply = answer_to(&mut peer, header);
        assert!(reply.starts_with("554 5.6.0 "), "{header:?} gave {reply}");
    }
    assert_eq!(scratch.delivered("bob").len(), 0);

    // What names no domain of one label is taken.
    for header in [
        "From: Alice <alice@example.org>\r\nTo: bob@[192.0.2.1], <@a,@b:bob@example.org>\r\n",
        "To: undisclosed-recipients:;\r\nBcc:\r\nSubject: to@sales is not a field of addresses\r\n",
    ] {
        let reply = answer_to(&mut peer, header);
        assert!(reply.starts_with("250"), "{header:?} gave {reply}");
    }
    assert_eq!(scratch.delivered("bob").len(), 2);
}

const ACCOUNT_LIMIT: &str = "451 4.7.0 Sending limit of this account reached";
const SERVER_LIMIT: &str = "451 4.7.0 Sending limit of this server reached";

/// A logged in session of `local`.
fn logged_in(server: &Running, local: &str) -> Secured {
    let mut peer = submissions(server);
    peer.say(&auth_line(local, &format!("{local} test password")), "235");
    peer
}

/// One message from `local` to each of `to`, up to and with the reply to its data.
fn send_one(peer: &mut Secured, local: &str, to: &[&str]) {
    peer.say(&format!("MAIL FROM:<{local}@example.org>\r\n"), "250");
    for name in to {
        peer.say(&format!("RCPT TO:<{name}@example.org>\r\n"), "250");
    }
    peer.say("DATA\r\n", "354");
    peer.say("Subject: counted\r\n\r\nbody\r\n.\r\n", "250");
}

#[test]
fn an_account_over_its_sending_limit_is_told_so() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "account-messages-per-period 2\n");
    let mut peer = logged_in(&server, "alice");
    send_one(&mut peer, "alice", &["bob"]);
    send_one(&mut peer, "alice", &["bob"]);
    peer.say("MAIL FROM:<alice@example.org>\r\n", ACCOUNT_LIMIT);
    // The account is bound, not the connection; another account is not.
    let mut again = logged_in(&server, "alice");
    again.say("MAIL FROM:<alice@example.org>\r\n", ACCOUNT_LIMIT);
    send_one(&mut logged_in(&server, "bob"), "bob", &["alice"]);
    assert_eq!(scratch.delivered("bob").len(), 2);
}

#[test]
fn recipients_are_counted_against_the_account() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "account-recipients-per-period 3\n");
    let mut peer = logged_in(&server, "alice");
    send_one(&mut peer, "alice", &["bob", "sales"]);
    peer.say("MAIL FROM:<alice@example.org>\r\n", "250");
    peer.say("RCPT TO:<bob@example.org>\r\n", "250");
    peer.say("RCPT TO:<sales@example.org>\r\n", ACCOUNT_LIMIT);
}

#[test]
fn all_accounts_together_are_held_to_the_server_limit() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "server-messages-per-period 1\n");
    send_one(&mut logged_in(&server, "alice"), "alice", &["bob"]);
    logged_in(&server, "bob").say("MAIL FROM:<bob@example.org>\r\n", SERVER_LIMIT);

    let scratch = Scratch::new();
    let server = Running::start(&scratch, "server-recipients-per-period 1\n");
    send_one(&mut logged_in(&server, "alice"), "alice", &["bob"]);
    logged_in(&server, "bob").say("MAIL FROM:<bob@example.org>\r\n", SERVER_LIMIT);
}

#[test]
fn a_message_that_is_not_taken_costs_nothing() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "account-messages-per-period 1\n");
    let mut peer = logged_in(&server, "alice");
    let reply = answer_to(&mut peer, "To: bob@sales\r\n");
    assert!(reply.starts_with("554 "), "{reply}");
    send_one(&mut peer, "alice", &["bob"]);
}

#[test]
fn a_limit_met_between_mail_and_data_still_holds() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "account-messages-per-period 1\n");
    let mut first = logged_in(&server, "alice");
    let mut second = logged_in(&server, "alice");
    second.say("MAIL FROM:<alice@example.org>\r\n", "250");
    second.say("RCPT TO:<bob@example.org>\r\n", "250");
    send_one(&mut first, "alice", &["bob"]);
    second.say("DATA\r\n", "354");
    second.say("Subject: late\r\n\r\nbody\r\n.\r\n", ACCOUNT_LIMIT);
    assert_eq!(scratch.delivered("bob").len(), 1);
}

#[test]
fn mail_from_elsewhere_is_not_held_to_a_sending_limit() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "server-messages-per-period 1\n");
    send_one(&mut logged_in(&server, "alice"), "alice", &["bob"]);
    let mut stream = connect(server.incoming);
    assert!(clear_reply(&mut stream).starts_with("220 "));
    for (line, code) in [
        ("EHLO client.example.com\r\n", "250"),
        ("MAIL FROM:<x@example.net>\r\n", "250"),
        ("RCPT TO:<bob@example.org>\r\n", "250"),
    ] {
        stream.write_all(line.as_bytes()).unwrap();
        assert!(clear_reply(&mut stream).starts_with(code), "{line}");
    }
}
