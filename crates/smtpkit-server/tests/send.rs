//! Sending one message with `submit` and with `smtpkit-server send`. The submission service is a server of this
//! crate, or a small fake, on loopback; no mail leaves this machine.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::data;
use smtpkit::ClientError;
use smtpkit_server::Account;
use smtpkit_server::auth::users_line;
use smtpkit_server::driver::{Host, StopHandle};
use smtpkit_server::policy::{Revocation, Settings};
use smtpkit_server::store::DirStore;
use smtpkit_server::submit::{Error, Login, Server, Tls, submit};
use smtpkit_server::tls::Identity;

const PASSWORD: &str = "alice test password";
const MESSAGE: &[u8] = b"From: alice@example.org\r\nTo: carol@remote.example\r\nSubject: a test\r\n\r\n.a line with a dot\r\n";
/// What an editor on some systems puts first.
const BOM: &str = "\u{feff}";

/// A submission service for alice, taking mail for carol, and the files a client of it needs.
struct Service {
    directory: PathBuf,
    address: SocketAddr,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Service {
    fn start(listener: &str) -> Self {
        Self::start_with(listener, "")
    }

    /// The same with more settings lines; dave and erin have mailboxes too.
    fn start_with(listener: &str, more: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "smtpkit-send-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let alice = Account::new("alice", "example.org").unwrap();
        let line = users_line(&alice, PASSWORD, b"salt-for-alice", 4096).unwrap();
        std::fs::write(directory.join("users"), format!("{BOM}{line}\r\n")).unwrap();
        // As a system's bundle is written, a name above each authority, and a byte order mark before that.
        let authority = std::fs::read_to_string(data("relay-test-only-ca.pem")).unwrap();
        std::fs::write(
            directory.join("ca.pem"),
            format!("{BOM}# The authority\r\n{authority}\r\n# Nothing else\r\n"),
        )
        .unwrap();
        std::fs::write(
            directory.join("login"),
            format!("{BOM}alice@example.org\r\n{PASSWORD}\r\n"),
        )
        .unwrap();
        let text = format!(
            "hostname smarthost.test\nlisten 127.0.0.1:0\n{listener} 127.0.0.1:0\nstore {}\n\
             domain example.org\ndomain remote.example\nmailbox alice@example.org\n\
             mailbox carol@remote.example\nmailbox dave@remote.example\n\
             mailbox erin@remote.example\npostmaster alice@example.org\nusers {}\n\
             tls-certificate {}\ntls-key {}\n{more}",
            directory.display(),
            directory.join("users").display(),
            data("relay-test-only-cert.pem"),
            data("relay-test-only-key.pem"),
        );
        let settings = Settings::parse(&text).unwrap();
        let store = DirStore::open(&directory).unwrap();
        let host = Host::bind(settings, Arc::new(store)).unwrap();
        Self {
            address: host.local_addrs().unwrap()[1],
            stop: host.stop_handle(),
            thread: Some(thread::spawn(move || host.run())),
            directory,
        }
    }

    fn server(&self, tls: Tls) -> Server {
        let mut server = server_at(self.address, tls, self.directory.join("ca.pem"));
        server.login = Some(Login::from_file(&self.directory.join("login")).unwrap());
        server
    }

    fn delivered(&self) -> Vec<String> {
        self.delivered_to("carol")
    }

    fn delivered_to(&self, name: &str) -> Vec<String> {
        let new = self.directory.join(format!("remote.example/{name}/new"));
        let Ok(entries) = std::fs::read_dir(new) else {
            return Vec::new();
        };
        entries
            .map(|e| String::from_utf8(std::fs::read(e.unwrap().path()).unwrap()).unwrap())
            .collect()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn server_at(address: SocketAddr, tls: Tls, ca: impl Into<PathBuf>) -> Server {
    let mut server = Server::new("127.0.0.1", tls, ca);
    server.port = address.port();
    // The test certificates name no CRL or responder.
    server.revocation = Revocation::Off;
    server
}

fn send(server: &Server) -> Result<smtpkit_server::submit::Outcome, Error> {
    submit(
        server,
        Some("alice@example.org"),
        &["carol@remote.example"],
        MESSAGE,
    )
}

#[test]
fn a_message_is_submitted_after_starttls() {
    let service = Service::start("listen-submission");
    let sent = send(&service.server(Tls::StartTls)).unwrap();
    assert_eq!(sent.accepted.len(), 1);
    assert_eq!(sent.refused, []);
    let delivered = service.delivered();
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].contains("with ESMTPSA"), "{}", delivered[0]);
    assert!(delivered[0].ends_with("\r\n.a line with a dot\r\n"));
}

#[test]
fn a_message_is_submitted_over_implicit_tls() {
    let service = Service::start("listen-submissions");
    send(&service.server(Tls::Implicit)).unwrap();
    assert_eq!(service.delivered().len(), 1);
}

#[test]
fn a_refused_recipient_is_told_of() {
    let service = Service::start("listen-submission");
    let server = service.server(Tls::StartTls);
    let both = ["carol@remote.example", "nobody@remote.example"];
    let sent = submit(&server, Some("alice@example.org"), &both, MESSAGE).unwrap();
    assert_eq!(sent.accepted.len(), 1);
    assert_eq!(sent.refused.len(), 1);
    let none = submit(&server, Some("alice@example.org"), &both[1..], MESSAGE);
    assert!(matches!(none, Err(Error::AllRefused(_))), "{none:?}");
}

#[test]
fn a_certificate_that_does_not_verify_is_sent_nothing() {
    let service = Service::start("listen-submission");
    // Another authority than the one that issued it.
    let mut other = service.server(Tls::StartTls);
    other.ca = data("test-only-cert.pem").into();
    let refused = send(&other);
    assert!(matches!(refused, Err(Error::Tls(_))), "{refused:?}");
    // The right authority, another name: the certificate is for 127.0.0.1 and smarthost.test.
    let mut misnamed = service.server(Tls::StartTls);
    misnamed.host = "localhost".into();
    let refused = send(&misnamed);
    assert!(
        matches!(refused, Err(Error::Tls(_) | Error::Network(_))),
        "{refused:?}"
    );
    // Revocation is asked about unless it is switched off, and these name nothing to ask.
    let mut asking = service.server(Tls::StartTls);
    asking.revocation = Revocation::Require;
    let refused = send(&asking).unwrap_err().to_string();
    assert!(refused.contains("revocation status"), "{refused}");
    assert_eq!(service.delivered(), [] as [String; 0]);
}

#[test]
fn a_server_without_starttls_is_never_given_the_password() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let heard = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(b"220 plain.test\r\n").unwrap();
        let mut heard = Vec::new();
        let mut buffer = [0; 512];
        while let Ok(n @ 1..) = stream.read(&mut buffer) {
            heard.extend_from_slice(&buffer[..n]);
            if heard.starts_with(b"EHLO ") && heard.ends_with(b"\r\n") {
                stream
                    .write_all(b"250-plain.test\r\n250 AUTH PLAIN\r\n")
                    .unwrap();
            }
            if heard.ends_with(b"QUIT\r\n") {
                break;
            }
        }
        String::from_utf8(heard).unwrap()
    });
    let mut server = server_at(address, Tls::StartTls, data("relay-test-only-ca.pem"));
    server.login = Some(Login::new("alice@example.org", PASSWORD).unwrap());
    let refused = send(&server);
    assert!(
        matches!(refused, Err(Error::Smtp(ClientError::TlsUnavailable))),
        "{refused:?}"
    );
    let heard = heard.join().unwrap();
    assert!(
        !heard.contains("AUTH") && !heard.contains("MAIL"),
        "{heard}"
    );
}

/// One line, from inside TLS.
fn line(stream: &mut TcpStream, tls: &mut smtpkit_server::tls::Session, held: &mut Vec<u8>) {
    loop {
        if let Some(end) = held.iter().position(|&b| b == b'\n') {
            held.drain(..=end);
            return;
        }
        let mut buffer = [0; 4096];
        let n = stream.read(&mut buffer).unwrap();
        assert_ne!(n, 0, "closed early");
        held.extend(tls.receive(&buffer[..n]).plaintext);
        stream.write_all(&tls.take_output()).unwrap();
    }
}

#[test]
fn a_reply_lost_after_the_message_is_said_to_be_unconfirmed() {
    let identity = Identity::load(
        Path::new(&data("relay-test-only-cert.pem")),
        Path::new(&data("relay-test-only-key.pem")),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let fake = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut tls = identity.session().unwrap();
        let mut held = Vec::new();
        while !tls.is_established() {
            let mut buffer = [0; 4096];
            let n = stream.read(&mut buffer).unwrap();
            held.extend(tls.receive(&buffer[..n]).plaintext);
            stream.write_all(&tls.take_output()).unwrap();
        }
        let say = |stream: &mut TcpStream, tls: &mut smtpkit_server::tls::Session, text: &str| {
            assert!(tls.send(text.as_bytes()));
            stream.write_all(&tls.take_output()).unwrap();
        };
        say(&mut stream, &mut tls, "220 fake.test\r\n");
        for reply in [
            "250 fake.test\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "354 go\r\n",
        ] {
            line(&mut stream, &mut tls, &mut held);
            say(&mut stream, &mut tls, reply);
        }
        // The message is read to its end, and the answer never comes.
        for _ in MESSAGE.split_inclusive(|&b| b == b'\n') {
            line(&mut stream, &mut tls, &mut held);
        }
        line(&mut stream, &mut tls, &mut held);
    });
    let server = server_at(address, Tls::Implicit, data("relay-test-only-ca.pem"));
    let lost = send(&server);
    assert!(matches!(lost, Err(Error::Unconfirmed(_))), "{lost:?}");
    fake.join().unwrap();
}

#[test]
fn what_may_not_be_sent_is_refused_before_connecting() {
    // Nothing listens on port 1: an attempt to connect would be another error.
    let server = server_at(
        "127.0.0.1:1".parse().unwrap(),
        Tls::StartTls,
        data("relay-test-only-ca.pem"),
    );
    let from = Some("alice@example.org");
    let to = ["carol@remote.example"];
    let bare = submit(&server, from, &to, b"Subject: a\n\nb\n");
    assert!(
        matches!(bare, Err(Error::Smtp(ClientError::Content(_)))),
        "{bare:?}"
    );
    let injected = ["carol@remote.example>\r\nRCPT TO:<other@remote.example"];
    let bad = submit(&server, from, &injected, MESSAGE);
    assert!(matches!(bad, Err(Error::Address)), "{bad:?}");
    let none = submit(&server, from, &[], MESSAGE);
    assert!(
        matches!(none, Err(Error::Smtp(ClientError::NoRecipients))),
        "{none:?}"
    );
}

#[test]
fn the_login_is_in_no_debug_output() {
    let mut server = Server::new("smtp.example", Tls::StartTls, "ca.pem");
    server.login = Some(Login::new("alice@example.org", PASSWORD).unwrap());
    let shown = format!("{server:?}");
    assert!(shown.contains("redacted"), "{shown}");
    assert!(
        !shown.contains(PASSWORD) && !shown.contains("alice@"),
        "{shown}"
    );
    let wrong = Login::read(&b"alice\nsecretpw\nextra\n"[..]).unwrap_err();
    assert!(!wrong.contains("secretpw"), "{wrong}");
}

/// Run `smtpkit-server send`, with `input` on standard input.
fn command(arguments: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_smtpkit-server"))
        .arg("send")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command refused for its arguments may be gone before it is written to.
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

#[test]
fn the_send_command_submits_a_file_of_plain_lines() {
    let service = Service::start("listen-submission");
    let port = service.address.port().to_string();
    let file = |name: &str| service.directory.join(name).display().to_string();
    let (ca, login) = (file("ca.pem"), file("login"));
    let common = [
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--ca",
        &ca,
        "--revocation",
        "off",
        "--from",
        "alice@example.org",
    ];
    let with = |more: &[&str], input: &[u8]| command(&[&common[..], more].concat(), input);

    // The message on standard input, its lines ending as Unix writes them.
    let done = with(
        &["--login", &login, "--to", "carol@remote.example"],
        b"Subject: a test\n\nfrom a shell\n",
    );
    assert!(done.status.success(), "{done:?}");
    assert_eq!(done.stdout, b"sent to carol@remote.example\n");
    assert!(service.delivered()[0].ends_with("\r\nfrom a shell\r\n"));

    // The login on standard input and the message in a file; one recipient of two refused.
    std::fs::write(service.directory.join("message"), MESSAGE).unwrap();
    let message = file("message");
    let partly = with(
        &[
            "--login",
            "-",
            "--to",
            "carol@remote.example",
            "--to",
            "nobody@remote.example",
            &message,
        ],
        format!("alice@example.org\n{PASSWORD}\n").as_bytes(),
    );
    assert_eq!(partly.status.code(), Some(2), "{partly:?}");
    assert_eq!(service.delivered().len(), 2);

    // A wrong password fails, and is not said back.
    let wrong = with(
        &["--login", "-", "--to", "carol@remote.example", &message],
        b"alice@example.org\nnot the password\n",
    );
    assert_eq!(wrong.status.code(), Some(1), "{wrong:?}");
    let said = String::from_utf8(wrong.stderr).unwrap();
    assert!(
        said.contains("535") && !said.contains("not the password"),
        "{said}"
    );

    // There is no option for a password, and one put there is not quoted back.
    let argued = with(
        &["--password=hunter2", "--to", "carol@remote.example"],
        MESSAGE,
    );
    assert_eq!(argued.status.code(), Some(1), "{argued:?}");
    let said = String::from_utf8(argued.stderr).unwrap();
    assert!(
        said.contains("usage:") && !said.contains("hunter2"),
        "{said}"
    );
    assert_eq!(service.delivered().len(), 2);
}

/// An empty directory of its own for the files of a test.
fn files(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("smtpkit-compose-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// The value of the first header field `name` of `message`.
fn field<'a>(message: &'a str, name: &str) -> &'a str {
    let header = message.split("\r\n\r\n").next().unwrap();
    header
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no {name}: {header}"))
}

/// The message a dry run writes.
fn dry_run(arguments: &[&str], input: &[u8]) -> String {
    let done = command(&[&["--dry-run"], arguments].concat(), input);
    assert!(done.status.success(), "{done:?}");
    assert_eq!(done.stderr, b"", "{done:?}");
    String::from_utf8(done.stdout).unwrap()
}

#[test]
fn the_send_command_writes_the_message_itself() {
    let service = Service::start("listen-submission");
    let port = service.address.port().to_string();
    let file = |name: &str| service.directory.join(name).display().to_string();
    let (ca, login) = (file("ca.pem"), file("login"));
    // A byte order mark, as some editors write first, is not part of the body.
    std::fs::write(file("body.html"), format!("{BOM}<p>in HTML</p>\n")).unwrap();
    std::fs::write(file("Report.PDF"), b"%PDF-1.7 not really").unwrap();
    std::fs::write(file("data.unknown"), [0, 13, 0xff]).unwrap();
    let (html, pdf, data) = (file("body.html"), file("Report.PDF"), file("data.unknown"));
    let arguments = [
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--ca",
        &ca,
        "--revocation",
        "off",
        "--login",
        &login,
        "--from",
        "alice@example.org",
        "--from-name",
        "Alice Example",
        "--to",
        "carol@remote.example",
        "--cc",
        "dave@remote.example",
        "--bcc",
        "erin@remote.example",
        "--subject",
        "Gr\u{fc}\u{df}e",
        "--text",
        "-",
        "--html",
        &html,
        "--attach",
        &pdf,
        "--attach",
        &data,
    ];
    let done = command(&arguments, b"in plain text\n");
    assert!(done.status.success(), "{done:?}");
    assert_eq!(
        done.stdout,
        b"sent to carol@remote.example\nsent to dave@remote.example\nsent to erin@remote.example\n"
    );

    // Each of To, Cc and Bcc has it, and nothing in it names the Bcc.
    for name in ["carol", "dave", "erin"] {
        let delivered = service.delivered_to(name);
        assert_eq!(delivered.len(), 1, "{name}");
        assert!(!delivered[0].contains("erin"), "{}", delivered[0]);
        assert!(!delivered[0].contains("Bcc"), "{}", delivered[0]);
    }
    let message = &service.delivered()[0];
    for expected in [
        "From: Alice Example <alice@example.org>\r\n",
        "To: carol@remote.example\r\n",
        "Cc: dave@remote.example\r\n",
        "Subject: =?UTF-8?B?R3LDvMOfZQ==?=\r\n",
        "Content-Type: multipart/mixed;",
        "Content-Type: multipart/alternative;",
        "Content-Type: text/plain; charset=\"us-ascii\"\r\n",
        "\r\nin plain text\r\n",
        "Content-Type: text/html; charset=\"us-ascii\"\r\n",
        "\r\n<p>in HTML</p>\r\n",
        "Content-Type: application/pdf\r\n",
        "Content-Disposition: attachment; filename=\"Report.PDF\"\r\n",
        "Content-Type: application/octet-stream\r\n",
        "filename=\"data.unknown\"\r\n",
        "\r\nAA3/\r\n",
    ] {
        assert!(message.contains(expected), "{expected:?} in {message}");
    }
}

#[test]
fn a_written_message_has_a_date_and_an_identifier_and_boundaries_of_its_own() {
    let directory = files("unique");
    std::fs::write(directory.join("a.png"), b"png").unwrap();
    let attach = directory.join("a.png").display().to_string();
    let arguments = [
        "--from",
        "alice@example.org",
        "--to",
        "carol@remote.example",
        "--text",
        "-",
        "--attach",
        &attach,
    ];
    let one = dry_run(&arguments, b"hello\n");
    let two = dry_run(&arguments, b"hello\n");
    assert!(field(&one, "Date").ends_with(" +0000"), "{one}");
    let id = field(&one, "Message-ID");
    assert!(id.starts_with('<') && id.ends_with("@example.org>"), "{id}");
    assert_ne!(id, field(&two, "Message-ID"));
    let boundary = |m: &str| m.split("boundary=").nth(1).unwrap()[..24].to_owned();
    assert_ne!(boundary(&one), boundary(&two));
    assert!(one.contains("Content-Type: image/png\r\n"), "{one}");
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_dry_run_writes_the_message_and_connects_to_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let ca = data("relay-test-only-ca.pem");
    // The login file is not opened: there is none.
    let server = [
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--ca",
        &ca,
        "--login",
        "no-such-file",
        "--from",
        "alice@example.org",
        "--to",
        "carol@remote.example",
    ];
    let written = dry_run(
        &[&server[..], &["--subject", "s", "--text", "-"]].concat(),
        b"hello\n",
    );
    assert!(written.ends_with("\r\n\r\nhello\r\n"), "{written}");
    // A message given as it is comes out as it would be sent.
    let given = dry_run(&server, b"Subject: a\n\nb\n");
    assert_eq!(given, "Subject: a\r\n\r\nb\r\n");
    let connected = listener.accept();
    assert!(connected.is_err(), "{connected:?}");
}

#[test]
fn the_two_forms_are_not_mixed_and_nothing_is_injected() {
    let from = ["--dry-run", "--from", "alice@example.org"];
    let to = ["--to", "carol@remote.example"];
    let refused = |arguments: &[&str]| {
        let done = command(arguments, b"");
        assert_eq!(done.status.code(), Some(1), "{arguments:?}: {done:?}");
        assert_eq!(done.stdout, b"", "{arguments:?}");
        String::from_utf8(done.stderr).unwrap()
    };
    let with = |more: &[&str]| refused(&[&from[..], &to, more].concat());

    for option in [
        "--subject",
        "--text",
        "--html",
        "--attach",
        "--cc",
        "--bcc",
        "--from-name",
    ] {
        for message in ["message.eml", "-"] {
            let said = with(&[option, "a@example.org", message]);
            assert!(said.contains("two ways to send"), "{option}: {said}");
        }
    }
    let alone = with(&["--subject", "s"]);
    assert!(alone.contains("--text, --html or --attach"), "{alone}");
    for twice in [
        ["--text", "-", "--html", "-"],
        ["--text", "-", "--login", "-"],
    ] {
        let said = with(&twice);
        assert!(said.contains("standard input"), "{said}");
    }

    for (option, value) in [
        ("--subject", "s\r\nBcc: mallory@example.net"),
        ("--subject", "s\nBcc: mallory@example.net"),
        ("--from-name", "a\r\nBcc: mallory@example.net"),
    ] {
        let said = with(&[option, value, "--text", "-"]);
        assert!(said.contains("cannot write"), "{said}");
        assert!(!said.contains("mallory"), "{said}");
    }
    for option in ["--to", "--cc", "--bcc"] {
        for value in [
            "mallory@example.net\r\nBcc: x@example.net",
            "Mallory <mallory@example.net>",
            "mallory@example.net, x@example.net",
            "mallory",
        ] {
            let said = with(&[option, value, "--text", "-"]);
            assert!(said.contains(option), "{value:?}: {said}");
            assert!(!said.contains("mallory"), "{said}");
        }
    }
    // A header field needs an address.
    let null = refused(&[
        "--dry-run",
        "--from",
        "<>",
        "--to",
        "carol@remote.example",
        "--text",
        "-",
    ]);
    assert!(null.contains("--from"), "{null}");
}

#[test]
fn what_is_read_for_a_message_is_bounded() {
    let directory = files("bounds");
    let large = directory.join("large.bin");
    std::fs::File::create(&large)
        .unwrap()
        .set_len(64 << 20)
        .unwrap();
    let large = large.display().to_string();
    let common = [
        "--dry-run",
        "--from",
        "alice@example.org",
        "--to",
        "carol@remote.example",
    ];
    // One octet of text and a file that alone would fit.
    let done = command(
        &[&common[..], &["--text", "-", "--attach", &large]].concat(),
        b"x",
    );
    assert_eq!(done.status.code(), Some(1), "{done:?}");
    assert_eq!(done.stdout, b"");
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(said.contains("over 64 MiB"), "{said}");
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_message_over_the_servers_size_is_not_sent() {
    let service = Service::start_with("listen-submission", "max-message-size 70000\n");
    let port = service.address.port().to_string();
    let file = |name: &str| service.directory.join(name).display().to_string();
    let (ca, login, large) = (file("ca.pem"), file("login"), file("large.bin"));
    std::fs::write(&large, vec![0; 100_000]).unwrap();
    let done = command(
        &[
            "--host",
            "127.0.0.1",
            "--port",
            &port,
            "--ca",
            &ca,
            "--revocation",
            "off",
            "--login",
            &login,
            "--from",
            "alice@example.org",
            "--to",
            "carol@remote.example",
            "--attach",
            &large,
        ],
        b"",
    );
    assert_eq!(done.status.code(), Some(1), "{done:?}");
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(said.contains("larger than the server accepts"), "{said}");
    assert_eq!(service.delivered(), [] as [String; 0]);
}
