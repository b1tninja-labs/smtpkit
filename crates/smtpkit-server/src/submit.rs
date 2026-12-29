//! Send one message through a submission service, without writing the loop around [`smtpkit::Client`].
//!
//! The connection is always inside TLS, the server's certificate must lead to an authority in [`Server::ca`] and
//! name [`Server::host`], and `AUTH` is said only inside TLS. None of that can be switched off. Revocation is asked
//! about as for a smarthost (`docs/config.md`). The call blocks, makes one connection and queues nothing: what it
//! cannot send now is an error, and trying again is the caller's to do.
//!
//! ```no_run
//! use std::path::Path;
//! use smtpkit_server::submit::{Login, Server, Tls, submit};
//!
//! let mut server = Server::new("smtp.provider.example", Tls::StartTls, "ca-bundle.crt");
//! server.login = Some(Login::from_file(Path::new("login"))?);
//! let message = b"From: me@example.org\r\nTo: you@example.net\r\nSubject: hello\r\n\r\nhello\r\n";
//! let sent = submit(&server, Some("me@example.org"), &["you@example.net"], message)?;
//! assert!(sent.refused.is_empty());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use smtpkit::sasl::PlainClient;
use smtpkit::{
    Client, ClientConfig, ClientError, ClientEvent, ContentScan, Domain, MAX_TEXT_LINE, Mailbox,
    Recipient, Reply, Stage, TlsPolicy, Transaction,
};
use tlskit::tls::Event;

use crate::policy::Revocation;
use crate::relay::{CONNECT_TIMEOUT, prepare, reply_timeout, send, write_by};
use crate::revocation::{Checker, Finding};
use crate::verify::{self, Anchors, Judged, Verifier};

pub use crate::relay::Login;
pub use smtpkit::Outcome;

/// The longest one session may take, so that a server that answers an octet at a time does not hold the caller.
const SESSION: Duration = Duration::from_secs(30 * 60);
/// How much is put into TLS records before they are written.
const PIECE: usize = 64 * 1024;

/// When TLS starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls {
    /// With `STARTTLS`, usually on port 587.
    StartTls,
    /// From the first octet (RFC 8314 section 3.3), usually on port 465.
    Implicit,
}

/// The submission service, and what is insisted on of it.
#[derive(Debug, Clone)]
pub struct Server {
    /// Its domain name or IP address, which its certificate must name.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// When TLS starts.
    pub tls: Tls,
    /// The PEM file of the trusted authorities.
    pub ca: PathBuf,
    /// What `AUTH PLAIN` is given; without it no `AUTH` is said.
    pub login: Option<Login>,
    /// The `EHLO` name; without one, the address literal of this end of the connection (RFC 5321 section 4.1.4).
    pub name: Option<Domain>,
    /// What is asked about revocation.
    pub revocation: Revocation,
    /// Fetch revocation status from addresses that are not public too.
    pub revocation_private: bool,
}

impl Server {
    /// The server `host` on the usual port for `tls`, trusted by the authorities in `ca`, with no login, and with
    /// revocation required.
    #[must_use]
    pub fn new(host: &str, tls: Tls, ca: impl Into<PathBuf>) -> Self {
        Self {
            host: host.into(),
            port: match tls {
                Tls::StartTls => 587,
                Tls::Implicit => 465,
            },
            tls,
            ca: ca.into(),
            login: None,
            name: None,
            revocation: Revocation::Require,
            revocation_private: false,
        }
    }
}

/// Why nothing, or nothing that is known of, was sent.
#[derive(Debug)]
pub enum Error {
    /// An envelope address is not one.
    Address,
    /// The authorities could not be read.
    Setup(String),
    /// The connection could not be made or did not last.
    Network(String),
    /// TLS could not be had, or the certificate was not accepted.
    Tls(String),
    /// The server refused, or the message and what the server offers do not go together.
    Smtp(ClientError),
    /// Every recipient was refused.
    AllRefused(Vec<(Recipient, Reply)>),
    /// The session ended after the message had gone and before the answer to it: the server may have taken it, and
    /// sending again may deliver it twice.
    Unconfirmed(String),
}

fn said(reply: &Reply) -> String {
    format!("{} {}", reply.code(), reply.lines().join(" "))
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address => f.write_str("not a mail address"),
            Self::Setup(why) | Self::Network(why) | Self::Tls(why) => f.write_str(why),
            Self::Smtp(ClientError::Refused(stage, reply)) => {
                write!(f, "{stage:?} refused: {}", said(reply))
            }
            Self::Smtp(error) => error.fmt(f),
            Self::AllRefused(all) => {
                f.write_str("every recipient was refused")?;
                for (to, reply) in all {
                    write!(f, "; {to}: {}", said(reply))?;
                }
                Ok(())
            }
            Self::Unconfirmed(why) => write!(
                f,
                "the message was sent and no answer came, so it may or may not have been taken: {why}"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Send `message` to `recipients` through `server`, from `from`, `None` being `<>`.
///
/// The message is sent as it is given: header section, empty line and body, every line ending in CRLF. No header
/// field is added, so give it its `From`, `To`, `Date` and `Message-ID`. `Ok` means the server took it for those
/// not listed in [`Outcome::refused`].
///
/// # Errors
///
/// [`Error`].
pub fn submit(
    server: &Server,
    from: Option<&str>,
    recipients: &[&str],
    message: &[u8],
) -> Result<Outcome, Error> {
    let mailbox = |text: &str| Mailbox::parse_with(text, true).map_err(|_| Error::Address);
    let transaction = Transaction {
        from: from.map(mailbox).transpose()?,
        recipients: recipients
            .iter()
            .map(|to| mailbox(to).map(Recipient::Mailbox))
            .collect::<Result<_, _>>()?,
        content: message.to_vec(),
    };
    let anchors = Anchors::load(&server.ca).map_err(Error::Setup)?;
    // What may not be sent is refused before anything is connected to.
    if transaction.recipients.is_empty() {
        return Err(Error::Smtp(ClientError::NoRecipients));
    }
    let mut scan = ContentScan::new(MAX_TEXT_LINE);
    scan.push(message);
    scan.finish()
        .text
        .map_err(|e| Error::Smtp(ClientError::Content(e)))?;
    let stream = connect(server)?;
    let name = match &server.name {
        Some(name) => name.clone(),
        None => address_literal(&stream)?,
    };
    let config = ClientConfig {
        name,
        tls: match server.tls {
            Tls::StartTls => TlsPolicy::Required,
            Tls::Implicit => TlsPolicy::Active,
        },
    };
    let mut smtp = Client::new(config, transaction).map_err(Error::Smtp)?;
    if let Some(login) = &server.login {
        let plain = PlainClient::new("", &login.name, &login.password)
            .map_err(|e| Error::Smtp(ClientError::Auth(e)))?;
        smtp.authenticate(Box::new(plain));
    }
    converse(server, &anchors, stream, &mut smtp).map_err(|error| match error {
        Error::Network(why) | Error::Tls(why) if smtp.awaiting() == Some(Stage::Content) => {
            Error::Unconfirmed(why)
        }
        other => other,
    })
}

fn network(e: impl fmt::Display) -> Error {
    Error::Network(format!("connection: {e}"))
}

fn connect(server: &Server) -> Result<TcpStream, Error> {
    let cannot = |e: std::io::Error| {
        Error::Network(format!(
            "cannot connect to {} port {}: {e}",
            server.host, server.port
        ))
    };
    let mut last = cannot(ErrorKind::NotFound.into());
    for address in (server.host.as_str(), server.port)
        .to_socket_addrs()
        .map_err(cannot)?
    {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => {
                prepare(&stream).map_err(cannot)?;
                return Ok(stream);
            }
            Err(e) => last = cannot(e),
        }
    }
    Err(last)
}

fn address_literal(stream: &TcpStream) -> Result<Domain, Error> {
    let literal = match stream.local_addr().map_err(network)?.ip().to_canonical() {
        IpAddr::V4(a) => format!("[{a}]"),
        IpAddr::V6(a) => format!("[IPv6:{a}]"),
    };
    Domain::parse(&literal).map_err(network)
}

/// The connection from the greeting to the answer for the message.
fn converse(
    server: &Server,
    anchors: &Anchors,
    mut stream: TcpStream,
    smtp: &mut Client,
) -> Result<Outcome, Error> {
    let revocation = Checker::new(server.revocation, server.revocation_private);
    let judged = Judged::default();
    let started = Instant::now();
    let deadline = Some(started + SESSION);
    let start_tls = |stream: &mut TcpStream| -> Result<tlskit::tls::Client<Verifier>, Error> {
        let mut session =
            verify::client(anchors, &server.host, &judged, false, None).map_err(Error::Tls)?;
        write_by(stream, &session.take_output(), deadline).map_err(network)?;
        Ok(session)
    };
    let mut tls = None;
    let mut secured = false;
    if server.tls == Tls::Implicit {
        tls = Some(start_tls(&mut stream)?);
    }
    let mut buffer = vec![0u8; 16 * 1024];
    let mut waiting = Instant::now();
    loop {
        if started.elapsed() > SESSION {
            return Err(Error::Network("the session took too long".into()));
        }
        let n = match stream.read(&mut buffer) {
            Ok(0) => return Err(Error::Network("the server closed early".into())),
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if waiting.elapsed() > reply_timeout(smtp.awaiting()) {
                    return Err(Error::Network("the server stopped answering".into()));
                }
                continue;
            }
            Err(e) => return Err(network(e)),
        };
        // The greeting is timed from the connection, so that it cannot be drawn out an octet at a time.
        if smtp.awaiting() != Some(Stage::Greeting) {
            waiting = Instant::now();
        }
        match &mut tls {
            None => smtp.receive(&buffer[..n]),
            Some(session) => {
                let handled = session.handle_input(&buffer[..n]);
                // Handshake flights, or the alert that says why not.
                let sent = write_by(&mut stream, &session.take_output(), deadline);
                handled.map_err(|e| Error::Tls(format!("TLS: {e}")))?;
                sent.map_err(network)?;
                while let Some(event) = session.poll_event() {
                    match event {
                        Event::HandshakeComplete => {
                            // Before anything is said, the login and the message least of all.
                            unrevoked(&revocation, &judged)?;
                            secured = true;
                            if server.tls == Tls::StartTls {
                                smtp.tls_started().map_err(Error::Smtp)?;
                            }
                        }
                        Event::ApplicationData(data) => smtp.receive(&data),
                        _ => {}
                    }
                }
            }
        }
        let at = smtp.awaiting();
        let done = match smtp.poll() {
            Ok(Some(ClientEvent::StartTls)) => {
                tls = Some(start_tls(&mut stream)?);
                None
            }
            Ok(Some(ClientEvent::Delivered(outcome))) => Some(Ok(outcome)),
            Ok(Some(ClientEvent::AllRefused(all))) => Some(Err(Error::AllRefused(all))),
            // Neither comes first: the message is held whole, and `Closed` follows an outcome.
            Ok(Some(ClientEvent::SendContent | ClientEvent::Closed)) => {
                return Err(Error::Smtp(ClientError::State));
            }
            Ok(None) => None,
            Err(error) => {
                // The QUIT that may be waiting is courtesy.
                let output = smtp.take_output();
                let _ = send(&mut stream, tls.as_mut(), secured, &output, deadline);
                return Err(match error {
                    ClientError::Reply(e) if at == Some(Stage::Content) => {
                        Error::Unconfirmed(e.to_string())
                    }
                    other => Error::Smtp(other),
                });
            }
        };
        let output = smtp.take_output();
        let sent = output
            .chunks(PIECE)
            .try_for_each(|piece| send(&mut stream, tls.as_mut(), secured, piece, deadline));
        // The outcome is known; a QUIT that cannot be sent changes nothing.
        if let Some(done) = done {
            return done;
        }
        sent.map_err(network)?;
    }
}

fn unrevoked(revocation: &Checker, judged: &Judged) -> Result<(), Error> {
    let why = match revocation.judged(judged) {
        Some(Finding::Good) => return Ok(()),
        Some(Finding::Revoked) => "the server's certificate is revoked",
        Some(Finding::Unknown) => {
            "the revocation status of the server's certificate could not be established"
        }
        None => "the certificate was not judged",
    };
    Err(Error::Tls(format!("TLS: {why}")))
}
