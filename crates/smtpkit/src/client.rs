//! The sending side of one mail transaction on one connection, as a sans-I/O state machine.
//!
//! Push what arrived with [`Client::receive`], call [`Client::poll`] until it returns `Ok(None)`, then send
//! [`Client::take_output`]. Timeouts are the caller's (RFC 5321 section 4.5.3.2).
//!
//! Where the server offers `PIPELINING` (RFC 2920), `MAIL`, the `RCPT`s and `DATA` go out together, at most
//! [`PIPELINE_WINDOW`] octets before their replies are waited for, so that a caller that writes all of it before
//! reading cannot be held by a full window (section 3.1). Replies are matched by counting them. Everything else is
//! sent one command at a time.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use mxkit_core::base64;
use mxkit_sasl::{ClientMechanism, Secret as SaslSecret};

use crate::address::{Domain, Mailbox, Recipient};
use crate::command::{Command, CommandError, MAX_COMMAND_LINE, Secret};
use crate::data::{ContentInfo, ContentScan, DataError, DataWriter, MAX_TEXT_LINE, write_data};
use crate::dsn::{MAX_ORCPT, MailDsn, RcptDsn};
use crate::ehlo::Extensions;
use crate::param::Param;
use crate::reply::{Reply, ReplyError, ReplyParser};

/// Most octets of commands sent ahead of their replies.
pub const PIPELINE_WINDOW: usize = 4096;

/// What to do about TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsPolicy {
    /// `STARTTLS` must succeed, or nothing is sent.
    Required,
    /// Use `STARTTLS` when offered. This gives no protection against an active attacker.
    Opportunistic,
    /// The connection is already inside TLS (implicit TLS, RFC 8314 section 3.3).
    Active,
    /// Send in clear. For tests and trusted local links.
    Never,
}

/// How the client introduces itself and what it insists on.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// The `EHLO` argument: this host's name or an address literal.
    pub name: Domain,
    /// The TLS policy.
    pub tls: TlsPolicy,
}

/// The message to send. `Debug` shows the length of the content only.
#[derive(Clone)]
pub struct Transaction {
    /// The reverse path; `None` for `<>`.
    pub from: Option<Mailbox>,
    /// The recipients.
    pub recipients: Vec<Recipient>,
    /// The message, lines ending in CRLF (any octets after the header for [`Client::binary`]). A header section that
    /// holds UTF-8 needs `SMTPUTF8`, as a non-ASCII address does (RFC 6531 section 3.2); the header fields of body
    /// parts are not looked at.
    pub content: Vec<u8>,
}

impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("from", &self.from)
            .field("recipients", &self.recipients)
            .field("content_length", &self.content.len())
            .finish()
    }
}

/// Where the dialogue was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Waiting for the greeting.
    Greeting,
    /// `EHLO` or `HELO`.
    Hello,
    /// `STARTTLS`.
    StartTls,
    /// `AUTH`.
    Auth,
    /// `MAIL`.
    Mail,
    /// `RCPT`.
    Recipient,
    /// `DATA`.
    Data,
    /// The message text, after `DATA` or in the `BDAT` chunk.
    Content,
}

/// Why the message was not sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// The server's replies could not be read.
    Reply(ReplyError),
    /// A command could not be written.
    Command(CommandError),
    /// The content has a bare CR or LF or a line that is too long.
    Content(DataError),
    /// No recipients were given.
    NoRecipients,
    /// The server refused at this stage, or answered out of turn.
    Refused(Stage, Reply),
    /// TLS is required and not offered.
    TlsUnavailable,
    /// Plaintext followed the reply that accepted `STARTTLS` (injection).
    PlaintextInjection,
    /// An address or a header field needs `SMTPUTF8`, which the server does not offer.
    NeedsSmtpUtf8,
    /// The content is 8 bit and the server does not offer `8BITMIME`.
    Needs8BitMime,
    /// The message is larger than the server's stated maximum.
    TooLarge,
    /// The message requires TLS and the server, inside TLS, does not offer `REQUIRETLS` (RFC 8689 section 4.2.1).
    RequireTlsUnavailable,
    /// The message is binary and the server does not offer `CHUNKING` and `BINARYMIME` (RFC 3030 section 3).
    NeedsBinaryMime,
    /// The call does not fit the state.
    State,
    /// Credentials were given and the connection is not inside TLS.
    AuthNeedsTls,
    /// The server does not offer `AUTH` with the mechanism.
    AuthUnavailable,
    /// The mechanism could not go on, or the server did not prove what it must.
    Auth(mxkit_sasl::Error),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reply(e) => e.fmt(f),
            Self::Command(e) => e.fmt(f),
            Self::Content(e) => e.fmt(f),
            Self::NoRecipients => f.write_str("no recipients"),
            Self::Refused(stage, reply) => write!(f, "{stage:?} refused with {}", reply.code()),
            Self::TlsUnavailable => f.write_str("server does not offer STARTTLS"),
            Self::PlaintextInjection => f.write_str("plaintext after the STARTTLS reply"),
            Self::NeedsSmtpUtf8 => f.write_str("server does not offer SMTPUTF8"),
            Self::Needs8BitMime => f.write_str("server does not offer 8BITMIME"),
            Self::TooLarge => f.write_str("message larger than the server accepts"),
            Self::RequireTlsUnavailable => f.write_str("server does not offer REQUIRETLS"),
            Self::NeedsBinaryMime => f.write_str("server does not offer BINARYMIME"),
            Self::State => f.write_str("call does not fit the state"),
            Self::AuthNeedsTls => f.write_str("will not authenticate without TLS"),
            Self::AuthUnavailable => f.write_str("server does not offer the AUTH mechanism"),
            Self::Auth(e) => write!(f, "authentication failed: {e}"),
        }
    }
}

impl core::error::Error for ClientError {}

/// How a delivered message fared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Recipients the server took responsibility for.
    pub accepted: Vec<Recipient>,
    /// Recipients it refused, each with its reply.
    pub refused: Vec<(Recipient, Reply)>,
    /// The reply to the end of the data.
    pub reply: Reply,
}

/// Something the caller has to do or learn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// Send nothing more, perform the TLS handshake, then call [`Client::tls_started`].
    StartTls,
    /// Only for a client made by [`Client::streamed`]: the server is ready for the message. Give it with
    /// [`Client::send_content`] in pieces, sending the output between them, then call
    /// [`Client::finish_content`].
    SendContent,
    /// The message was accepted. `QUIT` is in the output.
    Delivered(Outcome),
    /// Every recipient was refused, so nothing was sent. `QUIT` is in the output.
    AllRefused(Vec<(Recipient, Reply)>),
    /// The `QUIT` was answered: close the connection.
    Closed,
}

#[derive(Debug, Clone, Copy)]
enum State {
    Greeting,
    Ehlo,
    Helo,
    StartTls,
    AwaitingTls,
    Auth,
    Mail,
    Recipient,
    Data,
    Content,
    /// `MAIL` was refused with commands behind it: this many of their replies are still to come.
    Drain(usize),
    /// A lone dot ended a `DATA` that should have been refused.
    EmptyData,
    Quit,
    Done,
}

/// A message being given piece by piece.
enum Sending {
    /// Behind `DATA`, dot-stuffed.
    Data(DataWriter),
    /// In a `BDAT` chunk: the octets still owed, and whether a CRLF is to follow them.
    Chunk { left: u64, add: bool },
}

/// The authentication a client was given to perform.
struct Authentication {
    mechanism: Box<dyn ClientMechanism + Send>,
    /// An initial response too long for the `AUTH` line, kept for the first challenge.
    held: Option<SaslSecret>,
    plaintext_allowed: bool,
}

/// One connection, as the sending client sees it.
#[allow(clippy::struct_excessive_bools)] // Independent facts.
pub struct Client {
    config: ClientConfig,
    transaction: Transaction,
    parser: ReplyParser,
    output: Vec<u8>,
    state: State,
    tls: bool,
    extensions: Extensions,
    utf8: bool,
    eight_bit: bool,
    /// Recipients whose reply has been read.
    next: usize,
    /// Envelope commands written: an `RCPT` for each recipient, then `DATA`.
    written: usize,
    mail_refused: Option<Reply>,
    accepted: Vec<Recipient>,
    refused: Vec<(Recipient, Reply)>,
    auth: Option<Authentication>,
    mail_dsn: MailDsn,
    recipient_dsn: Vec<RcptDsn>,
    requiretls: bool,
    lmtp: bool,
    /// The content is to arrive octet for octet.
    binary: bool,
    /// Use `BDAT` where the server offers `CHUNKING`.
    chunking: bool,
    /// The message of this transaction goes with `BDAT`, so no `DATA` is written.
    bdat: bool,
    /// The LMTP replies to the data read so far.
    data_replies: Vec<(Recipient, Reply)>,
    /// What is known of a message that is not held here; `None` when the transaction holds it.
    streamed: Option<ContentInfo>,
    sending: Option<Sending>,
    /// [`ClientEvent::SendContent`] is owed.
    announce: bool,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("tls", &self.tls)
            .field("transaction", &self.transaction)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client that will send `transaction` once the greeting arrives.
    ///
    /// # Errors
    ///
    /// [`ClientError::NoRecipients`], or [`ClientError::Content`] for content that may not be sent.
    pub fn new(config: ClientConfig, transaction: Transaction) -> Result<Self, ClientError> {
        if transaction.recipients.is_empty() {
            return Err(ClientError::NoRecipients);
        }
        // Refuse bad content before the server is told anything.
        write_data(&transaction.content, MAX_TEXT_LINE, &mut Vec::new())
            .map_err(ClientError::Content)?;
        Ok(Self::prepared(config, transaction, false))
    }

    /// As [`new`](Self::new), for a message that is not all text: its content may hold any octets and lines of any
    /// length. It is sent as `BODY=BINARYMIME` in a `BDAT` chunk, exactly as given, and only to a server that offers
    /// `CHUNKING` and `BINARYMIME`; to any other nothing of it is sent (RFC 3030 section 3). The header section
    /// must still be text, which the server may check.
    ///
    /// # Errors
    ///
    /// [`ClientError::NoRecipients`].
    pub fn binary(config: ClientConfig, transaction: Transaction) -> Result<Self, ClientError> {
        if transaction.recipients.is_empty() {
            return Err(ClientError::NoRecipients);
        }
        Ok(Self::prepared(config, transaction, true))
    }

    /// As [`new`](Self::new) or, with `binary`, [`binary`](Self::binary), for a message that is not held in
    /// memory: `info` says what a [`ContentScan`](crate::ContentScan) found in it. The client asks for the message
    /// with [`ClientEvent::SendContent`] when the server is ready for it, and puts on the wire what it would have
    /// put there had it been given whole.
    ///
    /// # Errors
    ///
    /// [`ClientError::NoRecipients`], or [`ClientError::Content`] for content that may not be sent.
    pub fn streamed(
        config: ClientConfig,
        from: Option<Mailbox>,
        recipients: Vec<Recipient>,
        info: ContentInfo,
        binary: bool,
    ) -> Result<Self, ClientError> {
        if recipients.is_empty() {
            return Err(ClientError::NoRecipients);
        }
        if !binary {
            info.text.map_err(ClientError::Content)?;
        }
        let transaction = Transaction {
            from,
            recipients,
            content: Vec::new(),
        };
        let mut client = Self::prepared(config, transaction, binary);
        client.eight_bit = info.eight_bit;
        client.utf8 |= info.utf8_header;
        client.streamed = Some(info);
        Ok(client)
    }

    fn prepared(config: ClientConfig, transaction: Transaction, binary: bool) -> Self {
        let mailboxes = transaction
            .recipients
            .iter()
            .filter_map(Recipient::mailbox)
            .chain(&transaction.from);
        let mut header = ContentScan::new(MAX_TEXT_LINE);
        header.push(&transaction.content);
        let utf8 = { mailboxes }.any(|m| !m.is_ascii()) || header.finish().utf8_header;
        let eight_bit = !transaction.content.is_ascii();
        Self {
            tls: config.tls == TlsPolicy::Active,
            config,
            transaction,
            parser: ReplyParser::new(),
            output: Vec::new(),
            state: State::Greeting,
            extensions: Extensions::default(),
            utf8,
            eight_bit,
            next: 0,
            written: 0,
            mail_refused: None,
            accepted: Vec::new(),
            refused: Vec::new(),
            auth: None,
            mail_dsn: MailDsn::default(),
            recipient_dsn: Vec::new(),
            requiretls: false,
            lmtp: false,
            data_replies: Vec::new(),
            binary,
            chunking: false,
            bdat: false,
            streamed: None,
            sending: None,
            announce: false,
        }
    }

    /// Ask for delivery status notifications (RFC 3461): `mail` on `MAIL`, and `recipients` on the `RCPT` of each
    /// recipient of the transaction, in the same order; a shorter list asks nothing for the rest. None of it is
    /// sent to a server that does not offer `DSN`, which [`extensions`](Self::extensions) tells; what RFC 3461
    /// section 5.2.2 then asks of a relay is the caller's to do. Call this before the greeting is polled.
    pub fn request_notifications(&mut self, mail: MailDsn, recipients: Vec<RcptDsn>) {
        self.mail_dsn = mail;
        self.recipient_dsn = recipients;
    }

    /// Send the message with `BDAT` (RFC 3030) where the server offers `CHUNKING`, in one chunk; with `DATA`
    /// elsewhere. Call this before the greeting is polled.
    pub fn use_chunking(&mut self) {
        self.chunking = true;
    }

    /// Speak LMTP (RFC 2033): greet with `LHLO`, with no `HELO` to fall back on, and read one reply for each
    /// accepted recipient after the data. [`Outcome::accepted`] then holds those whose reply was positive, and
    /// [`Outcome::refused`] also those refused after the data. Never connect to port 25 for it (section 5).
    ///
    /// Call this before the greeting is polled.
    pub fn use_lmtp(&mut self) {
        self.lmtp = true;
    }

    /// Under LMTP, the replies to the data read so far, in the order of the recipients accepted. When the
    /// connection ends before [`ClientEvent::Delivered`], these stand and every other accepted recipient has
    /// failed for now (RFC 2033 section 5): poll once more first, so that what arrived is read.
    #[must_use]
    pub fn data_replies(&self) -> &[(Recipient, Reply)] {
        &self.data_replies
    }

    /// Treat the message as tagged `REQUIRETLS` (RFC 8689 section 4.2.1): it is sent only inside TLS to a server
    /// that offers `REQUIRETLS` there, with the parameter on `MAIL`. A message from the null path is not held back
    /// (section 5): it carries the parameter where that is offered and is sent without it elsewhere.
    ///
    /// The caller has to see to what a state machine cannot: that the certificate was verified against the name of
    /// the server, and that the name was come by as section 4.2.1 allows (a configured next hop, or an `MX` answer
    /// validated by DNSSEC or MTA-STS). Call this before the greeting is polled.
    pub fn require_tls(&mut self) {
        self.requiretls = true;
    }

    /// Authenticate with `mechanism` before sending (RFC 4954), and send nothing if that cannot be done. It is
    /// done only inside TLS. Call this before the greeting is polled.
    pub fn authenticate(&mut self, mechanism: Box<dyn ClientMechanism + Send>) {
        self.auth = Some(Authentication {
            mechanism,
            held: None,
            plaintext_allowed: false,
        });
    }

    /// As [`authenticate`](Self::authenticate), but also in clear. For tests and links that are protected by
    /// other means: `PLAIN` sends the password as it is.
    pub fn authenticate_in_clear(&mut self, mechanism: Box<dyn ClientMechanism + Send>) {
        self.authenticate(mechanism);
        if let Some(auth) = &mut self.auth {
            auth.plaintext_allowed = true;
        }
    }

    /// Append octets received from the transport.
    pub fn receive(&mut self, data: &[u8]) {
        // Octets offered while the handshake is awaited are kept, so that `tls_started` sees them and fails.
        if !matches!(self.state, State::Done) {
            self.parser.push(data);
        }
    }

    /// The stage whose reply is awaited, for a caller that limits how long each may take (RFC 5321 section 4.5.3.2);
    /// `None` when none that matters is, the answer to `QUIT` included.
    #[must_use]
    pub fn awaiting(&self) -> Option<Stage> {
        match self.state {
            State::Greeting => Some(Stage::Greeting),
            State::Ehlo | State::Helo => Some(Stage::Hello),
            State::StartTls | State::AwaitingTls => Some(Stage::StartTls),
            State::Auth => Some(Stage::Auth),
            State::Mail | State::Drain(_) => Some(Stage::Mail),
            State::Recipient => Some(Stage::Recipient),
            State::Data | State::EmptyData => Some(Stage::Data),
            State::Content => Some(Stage::Content),
            State::Quit | State::Done => None,
        }
    }

    /// The octets to send, which are then forgotten.
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// The extensions of the last `EHLO` reply.
    #[must_use]
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// The TLS handshake succeeded: forget what the server said in clear and greet again (RFC 3207
    /// section 4.2).
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] unless [`ClientEvent::StartTls`] is outstanding, and
    /// [`ClientError::PlaintextInjection`] when octets were offered in the meantime.
    pub fn tls_started(&mut self) -> Result<(), ClientError> {
        if !matches!(self.state, State::AwaitingTls) {
            return Err(ClientError::State);
        }
        if self.parser.pending() > 0 {
            return Err(self.fail(ClientError::PlaintextInjection));
        }
        self.tls = true;
        self.extensions = Extensions::default();
        self.parser = ReplyParser::new();
        self.hello(State::Ehlo)
    }

    /// Handle waiting replies up to the next event.
    ///
    /// # Errors
    ///
    /// [`ClientError`]; the client is then finished. When the dialogue allows, `QUIT` is in the output.
    pub fn poll(&mut self) -> Result<Option<ClientEvent>, ClientError> {
        loop {
            if matches!(self.state, State::AwaitingTls | State::Done) {
                return Ok(None);
            }
            let reply = match self.parser.next_reply() {
                Ok(Some(reply)) => reply,
                Ok(None) => return Ok(None),
                Err(e) => return Err(self.fail(ClientError::Reply(e))),
            };
            if let Some(event) = self.handle(reply)? {
                return Ok(Some(event));
            }
            if core::mem::take(&mut self.announce) {
                return Ok(Some(ClientEvent::SendContent));
            }
        }
    }

    /// The next piece of the message asked for by [`ClientEvent::SendContent`].
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] when no message is asked for or this is more than [`ContentInfo`] said, and
    /// [`ClientError::Content`] for content that may not be sent. The client is then finished: close the connection
    /// without sending anything more, so that the server does not take what it has.
    pub fn send_content(&mut self, piece: &[u8]) -> Result<(), ClientError> {
        let result = match &mut self.sending {
            Some(Sending::Data(writer)) => writer
                .push(piece, &mut self.output)
                .map_err(ClientError::Content),
            Some(Sending::Chunk { left, .. }) => match left.checked_sub(piece.len() as u64) {
                Some(rest) => {
                    *left = rest;
                    self.output.extend_from_slice(piece);
                    Ok(())
                }
                None => Err(ClientError::State),
            },
            None => Err(ClientError::State),
        };
        result.map_err(|e| self.broken(e))
    }

    /// The whole message has been given to [`send_content`](Self::send_content).
    ///
    /// # Errors
    ///
    /// As [`send_content`](Self::send_content); also [`ClientError::State`] when less was given than
    /// [`ContentInfo`] said.
    pub fn finish_content(&mut self) -> Result<(), ClientError> {
        let result = match self.sending.take() {
            Some(Sending::Data(writer)) => writer
                .finish(&mut self.output)
                .map_err(ClientError::Content),
            Some(Sending::Chunk { left: 0, add }) => {
                if add {
                    self.output.extend_from_slice(b"\r\n");
                }
                Ok(())
            }
            _ => Err(ClientError::State),
        };
        result.map_err(|e| self.broken(e))
    }

    /// Nothing more may be written: not even `QUIT`, which would be read as part of the message.
    fn broken(&mut self, error: ClientError) -> ClientError {
        self.output.clear();
        self.sending = None;
        self.fail(error)
    }

    fn fail(&mut self, error: ClientError) -> ClientError {
        self.state = State::Done;
        error
    }

    /// Give up on the transaction and leave politely.
    fn abandon(&mut self, error: ClientError) -> ClientError {
        self.output.extend_from_slice(b"QUIT\r\n");
        self.fail(error)
    }

    fn send(&mut self, command: &Command, next: State) -> Result<(), ClientError> {
        command
            .write(&mut self.output, self.utf8)
            .map_err(|e| self.abandon(ClientError::Command(e)))?;
        self.state = next;
        Ok(())
    }

    fn hello(&mut self, kind: State) -> Result<(), ClientError> {
        let name = self.config.name.clone();
        let command = if self.lmtp {
            Command::Lhlo(name)
        } else if matches!(kind, State::Helo) {
            Command::Helo(name)
        } else {
            Command::Ehlo(name)
        };
        self.send(&command, kind)
    }

    fn handle(&mut self, reply: Reply) -> Result<Option<ClientEvent>, ClientError> {
        match self.state {
            State::Greeting if reply.code() == 220 => self.hello(State::Ehlo)?,
            State::Greeting => return Err(self.abandon(refused(Stage::Greeting, reply))),
            State::Ehlo if reply.code() == 250 => return self.greeted(Some(&reply)),
            // A server without extensions; HELO cannot lead to STARTTLS.
            State::Ehlo
                if matches!(reply.code(), 500 | 502)
                    && !self.lmtp
                    && self.config.tls != TlsPolicy::Required =>
            {
                self.hello(State::Helo)?;
            }
            State::Helo if reply.code() == 250 => return self.greeted(None),
            State::Ehlo | State::Helo => {
                return Err(self.abandon(refused(Stage::Hello, reply)));
            }
            State::StartTls if reply.code() == 220 => {
                if self.parser.pending() > 0 {
                    return Err(self.fail(ClientError::PlaintextInjection));
                }
                self.state = State::AwaitingTls;
                return Ok(Some(ClientEvent::StartTls));
            }
            State::StartTls if self.config.tls == TlsPolicy::Opportunistic => self.ready()?,
            State::StartTls => return Err(self.abandon(refused(Stage::StartTls, reply))),
            State::Auth => self.auth_reply(reply)?,
            State::Mail if reply.code() == 250 => self.proceed()?,
            State::Mail => self.mail_reply(reply)?,
            State::Recipient => return self.recipient_reply(reply),
            State::Drain(left) => self.drain(left, &reply)?,
            // Every recipient was refused and `DATA`, sent ahead, was not.
            State::Data if self.accepted.is_empty() => {
                if reply.code() == 354 && self.lmtp {
                    // A lone dot would be answered with nothing at all.
                    return Err(self.fail(refused(Stage::Data, reply)));
                } else if reply.code() == 354 {
                    self.lone_dot();
                } else {
                    return self.all_refused().map(Some);
                }
            }
            State::EmptyData => {
                return match self.mail_refused.take() {
                    Some(mail) => Err(self.abandon(refused(Stage::Mail, mail))),
                    None => self.all_refused().map(Some),
                };
            }
            State::Data if reply.code() == 354 && self.streamed.is_some() => {
                self.sending = Some(Sending::Data(DataWriter::new(MAX_TEXT_LINE)));
                self.announce = true;
                self.state = State::Content;
            }
            State::Data if reply.code() == 354 => {
                write_data(&self.transaction.content, MAX_TEXT_LINE, &mut self.output)
                    .map_err(|e| self.fail(ClientError::Content(e)))?;
                self.state = State::Content;
            }
            State::Data => return Err(self.abandon(refused(Stage::Data, reply))),
            // An answer before the message is out: nothing more can be written into the middle of it.
            State::Content if self.sending.is_some() => {
                return Err(self.broken(refused(Stage::Content, reply)));
            }
            State::Content if self.lmtp => return self.lmtp_reply(reply),
            State::Content if reply.is_positive() => {
                self.send(&Command::Quit, State::Quit)?;
                return Ok(Some(ClientEvent::Delivered(Outcome {
                    accepted: core::mem::take(&mut self.accepted),
                    refused: core::mem::take(&mut self.refused),
                    reply,
                })));
            }
            State::Content => return Err(self.abandon(refused(Stage::Content, reply))),
            State::Quit => {
                self.state = State::Done;
                return Ok(Some(ClientEvent::Closed));
            }
            State::AwaitingTls | State::Done => {}
        }
        Ok(None)
    }

    /// One of the replies after the data, under LMTP: that of the next accepted recipient.
    fn lmtp_reply(&mut self, reply: Reply) -> Result<Option<ClientEvent>, ClientError> {
        if reply.code() == 421 {
            return Err(self.fail(refused(Stage::Content, reply)));
        }
        if let Some(to) = self.accepted.get(self.data_replies.len()) {
            self.data_replies.push((to.clone(), reply.clone()));
        }
        if self.data_replies.len() < self.accepted.len() {
            return Ok(None);
        }
        self.send(&Command::Quit, State::Quit)?;
        let mut accepted = Vec::new();
        let mut not_taken = core::mem::take(&mut self.refused);
        for (to, reply) in &self.data_replies {
            if reply.is_positive() {
                accepted.push(to.clone());
            } else {
                not_taken.push((to.clone(), reply.clone()));
            }
        }
        Ok(Some(ClientEvent::Delivered(Outcome {
            accepted,
            refused: not_taken,
            reply,
        })))
    }

    fn greeted(&mut self, ehlo: Option<&Reply>) -> Result<Option<ClientEvent>, ClientError> {
        self.extensions = ehlo.map(Extensions::from_reply).unwrap_or_default();
        if !self.tls && self.config.tls != TlsPolicy::Never {
            if self.extensions.starttls {
                self.send(&Command::StartTls, State::StartTls)?;
                return Ok(None);
            }
            if self.config.tls == TlsPolicy::Required {
                return Err(self.abandon(ClientError::TlsUnavailable));
            }
        }
        self.ready()?;
        Ok(None)
    }

    /// The session is as protected as it will be: authenticate if asked to, then send.
    fn ready(&mut self) -> Result<(), ClientError> {
        let Some(auth) = &mut self.auth else {
            return self.mail();
        };
        if !self.tls && !auth.plaintext_allowed {
            return Err(self.abandon(ClientError::AuthNeedsTls));
        }
        let name = auth.mechanism.name();
        let offered = &self.extensions.auth;
        if !offered.iter().any(|m| m.eq_ignore_ascii_case(name)) {
            return Err(self.abandon(ClientError::AuthUnavailable));
        }
        let mechanism = String::from(name);
        let initial = match auth.mechanism.initial_response() {
            Ok(initial) => initial,
            Err(e) => return Err(self.abandon(ClientError::Auth(e))),
        };
        // RFC 4954 section 4: an initial response that would make the command too long waits for a challenge,
        // and one of zero length is written "=".
        let initial = initial.and_then(|response| {
            let wire = match response.as_bytes() {
                [] => String::from("="),
                octets => base64::encode(octets),
            };
            if "AUTH  \r\n".len() + mechanism.len() + wire.len() <= MAX_COMMAND_LINE {
                Some(Secret::new(wire.into_bytes()))
            } else {
                auth.held = Some(response);
                None
            }
        });
        self.send(&Command::Auth { mechanism, initial }, State::Auth)
    }

    fn auth_reply(&mut self, reply: Reply) -> Result<(), ClientError> {
        let Some(auth) = &mut self.auth else {
            return Err(self.abandon(ClientError::State));
        };
        match reply.code() {
            235 => match auth.mechanism.success(None) {
                Ok(()) => self.mail(),
                Err(e) => Err(self.abandon(ClientError::Auth(e))),
            },
            334 => {
                let text = reply.lines().first().map_or("", |l| l.as_str());
                let response = base64::decode(text.as_bytes())
                    .map_err(|_| mxkit_sasl::Error::Syntax("challenge is not base64"))
                    .and_then(|challenge| match auth.held.take() {
                        Some(held) if challenge.is_empty() => Ok(held),
                        _ => auth.mechanism.respond(&challenge),
                    });
                match response {
                    Ok(response) => {
                        let wire = base64::encode(response.as_bytes());
                        self.output.extend_from_slice(wire.as_bytes());
                        self.output.extend_from_slice(b"\r\n");
                        Ok(())
                    }
                    Err(e) => {
                        // Cancel the exchange, then leave.
                        self.output.extend_from_slice(b"*\r\n");
                        Err(self.abandon(ClientError::Auth(e)))
                    }
                }
            }
            _ => Err(self.abandon(refused(Stage::Auth, reply))),
        }
    }

    fn mail(&mut self) -> Result<(), ClientError> {
        let ext = &self.extensions;
        let (size, add) = self.size();
        let length = size + if add { 2 } else { 0 };
        let mut params = Vec::new();
        if self.requiretls {
            if self.tls && ext.require_tls {
                params.push(Param::flag("REQUIRETLS"));
            } else if self.transaction.from.is_some() {
                let error = if self.tls {
                    ClientError::RequireTlsUnavailable
                } else {
                    ClientError::TlsUnavailable
                };
                return Err(self.abandon(error));
            }
        }
        if self.utf8 && !ext.smtputf8 {
            return Err(self.abandon(ClientError::NeedsSmtpUtf8));
        }
        if self.binary && !(ext.chunking && ext.binary_mime) {
            return Err(self.abandon(ClientError::NeedsBinaryMime));
        }
        if !self.binary && self.eight_bit && !ext.eight_bit_mime {
            return Err(self.abandon(ClientError::Needs8BitMime));
        }
        let bdat = self.binary || (self.chunking && ext.chunking);
        if let Some(max) = ext.size {
            if max != 0 && length > max {
                return Err(self.abandon(ClientError::TooLarge));
            }
            params.push(Param::new("SIZE", &length.to_string()));
        }
        if self.binary {
            params.push(Param::new("BODY", "BINARYMIME"));
        } else if self.eight_bit {
            params.push(Param::new("BODY", "8BITMIME"));
        }
        if self.utf8 {
            params.push(Param::flag("SMTPUTF8"));
        }
        if ext.dsn {
            if let Some(ret) = self.mail_dsn.ret {
                params.push(Param::new("RET", ret.as_str()));
            }
            if let Some(envid) = &self.mail_dsn.envid {
                params.push(Param::new("ENVID", envid.as_str()));
            }
        }
        let from = self.transaction.from.clone();
        self.bdat = bdat;
        self.state = State::Mail;
        self.group(Some(Command::Mail { from, params }))
    }

    /// The octets of the message, and whether a CRLF is added to them on the wire: to text that lacks its last one,
    /// and it counts (RFC 1870 section 5). Binary content goes as it is.
    fn size(&self) -> (u64, bool) {
        let content = &self.transaction.content;
        let held = || (content.len() as u64, content.ends_with(b"\r\n"));
        let (size, ended) = self
            .streamed
            .map_or_else(held, |info| (info.length, info.ends_with_crlf));
        (size, !self.binary && size > 0 && !ended)
    }

    /// The `RCPT` of the recipient at `index`, or `DATA` past the last.
    fn envelope_command(&self, index: usize) -> Command {
        let Some(to) = self.transaction.recipients.get(index) else {
            return Command::Data;
        };
        let mut params = Vec::new();
        if let Some(dsn) = self
            .recipient_dsn
            .get(index)
            .filter(|_| self.extensions.dsn)
        {
            if let Some(notify) = dsn.notify {
                params.push(Param::new("NOTIFY", &notify.to_string()));
            }
            // Without `SMTPUTF8` a `utf-8` address is written in its 7 bit form (RFC 6533 section 3). One that
            // is then too long is left out, rather than have the recipient fail for it.
            if let Some(orcpt) = &dsn.orcpt {
                let value = if self.utf8 {
                    orcpt.as_str().into()
                } else {
                    orcpt.ascii()
                };
                if value.len() <= MAX_ORCPT {
                    params.push(Param::new("ORCPT", &value));
                }
            }
        }
        Command::Rcpt {
            to: to.clone(),
            params,
        }
    }

    /// How many commands the envelope has: an `RCPT` for each recipient, and `DATA` unless `BDAT` is used.
    fn envelope_len(&self) -> usize {
        self.transaction.recipients.len() + usize::from(!self.bdat)
    }

    /// The whole message as one last chunk (RFC 3030 section 2).
    fn chunk(&mut self) -> Result<(), ClientError> {
        let (length, add) = self.size();
        let size = length + if add { 2 } else { 0 };
        self.send(&Command::Bdat { size, last: true }, State::Content)?;
        if self.streamed.is_some() {
            self.sending = Some(Sending::Chunk { left: length, add });
            self.announce = true;
            return Ok(());
        }
        self.output.extend_from_slice(&self.transaction.content);
        if add {
            self.output.extend_from_slice(b"\r\n");
        }
        Ok(())
    }

    /// Write `first`, or else the next envelope command not yet written; with `PIPELINING`, as many after it as
    /// the window holds.
    fn group(&mut self, first: Option<Command>) -> Result<(), ClientError> {
        let start = self.output.len();
        if let Some(command) = first {
            command
                .write(&mut self.output, self.utf8)
                .map_err(|e| self.abandon(ClientError::Command(e)))?;
            if !self.extensions.pipelining {
                return Ok(());
            }
        }
        while self.written < self.envelope_len() {
            let command = self.envelope_command(self.written);
            let before = self.output.len();
            command
                .write(&mut self.output, self.utf8)
                .map_err(|e| self.abandon(ClientError::Command(e)))?;
            if before > start && self.output.len() - start > PIPELINE_WINDOW {
                self.output.truncate(before);
                break;
            }
            self.written += 1;
            if !self.extensions.pipelining {
                break;
            }
        }
        Ok(())
    }

    /// Await the next reply of the envelope, writing its command if that has not been done.
    fn proceed(&mut self) -> Result<(), ClientError> {
        if self.bdat && self.next >= self.transaction.recipients.len() {
            return self.chunk();
        }
        self.state = if self.next < self.transaction.recipients.len() {
            State::Recipient
        } else {
            State::Data
        };
        if self.next >= self.written {
            self.group(None)
        } else {
            Ok(())
        }
    }

    fn data_written(&self) -> bool {
        self.written > self.transaction.recipients.len()
    }

    /// `MAIL` was refused.
    fn mail_reply(&mut self, reply: Reply) -> Result<(), ClientError> {
        // After 421 the server says no more.
        if self.written == 0 || reply.code() == 421 {
            return Err(self.abandon(refused(Stage::Mail, reply)));
        }
        self.mail_refused = Some(reply);
        self.state = State::Drain(self.written);
        Ok(())
    }

    /// Read a reply to a command sent behind a refused `MAIL` (RFC 2920 section 3.1: all are checked).
    fn drain(&mut self, left: usize, reply: &Reply) -> Result<(), ClientError> {
        let Some(mail) = self.mail_refused.clone() else {
            return Err(self.abandon(ClientError::State));
        };
        if reply.code() == 421 {
            return Err(self.fail(refused(Stage::Mail, mail)));
        }
        let data = left == 1 && self.data_written();
        if data && reply.code() == 354 {
            if !self.accepted.is_empty() || self.lmtp {
                // Recipients without a sender: ending the data could send them something, so nothing more is said.
                return Err(self.fail(refused(Stage::Mail, mail)));
            }
            self.lone_dot();
            return Ok(());
        }
        if !data {
            if let Some(to) = self.transaction.recipients.get(self.next) {
                if reply.is_positive() {
                    self.accepted.push(to.clone());
                }
                self.next += 1;
            }
        }
        if left == 1 {
            return Err(self.abandon(refused(Stage::Mail, mail)));
        }
        self.state = State::Drain(left - 1);
        Ok(())
    }

    fn lone_dot(&mut self) {
        self.output.extend_from_slice(b".\r\n");
        self.state = State::EmptyData;
    }

    fn all_refused(&mut self) -> Result<ClientEvent, ClientError> {
        self.send(&Command::Quit, State::Quit)?;
        Ok(ClientEvent::AllRefused(core::mem::take(&mut self.refused)))
    }

    fn recipient_reply(&mut self, reply: Reply) -> Result<Option<ClientEvent>, ClientError> {
        if reply.code() == 421 {
            return Err(self.fail(refused(Stage::Recipient, reply)));
        }
        if let Some(to) = self.transaction.recipients.get(self.next) {
            if reply.is_positive() {
                self.accepted.push(to.clone());
            } else {
                self.refused.push((to.clone(), reply));
            }
        }
        self.next += 1;
        // With `DATA` already on its way its reply has to be read first.
        if self.next == self.transaction.recipients.len()
            && self.accepted.is_empty()
            && !self.data_written()
        {
            return self.all_refused().map(Some);
        }
        self.proceed()?;
        Ok(None)
    }
}

fn refused(stage: Stage, reply: Reply) -> ClientError {
    ClientError::Refused(stage, reply)
}
