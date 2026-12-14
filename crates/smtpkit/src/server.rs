//! The receiving side of one connection, as a sans-I/O state machine.
//!
//! Push what arrived with [`Server::receive`], call [`Server::poll`] until it returns `None`, answering each
//! [`Event`], then send [`Server::take_output`]. Commands a client pipelined wait, unread, while a decision is
//! pending. A decision that is not made is a refusal: calling [`Server::poll`] again refuses a sender or
//! recipient permanently, and a message or authentication temporarily.
//!
//! A message is handed over whole ([`Event::Message`]), or, after [`Server::stream_messages`], in pieces as it
//! arrives, so that the memory a message takes does not grow with it: [`Event::MessageStart`], any number of
//! [`Event::MessageData`], then [`Event::MessageEnd`], which is answered as a whole message is, or
//! [`Event::MessageAbort`].

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use mxkit_core::{LineBuffer, LineError, base64};

use crate::address::{Domain, Mailbox, Recipient};
use crate::command::{
    Command, CommandError, MAX_AUTH_LINE, MAX_EXTENDED_COMMAND_LINE, Secret, is_mechanism,
};
use crate::data::{DataError, DataPiece, DataReader, MAX_TEXT_LINE, TextCheck};
use crate::dsn::{EnvelopeId, MailDsn, Notify, OriginalRecipient, RcptDsn, Return};
use crate::ehlo::Extensions;
use crate::param::{Param, xtext_decode};
use crate::reply::Reply;

/// Octets that may wait unread before the connection is dropped. A caller that polls after every read never
/// comes near it.
const MAX_PENDING_INPUT: usize = 1 << 20;
/// The most octets one [`Event::MessageData`] carries, a line apart.
const PIECE: usize = 64 * 1024;
/// The smallest recipient limit RFC 5321 section 4.5.3.1.8 allows.
const MIN_RECIPIENTS: usize = 100;
/// RFC 4954 section 9: a server that drops a connection for failed authentication should not do so before this many.
const MIN_AUTH_FAILURES: u32 = 3;

/// What one server accepts and offers.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // Independent switches.
pub struct Config {
    /// The name in the greeting and the `EHLO` reply.
    pub domain: Domain,
    /// Largest message, counted as RFC 1870 section 5 does.
    pub max_message_size: usize,
    /// Most accepted recipients of one message; at least 100.
    pub max_recipients: usize,
    /// Refusals and errors tolerated before the connection is closed.
    pub max_errors: u32,
    /// Longest line of message text, CRLF included.
    pub max_text_line: usize,
    /// Offer `STARTTLS`; the caller then performs the handshake.
    pub starttls: bool,
    /// The connection is already inside TLS (port 465, RFC 8314 section 3.3).
    pub implicit_tls: bool,
    /// Refuse `MAIL` and `AUTH` outside TLS.
    pub require_tls: bool,
    /// SASL mechanisms to offer with `AUTH`; none means no `AUTH`.
    pub auth_mechanisms: Vec<String>,
    /// Refuse `MAIL` before authentication, as a submission server does (RFC 6409 section 4.3).
    pub require_auth: bool,
    /// Offer `AUTH` without TLS. RFC 4954 section 4 says a server SHOULD NOT for password mechanisms.
    pub allow_plaintext_auth: bool,
    /// Failed authentications (535) after which the connection is closed; at least 3 (RFC 4954 section 9).
    pub max_auth_failures: u32,
    /// Refuse, with 554, an envelope domain that is a single label, as a submission server does (RFC 6409
    /// section 4.2). The check is that the name has a dot; no DNS is consulted.
    pub require_qualified_domains: bool,
    /// Offer `SMTPUTF8`. The caller must then handle UTF-8 addresses and headers.
    pub smtputf8: bool,
    /// Offer `DSN` (RFC 3461). The caller then owes the reports that were asked for, or has to pass the requests
    /// on with the message. A report goes to the return path, which a stranger can forge: offer this only where
    /// the sender is known.
    pub dsn: bool,
    /// Offer `REQUIRETLS` (RFC 8689) once inside TLS. A message that carries it ([`MailFrom::requiretls`]) may only
    /// be sent on as section 4.2.1 of that document says, which the caller has to see to.
    pub requiretls: bool,
    /// Speak LMTP (RFC 2033) instead of SMTP: the client greets with `LHLO`, `HELO` and `EHLO` are refused, and the
    /// message data is answered once for each accepted recipient ([`Server::answer_recipient`]). LMTP is for
    /// handing mail to the program that delivers it, and MUST NOT be used on port 25 (section 5), which is the
    /// caller's to see to.
    pub lmtp: bool,
    /// Offer `CHUNKING` (RFC 3030): the message may arrive in `BDAT` chunks. It is held to the same rules as
    /// after `DATA`: a bare CR or LF or an over-long line refuses it.
    pub chunking: bool,
    /// With `chunking`, offer `BINARYMIME` (RFC 3030 section 3). The body of a message so declared may hold any
    /// octets, bare CR and LF among them: the caller must keep every one, and must never send such a message on
    /// with `DATA`.
    pub binary_mime: bool,
}

impl Config {
    /// A server receiving mail for its own domains (port 25): no `AUTH`, 10 MiB messages.
    #[must_use]
    pub fn new(domain: Domain) -> Self {
        Self {
            domain,
            max_message_size: 10 << 20,
            max_recipients: MIN_RECIPIENTS,
            max_errors: 20,
            max_text_line: MAX_TEXT_LINE,
            starttls: false,
            implicit_tls: false,
            require_tls: false,
            auth_mechanisms: Vec::new(),
            require_auth: false,
            allow_plaintext_auth: false,
            max_auth_failures: MIN_AUTH_FAILURES,
            require_qualified_domains: false,
            smtputf8: false,
            dsn: false,
            requiretls: false,
            lmtp: false,
            chunking: false,
            binary_mime: false,
        }
    }

    /// A submission server with `STARTTLS` (port 587): TLS, authentication and fully qualified envelope domains
    /// are required. For implicit TLS (port 465) set `implicit_tls` and clear `starttls`.
    #[must_use]
    pub fn submission(domain: Domain, mechanisms: &[&str]) -> Self {
        Self {
            starttls: true,
            require_tls: true,
            require_auth: true,
            require_qualified_domains: true,
            auth_mechanisms: mechanisms.iter().map(|&m| m.into()).collect(),
            ..Self::new(domain)
        }
    }
}

/// Why a configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// The server name is not ASCII (RFC 6531 section 3.7.1 requires LDH labels or A-labels there).
    Domain,
    /// `max_recipients` is below 100.
    RecipientLimit,
    /// An entry of `auth_mechanisms` is not a SASL mechanism name, or there are more than 32.
    Mechanism,
    /// Authentication is required and no mechanism is offered.
    NoMechanism,
    /// The greeting given to [`Server::refused`] is not a 554 or 521 reply.
    Greeting,
    /// `max_auth_failures` is below 3.
    AuthFailureLimit,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Domain => "server name is not ASCII",
            Self::RecipientLimit => "recipient limit below 100",
            Self::Mechanism => "bad SASL mechanism list",
            Self::NoMechanism => "authentication required but no mechanism offered",
            Self::Greeting => "a refusing greeting must be 554 or 521",
            Self::AuthFailureLimit => "authentication failure limit below 3",
        })
    }
}

impl core::error::Error for ConfigError {}

/// The answer given does not fit what is pending, or is not a refusal where one is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateError;

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no such decision is pending")
    }
}

impl core::error::Error for StateError {}

/// The accepted or proposed reverse path and what `MAIL` declared about the message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // Independent declarations.
pub struct MailFrom {
    /// `None` is the null reverse path `<>`, used by delivery reports.
    pub from: Option<Mailbox>,
    /// The declared size (RFC 1870).
    pub size: Option<u64>,
    /// `BODY=8BITMIME` was declared (RFC 6152).
    pub eight_bit: bool,
    /// The `SMTPUTF8` parameter was given (RFC 6531).
    pub smtputf8: bool,
    /// `RET` and `ENVID`, when `DSN` is offered.
    pub dsn: MailDsn,
    /// The `REQUIRETLS` parameter was given (RFC 8689 section 4.1).
    pub requiretls: bool,
    /// `BODY=BINARYMIME` was declared (RFC 3030 section 3): the body is octets, not lines.
    pub binary_mime: bool,
}

/// A received message with its envelope. `Debug` shows the length of the content only.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    /// The reverse path and declarations.
    pub mail: MailFrom,
    /// The accepted recipients, in order.
    pub recipients: Vec<Recipient>,
    /// What each of the recipients, in the same order, asked of reports.
    pub recipient_dsn: Vec<RcptDsn>,
    /// The message, dot-stuffing removed, every line ending in CRLF; of a `BINARYMIME` message only the header
    /// section is held to that, and the rest is as it was sent. No trace header has been added.
    pub content: Vec<u8>,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("mail", &self.mail)
            .field("recipients", &self.recipients)
            .field("recipient_dsn", &self.recipient_dsn)
            .field("content_length", &self.content.len())
            .finish()
    }
}

/// The envelope of a message whose content is about to arrive in pieces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    /// The reverse path and declarations.
    pub mail: MailFrom,
    /// The accepted recipients, in order.
    pub recipients: Vec<Recipient>,
    /// What each of the recipients, in the same order, asked of reports.
    pub recipient_dsn: Vec<RcptDsn>,
}

/// Some octets of a message, as [`Message::content`] holds them. `Debug` shows their number only.
#[derive(Clone, PartialEq, Eq)]
pub struct MessageData(Vec<u8>);

impl MessageData {
    /// The octets.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl core::ops::Deref for MessageData {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for MessageData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageData({} octets)", self.0.len())
    }
}

/// Something the caller has to decide or do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `MAIL` arrived: [`accept`](Server::accept) or [`reject`](Server::reject).
    Mail(MailFrom),
    /// `RCPT` arrived: accept only what this server delivers or may relay.
    Recipient(Recipient),
    /// A whole message arrived. Accept only once it is stored: the reply takes responsibility for it
    /// (RFC 5321 section 4.2.5). Under LMTP each recipient has a reply of its own:
    /// [`answer_recipient`](Server::answer_recipient) for one at a time, or [`accept`](Server::accept) and
    /// [`reject`](Server::reject) for all that are still unanswered.
    Message(Message),
    /// After [`Server::stream_messages`], in place of [`Event::Message`]: message data is coming. Nothing is
    /// decided here.
    MessageStart(Incoming),
    /// The next octets of the message started.
    MessageData(MessageData),
    /// The message is complete, `size` octets in all the pieces together. Decide as for [`Event::Message`].
    MessageEnd {
        /// Octets of the message.
        size: u64,
    },
    /// The message started will not be completed, because it was refused, reset or cut off: throw away what was
    /// stored of it. Nothing is to be decided.
    MessageAbort,
    /// The 220 to `STARTTLS` is in the output: send it, perform the TLS handshake, then call
    /// [`tls_started`](Server::tls_started). Do not pass ciphertext to [`receive`](Server::receive).
    StartTls,
    /// `AUTH` arrived with an offered mechanism: [`auth_challenge`](Server::auth_challenge),
    /// [`accept`](Server::accept) or [`reject`](Server::reject).
    Auth {
        /// The mechanism, upper case.
        mechanism: String,
        /// The initial response, still encoded.
        initial: Option<Secret>,
    },
    /// The client answered a challenge; decide as for [`Event::Auth`].
    AuthResponse(Secret),
}

enum State {
    Command,
    Mail(MailFrom),
    Recipient(Recipient, RcptDsn),
    Data(DataReader),
    Chunk(Chunk),
    Message,
    AwaitingTls,
    Auth,
    AuthLine,
    /// The connection was refused at the greeting with this code; only `QUIT` is served.
    Refused(u16),
    Closed,
}

struct Transaction {
    mail: MailFrom,
    recipients: Vec<Recipient>,
    dsn: Vec<RcptDsn>,
    /// What `BDAT` has brought so far; `None` before the first chunk.
    chunks: Option<Chunks>,
    /// A chunk failed or `DATA` did not fit: nothing but `RSET` or a new greeting goes on (RFC 3030 section 2).
    failed: bool,
}

/// A reply that refuses: code, enhanced status and text.
type Refusal = (u16, (u16, u16), &'static str);

/// The `BDAT` chunk being read.
#[derive(Clone, Copy)]
struct Chunk {
    /// Octets still to come.
    left: u64,
    size: u64,
    last: bool,
    /// Why the chunk is read only to be thrown away (RFC 3030 section 2: it is taken before the reply).
    refusal: Option<Refusal>,
}

/// The message `BDAT` is bringing.
struct Chunks {
    /// The content, when the message is handed over whole.
    content: Vec<u8>,
    /// Octets received, those already handed out included.
    size: u64,
    /// The last two of them.
    last: [u8; 2],
    /// The rules of message text: all of it, or the header section of a binary message.
    check: TextCheck,
}

impl Chunks {
    fn new(binary: bool, max_line: usize) -> Self {
        Self {
            content: Vec::new(),
            size: 0,
            last: [0; 2],
            check: if binary {
                TextCheck::header_section(max_line)
            } else {
                TextCheck::new(max_line)
            },
        }
    }
}

/// The content of a message that has ended: the whole of it, or only its length when it went out in pieces.
enum Content {
    Whole(Vec<u8>),
    Streamed(u64),
}

/// One connection, as the server sees it.
#[allow(clippy::struct_excessive_bools)] // Independent facts.
pub struct Server {
    config: Config,
    input: LineBuffer,
    output: Vec<u8>,
    state: State,
    helo: Option<Domain>,
    extended: bool,
    tls: bool,
    authenticated: bool,
    transaction: Option<Transaction>,
    errors: u32,
    auth_failures: u32,
    commands: u64,
    /// Replies the pending message is still owed: one, or under LMTP one for each recipient not yet answered.
    owed: usize,
    /// One of the replies already given to it was a refusal.
    refused_one: bool,
    /// Messages are handed over in pieces.
    streaming: bool,
    /// A message has been started and neither ended nor aborted.
    open: bool,
    /// Events not yet taken by [`Server::poll`].
    events: VecDeque<Event>,
}

impl fmt::Debug for Server {
    // The input and output may hold credentials and message text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("helo", &self.helo)
            .field("tls", &self.tls)
            .field("authenticated", &self.authenticated)
            .field("errors", &self.errors)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// A new connection; the greeting is already waiting in the output.
    ///
    /// # Errors
    ///
    /// [`ConfigError`].
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        if !config.domain.as_str().is_ascii() {
            return Err(ConfigError::Domain);
        }
        if config.max_recipients < MIN_RECIPIENTS {
            return Err(ConfigError::RecipientLimit);
        }
        if config.auth_mechanisms.len() > 32
            || !config.auth_mechanisms.iter().all(|m| is_mechanism(m))
        {
            return Err(ConfigError::Mechanism);
        }
        if config.require_auth && config.auth_mechanisms.is_empty() {
            return Err(ConfigError::NoMechanism);
        }
        if config.max_auth_failures < MIN_AUTH_FAILURES {
            return Err(ConfigError::AuthFailureLimit);
        }
        let mut output = Vec::new();
        output.extend_from_slice(b"220 ");
        output.extend_from_slice(config.domain.as_str().as_bytes());
        output.extend_from_slice(if config.lmtp {
            b" LMTP\r\n"
        } else {
            b" ESMTP\r\n"
        });
        Ok(Self {
            tls: config.implicit_tls,
            config,
            input: LineBuffer::new(),
            output,
            state: State::Command,
            helo: None,
            extended: false,
            authenticated: false,
            transaction: None,
            errors: 0,
            auth_failures: 0,
            commands: 0,
            owed: 0,
            refused_one: false,
            streaming: false,
            open: false,
            events: VecDeque::new(),
        })
    }

    /// A connection refused from the start: `reply`, a 554 or 521, is the greeting. `QUIT` is answered with 221; a
    /// 554 server answers anything else with 503 (RFC 5321 section 3.1), a 521 server repeats 521 (RFC 7504
    /// section 3). The error limit still closes a peer that keeps sending.
    ///
    /// # Errors
    ///
    /// [`ConfigError`], or [`ConfigError::Greeting`] when the reply is neither 554 nor 521.
    pub fn refused(config: Config, reply: &Reply) -> Result<Self, ConfigError> {
        if !matches!(reply.code(), 554 | 521) {
            return Err(ConfigError::Greeting);
        }
        let mut server = Self::new(config)?;
        server.output.clear();
        reply.write(&mut server.output);
        server.state = State::Refused(reply.code());
        Ok(server)
    }

    /// Hand messages over in pieces ([`Event::MessageStart`] and what follows) instead of whole
    /// ([`Event::Message`]). Call it before any input is given. The pieces of a message put together are the
    /// content it would have had, and the replies are the same.
    pub fn stream_messages(&mut self) {
        self.streaming = true;
    }

    /// How many command lines have been read, so a caller can bound them over time.
    #[must_use]
    pub fn commands_received(&self) -> u64 {
        self.commands
    }

    /// Whether message data is being received, for a caller that times data and commands differently. A message
    /// that has begun to arrive by `BDAT` is being received until its last chunk, the pauses between chunks included.
    #[must_use]
    pub fn is_receiving_data(&self) -> bool {
        matches!(self.state, State::Data(_) | State::Chunk(_))
            || (matches!(self.state, State::Command)
                && self
                    .transaction
                    .as_ref()
                    .is_some_and(|t| t.chunks.is_some()))
    }

    /// How many octets of the peer's are held: what waits unread, and what has been collected of a message still
    /// being sent or waits to be taken by [`poll`](Self::poll). A chunk that is refused is not held. Where messages
    /// are streamed, this does not grow with the message.
    #[must_use]
    pub fn held(&self) -> usize {
        let chunks = self.transaction.as_ref().and_then(|t| t.chunks.as_ref());
        let data = match &self.state {
            State::Data(reader) => reader.held(),
            _ => 0,
        };
        let waiting: usize = self
            .events
            .iter()
            .map(|e| match e {
                Event::MessageData(octets) => octets.len(),
                _ => 0,
            })
            .sum();
        self.input.len() + chunks.map_or(0, |c| c.content.len()) + data + waiting
    }

    /// Append octets received from the transport. Octets offered between [`Event::StartTls`] and
    /// [`tls_started`](Self::tls_started) were sent in clear and close the connection.
    pub fn receive(&mut self, data: &[u8]) {
        match self.state {
            State::Closed => {}
            State::AwaitingTls if !data.is_empty() => self.close(),
            _ if self.input.len().saturating_add(data.len()) > MAX_PENDING_INPUT => {
                self.reply(421, Some((7, 0)), "Too much unread input");
                self.close();
            }
            _ => self.input.push(data),
        }
    }

    /// The octets to send, which are then forgotten.
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// Whether the connection is over: send what is in the output, then close.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    /// The name the client gave, once it has greeted.
    #[must_use]
    pub fn helo(&self) -> Option<&Domain> {
        self.helo.as_ref()
    }

    /// Whether the client used `EHLO`.
    #[must_use]
    pub fn is_extended(&self) -> bool {
        self.extended
    }

    /// Whether the connection is inside TLS.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// Whether `AUTH` succeeded.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Say 421 and close, for a shutdown or a timeout (RFC 5321 section 3.8).
    pub fn shutdown(&mut self) {
        if !self.is_closed() {
            // Inside the TLS handshake there is nothing that may be written.
            if !matches!(self.state, State::AwaitingTls) {
                self.reply(421, Some((3, 2)), "Service closing");
            }
            self.close();
        }
    }

    /// The TLS handshake succeeded. Everything learned from the client is forgotten (RFC 3207 section 4.2).
    ///
    /// # Errors
    ///
    /// [`StateError`] unless [`Event::StartTls`] is outstanding.
    pub fn tls_started(&mut self) -> Result<(), StateError> {
        if !matches!(self.state, State::AwaitingTls) {
            return Err(StateError);
        }
        self.tls = true;
        self.helo = None;
        self.extended = false;
        self.authenticated = false;
        self.abort_message();
        self.transaction = None;
        self.input = LineBuffer::new();
        self.state = State::Command;
        Ok(())
    }

    /// Accept the pending sender, recipient, message or authentication.
    ///
    /// # Errors
    ///
    /// [`StateError`] when nothing of those is pending.
    pub fn accept(&mut self) -> Result<(), StateError> {
        if matches!(self.state, State::Message) {
            let reply = Reply::fixed(250, Some((0, 0)), "OK");
            while matches!(self.state, State::Message) {
                self.answer_message(&reply);
            }
            return Ok(());
        }
        match core::mem::replace(&mut self.state, State::Command) {
            State::Mail(mail) => {
                self.transaction = Some(Transaction {
                    mail,
                    recipients: Vec::new(),
                    dsn: Vec::new(),
                    chunks: None,
                    failed: false,
                });
                self.reply(250, Some((1, 0)), "OK");
            }
            State::Recipient(recipient, dsn) => {
                if let Some(t) = &mut self.transaction {
                    t.recipients.push(recipient);
                    t.dsn.push(dsn);
                }
                self.reply(250, Some((1, 5)), "OK");
            }
            State::Auth => {
                self.authenticated = true;
                self.reply(235, Some((7, 0)), "Authentication successful");
            }
            other => {
                self.state = other;
                return Err(StateError);
            }
        }
        Ok(())
    }

    /// Refuse the pending sender, recipient, message or authentication with a 4yz or 5yz reply.
    ///
    /// # Errors
    ///
    /// [`StateError`] when nothing is pending or the reply is not a refusal.
    pub fn reject(&mut self, reply: &Reply) -> Result<(), StateError> {
        let pending = matches!(
            self.state,
            State::Mail(_) | State::Recipient(..) | State::Message | State::Auth
        );
        if !pending || !(reply.is_transient() || reply.is_permanent()) {
            return Err(StateError);
        }
        if matches!(self.state, State::Message) {
            while matches!(self.state, State::Message) {
                self.answer_message(reply);
            }
            return Ok(());
        }
        let failed_auth = matches!(self.state, State::Auth) && reply.code() == 535;
        self.state = State::Command;
        reply.write(&mut self.output);
        self.count_error();
        if failed_auth {
            self.auth_failures = self.auth_failures.saturating_add(1);
            if self.auth_failures >= self.config.max_auth_failures && !self.is_closed() {
                self.reply(421, Some((7, 0)), "Too many failed authentications");
                self.close();
            }
        }
        Ok(())
    }

    /// Under LMTP, answer the data for the next recipient of the pending message, in the order of
    /// [`Message::recipients`] (RFC 2033 section 4.2): 2yz when this server takes responsibility for delivering to
    /// that recipient, 4yz or 5yz when it does not. After the last one the transaction is over.
    ///
    /// # Errors
    ///
    /// [`StateError`] unless LMTP is spoken and a message is pending, or for a reply of another class.
    pub fn answer_recipient(&mut self, reply: &Reply) -> Result<(), StateError> {
        let fits = reply.is_positive() || reply.is_transient() || reply.is_permanent();
        if !self.config.lmtp || !matches!(self.state, State::Message) || !fits {
            return Err(StateError);
        }
        self.answer_message(reply);
        Ok(())
    }

    /// Write one reply to the pending message. Refusals count as one error for the whole message, and only after its
    /// last reply, so that the error limit never cuts the answers short.
    fn answer_message(&mut self, reply: &Reply) {
        reply.write(&mut self.output);
        self.refused_one |= !reply.is_positive();
        self.owed = self.owed.saturating_sub(1);
        if self.owed == 0 {
            self.state = State::Command;
            if core::mem::take(&mut self.refused_one) {
                self.count_error();
            }
        }
    }

    /// Send a SASL challenge (a 334 reply); the next line is the client's response.
    ///
    /// # Errors
    ///
    /// [`StateError`] unless an authentication decision is pending.
    pub fn auth_challenge(&mut self, challenge: &[u8]) -> Result<(), StateError> {
        if !matches!(self.state, State::Auth) || challenge.len() > MAX_AUTH_LINE / 4 * 3 - 6 {
            return Err(StateError);
        }
        self.state = State::AuthLine;
        self.output.extend_from_slice(b"334 ");
        self.output
            .extend_from_slice(base64::encode(challenge).as_bytes());
        self.output.extend_from_slice(b"\r\n");
        Ok(())
    }

    /// Process waiting input up to the next thing the caller must handle. `None` means more input is needed,
    /// TLS is awaited or the connection is closed. A connection that closed may still have an
    /// [`Event::MessageAbort`] to give.
    pub fn poll(&mut self) -> Option<Event> {
        // What was found already comes first: a decision is not missing before it has been asked for.
        if let Some(event) = self.events.pop_front() {
            return Some(event);
        }
        self.refuse_undecided();
        loop {
            if let Some(event) = self.events.pop_front() {
                return Some(event);
            }
            let step = match self.state {
                State::Command | State::Refused(_) => {
                    self.input.next_line(MAX_EXTENDED_COMMAND_LINE)
                }
                State::AuthLine => self.input.next_line(MAX_AUTH_LINE),
                // A refused message is answered here, and pipelined commands may follow it.
                State::Data(_) => {
                    if self.poll_data() {
                        continue;
                    }
                    return None;
                }
                State::Chunk(_) => {
                    if self.poll_chunk() {
                        continue;
                    }
                    return None;
                }
                _ => return None,
            };
            match step {
                Ok(Some(line)) => {
                    if !matches!(self.state, State::AuthLine) {
                        self.commands = self.commands.saturating_add(1);
                    }
                    let event = match self.state {
                        State::AuthLine => self.auth_line(line),
                        State::Refused(code) => {
                            self.refused_command(code, &line);
                            None
                        }
                        _ => self.command(&line),
                    };
                    self.events.extend(event);
                }
                Ok(None) => return None,
                Err(e) => self.framing(e),
            }
        }
    }

    /// The message started will not be completed: what waits of it is dropped and the caller told.
    fn abort_message(&mut self) {
        if core::mem::take(&mut self.open) {
            self.events.retain(|e| !matches!(e, Event::MessageData(_)));
            self.events.push_back(Event::MessageAbort);
        }
    }

    /// Say that the data of a message is coming, when it comes in pieces.
    fn start_message(&mut self) {
        let Some(t) = &self.transaction else {
            return;
        };
        if self.streaming {
            self.open = true;
            self.events.push_back(Event::MessageStart(Incoming {
                mail: t.mail.clone(),
                recipients: t.recipients.clone(),
                recipient_dsn: t.dsn.clone(),
            }));
        }
    }

    fn refused_command(&mut self, code: u16, line: &[u8]) {
        if line.eq_ignore_ascii_case(b"QUIT") {
            self.reply(221, Some((0, 0)), "Bye");
            self.close();
        } else if code == 521 {
            self.reply(521, Some((3, 2)), "Server does not accept mail");
            self.count_error();
        } else {
            self.error(503, (5, 1), "Bad sequence of commands");
        }
    }

    fn refuse_undecided(&mut self) {
        let reply = match self.state {
            State::Mail(_) => Reply::fixed(550, Some((7, 1)), "Sender refused"),
            State::Recipient(..) => Reply::fixed(550, Some((7, 1)), "Relaying denied"),
            State::Message => Reply::fixed(451, Some((3, 0)), "Message not stored"),
            State::Auth => Reply::fixed(454, Some((7, 0)), "Authentication unavailable"),
            _ => return,
        };
        // A pending state and a refusal reply: this cannot fail.
        let _ = self.reject(&reply);
    }

    /// Take what has arrived of the data after `DATA`. `false` when nothing more can be done for now.
    fn poll_data(&mut self) -> bool {
        let streaming = self.streaming;
        let State::Data(reader) = &mut self.state else {
            return false;
        };
        let content = if streaming {
            match reader.read_piece(&mut self.input, PIECE) {
                Ok(DataPiece::Wait) => {
                    // Said at once, so that nothing is kept while the rest of a refused message arrives.
                    if reader.refusal().is_some() {
                        self.abort_message();
                    }
                    return !self.events.is_empty();
                }
                Ok(DataPiece::Octets(octets)) => {
                    if self.open {
                        self.events
                            .push_back(Event::MessageData(MessageData(octets)));
                    }
                    return true;
                }
                Ok(DataPiece::End(end)) => end.map(|()| Content::Streamed(reader.size() as u64)),
                Err(e) => {
                    self.framing(e);
                    return true;
                }
            }
        } else {
            match reader.read(&mut self.input) {
                Ok(None) => return false,
                Ok(Some(content)) => content.map(Content::Whole),
                Err(e) => {
                    self.framing(e);
                    return true;
                }
            }
        };
        self.state = State::Command;
        let content = content.map_err(|e| match e {
            DataError::TooLarge => (552, (3, 4), "Message too large"),
            _ => (554, (6, 0), "Text line too long"),
        });
        if let Some(transaction) = self.transaction.take() {
            self.whole_message(transaction, content);
        }
        true
    }

    /// The data of a transaction has ended: hand it over, or refuse it, under LMTP once for each recipient.
    fn whole_message(&mut self, transaction: Transaction, content: Result<Content, Refusal>) {
        self.owed = if self.config.lmtp {
            transaction.recipients.len()
        } else {
            1
        };
        self.state = State::Message;
        match content {
            Ok(Content::Whole(content)) => self.events.push_back(Event::Message(Message {
                mail: transaction.mail,
                recipients: transaction.recipients,
                recipient_dsn: transaction.dsn,
                content,
            })),
            Ok(Content::Streamed(size)) => {
                self.open = false;
                self.events.push_back(Event::MessageEnd { size });
            }
            Err((code, enhanced, text)) => {
                self.abort_message();
                let reply = Reply::fixed(code, Some(enhanced), text);
                while matches!(self.state, State::Message) {
                    self.answer_message(&reply);
                }
            }
        }
    }

    /// `BDAT`: whatever is said of it, the `size` octets behind it are read first.
    fn bdat(&mut self, size: u64, last: bool) {
        let refusal = self.chunk_refusal(size);
        let mut first = false;
        let mut dropped = false;
        let max_line = self.config.max_text_line;
        if let Some(t) = &mut self.transaction {
            if refusal.is_none() {
                first = t.chunks.is_none();
                let binary = t.mail.binary_mime;
                t.chunks
                    .get_or_insert_with(|| Chunks::new(binary, max_line));
            } else {
                // Nothing of a refused message is wanted, however long its last chunk takes to arrive.
                t.chunks = None;
                dropped = true;
            }
        }
        if dropped {
            self.abort_message();
        }
        if first {
            self.start_message();
        }
        self.state = State::Chunk(Chunk {
            left: size,
            size,
            last,
            refusal,
        });
    }

    /// Why a chunk of `size` octets is not wanted.
    fn chunk_refusal(&self, size: u64) -> Option<Refusal> {
        if self.helo.is_none() || !self.extended {
            let text = if self.config.lmtp {
                "Send LHLO first"
            } else {
                "Send EHLO first"
            };
            return Some((503, (5, 1), text));
        }
        let Some(t) = &self.transaction else {
            return Some((503, (5, 1), "Send MAIL first"));
        };
        let held = t.chunks.as_ref().map_or(0, |c| c.size);
        if t.failed {
            Some((503, (5, 1), "Send RSET first"))
        } else if t.recipients.is_empty() {
            let code = if self.config.lmtp { 503 } else { 554 };
            Some((code, (5, 1), "No valid recipients"))
        } else if size > (self.config.max_message_size as u64).saturating_sub(held) {
            Some((552, (3, 4), "Message too large"))
        } else {
            None
        }
    }

    /// Take what has arrived of a `BDAT` chunk. `false` when nothing more can be done for now.
    fn poll_chunk(&mut self) -> bool {
        let State::Chunk(chunk) = &mut self.state else {
            return false;
        };
        let wanted = usize::try_from(chunk.left).unwrap_or(usize::MAX);
        let octets = self.input.take(wanted.min(PIECE));
        chunk.left = chunk.left.saturating_sub(octets.len() as u64);
        let chunk = *chunk;
        let taken = !octets.is_empty();
        // Only what was accepted is kept, so the size declared never sets what is held.
        if chunk.refusal.is_none() && taken {
            self.keep(octets);
        }
        if chunk.left > 0 {
            return taken;
        }
        self.state = State::Command;
        self.end_of_chunk(chunk);
        true
    }

    /// Some octets of an accepted chunk.
    fn keep(&mut self, octets: Vec<u8>) {
        let streaming = self.streaming;
        let Some(chunks) = self.transaction.as_mut().and_then(|t| t.chunks.as_mut()) else {
            return;
        };
        chunks.size += octets.len() as u64;
        match octets.as_slice() {
            [.., a, b] => chunks.last = [*a, *b],
            [b] => chunks.last = [chunks.last[1], *b],
            [] => {}
        }
        // A message that breaks the rules is refused at its end; nothing of it is kept or handed out from here on.
        if chunks.check.push(&octets).is_err() {
            chunks.content = Vec::new();
            self.abort_message();
        } else if !streaming {
            chunks.content.extend_from_slice(&octets);
        } else if self.open {
            self.events
                .push_back(Event::MessageData(MessageData(octets)));
        }
    }

    fn end_of_chunk(&mut self, chunk: Chunk) {
        if let Some((code, enhanced, text)) = chunk.refusal {
            // RFC 2033 section 4.3: the last chunk is answered for each recipient, none when there is none.
            let replies = if self.config.lmtp && chunk.last {
                self.transaction.as_ref().map_or(0, |t| t.recipients.len())
            } else {
                1
            };
            for _ in 0..replies {
                self.reply(code, Some(enhanced), text);
            }
            if chunk.last {
                self.transaction = None;
            } else if let Some(t) = &mut self.transaction {
                t.failed = true;
                t.chunks = None;
            }
            self.count_error();
            return;
        }
        if !chunk.last {
            let text = format!("{} octets received", chunk.size);
            self.reply(250, Some((0, 0)), &text);
            return;
        }
        let Some(mut transaction) = self.transaction.take() else {
            return;
        };
        // The first accepted chunk made it.
        let Some(chunks) = transaction.chunks.take() else {
            return;
        };
        let content = self.checked(chunks, transaction.mail.binary_mime);
        self.whole_message(transaction, content);
    }

    /// What `BDAT` brought, held to the rules of message text. A missing final CRLF is added to text, as the
    /// transfer after `DATA` would have.
    fn checked(&mut self, chunks: Chunks, binary: bool) -> Result<Content, Refusal> {
        let Chunks {
            mut content,
            mut size,
            last,
            check,
        } = chunks;
        if check.finish().is_err() {
            return Err((554, (6, 0), "Bare CR or LF, or a text line too long"));
        }
        if !binary && size > 0 && (size < 2 || last != *b"\r\n") {
            size += 2;
            if size > self.config.max_message_size as u64 {
                return Err((552, (3, 4), "Message too large"));
            }
            if !self.streaming {
                content.extend_from_slice(b"\r\n");
            } else if self.open {
                self.events
                    .push_back(Event::MessageData(MessageData(b"\r\n".to_vec())));
            }
        }
        Ok(if self.streaming {
            Content::Streamed(size)
        } else {
            Content::Whole(content)
        })
    }

    fn close(&mut self) {
        self.state = State::Closed;
        self.input = LineBuffer::new();
        self.abort_message();
        self.transaction = None;
    }

    fn reply(&mut self, code: u16, enhanced: Option<(u16, u16)>, text: &str) {
        Reply::fixed(code, enhanced, text).write(&mut self.output);
    }

    fn error(&mut self, code: u16, enhanced: (u16, u16), text: &str) {
        self.reply(code, Some(enhanced), text);
        self.count_error();
    }

    /// Bound the errors of one connection, which also bounds address harvesting (RFC 5321 section 7.8).
    fn count_error(&mut self) {
        self.errors = self.errors.saturating_add(1);
        if self.errors > self.config.max_errors {
            self.reply(421, Some((7, 0)), "Too many errors");
            self.close();
        }
    }

    /// A bare CR or LF, or a line with no end in sight. Nothing after it can be trusted to be a command: two
    /// parsers that disagree about line ends is how a second message is smuggled (RFC 5321 section 2.3.8).
    fn framing(&mut self, e: LineError) {
        // RFC 4954 section 4: an over-long line of an exchange fails AUTH with 500. The rest of the line cannot be
        // told from a command, so the connection ends here too.
        if matches!(self.state, State::AuthLine) && matches!(e, LineError::TooLong { .. }) {
            self.reply(500, Some((5, 6)), "Authentication exchange line too long");
            self.close();
            return;
        }
        let text = match e {
            LineError::TooLong { .. } => "Line too long",
            LineError::BareCr | LineError::BareLf => "Bare CR or LF not allowed",
        };
        self.reply(421, Some((5, 2)), text);
        self.close();
    }

    fn command(&mut self, line: &[u8]) -> Option<Event> {
        // Once SMTPUTF8 is offered its syntax is parsed; MAIL and RCPT then require the parameter.
        match Command::parse(line, self.config.smtputf8) {
            Ok(command) => self.run(command),
            Err(e) => {
                let verb = line.get(..4).unwrap_or_default();
                match e {
                    CommandError::Unrecognized => self.error(500, (5, 1), "Command unrecognized"),
                    CommandError::TooLong => self.error(500, (5, 2), "Line too long"),
                    CommandError::Path(_) if verb.eq_ignore_ascii_case(b"MAIL") => {
                        self.error(501, (1, 7), "Bad sender address syntax");
                    }
                    CommandError::Path(_) => {
                        self.error(501, (1, 3), "Bad recipient address syntax");
                    }
                    CommandError::Parameter => self.error(501, (5, 4), "Bad parameter"),
                    CommandError::Syntax => self.error(501, (5, 2), "Syntax error"),
                }
                // What follows a BDAT line is message data, not commands.
                if verb.eq_ignore_ascii_case(b"BDAT") {
                    self.close();
                }
                None
            }
        }
    }

    fn run(&mut self, command: Command) -> Option<Event> {
        match command {
            Command::Ehlo(_) | Command::Helo(_) if self.config.lmtp => {
                self.error(500, (5, 1), "This is LMTP, send LHLO");
            }
            Command::Ehlo(name) => self.greet(name, true),
            Command::Helo(name) => self.greet(name, false),
            Command::Mail { from, params } => return self.mail(from, &params),
            Command::Rcpt { to, params } => return self.recipient(to, &params),
            Command::Data => self.data(),
            Command::Rset => {
                self.abort_message();
                self.transaction = None;
                self.reply(250, Some((0, 0)), "OK");
            }
            Command::Noop(_) => self.reply(250, Some((0, 0)), "OK"),
            Command::Quit => {
                self.reply(221, Some((0, 0)), "Bye");
                self.close();
            }
            Command::Vrfy { .. } => {
                self.reply(252, Some((0, 0)), "Cannot verify, send to find out");
            }
            Command::Help(_) => self.reply(214, Some((0, 0)), "See RFC 5321"),
            Command::Expn { .. } => self.error(502, (5, 1), "Not implemented"),
            Command::StartTls => return self.start_tls(),
            Command::Auth { mechanism, initial } => return self.auth(mechanism, initial),
            Command::Lhlo(name) if self.config.lmtp => self.greet(name, true),
            Command::Lhlo(_) => self.error(500, (5, 1), "This is SMTP, not LMTP"),
            Command::Bdat { size, last } if self.config.chunking => self.bdat(size, last),
            Command::Bdat { .. } => {
                // Not offered, so the chunk that follows would be read as commands.
                self.error(502, (5, 1), "CHUNKING not offered");
                self.close();
            }
        }
        None
    }

    fn greet(&mut self, name: Domain, extended: bool) {
        self.helo = Some(name);
        self.extended = extended;
        self.abort_message();
        self.transaction = None;
        let mut lines = Vec::from([String::from(self.config.domain.as_str())]);
        if extended {
            let auth_allowed =
                !self.authenticated && (self.tls || self.config.allow_plaintext_auth);
            let offered = Extensions {
                pipelining: true,
                eight_bit_mime: true,
                enhanced_status_codes: true,
                smtputf8: self.config.smtputf8,
                dsn: self.config.dsn,
                starttls: self.config.starttls && !self.tls,
                // RFC 8689 section 2: it may only be used inside TLS, so it is only announced there.
                require_tls: self.config.requiretls && self.tls,
                chunking: self.config.chunking,
                binary_mime: self.config.chunking && self.config.binary_mime,
                size: Some(self.config.max_message_size as u64),
                auth: if auth_allowed {
                    self.config.auth_mechanisms.clone()
                } else {
                    Vec::new()
                },
                ..Extensions::default()
            };
            lines.extend(offered.to_lines());
        }
        match Reply::multiline(250, lines.iter().map(String::as_str)) {
            Ok(reply) => reply.write(&mut self.output),
            // The configured name and at most 32 short mechanisms always fit.
            Err(_) => self.reply(451, None, "Local error"),
        }
    }

    fn mail(&mut self, from: Option<Mailbox>, params: &[Param]) -> Option<Event> {
        if self.helo.is_none() {
            let text = if self.config.lmtp {
                "Send LHLO first"
            } else {
                "Send EHLO first"
            };
            self.error(503, (5, 1), text);
        } else if self.transaction.is_some() {
            self.error(503, (5, 1), "Sender already given");
        } else if self.config.require_tls && !self.tls {
            self.error(530, (7, 0), "Must issue a STARTTLS command first");
        } else if self.config.require_auth && !self.authenticated {
            self.error(530, (7, 0), "Authentication required");
        } else if from.as_ref().is_some_and(|m| self.unqualified(m)) {
            self.error(554, (1, 8), "Sender domain is not fully qualified");
        } else {
            match self.mail_params(from, params) {
                Ok(mail) => {
                    self.state = State::Mail(mail.clone());
                    return Some(Event::Mail(mail));
                }
                Err(reply) => {
                    reply.write(&mut self.output);
                    self.count_error();
                }
            }
        }
        None
    }

    fn mail_params(&self, from: Option<Mailbox>, params: &[Param]) -> Result<MailFrom, Reply> {
        let bad_value = || Reply::fixed(501, Some((5, 4)), "Bad parameter value");
        let unknown = || Reply::fixed(555, Some((5, 4)), "Parameter not recognized");
        if !self.extended && !params.is_empty() {
            return Err(unknown());
        }
        let mut mail = MailFrom {
            from,
            size: None,
            eight_bit: false,
            smtputf8: false,
            dsn: MailDsn::default(),
            requiretls: false,
            binary_mime: false,
        };
        for (i, p) in params.iter().enumerate() {
            let is = |k: &str| p.keyword.eq_ignore_ascii_case(k);
            if params[..i].iter().any(|q| is(&q.keyword)) {
                return Err(Reply::fixed(501, Some((5, 4)), "Parameter repeated"));
            }
            if is("SIZE") {
                let value = p.value.as_deref().ok_or_else(bad_value)?;
                if value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad_value());
                }
                // Twenty digits may not fit; that is too large all the same.
                let size = value.parse::<u64>().unwrap_or(u64::MAX);
                if size > self.config.max_message_size as u64 {
                    return Err(Reply::fixed(552, Some((3, 4)), "Message too large"));
                }
                mail.size = Some(size);
            } else if is("BODY") {
                match p.value.as_deref() {
                    Some(v) if v.eq_ignore_ascii_case("8BITMIME") => mail.eight_bit = true,
                    Some(v) if v.eq_ignore_ascii_case("7BIT") => {}
                    Some(v)
                        if v.eq_ignore_ascii_case("BINARYMIME")
                            && self.config.chunking
                            && self.config.binary_mime =>
                    {
                        mail.binary_mime = true;
                    }
                    _ => return Err(bad_value()),
                }
            } else if is("SMTPUTF8") && self.config.smtputf8 {
                if p.value.is_some() {
                    return Err(bad_value());
                }
                mail.smtputf8 = true;
            } else if is("REQUIRETLS") && self.config.requiretls && self.tls {
                if p.value.is_some() {
                    return Err(bad_value());
                }
                mail.requiretls = true;
            } else if is("RET") && self.config.dsn {
                let value = p.value.as_deref().ok_or_else(bad_value)?;
                mail.dsn.ret = Some(Return::parse(value).ok_or_else(bad_value)?);
            } else if is("ENVID") && self.config.dsn {
                let value = p.value.as_deref().ok_or_else(bad_value)?;
                mail.dsn.envid = Some(EnvelopeId::parse(value).ok_or_else(bad_value)?);
            } else if is("AUTH") && !self.config.auth_mechanisms.is_empty() {
                // Checked and discarded, which is AUTH=<> (RFC 4954 section 5): no client is trusted.
                let value = p.value.as_deref().ok_or_else(bad_value)?;
                xtext_decode(value).map_err(|_| bad_value())?;
            } else {
                return Err(unknown());
            }
        }
        if !mail.smtputf8 && mail.from.as_ref().is_some_and(|m| !m.is_ascii()) {
            return Err(Reply::fixed(550, Some((6, 7)), "Address needs SMTPUTF8"));
        }
        Ok(mail)
    }

    /// Whether this server refuses the mailbox's domain as a single label.
    fn unqualified(&self, mailbox: &Mailbox) -> bool {
        let domain = mailbox.domain();
        self.config.require_qualified_domains
            && !domain.is_literal()
            && !domain.as_str().contains('.')
    }

    fn recipient(&mut self, to: Recipient, params: &[Param]) -> Option<Event> {
        let Some(t) = &self.transaction else {
            self.error(503, (5, 1), "Send MAIL first");
            return None;
        };
        let utf8 = to.mailbox().is_some_and(|m| !m.is_ascii());
        if t.failed {
            self.error(503, (5, 1), "Send RSET first");
        } else if t.chunks.is_some() {
            self.error(503, (5, 1), "BDAT already begun");
        } else if utf8 && !t.mail.smtputf8 {
            self.error(553, (6, 7), "Address needs SMTPUTF8");
        } else if to.mailbox().is_some_and(|m| self.unqualified(m)) {
            self.error(554, (1, 2), "Recipient domain is not fully qualified");
        } else if let Err(reply) = self.rcpt_params(params) {
            reply.write(&mut self.output);
            self.count_error();
        } else if t.recipients.len() >= self.config.max_recipients {
            // Not counted as an error: the client is told to send the rest later.
            self.reply(452, Some((5, 3)), "Too many recipients");
        } else {
            let dsn = self.rcpt_params(params).unwrap_or_default();
            self.state = State::Recipient(to.clone(), dsn);
            return Some(Event::Recipient(to));
        }
        None
    }

    /// `NOTIFY` and `ORCPT`, where `DSN` is offered; nothing else is known on `RCPT`.
    fn rcpt_params(&self, params: &[Param]) -> Result<RcptDsn, Reply> {
        let bad_value = || Reply::fixed(501, Some((5, 4)), "Bad parameter value");
        let mut dsn = RcptDsn::default();
        for p in params {
            let value = p.value.as_deref();
            let repeated = || Reply::fixed(501, Some((5, 4)), "Parameter repeated");
            if self.extended && self.config.dsn && p.keyword.eq_ignore_ascii_case("NOTIFY") {
                if dsn.notify.is_some() {
                    return Err(repeated());
                }
                dsn.notify = Some(value.and_then(Notify::parse).ok_or_else(bad_value)?);
            } else if self.extended && self.config.dsn && p.keyword.eq_ignore_ascii_case("ORCPT") {
                if dsn.orcpt.is_some() {
                    return Err(repeated());
                }
                let orcpt = value.and_then(OriginalRecipient::parse);
                dsn.orcpt = Some(orcpt.ok_or_else(bad_value)?);
            } else {
                return Err(Reply::fixed(555, Some((5, 4)), "Parameter not recognized"));
            }
        }
        Ok(dsn)
    }

    fn data(&mut self) {
        // RFC 3030: DATA does not mix with BDAT and cannot carry BINARYMIME, and after either mistake the
        // transaction has to be reset.
        if let Some(t) = &mut self.transaction {
            if t.failed || t.chunks.is_some() || t.mail.binary_mime {
                t.failed = true;
                t.chunks = None;
                self.abort_message();
                self.error(503, (5, 1), "Send RSET, then BDAT");
                return;
            }
        }
        match &self.transaction {
            None => self.error(503, (5, 1), "Send MAIL first"),
            Some(t) if t.recipients.is_empty() => {
                // RFC 2033 section 4.2 asks 503 of LMTP.
                let code = if self.config.lmtp { 503 } else { 554 };
                self.error(code, (5, 1), "No valid recipients");
            }
            Some(_) => {
                self.state = State::Data(DataReader::new(
                    self.config.max_message_size,
                    self.config.max_text_line,
                ));
                self.reply(354, None, "End data with <CR><LF>.<CR><LF>");
                self.start_message();
            }
        }
    }

    fn start_tls(&mut self) -> Option<Event> {
        if self.tls {
            self.error(503, (5, 1), "TLS already active");
        } else if !self.config.starttls {
            self.error(502, (5, 1), "Not implemented");
        } else if !self.input.is_empty() {
            // Plaintext sent behind STARTTLS would otherwise be read as if it had come through TLS.
            self.reply(554, Some((5, 0)), "Data pipelined after STARTTLS");
            self.close();
        } else {
            self.reply(220, Some((0, 0)), "Ready to start TLS");
            self.state = State::AwaitingTls;
            return Some(Event::StartTls);
        }
        None
    }

    fn auth(&mut self, mechanism: String, initial: Option<Secret>) -> Option<Event> {
        if self.config.auth_mechanisms.is_empty() {
            self.error(502, (5, 1), "Not implemented");
        } else if self.helo.is_none() || !self.extended {
            let text = if self.config.lmtp {
                "Send LHLO first"
            } else {
                "Send EHLO first"
            };
            self.error(503, (5, 1), text);
        } else if self.authenticated {
            self.error(503, (5, 1), "Already authenticated");
        } else if self.transaction.is_some() {
            self.error(503, (5, 1), "Not during a mail transaction");
        } else if !self.tls && (self.config.require_tls || !self.config.allow_plaintext_auth) {
            self.error(504, (5, 4), "Encryption required");
        } else if !self.config.auth_mechanisms.contains(&mechanism) {
            self.error(504, (5, 4), "Mechanism not supported");
        } else {
            self.state = State::Auth;
            return Some(Event::Auth { mechanism, initial });
        }
        None
    }

    fn auth_line(&mut self, line: Vec<u8>) -> Option<Event> {
        self.state = State::Command;
        if line == b"*" {
            self.error(501, (7, 0), "Authentication aborted");
        } else if base64::decode(&line).is_err() {
            self.error(501, (5, 2), "Cannot decode response");
        } else {
            self.state = State::Auth;
            return Some(Event::AuthResponse(Secret::new(line)));
        }
        None
    }
}
