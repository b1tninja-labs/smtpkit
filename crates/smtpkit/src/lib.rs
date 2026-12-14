//! Sans-I/O SMTP client and server protocol library in Rust.
//!
//! The caller moves octets: push what the transport delivered, take the octets to send, and answer the events in
//! between. Nothing here opens a socket, reads a clock or starts TLS. The peer is assumed hostile at both ends.
//!
//! The receiving side is [`Server`]. It refuses every sender, recipient and message that the caller does not
//! accept, so a caller that decides nothing relays nothing. The sending side of one mail transaction is
//! [`Client`].
//!
//! ```
//! use smtpkit::{Config, Domain, Event, Server};
//!
//! let mut server = Server::new(Config::new(Domain::parse("mx.example.org").unwrap())).unwrap();
//! assert!(server.take_output().starts_with(b"220 "));
//!
//! server.receive(b"EHLO client.example.com\r\nMAIL FROM:<a@example.com>\r\n");
//! assert!(matches!(server.poll(), Some(Event::Mail(_))));
//! server.accept().unwrap();
//! assert_eq!(server.poll(), None);
//! ```

#![no_std]

extern crate alloc;

mod address;
mod client;
mod command;
mod data;
mod dsn;
mod ehlo;
mod param;
mod reply;
mod server;
mod util;

/// The SASL mechanisms a [`Client`] authenticates with.
pub use mxkit_sasl as sasl;

pub use address::{
    AddressError, Domain, MAX_DOMAIN, MAX_LABEL, MAX_LOCAL_PART, MAX_PATH, Mailbox, Recipient,
};
pub use client::{
    Client, ClientConfig, ClientError, ClientEvent, Outcome, PIPELINE_WINDOW, Stage, TlsPolicy,
    Transaction,
};
pub use command::{
    Command, CommandError, MAX_AUTH_LINE, MAX_COMMAND_LINE, MAX_EXTENDED_COMMAND_LINE, MAX_PARAMS,
    Secret,
};
pub use data::{
    ContentInfo, ContentScan, DataError, DataPiece, DataReader, DataWriter, MAX_TEXT_LINE,
    TextCheck, write_data,
};
pub use dsn::{
    EnvelopeId, MAX_ENVID, MAX_ORCPT, MailDsn, Notify, OriginalRecipient, RcptDsn, Return,
};
pub use ehlo::Extensions;
pub use param::{Param, XtextError, xtext_decode, xtext_encode};
pub use reply::{EnhancedCode, MAX_REPLY_LINE, Reply, ReplyError, ReplyParser};
pub use server::{
    Config, ConfigError, Event, Incoming, MailFrom, Message, MessageData, Server, StateError,
};
pub use util::{base64_decode, base64_encode, constant_time_eq};
