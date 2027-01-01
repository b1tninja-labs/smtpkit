//! Sans-I/O mail libraries in Rust.
//!
//! [`lookup`], the DNS questions mail authentication asks, is always built. Everything else is a cargo feature, and
//! there are no default features:
//!
//! * `protocol`: the SMTP client and server and the codec they share, at the crate root, with `sasl`.
//! * `spf`, `dkim`, `dmarc`, `mtasts`, `tlsrpt`, `feedback`: a module of the same name each.
//! * `dmarc-report`: DMARC aggregate reports, the module `dmarc_report`.
//!
//! The caller moves octets: push what the transport delivered, take the octets to send, and answer the events in
//! between. Nothing here opens a socket, reads a clock or starts TLS. The peer is assumed hostile at both ends.
//!
//! With `protocol`, the receiving side is `Server`. It refuses every sender, recipient and message that the caller
//! does not accept, so a caller that decides nothing relays nothing. The sending side of one mail transaction is
//! `Client`.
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

#[cfg(feature = "dkim")]
pub mod dkim;
#[cfg(feature = "dmarc")]
pub mod dmarc;
#[cfg(feature = "dmarc-report")]
pub mod dmarc_report;
#[cfg(feature = "feedback")]
pub mod feedback;
pub mod lookup;
#[cfg(feature = "mtasts")]
pub mod mtasts;
#[cfg(feature = "spf")]
pub mod spf;
#[cfg(feature = "tlsrpt")]
pub mod tlsrpt;

// What the two report modules share.
#[cfg(any(feature = "dmarc-report", feature = "tlsrpt"))]
mod report;

#[cfg(feature = "protocol")]
mod address;
#[cfg(feature = "protocol")]
mod client;
#[cfg(feature = "protocol")]
mod command;
#[cfg(feature = "protocol")]
mod data;
#[cfg(feature = "protocol")]
mod dsn;
#[cfg(feature = "protocol")]
mod ehlo;
#[cfg(feature = "protocol")]
mod param;
#[cfg(feature = "protocol")]
mod reply;
#[cfg(feature = "protocol")]
mod server;
#[cfg(feature = "protocol")]
mod util;

#[cfg(feature = "protocol")]
/// The SASL mechanisms a [`Client`] authenticates with.
pub use mxkit::sasl;

#[cfg(feature = "protocol")]
pub use address::{
    AddressError, Domain, MAX_DOMAIN, MAX_LABEL, MAX_LOCAL_PART, MAX_PATH, Mailbox, Recipient,
};
#[cfg(feature = "protocol")]
pub use client::{
    Client, ClientConfig, ClientError, ClientEvent, Outcome, PIPELINE_WINDOW, Stage, TlsPolicy,
    Transaction,
};
#[cfg(feature = "protocol")]
pub use command::{
    Command, CommandError, MAX_AUTH_LINE, MAX_COMMAND_LINE, MAX_EXTENDED_COMMAND_LINE, MAX_PARAMS,
    Secret,
};
#[cfg(feature = "protocol")]
pub use data::{
    ContentInfo, ContentScan, DataError, DataPiece, DataReader, DataWriter, MAX_TEXT_LINE,
    TextCheck, write_data,
};
#[cfg(feature = "protocol")]
pub use dsn::{
    EnvelopeId, MAX_ENVID, MAX_ORCPT, MailDsn, Notify, OriginalRecipient, RcptDsn, Return,
};
#[cfg(feature = "protocol")]
pub use ehlo::Extensions;
#[cfg(feature = "protocol")]
pub use param::{Param, XtextError, xtext_decode, xtext_encode};
#[cfg(feature = "protocol")]
pub use reply::{EnhancedCode, MAX_REPLY_LINE, Reply, ReplyError, ReplyParser};
#[cfg(feature = "protocol")]
pub use server::{
    Config, ConfigError, Event, Incoming, MailFrom, Message, MessageData, Server, StateError,
};
#[cfg(feature = "protocol")]
pub use util::{base64_decode, base64_encode, constant_time_eq};
