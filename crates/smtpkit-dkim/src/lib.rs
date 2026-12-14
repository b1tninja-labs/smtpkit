//! DKIM signing and verification (RFC 6376, updated by RFC 8301, RFC 8463 and RFC 8616), with no I/O.
//!
//! The caller supplies the message as it travels (CRLF line ends, before dot-stuffing), the time, a
//! [`Lookup`](smtpkit_lookup::Lookup) for the key records and, to sign, a private key.
//!
//! * [`verify`] evaluates each `DKIM-Signature` field and names the signing domain and selector.
//!   [`Report::passing_domains`] is what DMARC identifier alignment should use.
//! * [`sign`] returns the `DKIM-Signature` field to put in front of the message.
//!
//! [`verify`] takes `rsa-sha256` and `ed25519-sha256` (RFC 8463); [`sign`] makes `rsa-sha256` only. `rsa-sha1`
//! never verifies and RSA keys under 1024 bits are refused (RFC 8301).
//!
//! [`Verifier`], [`Signer`] and [`arc::Validator`] do the same for a message that arrives in pieces, keeping its
//! header section and hashing its body as it passes.
//!
//! [`arc`] validates and makes the Authenticated Received Chain of RFC 8617 (experimental).
//!
//! A passing signature says nothing about header fields it does not cover, nor that the message has only one `From`
//! field (RFC 6376 section 8.15); a consumer that shows or aligns on `From` must check that itself.
//!
//! # Private keys and timing
//!
//! The private operation is `cryptokit`'s: no blinding and no CRT, with that crate's stated limits on constant
//! time. Do not sign on demand for a party that can measure the time precisely (RFC 6376 section 8.11).

#![no_std]

extern crate alloc;

pub mod arc;
mod key;
mod message;
mod sign;
mod tags;
mod verify;

pub use message::{Canonicalization, MessageError};
pub use sign::{
    DEFAULT_OVERSIGNED_FIELDS, DEFAULT_SIGNED_FIELDS, SignError, SignOptions, Signer, sign,
};
pub use verify::{PermFail, Report, SignatureResult, Verdict, Verifier, VerifyOptions, verify};

/// The smallest RSA modulus that signs or verifies, in bits (RFC 8301 section 3.2).
pub const MIN_KEY_BITS: usize = 1024;

/// The largest RSA modulus used, in bits. RFC 8301 section 3.2 requires verifiers to handle 1024 to 4096; larger
/// ones are optional and refused here, to bound the work a hostile key record can ask for.
pub const MAX_KEY_BITS: usize = 4096;

/// The most names accepted in an `h=` tag.
pub const MAX_SIGNED_NAMES: usize = 128;
