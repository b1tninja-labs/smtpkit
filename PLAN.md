# smtpkit plan

Written 2026-12-12.

## The problem

The first use is hosting an SMTP server that receives mail, with a web interface possibly later. Sending comes after.
The portfolio takes no third-party stack, so the protocol is built here.

## Shape

A sans-I/O protocol library (the `protocol` feature of `smtpkit`), `no_std` + `alloc`, no `unsafe`, no third-party dependency. Octets in, octets and events
out. The caller supplies sockets, TLS, time, storage and every policy decision.

- `Server`: one connection's receiving state machine. It refuses whatever the caller does not accept.
- `Client`: one mail transaction, sending.
- The codec both use: commands, replies, `EHLO` keywords, paths, message data.

Hosting is a second crate, `smtpkit-server`: sockets, one thread per connection, timeouts, the delivery store
(`docs/store.md`), limits, trace fields, the settings file (`docs/config.md`) and the binary. It is the only place
with I/O. TLS is `tlskit`'s combined server (`tls.rs`). Submission listeners take `AUTH PLAIN`
(`auth.rs`) and deliver locally. The web interface is a webmail outside this
workspace (below).

## Web interface

The owner, 2026-12-12: "yes i think a python sibling / or optional feature using rustgi for a web mail interface".

- A sibling project, `../mxweb` (a plan directory), not a cargo feature: these crates stay free of Python.
- `rustgi` is a WSGI server for Python written in Rust. The application is plain WSGI and `rustgi` an optional extra.
  What was read about it, its limits (single thread, no TLS, no wheel for CPython 3.13 or newer) and the
  alternatives are in `../mxweb/PLAN.md`.
- It reads this server's own delivery store, not IMAP (no IMAP server exists yet). The store layout is therefore a
  written contract owned here: `ROADMAP.md`, `smtp.web.store-contract`, after `smtp.host.delivery`.

## What hosting needs that does not exist

| Need | State |
|---|---|
| TLS server | `tlskit`, used; reviewed once, unaudited (D1) |
| SASL for submission | `mxkit::sasl`, used: `PLAIN` in both directions |
| DNS | `smtpkit-resolver` over `dnskit`; `MX` delivery to other domains is later |
| Message parsing | `mxkit::message`, not needed to receive and store |

## Not in scope

- In the protocol crate, a queue or retry: the client sends one transaction. The server crate queues and retries for
  one smarthost or, directly, for each recipient domain's `MX` hosts.
- IMAP and POP3 access to stored mail (`imapkit`, `pop3kit`).
- In the protocol, SPF, DKIM and DMARC (their own modules and features of `smtpkit`, D5). MTA-STS, DANE, TLS reporting, spam filtering.
- The obsolete `SEND`, `SOML`, `SAML` and `TURN`.

## Threats

A hostile client or server: every line, list and count bounded; bare CR or LF fatal; nothing pipelined behind
`STARTTLS` trusted; no relaying without a caller's acceptance; secrets and message text absent from `Debug`. Not
answered here: connection floods and slow peers (M2), forged senders (D5), a caller that accepts everything.

## Testing

The protocol crate is tested with in-memory transcripts. The server crate is tested over loopback sockets; no test
reaches another machine. Checked by hand on 2026-12-12: Python's `smtplib` delivered a message to the binary over
loopback, was refused a relay, and the stored body matched with CRLF line ends. With TLS, Python's `ssl` and `openssl s_client` verified the certificate and
connected over TLS 1.3 and 1.2, with `STARTTLS` and on a TLS port. Submission was tested with this crate's own client over `tlskit`; no other client has authenticated to it.
