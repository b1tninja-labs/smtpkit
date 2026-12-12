# smtpkit plan

Written 2026-12-12.

## The problem

The first use is hosting an SMTP server that receives mail, with a web interface possibly later. Sending comes after.
The portfolio takes no third-party stack, so the protocol is built here.

## Shape

A sans-I/O protocol library, `no_std` + `alloc`, no `unsafe`, no third-party dependency. Octets in, octets and events
out. The caller supplies sockets, TLS, time, storage and every policy decision.

- `Server`: one connection's receiving state machine. It refuses whatever the caller does not accept.
- `Client`: one mail transaction, sending.
- The codec both use: commands, replies, `EHLO` keywords, paths, message data.

Hosting is a second crate, `smtpkit-server` (not yet created; `ROADMAP.md` D2): sockets, timeouts, TLS, storage,
limits, trace fields, the binary. It is the only place with I/O. The web interface is a webmail outside this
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
| TLS server | `tlskit` has one and calls it a test peer (D1) |
| SASL for submission | `mailkit-sasl`, being written |
| MX lookup, DNS | only for sending and for SPF, DKIM, DMARC; later |
| Message parsing | `mailkit-message`, not needed to receive and store |

## Not in scope

- An MTA queue and relaying to other hosts. The client sends one transaction; retry is its caller's.
- IMAP and POP3 access to stored mail (`imapkit`, `pop3kit`).
- MTA-STS, DANE, TLS reporting, SPF, DKIM, DMARC, spam filtering (`docs/rfc-map.md`, D5).
- The obsolete `SEND`, `SOML`, `SAML` and `TURN`.

## Threats

A hostile client or server: every line, list and count bounded; bare CR or LF fatal; nothing pipelined behind
`STARTTLS` trusted; no relaying without a caller's acceptance; secrets and message text absent from `Debug`. Not
answered here: connection floods and slow peers (M2), forged senders (D5), a caller that accepts everything.

## Testing

In-memory transcripts and the client against the server. No test opens a socket or sends mail. Nothing has been run
against another implementation yet; do that with a local peer before M2 is called done.
