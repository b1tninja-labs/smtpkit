# smtpkit

SMTP in Rust, with no `unsafe` and no third-party dependency. The two that run a server are below; the sender authentication,
policy and report libraries have their own sections.

| Crate | What |
|---|---|
| `smtpkit` | sans-I/O, `no_std`: the libraries; each part below is a cargo feature |
| `smtpkit-server` | the server you can run: sockets, mailboxes, delivery store, trace fields, limits |
| `smtpkit-resolver` | the DNS stub resolver that answers `smtpkit::lookup` questions |

`smtpkit` has no default features. `smtpkit::lookup` is always built. `protocol` is the receiving server, the sending
client, the codec they share and `smtpkit::sasl`. `spf`, `dkim`, `dmarc`, `mtasts`, `tlsrpt` and `feedback` are each
the module of the same name, and `dmarc-report` is `smtpkit::dmarc_report`. RSA and Ed25519 come with `dkim` only, so
a program that checks policy builds no cryptography unless it asks.

## Running the server

    cargo run -p smtpkit-server -- server.conf

`docs/config.md` describes the settings file and `docs/store.md` where mail is put. A program that uses the server as a
library can supply its own store (`store::Delivery`), password check (`auth::Credentials`) and directory of addresses
(`directory::Directory`).

A list address can be given one-click unsubscription (RFC 8058): its mail goes out with a URI of its own for each
recipient, DKIM signed. The server writes and reads the URI; answering it over HTTPS is the operator's part.

Abuse reports (RFC 5965) sent to a `feedback` address are checked for a listed reporter's DKIM signature and for the
sealed mark this server puts on mail it sends on, and the outcome is logged; nothing is done automatically.

With a certificate and key it offers `STARTTLS` and, if asked, a TLS-only port. With a users file it also takes
submissions on ports 587 and 465. With a smarthost configured it queues what they send elsewhere and passes it on
over verified TLS with the certificate's revocation checked; with `direct on` instead it delivers to each recipient
domain's `MX` hosts, over TLS where they offer it. Either way the submitter is told when a message is delayed or given up on. Submitters may ask for delivery status
notifications (RFC 3461), and may require TLS for a message (`REQUIRETLS`, RFC 8689). A mail server on the same host
can hand it mail over LMTP (RFC 2033); the library's server and client both speak it. It takes `BDAT` chunks, and binary
mail where told to (RFC 3030). A message is written to disk as it arrives and handled from there, so what the server
holds in memory for one does not grow with it. It offers `SMTPUTF8` (RFC 6531): addresses and header fields in UTF-8
are taken, sent on to a smarthost that offers it too, and reported on in the forms of RFC 6533. Local mailbox names
are ASCII.

**Not ready to be trusted on the public internet.** There is no spam filtering, the SPF, DKIM, DMARC and ARC
checks are new and have met only a loopback DNS server, and the TLS engine has had no external audit (`ROADMAP.md`, D1). Tried against Python's `smtplib` and `openssl s_client`,
on loopback only; sending on was tried against a Python `ssl` (OpenSSL) peer over TLS 1.3 and 1.2, and against no real
smarthost. It expects `../mxkit`, `../cryptokit`, `../certpath`, `../dnskit` and `../tlskit` (with `pemkit`, `x509kit`, `berkit`) beside this repository.

## Sending mail now

[`docs/quickstart.md`](docs/quickstart.md) sends through your provider: one message with `smtpkit-server send`, or a
relay on `127.0.0.1`. `send` takes a whole message from a file, or writes one from `--subject`, `--text`, `--html`,
`--attach`, `--cc` and `--bcc`, and `--dry-run` shows it without connecting. From a program, `smtpkit_server::submit::submit` sends message octets with an envelope over
verified TLS and blocks until the server has answered:

```rust,ignore
let mut server = Server::new("smtp.provider.example", Tls::StartTls, "ca-bundle.crt");
server.login = Some(Login::from_file(Path::new("login"))?);
let sent = submit(&server, Some("me@example.org"), &["you@example.net"], message)?;
```

## Receiving, in your own program

With the feature `protocol`:

```rust
use smtpkit::{Config, Domain, Event, Reply, Server};

let mut server = Server::new(Config::new(Domain::parse("mx.example.org")?))?;
server.receive(b"EHLO client.example.com\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.net>\r\n");
while let Some(event) = server.poll() {
    match event {
        Event::Mail(_) => server.accept()?,
        Event::Recipient(to) if to.mailbox().is_some_and(|m| m.domain().as_str() == "example.org") => {
            server.accept()?;
        }
        Event::Recipient(_) => server.reject(&Reply::new(550, "Relaying denied")?)?,
        Event::Message(_) => { /* store it durably, then server.accept()? */ }
        _ => {}
    }
}
let to_send = server.take_output();
```

Anything you do not accept is refused. `STARTTLS` and `AUTH` are handed to you as events; `AUTH` carries opaque base64.

## Sending

`Client::new(ClientConfig { name, tls }, Transaction { from, recipients, content })`, then `receive`, `poll`,
`take_output` until `ClientEvent::Closed`. `Client::authenticate` takes a mechanism from `smtpkit::sasl` and uses it
only inside TLS. `Client::request_notifications` sends `RET`, `ENVID`, `NOTIFY` and `ORCPT` to a server that offers
`DSN`; a `Server` offers it where `Config::dsn` is set. The client groups commands where the server offers `PIPELINING`.
It asks for `SMTPUTF8` when an address is not ASCII or the header section is UTF-8, and sends nothing of such a message
to a server that does not offer it.

## Sender authentication

With a `dkim` key configured, what your users submit from that domain is signed.

With a `resolver` configured, the server checks arriving mail and writes `Authentication-Results`; it rejects on a
DMARC policy only if told to (`docs/config.md`). An ARC chain is validated and its result recorded, as is whether the peer's reverse name leads back to it (`iprev`); a passing chain
does not soften DMARC. The checks are libraries with no I/O:

| Module | What it does | Not yet |
|---|---|---|
| `smtpkit::spf` | SPF evaluation (RFC 7208) | |
| `smtpkit::dkim` | DKIM verification with `rsa-sha256` and `ed25519-sha256`, signing with `rsa-sha256` | Ed25519 signing; RSA signing has no blinding |
| `smtpkit::dkim`, `arc` | ARC validation and sealing (RFC 8617, experimental) | the server seals nothing; untried against other implementations |
| `smtpkit::dmarc` | DMARC policy discovery and alignment (RFC 9989) | IDNA2008 validity tests |

All three take internationalized domain names (RFC 8616): U-labels are lower-cased and Punycode-encoded before they
are looked up or compared, without the IDNA2008 validity tests, which need the Unicode tables.

They ask DNS questions through the `smtpkit::lookup` trait. `smtpkit-resolver` answers them over UDP and TCP with
`dnskit`, from resolvers you name, using dnskit's stub resolver for retries and the memory of failures; it does not validate
DNSSEC; with `dane on` the server believes what a validating resolver on the same host says it validated.
For a caller that looks at what a domain publishes, `RecordLookup` asks for `MX` preferences, `SOA` and `CAA`.

## Policies and reports

Libraries with no I/O. The server uses four: `smtpkit::dmarc_report`, to send DMARC aggregate reports about what
arrives, `smtpkit::feedback`, to read abuse reports, `smtpkit::mtasts`, to honour policies when delivering directly,
and `smtpkit::tlsrpt`, to report on the TLS of those deliveries; each only when configured (`docs/config.md`). None of
them has been tried against another implementation.

| Module | What it does | Left to the caller |
|---|---|---|
| `smtpkit::mtasts` | MTA-STS records, policies, MX matching and caching decisions (RFC 8461) | the HTTPS fetch, the cache, applying it when sending |
| `smtpkit::tlsrpt` | TLS reports: the record, the JSON, the message (RFC 8460) | gathering results, DKIM signing, sending by mail or HTTPS |
| `smtpkit::dmarc_report` | DMARC aggregate reports: rows, XML, destinations, the message (RFC 9990) | keeping a period's results, DKIM signing, sending |
| `smtpkit::feedback` | reading abuse feedback reports (RFC 5965) | receiving them, checking who sent them |

`tlsrpt` and `dmarc_report` share a private module: gzip, `mailto` addresses, dates and the report message.

## Documents

`PLAN.md` design, `ROADMAP.md` obligations and owner decisions, `docs/rfc-map.md` the RFC spine. Build with the four
commands in `AGENTS.md`; it expects `../mxkit` and `../cryptokit` beside this repository. Apache-2.0.
