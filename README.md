# smtpkit

SMTP in Rust, with no `unsafe` and no third-party dependency. Two crates:

| Crate | What |
|---|---|
| `smtpkit` | sans-I/O, `no_std`: the receiving server, the sending client and the codec they share |
| `smtpkit-server` | the server you can run: sockets, mailboxes, delivery store, trace fields, limits |

## Running the server

    cargo run -p smtpkit-server -- server.conf

`docs/config.md` describes the settings file and `docs/store.md` where mail is put.

**Not ready for the public internet.** There is no TLS, so mail arrives in clear text; no `AUTH` or submission; no
SPF, DKIM, DMARC or spam filtering (`ROADMAP.md`). It has been tried against one other client, on loopback.

## Receiving, in your own program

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
`take_output` until `ClientEvent::Closed`.

## Documents

`PLAN.md` design, `ROADMAP.md` obligations and owner decisions, `docs/rfc-map.md` the RFC spine. Build with the four
commands in `AGENTS.md`; it expects `../mxkit` beside this repository. Apache-2.0.
