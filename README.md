# smtpkit

A sans-I/O SMTP protocol library in Rust: the receiving server, the sending client and the codec they share.
`no_std` + `alloc`, no `unsafe`, no third-party dependency. It opens no socket and performs no TLS; you move the
octets.

Not yet a mail server: there is no binary, socket driver or storage (`ROADMAP.md`, M2), and it has not been run
against another implementation.

## Receiving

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
commands in `AGENTS.md`; it expects `../mailkit` beside this repository. Apache-2.0.
