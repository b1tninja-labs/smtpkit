# Server configuration

One setting per line: a key, white space, its value. Empty lines and lines whose first character is `#` are
ignored; there are no comments after a value. An unknown key, a second use of a key that may occur once, a repeated
entry and a bad value are errors that name the line. The whole file is at most 1 MiB. A path is the rest of its
line, without quotes, and a relative one is taken from the directory the server is started in. To relay through a
provider on this host alone, start with [`quickstart.md`](quickstart.md).

## Example

`crates/smtpkit-server/tests/policy.rs` parses this block.

```text
# Who this server is and where it listens.
hostname mx.example.org
listen 0.0.0.0:25
listen [::]:25
store /var/spool/smtpkit

# Whose mail it takes.
domain example.org
domain example.net
mailbox alice@example.org
mailbox bob@example.org
mailbox postmaster@example.net
alias sales@example.org bob@example.org
alias info@example.net alice@example.org

# Takes <Postmaster> and postmaster@example.org.
postmaster alice@example.org

max-message-size 26214400
max-connections 200
max-per-peer 10
command-timeout 300
```

## TLS

With `tls-certificate` and `tls-key`, the `listen` addresses offer `STARTTLS` and `listen-tls` addresses expect TLS at
once. TLS is never required: a server that receives mail for a public domain has to take it in clear text from a sender
that cannot do better. The files are read once, at start; restart after renewing a certificate. Keep the key readable
only by the server's user. That the key belongs to the certificate is not checked at start.

Use an ECDSA key (P-256). `tlskit`'s RSA signing has no blinding, so its timing may tell a patient attacker about an
RSA key; the server warns at start. A sender too old to offer the extended main secret fails the TLS 1.2 handshake.

## Submission

`listen-submission` (port 587, `STARTTLS`) and `listen-submissions` (port 465, TLS at once) take mail from this host's
own users. Both need `tls-certificate`, `tls-key` and `users`, inside TLS even on loopback. They are not enough alone:
there has to be a `listen` or `listen-lmtp` line too (`listen 127.0.0.1:2525` where nothing is to arrive from
outside). A submitter:

- authenticates with `AUTH PLAIN`, offered only inside TLS, under the full address, `alice@example.org`;
- sends as an address that delivers to their own mailbox (their aliases too), or with `<>`;
- reaches local mailboxes and, when a smarthost is configured (below), mailboxes in other domains.

A `domain` line makes the whole domain this server's own. An address in it that is no `mailbox` or `alias` is refused
(`550 5.1.1`) and one that is gets delivered here: neither goes to a smarthost. Since a submitter sends as their own
mailbox, somebody whose address is at a domain shared with others (a mail provider's) cannot relay to the others at
it; `smtpkit-server send` can (`quickstart.md`).

Only the envelope sender is checked, not the `From` header field. A message without `Message-ID` is given one. The
`Received` field of a submitted message shows recipients the address the user sent from.

Envelope domains need a dot, and so do the domains in the address fields of a submitted message (`From`, `Sender`,
`Reply-To`, `To`, `Cc`, `Bcc`, their `Resent-` forms and `Disposition-Notification-To`); a domain literal is let
through. Such a message is answered 554 at the end of the data, as is one whose header section or one of those fields
cannot be read: an address without a domain, a field over 65536 octets, or octets that are not UTF-8. Mail that arrives
on `listen` is not held to this.

```text
listen-submission 0.0.0.0:587
listen-submissions 0.0.0.0:465
tls-certificate /etc/smtpkit/cert.pem
tls-key /etc/smtpkit/key.pem
users /etc/smtpkit/users
```

### The users file

One account a line, each a configured `mailbox`; no password is stored. Make a line with

    smtpkit-server hash-password alice@example.org

which reads the password from standard input (typed input is echoed; pipe it in to avoid that) and prints the line:
add it to the file. In Windows PowerShell `>` writes UTF-16, which is refused; write
`... | Out-File -Encoding ascii users`, and use an ASCII password if it is piped in. A UTF-8 byte order mark at the
start of the file is left out. A line is
`account SCRAM-SHA-256 iterations salt stored-key server-key`, the last three in base64, what `SCRAM-SHA-256` stores
(RFC 5802 section 2.1). Keep the file readable by the server alone: it allows guessing at leisure. A password is
prepared with `SASLprep` (RFC 4013), and one with a character newer than Unicode 3.2, such as most emoji, is refused. The file is read once, at start.

A wrong password or unknown account is answered 535; the third on one connection closes it, and after
`auth-failures-per-window` from one address further passwords are answered 454 without being looked at. An attacker
with many addresses is not held by this: use long passwords.

### Sending limits

```text
account-messages-per-period 50
account-recipients-per-period 100
server-messages-per-period 200
server-recipients-per-period 400
send-period 86400
```

These bound what is submitted, by account and for all accounts together, whatever address or connection is used. There
is no limit unless its line is given. A recipient is one `RCPT` that was taken. A message is counted when its data has
arrived, and not if it is then refused. A period starts with the first message counted in it.

The refusal is temporary and has a text of its own: `451 4.7.0 Sending limit of this account reached, try later`, or
`of this server`. It is given at `MAIL` when nothing is left, at `RCPT` for the recipient that would pass a limit, and
after the data when another session used the rest in the meantime. A message with more recipients than a whole period
allows is never taken as it stands. The counts are in memory: a restart starts them again. Mail that arrives on
`listen`, `listen-tls` or `listen-lmtp`, and the reports the server writes itself, are not counted.

## Sending on through a smarthost

With these lines an authenticated submitter may also write to other domains. Mail is queued on disk and handed to one
server, such as a provider's submission service, which delivers it. No `MX` record is looked up.

```text
relay-host smtp.provider.example
relay-ca /etc/ssl/certs/ca-certificates.crt
relay-credentials /etc/smtpkit/smarthost-login
queue /var/spool/smtpkit
```

- The connection is always inside TLS: `STARTTLS` on port 587, or `relay-tls implicit` on port 465. The smarthost's
  certificate must lead to one of the authorities in `relay-ca` and name `relay-host`. There is no way to switch either
  off. A certificate that signs itself cannot be its own authority here. Revocation is asked about (below).
- `relay-credentials` is a file of two lines, the user name and the password, in clear (UTF-8, a byte order mark at
  its start left out): let only the server read it. They are given with `AUTH PLAIN`, the only mechanism used to a
  smarthost: not `LOGIN`, and no OAuth. A smarthost that does not offer `PLAIN` is sent nothing.
- `relay-ca` is a file of PEM certificates; text between them, as a system's bundle has, is ignored. Linux has
  `/etc/ssl/certs/ca-certificates.crt`. Windows has no such file; Git for Windows ships
  `C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt`.
- Reports and delay notices are files under `<store>/<domain>/<local>/new` (`store.md`). This server has no way to
  read them but the directory.
- The queue directory holds messages and their addresses; it belongs to one server. A submitter is told 250 once the
  message is there.
- A recipient, sender or message the smarthost refuses with a 5yz reply is reported to the submitter at once, in a
  delivery report placed in their mailbox. Every other failure, a refused password or certificate included, is tried
  again and reported when `relay-expire` has passed. The report returns the message's header section, not its body.
- While the smarthost cannot be reached or refuses the login, it is tried once per `relay-retry`, not once per
  message.
- A message that has waited `relay-delay-notice` is reported once as delayed, at the first attempt after that time,
  with the time it is given up on. `0` sends no such notice.
- Every report, of failure or delay, is put in the submitter's own mailbox and never sent over SMTP, so a forged or
  mistaken sender address reflects nothing. Mail sent from `<>` is never reported on.
- The smarthost must accept the submitters' addresses as senders.

## Delivering directly

With `direct on` instead of `relay-host`, submitted mail for other domains is delivered to each domain's own mail
exchangers (RFC 5321 section 5). **Nothing is delivered this way unless the line is there.**

```text
direct on
resolver 127.0.0.1:53
relay-ca /etc/ssl/certs/ca-certificates.crt
queue /var/spool/smtpkit
```

`relay-host`, `relay-tls` and `relay-credentials` belong to a smarthost and are errors beside `direct on`. The other
`relay-` keys and `queue` mean what they mean for a smarthost; `relay-port` is 25 unless given. The names are looked
up with the `resolver` lines, never with the system's resolver.

Before using it, know what a public mail system asks of a sending host and this server cannot arrange: port 25 open
outwards, a static address with a reverse name, and SPF, DKIM and DMARC records for your domains. Without them mail
is refused or filed as spam.

**Where a message goes.** The `MX` records of the recipient's domain, most preferred first and equal ones in random
order; a domain without any is its own exchanger. A domain with a null MX (RFC 7505), one that does not exist, and
one whose exchangers have no address are reported to the submitter at once; a domain the resolvers cannot answer for
is tried again.

- An exchanger that is this host ends the list: it and everything it is not preferred to are not tried, and when
  nothing is left the message has looped (`5.4.6`). This host is known by `hostname`, by the addresses it listens on,
  by `direct-address` lines, and by the name a server greets with. A `listen` on `0.0.0.0` or `[::]` does not say
  which addresses the host has: **behind an address translator, or with several addresses, write them on
  `direct-address` lines** (at most 16).
  The greeting is read before TLS, so anybody on the path can write it: where TLS is demanded (`REQUIRETLS`, an
  `enforce` policy, `TLSA` records) a greeting with this host's name makes the message wait, and never fails it.
- **Only public addresses are connected to.** Anybody can publish an `MX` or address record that names a host inside
  your network, so loopback, private, link-local, shared and reserved addresses are refused. `direct-private on`
  allows them, for a mail system inside your own network: every submitter can then have this server connect to any
  address and port `relay-port`.
- The recipients of one message in one domain go in one transaction. Two connections are never made to one domain at
  the same time.
- **32 sessions** send at once, each a thread. At most 8 work for one account, so what one submitter sends cannot stop
  what others do, and report mail (whose destinations strangers publish) shares 8 with domains that took over a minute
  to fail within the last 6 hours. A server is given the time RFC 5321 section 4.5.3.2 asks for, at least 5 minutes for
  a greeting, so these shares, and not short timeouts, are what keep silent servers from holding up other mail.
  Enough accounts, or enough new silent domains over time, can still fill the sessions they may use.
- Of a domain's `MX` records the 16 most preferred are used. One attempt connects to at most 8 addresses, at most 4
  of one exchanger, and takes at most 30 minutes.
- Another address is tried when one cannot be connected to or does not let this server in. What the server says of the
  sender, a recipient or the message stands for the domain: a 5yz reply is reported, a 4yz one is tried again later.
  Once content has been sent no other server is tried. A connection lost after the content, before the reply, leaves
  the message to be sent again, so it may arrive twice (RFC 1047).
- A domain that cannot be reached is left alone for `relay-retry`, however many messages wait for it.

**TLS is opportunistic** (RFC 7435): `STARTTLS` is used where it is offered, and **the certificate is not held
against the server**, since very many mail hosts have none that would pass. A failed handshake is followed by one
attempt in clear text on a new connection. So this protects against nobody who can change what goes over the wire: a
message is encrypted when the other side and the path allow it, no more.

**`REQUIRETLS`** (RFC 8689) needs the server's certificate to verify against `relay-ca` for the exchanger's name, and
the server to offer the extension; nothing is sent otherwise, in clear least of all. Where the domain has `MX`
records it also needs the exchanger's name vouched for: by an `MX` answer the resolver validated (`dane on`, below),
or by an MTA-STS policy that names it (`mta-sts on`, below). Without either such a message is reported with `5.7.30`.
The certificate may then be verified against `relay-ca` or by `TLSA` records.

Revocation (below) is asked about for a certificate that has to be verified, not for opportunistic TLS.

### MTA-STS

```text
mta-sts on
```

With `mta-sts on`, the policy a recipient domain publishes (RFC 8461) is honoured. **It is off unless this line is
there.** The `_mta-sts` record is asked for at each attempt, and the policy fetched from
`https://mta-sts.<domain>/.well-known/mta-sts.txt` when its `id` is new or the policy kept is a day old.

- Under `mode: enforce` mail goes only to exchangers the policy names, inside TLS, with a certificate that verifies
  against `relay-ca` for the exchanger's name. Otherwise the next exchanger is tried, and when none will do the
  message waits and is reported when `relay-expire` has passed. It is never sent in clear.
- Under `mode: testing` delivery is as without a policy. `mode: none` removes one.
- While the record announces a newer `id` than that of the policy kept, and the new policy cannot be fetched, the kept
  one still applies, but no message is given up on because of it: it waits.
- The policy host's certificate has to verify against `relay-ca` too, and `relay-revocation` applies to it: put the
  public authorities there, the system's bundle for instance. No redirect is followed, at most 64 KiB is read, a fetch
  takes at most a minute, and it goes only to addresses delivery may use (`direct-private`).
- A domain whose policy cannot be had, and never was, is delivered to as if it had none, as RFC 8461 section 3.3
  requires: the first contact with a domain can be kept from learning of its policy.
- Policies are kept for their `max_age` in `mta-sts` under the queue directory, at most 5000 of them, so that a restart
  does not forget them. They are refreshed only while mail is being sent to the domain.
- A new policy makes room for itself by dropping one that has expired or requires nothing, never an `enforce` policy in
  force: with 5000 of those, a new one is applied and not kept. A policy met while sending a DMARC report is not kept.
- `mta-sts-port` is the policy host's port, 443. It is there for tests and closed networks; the public internet uses 443.

Mail through a smarthost needs no policy: the smarthost is always verified against `relay-ca` for `relay-host`.

### DANE

```text
resolver 127.0.0.1:53
dane on
```

With `dane on`, DANE for SMTP (RFC 7672) is applied. **It is off unless this line is there, and it rests entirely on
the resolver:** this server validates no DNSSEC signature itself. It asks the resolver to say what it validated (the
`AD` bit) and believes it. So the resolver has to be a validating one that you trust, and every `resolver` line has to
be a loopback address, which the server insists on. A resolver that does not validate, or that sets `AD` without
validating, makes `dane on` worthless or worse; with a non-validating one that never sets `AD`, nothing changes.

- An exchanger whose address and `_25._tcp` `TLSA` answers are validated is sent mail only inside TLS, with a
  certificate its records vouch for: its own certificate (usage 3, `DANE-EE`; names and dates are not looked at), or
  an authority in the chain it presents (usage 2, `DANE-TA`; names and dates are looked at). `relay-ca` and
  `relay-revocation` play no part.
- Records of other usages (0 and 1), or malformed, require TLS of the exchanger without authenticating it.
- Only records that mean something here count. A name with more than 32 of those is not used: the next exchanger is
  tried, or the message waits.
- An address or `TLSA` question that fails, which is what a validating resolver does with forged data, leaves the
  exchanger unused: the next is tried, or the message waits. Without `dane on` one address family's answer is enough.
- Where records apply they are what authenticates the exchanger, also under an MTA-STS `enforce` policy, which still
  says which exchangers may be used. A policy never overrides a failed DANE check (RFC 8461 section 2).
- A `DANE-TA` record that holds only a public key (`2 1 0`) authenticates only a chain that includes the authority's
  certificate. No `TLSA` records are applied to a smarthost.

## LMTP

`listen-lmtp` speaks LMTP (RFC 2033), so that a mail server on this host can hand its mail to the store:

```text
listen-lmtp 127.0.0.1:2400
```

It takes recipients that are local mailboxes and answers for each of them after the data: `250` once that recipient's
copy is durable, `452` or `552` when the quota refuses it (see "Mailbox quota"), `451` when storing it failed, so that only that one is sent again. It relays nothing and offers no
`AUTH`. **The mail server in front is trusted**: nothing about the sender is checked, `Authentication-Results` it wrote
are left in place, and the per-window limits do not apply to it (the connection limits, sizes and timeouts do). Anybody
who can connect can do the same, so only a loopback address is accepted, and never port 25 (section 5). A
configuration may have `listen-lmtp` and no `listen`.

## Mailbox quota

`max-account-bytes` gives every mailbox the same quota; there is none unless it is given. What a mailbox holds is the
size of every message file of its `new` (`docs/store.md`), trace fields included, and whatever another program put
there, such as an IMAP server's `APPEND`. Give `imapkit-server`'s `max-account-bytes` the same number.

| When | Reply |
|---|---|
| `RCPT` to a mailbox that holds the quota or more | `452 4.2.2`: mailbox full, try later |
| `RCPT` after a `SIZE` larger than what is left | `452 4.2.2` |
| `RCPT` after a `SIZE` larger than the whole quota | `552 5.2.3`: never |
| end of the data, the message as stored does not fit what is left | `452 4.2.2` |
| end of the data, the message as stored is larger than the whole quota | `552 5.2.3` |

Over SMTP one reply at the end of the data covers every recipient: when one mailbox has no room nobody gets the
message, and it is tried again for all of them. A sender that declares `SIZE` is refused the full one at `RCPT` and
delivers to the rest; one that does not may hold the others back until it gives up. Over LMTP each recipient is answered
alone. An address that goes to several mailboxes (a `Directory`'s) is refused while one of them has no room. The
postmaster's mailbox has the same quota as any other.

The delivery status notifications and reports this server writes to its own users are not refused, though they count.

The quota is not a bound on the disk: `tmp`, `.spool` and the queue are outside it. It is exact only among the
deliveries of one server process. Another process that writes the same store (a second server, an IMAP server's
`APPEND` or `COPY`) is counted by what it has written and is not held off, so two writers at once can pass the quota by
one message each. The answer at `RCPT` is what was so then; the store decides when it delivers. Each `RCPT` and each
delivery reads the directory once for each mailbox.

## Chunking and binary mail

Every address offers `CHUNKING` (RFC 3030): a message may arrive as `BDAT` chunks. It is held to what `DATA` holds a
message to (a bare CR or LF, or a line over 1000 octets, refuses it with 554), counts against `max-message-size`, and a
chunk that is refused is read to its end without being kept, however large it says it is; the timeouts and
`min-data-rate` are what end a sender that states more than it sends. Those two hold from the first chunk to the last,
the pauses between chunks included.

`binarymime on` also offers `BINARYMIME`. The body of a message so declared may hold any octets, and is stored with
every one of them: **the files are then not all CRLF text**, which a program reading the store must be ready for. Its
header section is still held to the rules of text. Such a message goes on to a smarthost only by `BDAT`, and only if the
smarthost offers `BINARYMIME`; otherwise it is reported to the submitter (`5.6.3`) and not sent, since nothing here
converts it. A message that is all text goes on with `DATA` however it arrived. The default is `off`.

## Requiring TLS

Every address offers `REQUIRETLS` (RFC 8689) once a connection is inside TLS. A message that carries it is stored here
like any other; one that is to be sent on is tagged in the queue and goes to the smarthost only if the smarthost offers
`REQUIRETLS` too. It is then sent with the parameter, and the smarthost takes on the requirement for the rest of the way.

- A smarthost that does not offer it gets nothing of the message: the recipients are reported at once, status `5.7.30`.
- TLS that cannot be had (no `STARTTLS`, a refused handshake, a certificate that does not verify) is reported at once
  too, status `5.7.10`, rather than tried until `relay-expire`. A smarthost that cannot be reached at all is tried as
  for any other message.
- A report about such a message returns the header section only, `RET=FULL` or not. It is put in the submitter's
  mailbox like every report, so it does not travel over SMTP.
- A message from `<>` is not held back when the smarthost lacks the extension.
- A `TLS-Required: No` header field (RFC 8689 section 3) is left in the message for the smarthost to act on. It does not
  relax anything here: the link to the smarthost carries the password and other users' mail, so it is always inside TLS
  with a verified certificate, where section 4.2.2 would have the message go without.

### Revocation of the smarthost's certificate

After the certificate has been accepted, and before anything is said over the connection, the CRLs and OCSP answers
that its path names are fetched and judged, for every certificate below the authority in `relay-ca`.

```text
relay-revocation require
relay-revocation-private off
```

`relay-revocation` is one of:

- `require`, the default: every certificate must be known not to be revoked.
- `if-available`: a certificate known to be revoked is refused; one whose status cannot be had is accepted, and the
  log says so. Whoever can block the fetch can then have a revoked certificate accepted.
- `off`: nothing is fetched.

What happens to the mail:

| What was found | The message | With `REQUIRETLS` |
|---|---|---|
| revoked | nothing is sent; tried again, and reported when `relay-expire` has passed | failed at once, 5.7.10 |
| status not to be had, under `require` | nothing is sent; tried again, and reported when `relay-expire` has passed | the same: it waits |

"Not to be had" covers a certificate that names no CRL and no OCSP responder, a server that does not answer or answers
with an error, an answer that is stale, too large or not signed by an authority for that certificate, and a URL this
client does not take. So **an authority of your own that publishes neither needs `if-available` or `off`**.

- Only `http` URLs are fetched. An address that is not public (loopback, private, link-local) is refused unless
  `relay-revocation-private on`, which an authority inside your own network needs.
- A CRL is kept in memory while it is current (at most 8, 32 MiB together; one of more than 10 MiB is not read). An
  OCSP answer is asked for on every connection, without a nonce, and OCSP stapled to the handshake is not read.
- One exchange takes at most 10 seconds. The fetch runs on the sending thread: a slow server holds up the queue, and
  the server's stop, for as long as the exchanges add up to.
- The CRL and OCSP servers learn when this host connects to the smarthost.

## Delivery status notifications

The submission ports offer `DSN` (RFC 3461); `listen` and `listen-tls` do not. A report goes to the return path,
which a stranger can forge, so this host takes the requests only from its own users and puts every report in the
submitter's own mailbox, sending none over SMTP. A sender outside treats this host as one without `DSN`.

- `NOTIFY=SUCCESS`: a local recipient is reported as delivered once the message is stored. A recipient sent on to a
  smarthost that offers `DSN` is that server's to report; through one that does not, it is reported as relayed.
- `NOTIFY` without `FAILURE`, `NEVER` included: no failure report. Without `DELAY`: no delay notice. A recipient with
  no `NOTIFY` has failures and delay reported.
- `RET=FULL` brings the whole message back in a failure report, up to 10 MiB; otherwise the header section is.
- `ENVID` and `ORCPT` are returned in the reports and, with `NOTIFY` and `RET`, passed to a smarthost that offers `DSN`.
  Such a smarthost sends its own reports to the return path, over ordinary mail.
- To a smarthost without `DSN`, `NOTIFY=NEVER` cannot be passed on, so it may still report a failure of its own.
- Nothing is reported for mail sent from `<>`, and the postmaster is not told of what is dropped; the log says it.

## Internationalized mail

`SMTPUTF8` (RFC 6531) is offered on every listener, with no setting to switch it off.

- Addresses in the envelope may be in UTF-8 when `MAIL` carries `SMTPUTF8`, and header fields may be too.
- The names of local mailboxes, aliases and domains are ASCII, so no local part with another character is delivered
  here. A domain written with U-labels is the same domain as its A-labels: write the A-labels (`xn--...`) on the
  `domain` and `mailbox` lines. The U-labels are converted without the validity tests of IDNA2008.
- The `Received` field of such a message says `with UTF8SMTP` and its relatives. Domains in the trace fields are
  written as they arrived: an A-label is not turned back into a U-label, which RFC 6531 section 3.7.3 asks for.
- Sent on: when an address is not ASCII, or the header section is UTF-8, the smarthost must offer `SMTPUTF8`. One that
  does not is sent nothing, and the submitter is told: status 5.6.7 for an address, 5.6.9 for header fields. Nothing
  is rewritten into ASCII. Only the message's own header section is looked at, not those of its body parts.
- A report about such a mail uses `message/global-delivery-status`, `message/global` and `message/global-headers`
  (RFC 6533) where a part is not ASCII.

## Signing what your users send

```text
dkim example.org 2026 /etc/smtpkit/dkim-example.org.pem
```

The file is an unencrypted RSA private key, 1024 to 4096 bits; 2048 is the usual choice. Keep it readable by the server
alone. It is read at start, where a key or selector that cannot sign stops the server. Publish the public half as a
`TXT` record at `2026._domainkey.example.org`:

    openssl genrsa -out dkim-example.org.pem 2048
    openssl rsa -in dkim-example.org.pem -pubout -outform DER | openssl base64 -A

The record's value is `v=DKIM1; k=rsa; p=` followed by what the second command prints. A record longer than 255 octets,
as a 2048-bit one is, has to be entered as several strings of one record; DNS providers differ in how.

A submitted message is signed with `rsa-sha256` when its one `From` address is in a domain with a key and is an address
of the submitter, by the same rule as `MAIL FROM`. Otherwise it is taken and sent **unsigned**, and the log says why.
Mail that arrives on `listen` is never signed, and neither are delivery reports. The domain must be a configured
`domain`.

The signing operation has no blinding, so a submitter able to time it precisely could learn about the key: give
accounts to people you would trust with that.

## One-click unsubscription

```text
seal-key /etc/smtpkit/seal-key
unsubscribe news@example.org https://lists.example.org/u/
```

Mail submitted with that address in `From` is list mail. It is given

```text
List-Unsubscribe: <https://lists.example.org/u/TOKEN>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
```

and a DKIM signature that covers both, as RFC 8058 section 4 requires; the address's domain therefore needs a `dkim`
line. The token stands for the list address and the one recipient, sealed with `seal-key`, so the URI shows neither.
A list message is refused (`554`) when

- it has more or fewer than one recipient: each needs a URI of its own, so the list software sends one message each;
- it has a `List-Unsubscribe` or `List-Unsubscribe-Post` field already;
- it cannot be signed, as when its `From` names a second address or is not the submitter's own.

Which mail is list mail is decided by `From` alone, compared with the address as written, ignoring case: list an alias
separately. Other mail is untouched.

**The server serves no HTTPS and keeps no list of who has unsubscribed.** What answers the URI is yours. RFC 8058
section 3.1 asks it to take the `POST` as the whole request (no confirmation page, cookie or login) and never to answer
with a redirect; section 3.2 asks mail programs to `POST` only when their user agrees. To learn who a URI takes off
which list, give it on standard input to

    smtpkit-server unsubscribe-address server.conf

which prints the list address and the recipient, or fails when this server did not make it. A token does not expire.

`seal-key` is 64 hexadecimal digits (`openssl rand -hex 32`); keep it readable by the server alone. Changing it makes
every URI already sent unusable.

## Feedback reports

```text
seal-key /etc/smtpkit/seal-key
feedback abuse@example.org
feedback-reporter fbl.provider.example
```

`feedback` is the local address that mail providers send abuse reports to (RFC 5965); it has to deliver to a mailbox.
It needs `resolver`, `relay-host` or `direct on`, `seal-key` and at least one `feedback-reporter`.

With it, every submitted message that is sent on gets a field `Smtpkit-Origin`: a token sealed with `seal-key` that
names the submitter's account, the time and the name this server gave the message. A report arriving at the address on
`listen` or `listen-tls` is then judged on two things:

- **who sent it**: its `From` has one domain, and a DKIM signature of a listed reporter at or above that domain passes
  (a listed domain covers its subdomains);
- **whether the mail was this host's**: the reported message, or its header section, has a token this server made.

The outcome is one line in the log, such as `feedback report from fbl.provider.example: Abuse, 1 incident(s), about
ID submitted by alice@example.org at SECONDS`, or `feedback report set aside:` and why. Nothing else happens: the
report is delivered to the mailbox like any mail, whatever it was judged to be, nothing is stored about it, nothing is
sent and no account is touched. Read the log and decide (RFC 5965 section 8.2 warns against acting on reports
automatically). A report may be repeated, and whoever received one of your messages has its token.

A reporter that strips unknown header fields from what it quotes cannot be checked and its reports are set aside. So
are reports about mail sent before this was configured, or under another `seal-key`. A message over 1 MiB is
delivered without being read as a report, and LMTP and submission are not looked at.

## TLS reports

```text
direct on
dkim example.org sel /etc/smtpkit/dkim.pem
alias tlsrpt@example.org alice@example.org
tls-report tlsrpt@example.org
```

`tls-report` is the address reports are sent from (RFC 8460). It needs `direct on` (only sessions with recipients'
exchangers are reported, not those with a smarthost), a mailbox here to deliver to, and a `dkim` key for its domain.
Publish that key's record without a service type that excludes `tlsrpt`: `s=tlsrpt`, or none.

**Counted**: for each recipient domain, every session of direct delivery that reached a verdict on TLS, under the
`TLSA` records, else the MTA-STS policy, else no policy: success, or why it failed (no `STARTTLS`, a certificate that
would not do, a failed handshake, a policy that could not be fetched, a `TLSA` question that failed). Connections that
could not be made are left out. Kept: names and addresses of exchangers, policies and results, in memory, for at most
1000 domains a day. No mail address, subject or content is kept or sent. A server that is stopped sends what it has
counted; one that dies loses it.

**Sent**: within four hours after each UTC day ends, to each domain whose `_smtp._tls` record names a destination.

- `mailto:` goes through the queue like other mail, DKIM signed. It is delivered **whatever the destination's MTA-STS
  policy or `TLSA` records say**, with TLS where offered, as the RFC requires; its session is not counted.
- `https:` is one `POST` of the compressed report to each of the first two such URIs of a record, to addresses delivery
  may use (`direct-private`), over TLS verified
  against `relay-ca` (revocation is not asked about), following no redirect. A failure is tried again, after 1, 2, 4
  and 8 hours; what waits is lost with the server.
- No day sends to more than 1000 destinations, or to more than 50 of one destination domain or host, and nothing is
  queued while the queue holds 5000 messages or more.
- A stop waits for the reports `tls-report-stop-wait` seconds, 30 unless given (1 to 600), and no `POST` begun in that
  time takes more than 5. One already under way when the stop is asked for may still take its own 30.

## DMARC aggregate reports

```text
resolver 127.0.0.1:53
dmarc-report dmarc@example.org
```

`dmarc-report` is the address reports are sent from (RFC 9990). It must deliver to a mailbox here, where bounces go,
and it needs `resolver`, `relay-host` or `direct on`, and a `dkim` key for its domain: a report that cannot be signed
is not sent.

**Counted**: every message arriving on `listen` and `listen-tls` that was checked, delivered or refused by
`dmarc reject`, under a domain whose DMARC record names a `mailto:` address in `rua`. A message that passes DMARC and
whose subject begins `Report Domain:` is left out, so that two reporting hosts do not report each other's reports
for ever. Kept: the sending host's address, the domains, selectors and results, in memory, within 1000 domains, 10 000
rows and 8 MiB of text. No address of a person, subject or content is kept or sent, and nothing is written to disk
before the report itself is queued.

**Sent**: at the end of each UTC day, and when the server stops, one report to each domain's destinations. The server
that dies loses what it had counted. A destination outside the domain's organization gets one only if it says in the
DNS that it takes them (RFC 9990 section 4); one that could not be checked is asked about twice more, an hour apart.
No day sends to more than 1000 recipients, or to more than 50 of one destination domain, and nothing is queued while
the queue holds 5000 messages or more. A destination in a domain this server holds is delivered to here; the others
go to the queue like other mail, DKIM signed and marked `Auto-Submitted: auto-generated`, and are retried
and given up as it is. Whether they travel on beyond a smarthost over TLS is the smarthost's affair.

`dmarc record`, the default, refuses nothing, and the report then says `none` for mail that failed, with why. What a
domain can make this server send is one report a day about mail that claimed to be from it, to addresses it names.
A server that stops takes up to about half a minute, plus one message's `resolver` time, to make its last reports.

## Checking senders

With one or more `resolver` lines, mail that arrives on `listen` and `listen-tls` is checked with SPF, DKIM, DMARC,
ARC and `iprev`, and the outcome is written above the `Received` field:

```text
Authentication-Results: mx.example.org;
	spf=none
	 smtp.helo=mail.example.net;
	spf=pass
	 smtp.mailfrom=example.net;
	dkim=pass
	 header.d=example.net
	 header.s=2026
	 header.a=rsa-sha256;
	dmarc=pass
	 header.from=example.net;
	arc=none;
	iprev=pass
	 policy.iprev=192.0.2.1
```

For a message that carries an ARC chain (RFC 8617, experimental) the last result reads, for example, `arc=pass
smtp.remote-ip=192.0.2.1 header.oldest-pass=0`, or `arc=fail` with the reason in a comment. It is recorded and nothing
more: a chain that passes does not rescue a message `dmarc reject` refuses, since there is no setting that names
sealers to trust, and a chain that fails is treated as no chain. A chain has at most 50 sets and can cost up to 100
key lookups, within the minute allowed for one message. The server adds no ARC fields of its own.

A resolver is an address and port, `resolver 127.0.0.1:53`, at most eight. This server validates no DNSSEC signature, so it
should run on this host or on a network you control. Submitted mail is not checked: its sender has authenticated.

`dmarc record`, the default, never refuses anything. `dmarc reject` answers `550` to a message that fails a domain's
`p=reject` policy, and to one whose `From` does not name a single domain. RFC 9989 §5.4 asks receivers not to reject on
`p=reject` alone, because mailing lists and forwarders break both checks: choose it knowing that legitimate mail can
be lost. Nothing is done about `p=quarantine` or an SPF `fail` beyond recording it.

When a resolver does not answer, the results say `temperror` and the message is **taken**, under `dmarc reject` too.
The failed question is then not asked again for five seconds, doubling to at most five minutes while it keeps failing
(RFC 9520), so messages that arrive meanwhile get `temperror` at once. These times are not configurable.
The checks of one message take at most a minute. A field of arriving mail that claims this host's name, or the name of
one of its domains, is removed whether or not anything is checked. Both `rsa-sha256` and `ed25519-sha256` signatures are
verified.

`iprev` (RFC 8601 §3) is `pass` when one of the names the peer's address maps back to maps to that address, `fail`
when none does, `permerror` when the address has no name and `temperror` when the resolvers did not say. At most ten
names are looked up. The names are not written anywhere. It is recorded and nothing more: many senders' reverse zones
are not in order, and RFC 8601 §3 relays advice not to treat it as authentication.

## Keys

| Key | Value | Occurs | Default |
|---|---|---|---|
| `hostname` | domain name of this server | once, required | |
| `listen` | address and port, IPv6 in brackets | 0 to 64; this or `listen-lmtp` is required | |
| `listen-lmtp` | loopback address and port, not 25, that speaks LMTP | 0 to 64 | |
| `store` | directory of the delivery store, the rest of the line | once, required | |
| `binarymime` | `on` or `off`: whether `BINARYMIME` is offered | once | `off` |
| `tls-certificate` | PEM file, the certificate chain, leaf first, the rest of the line | once, with `tls-key` | none: no TLS |
| `tls-key` | PEM file, the unencrypted private key (RSA, or ECDSA P-256 or P-384) | once, with `tls-certificate` | none |
| `listen-tls` | address and port that speaks TLS from the first octet (RFC 8314 section 3.3) | 0 to 64; needs the two keys above | |
| `listen-submission` | address and port for submission with `STARTTLS` | 0 to 64 | |
| `listen-submissions` | address and port for submission with implicit TLS | 0 to 64 | |
| `users` | the users file, the rest of the line | once, required for submission | |
| `relay-host` | domain name or IP address of the smarthost | once; needs a submission listener, `relay-ca` and `queue` | none: nothing is sent on |
| `direct` | `on` or `off`: deliver to each domain's mail exchangers | once; needs a submission listener, `resolver`, `relay-ca` and `queue`, and no `relay-host` | `off` |
| `direct-private` | `on` or `off`: deliver to addresses that are not public too | once, with `direct on` | `off` |
| `direct-address` | an IP address this host is reached at | at most 16, with `direct on` | none |
| `dane` | `on` or `off`: apply DANE, believing the `AD` bit of the resolvers | once, with `direct on` and loopback resolvers only | `off` |
| `mta-sts` | `on` or `off`: honour MTA-STS policies | once, with `direct on` | `off` |
| `mta-sts-port` | 1 to 65535: the port of policy hosts | once, with `mta-sts on` | 443 |
| `relay-port` | 1 to 65535 | once | 587, or 465 with implicit TLS; 25 with `direct on` |
| `relay-tls` | `starttls` or `implicit` | once | `starttls` |
| `relay-ca` | PEM file of the trusted authorities, the rest of the line | once, with `relay-host` or `direct on` | |
| `relay-credentials` | file with the user name and password, the rest of the line | once | none: no `AUTH` |
| `relay-revocation` | `require`, `if-available` or `off` | once | `require` |
| `relay-revocation-private` | `on` or `off`: fetch revocation status from addresses that are not public | once | `off` |
| `queue` | directory of the queue, the rest of the line | once, with `relay-host` or `direct on` | |
| `relay-retry` | seconds before the second and third attempt, 1 to 2592000; later ones wait four times as long, at most three hours | once | 1800 |
| `relay-delay-notice` | seconds a message waits before its submitter is told, 0 to 2592000; 0 tells nothing | once | 14400 |
| `relay-expire` | seconds after which a message is given up on, 1 to 2592000 | once | 432000 |
| `dkim` | domain, selector and PEM file of an RSA key, the rest of the line | once a domain, at most 64; needs a submission listener | none: nothing is signed |
| `seal-key` | file of 64 hexadecimal digits, the rest of the line | once, with `unsubscribe` or `feedback` | none |
| `feedback` | the local address abuse reports arrive at | once; needs `resolver`, `relay-host` or `direct on`, `seal-key` and `feedback-reporter` | none: reports are only mail |
| `feedback-reporter` | a domain whose signed reports count, subdomains included | with `feedback`, at most 64 | |
| `tls-report` | the local address TLS reports are sent from | once; needs `direct on` and a `dkim` key for its domain | none: no reports |
| `tls-report-stop-wait` | seconds a stop still sends TLS reports, 1 to 600 | once, with `tls-report` | 30 |
| `dmarc-report` | the local address DMARC aggregate reports are sent from | once; needs `resolver`, `relay-host` or `direct on`, and a `dkim` key for its domain | none: no reports |
| `unsubscribe` | a list address and the `https://` prefix of its unsubscription URIs, at most 200 characters | once an address, at most 64; needs a `dkim` key for its domain | none |
| `resolver` | address and port of a recursive DNS resolver | 0 to 8 | none: senders are not checked |
| `dmarc` | `record` or `reject` | once; needs `resolver` | `record` |
| `domain` | a local domain | one or more, required | |
| `mailbox` | `local@domain` | any number | |
| `alias` | `local@domain` and the mailbox it delivers to | any number | |
| `postmaster` | a configured mailbox | once, required | |
| `max-message-size` | octets, 65536 to 1073741824 | once | 10485760 |
| `max-account-bytes` | octets, 1 to 2^60: the quota of each mailbox (see below) | once | none: no quota |
| `max-connections` | open at once, 1 to 100000 | once | 100 |
| `max-per-peer` | open at once from one address, 1 to 100000 | once | 10 |
| `messages-per-window` | messages from one address per window, at least 1 | once | 100 |
| `octets-per-window` | message octets from one address per window, at least 1 | once | 209715200 |
| `commands-per-window` | commands from one address per window, at least 1 | once | 2000 |
| `auth-failures-per-window` | failed authentications from one address per window, at least 1 | once | 10 |
| `account-messages-per-period` | messages one account submits per period, at least 1 | once | none: no limit |
| `account-recipients-per-period` | recipients of one account's messages per period, at least 1 | once | none: no limit |
| `server-messages-per-period` | messages all accounts submit per period, at least 1 | once | none: no limit |
| `server-recipients-per-period` | recipients of all accounts' messages per period, at least 1 | once | none: no limit |
| `send-period` | seconds, 1 to 2592000 | once | 86400 |
| `max-tracked-peers` | addresses the limiter remembers, 1 to 1000000 | once | 10000 |
| `window` | seconds, 1 to 2592000 | once | 3600 |
| `command-timeout` | seconds, 1 to 2592000 | once | 300 |
| `data-timeout` | seconds, 1 to 2592000 | once | 180 |
| `min-data-rate` | octets per second; 0 sets no minimum | once | 100 |
| `data-grace` | seconds before the minimum rate applies, 0 to 2592000 | once | 60 |

**Memory and disk.** A message is not held in memory: past its first mebibyte it is written to disk as it arrives, and
stored, signed, sent on and returned in a report from there, so `max-message-size` bounds disk space, not memory. Each
connection that is receiving uses one to a few mebibytes. Plan for `max-connections` times `max-message-size` in
`<store>/.spool` at worst, then the delivered and queued copies. The header section, up to the empty line, may be at
most 1048576 octets; a longer one, or a longer message with no empty line at all, is refused (`554 5.6.0`). Checking
and signing read a long message again from disk after its last octet and before the reply.

RFC 5321 section 4.5.3.2.7 says a server should wait at least five minutes for the next command. A smaller
`command-timeout` is accepted and goes against that.

## Addresses

- A local part is 1 to 64 of `a-z 0-9 . _ + -`, starting and ending with a letter or digit, without `..`. Names
  Windows reserves for devices (`con`, `nul`, `com1` and so on) are refused.
- Case does not matter. RFC 5321 treats a local part as case sensitive but asks a receiving host not to depend on
  it (sections 2.4 and 4.1.2); `Alice@EXAMPLE.org` and `alice@example.org` are one mailbox here.
- The domain of a mailbox or alias must have a `domain` line.
- An alias points at a mailbox, never at another alias, and has one target.

## Postmaster

Every local domain accepts `postmaster` (RFC 5321 section 4.5.1). A domain delivers it to its own `postmaster`
mailbox or alias when it has one, and otherwise to the mailbox of the `postmaster` line. The recipient
`<Postmaster>`, without a domain, always goes to the `postmaster` line.

## A program's own directory

The `smtpkit-server` program delivers by the `mailbox` and `alias` lines. A program built on the library can answer
who an address belongs to itself: it implements `directory::Directory` and binds with `Host::bind_with_directory`.
The table of this file is the server's own implementation of that trait.

- The directory is asked about each recipient of a local domain, and, for a submitter, whether they may send as an
  address (the envelope sender, and `From` before it is signed). It is given the local part without its quoting, in the
  case the client wrote, and the domain in lower case A-labels. A stranger chose the local part.
- An address is one mailbox or a group of at most 100. It can also be unknown (refused for good), or one that cannot be
  looked up now: `451 4.4.3` at `MAIL` and `RCPT`, and `451` for a message whose `From` cannot be judged. An answer of
  no mailbox, or of more than 100, counts as that too.
- A transaction holds at most 1000 mailboxes, the most one delivery takes; the recipient that would pass that is
  answered `452 4.5.3`.
- Over LMTP a group answers `250` only when every one of its mailboxes has the message. A retry then gives those that
  already had it a second copy.
- What stays with the server: only the `domain` lines name local domains; `<Postmaster>` goes to the `postmaster` line;
  and `postmaster` at a local domain goes there too unless the directory names mailboxes for it.
- A report this server makes for an address here that cannot be looked up is put in the `postmaster` mailbox.
- The `postmaster`, `feedback`, `dmarc-report`, `tls-report` and `unsubscribe` lines still have to name addresses of
  the `mailbox` and `alias` lines. A `users` file read by `Host::bind` is checked against the `mailbox` lines;
  `bind_with_directory` reads none, and the program passes its own credentials.
- The calls are made on the thread of a connection and the server sets no deadline on them: a directory that asks
  another host bounds that itself and answers that it cannot say.

## What is refused

Every other recipient, except those an authenticated submitter names when a smarthost or `direct on` is configured.
There is no other relaying, no catch-all and no rewriting of `%` or `!` forms. Address literals
such as `postmaster@[192.0.2.1]` are not local domains.
