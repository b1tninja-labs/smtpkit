# Quickstart: send mail through your provider

Your provider's submission service (a smarthost) does the delivering. There are two ways to use it from here:

| You want | Use |
|---|---|
| to send a message from a script or by hand | [`smtpkit-server send`](#send-one-message): no server, no certificate of your own, any sender address |
| programs that speak SMTP to hand mail to something that queues and retries | [a relay on 127.0.0.1](#a-relay-on-127001): read its [limit](#what-the-relay-cannot-do) first |

## What is not ready

- **Do not put the server on a public address.** It has no spam filtering and the TLS engine has had no external audit
  (`README.md`, `ROADMAP.md`). Everything below listens on `127.0.0.1` only.
- **No real provider has been tried.** Sending was tried on loopback only, against this server and Python's `ssl`.
- `AUTH PLAIN` is the only way to log in: no `LOGIN`, no OAuth. Where your provider offers an app password or an SMTP
  password, use that.
- No service installation: the relay runs in a terminal and stops with it.

## Before both

Build, with the sibling repositories the README names beside this one:

    cargo build --release -p smtpkit-server

The program is `target/release/smtpkit-server` (`.exe` on Windows). Below, `smtpkit-server` means that file; in
PowerShell, `& C:\path\to\smtpkit-server.exe`.

You need:

- **the provider's host name and port**, from its help pages: 587 (`STARTTLS`) or 465 (TLS at once). For Gmail these
  are `smtp.gmail.com` and an app password.
- **a file of trusted authorities** in PEM. Linux: `/etc/ssl/certs/ca-certificates.crt`. Windows has none as a file;
  Git for Windows ships one, `C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt`.
- **a login file**, two lines: the user name and the password. Make it in an editor, so that the password is in no
  shell history, and let only your account read it.

## Send one message

The program can write the message from options, or send one you wrote yourself. In PowerShell, with `$smtp` set to
`C:\path\to\smtpkit-server.exe` and each command on one line:

    & $smtp send --host smtp.provider.example --ca ca-bundle.crt --login login --from you@example.org --to friend@example.net --subject "a test" --text body.txt

With a display name, more recipients, an HTML body beside the text and two files:

    & $smtp send --host smtp.provider.example --ca ca-bundle.crt --login login --from you@example.org --from-name "Your Name" --to friend@example.net --cc other@example.net --bcc hidden@example.net --subject "the report" --text body.txt --html body.html --attach report.pdf --attach photo.jpg

The text from a pipe, and a look at the message without sending it:

    "It works." | & $smtp send --host smtp.provider.example --ca ca-bundle.crt --login login --from you@example.org --to friend@example.net --subject "a test" --text -

    & $smtp send --dry-run --from you@example.org --to friend@example.net --subject "a test" --text body.txt | Out-File -Encoding ascii preview.eml

- The program writes `Date` (in UTC), a `Message-ID` of its own and the MIME structure. It needs `--text`, `--html`
  or `--attach`; `--subject` alone is refused.
- `--to`, `--cc`, `--bcc` and `--attach` may be repeated; at least one recipient is needed. Addresses are bare,
  `local@domain`; only `From` can have a name (`--from-name`). `--bcc` recipients get the message and are written
  nowhere in it. `--from "<>"` cannot be used here.
- `--text` and `--html` files are UTF-8, with or without a byte order mark; `-` reads standard input, for one of
  `--text`, `--html` and `--login`. **Windows PowerShell 5.1** pipes ASCII to programs unless `$OutputEncoding`
  is set, turning other letters into `?`, and its `>` writes UTF-16: for such text give a file saved as UTF-8
  (`Set-Content -Encoding utf8`).
- An attachment's type is taken from its extension: `csv`, `gif`, `htm`, `html`, `jpeg`, `jpg`, `json`, `md`,
  `pdf`, `png`, `txt`, `zip`; anything else is `application/octet-stream`. No character set is declared for an
  attached text file, so a reader may show one that is not ASCII wrongly.
- Text, HTML and attachments together are at most 64 MiB. Attachments grow by about a third in the message, and a
  server that states a smaller `SIZE` is not sent it: `message larger than the server accepts`.
- `--dry-run` writes the message to standard output and connects to nothing; `--host`, `--ca` and `--login` are
  not needed and no login is read.
- These options cannot be given together with a message file.

### A message you wrote yourself

Write it to a file, header section, empty line, body. Nothing is added to it, so give it these fields yourself:

    From: you@example.org
    To: friend@example.net
    Date: Mon, 28 Dec 2026 12:00:00 +0000
    Message-ID: <20261228120000.1@example.org>
    Subject: a test

    It works.

Then, on one line:

    smtpkit-server send --host smtp.provider.example --ca ca-bundle.crt --login login --from you@example.org --to friend@example.net message.eml

- Port 587 with `STARTTLS` unless told otherwise; `--implicit-tls` for port 465; `--port` for another.
- The certificate must lead to an authority in `--ca` and name `--host`, and the password is sent only inside TLS.
  Neither can be switched off.
- Repeat `--to` for more recipients; they are the envelope, whatever the header says. `--from "<>"` is the null
  sender.
- Leave out the file, or write `-`, to read the message from standard input. `--login -` reads the two login lines
  from standard input instead, and then the message has to be a file. No option takes the password.
- A message whose lines end in a line feed alone is given carriage returns; one that holds any carriage return is
  sent as it is, and refused if a line end is bare.
- Exit status 0: the server took it for every recipient. 2: for some; the others are named. 1: not sent, except
  that "may or may not have been taken" means the answer was lost after the message had gone, so look before
  sending it again.
- "the revocation status of the server's certificate could not be established": the certificate's CRL or OCSP server
  could not be asked. `--revocation if-available` sends anyway, still refusing a certificate known to be revoked.
- Nothing is queued or retried.

Sending from Rust is `smtpkit_server::submit::submit`, which takes the envelope and the message octets.

## A relay on 127.0.0.1

The relay takes mail from your programs, keeps it on disk until the provider has taken it, and reports what fails.

### What the relay cannot do

Every `domain` line makes the **whole** domain this server's own: mail for an address in it is delivered to a
mailbox here, or refused (`550 5.1.1`), and never passed to the provider. And a submitter sends only from their own
mailbox's address. So:

- **With an address at a domain you share with others (`gmail.com` and the like), mail to anybody else at that domain
  is refused.** It relays to other domains only. Use `send`.
- With a domain of your own, mail to colleagues at it is not relayed either. Use `send` for those, or a relay only
  for mail that leaves the domain.

The rest of this page assumes `you@example.org` is your address at your provider and nobody else at `example.org` is
written to.

### 1. A certificate for the local side

Submission is inside TLS even on loopback. Make a throwaway authority and a certificate for `127.0.0.1`, in a new
directory where everything below lives. On Windows, `openssl` is `C:\Program Files\Git\mingw64\bin\openssl.exe`
(in PowerShell, start each line with `& "C:\Program Files\Git\mingw64\bin\openssl.exe"`); in Git Bash, first run
`export MSYS_NO_PATHCONV=1`, or `/CN=` is taken for a path. Each command is one line.

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj "/CN=local relay CA" -addext "keyUsage=critical,keyCertSign" -keyout local-ca.key -out local-ca.pem

    openssl req -x509 -CA local-ca.pem -CAkey local-ca.key -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj "/CN=localhost" -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout local.key -out local.pem

Your programs trust `local-ca.pem`. Delete `local-ca.key` unless you mean to issue again. After 365 days, repeat.

### 2. The local account

This password is between your programs and the relay, not your provider's. It is typed at the prompt and shown:

    smtpkit-server hash-password you@example.org > users

**PowerShell** writes UTF-16 with `>`, which the server cannot read. Use:

    & C:\path\to\smtpkit-server.exe hash-password you@example.org | Out-File -Encoding ascii users

### 3. The provider's login

A file `login`, two lines, as above.

### 4. The settings

`server.conf`. Paths are taken from the directory the server is started in, so write them in full if in doubt; the
rest of a line is the path, spaces and all, with no quotes.

```text
hostname relay.example.org
# Both are needed: the server does not start without a `listen`. Loopback only.
listen 127.0.0.1:2525
listen-submission 127.0.0.1:5587
store mail
queue queue
tls-certificate local.pem
tls-key local.key
users users
domain example.org
mailbox you@example.org
postmaster you@example.org
relay-host smtp.provider.example
relay-port 587
relay-ca C:/Program Files/Git/mingw64/etc/ssl/certs/ca-bundle.crt
relay-credentials login
```

For port 465 write `relay-port 465` and add `relay-tls implicit`.

### 5. Start it

    smtpkit-server server.conf

It prints what it listens on and then one line for each thing that happens. A settings or file error stops it with
the line or the file named.

### 6. Submit

Point a program at `127.0.0.1`, port 5587, `STARTTLS`, user `you@example.org`, the password of step 2, trusting
`local-ca.pem`. From Python:

```python
import getpass, smtplib, ssl
from email.message import EmailMessage

message = EmailMessage()
message["From"] = "you@example.org"
message["To"] = "friend@example.net"
message["Subject"] = "through the relay"
message.set_content("It works.\n")

context = ssl.create_default_context(cafile="local-ca.pem")
with smtplib.SMTP("127.0.0.1", 5587) as smtp:
    smtp.starttls(context=context)
    smtp.login("you@example.org", getpass.getpass("local password: "))
    smtp.send_message(message)
```

or with `send`: `--host 127.0.0.1 --port 5587 --ca local-ca.pem --revocation off` (your certificate names no
revocation server).

### 7. When it does not arrive

- A `250` at submission means **queued here**, not delivered. Read the server's output: `not sent yet:` gives the
  reason.
- A refused login, a certificate that does not verify and a provider that cannot be reached are tried again: after 30
  minutes twice, then every two hours, for five days (`relay-retry`, `relay-expire`). While setting up, add
  `relay-retry 30`. A restart keeps the queue and each message's next time.
- A recipient the provider refuses for good, and whatever expires, is reported by a message **in your mailbox here**,
  a file in `mail/example.org/you/new`, not by mail through the provider. A message waiting four hours is reported there
  as delayed. Nothing on this server shows that mailbox to you: look in the directory.
- "the revocation status of the server's certificate could not be established":
  `relay-revocation if-available` (`config.md`).

Every setting is in [`config.md`](config.md).
