//! `smtpkit-server <settings-file> [--stop-on-stdin-eof]`: receive mail for the configured mailboxes.
//!
//! `smtpkit-server hash-password <local@domain>` reads a password from standard input and prints the line for the
//! users file.
//!
//! `smtpkit-server send ...` sends one message through a submission service (`smtpkit_server::submit`): one it is
//! given as a file, or one it writes from `--subject`, `--text` and the like.

mod compose;

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::process::ExitCode;
use std::sync::Arc;

use smtpkit::Domain;
use smtpkit_server::auth::{DEFAULT_ITERATIONS, random_salt, users_line};
use smtpkit_server::driver::Host;
use smtpkit_server::policy::{Revocation, Settings};
use smtpkit_server::store::DirStore;
use smtpkit_server::submit::{Login, Server, Tls, submit};
use smtpkit_server::{Account, unsubscribe_address};

use compose::{Compose, Composed};

const USAGE: &str = "usage: smtpkit-server <settings-file> [--stop-on-stdin-eof]
       smtpkit-server hash-password <local@domain>
       smtpkit-server unsubscribe-address <settings-file>
       smtpkit-server send --host <name> --ca <file> [--login <file>|-] --from <address> --to <address>...
                           [--implicit-tls] [--port <number>] [--hostname <name>]
                           [--revocation require|if-available|off] [--dry-run]
                           and either [<message-file>|-]
                           or [--subject <text>] [--text <file>|-] [--html <file>|-] [--attach <file>]...
                              [--from-name <name>] [--cc <address>]... [--bcc <address>]...
       (--dry-run writes the message to standard output and connects to nothing; it needs no --host or --ca.)";
const TWO_FORMS: &str = "a message file and --subject, --text, --html, --attach, --cc, --bcc or --from-name are two \
                         ways to send: give one or the other";
/// No settings file needs to be larger than this.
const MAX_SETTINGS: u64 = 1 << 20;
/// Longest password line read.
const MAX_PASSWORD_LINE: u64 = 1024;
/// The largest message `send` reads.
const MAX_SEND: u64 = 64 << 20;
/// Longest URI line read.
const MAX_URI_LINE: u64 = 4096;

fn hash_password(account: &str) -> Result<(), String> {
    let account = account
        .split_once('@')
        .and_then(|(local, domain)| Account::new(local, domain).ok())
        .ok_or("not a usable local mailbox name")?;
    eprintln!("password for {account} (it is shown as you type; pipe it in to avoid that):");
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(MAX_PASSWORD_LINE)
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the password: {e}"))?;
    let line = line.strip_prefix('\u{feff}').unwrap_or(&line);
    let password = line.strip_suffix('\n').unwrap_or(line);
    let password = password.strip_suffix('\r').unwrap_or(password);
    let salt = random_salt().ok_or("the system gave no random octets")?;
    let entry = users_line(&account, password, &salt, DEFAULT_ITERATIONS)
        .ok_or("a password is one or more characters that SASLprep accepts")?;
    println!("{entry}");
    Ok(())
}

fn read_settings(path: &std::ffi::OsStr) -> Result<Settings, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_SETTINGS).read_to_string(&mut text))
        .map_err(|e| format!("cannot read the settings: {e}"))?;
    Settings::parse(&text).map_err(|e| e.to_string())
}

/// Read an unsubscription URI from standard input and say who it takes off which list.
fn unsubscriber(settings: &Settings) -> Result<(), String> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(MAX_URI_LINE)
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the URI: {e}"))?;
    let (list, recipient) = unsubscribe_address(settings, line.trim())?;
    println!("{list} {recipient}");
    Ok(())
}

/// What `send` was told to do.
struct Send {
    /// `None` for `--dry-run`.
    server: Option<Server>,
    login: Option<OsString>,
    from: Option<String>,
    to: Vec<String>,
    message: Option<OsString>,
    compose: Compose,
}

/// Read the arguments of `send`. A refusal never quotes one: it may be a password put where none belongs.
fn send_arguments(arguments: &[OsString]) -> Result<Send, &'static str> {
    let (mut host, mut ca, mut port, mut login, mut from) = (None, None, None, None, None);
    let (mut name, mut message, mut revocation) = (None, None, None);
    let (mut to, mut implicit, mut dry_run) = (Vec::new(), false, false);
    let mut compose = Compose::default();
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let text = argument.to_str();
        let mut value = || arguments.next().ok_or(USAGE);
        let mut word = || value().and_then(|v| v.to_str().map(str::to_owned).ok_or(USAGE));
        match text {
            Some("--host") if host.is_none() => host = Some(word()?),
            Some("--ca") if ca.is_none() => ca = Some(value()?.clone()),
            Some("--port") if port.is_none() => {
                port = Some(
                    word()?
                        .parse()
                        .ok()
                        .filter(|&p: &u16| p != 0)
                        .ok_or(USAGE)?,
                );
            }
            Some("--login") if login.is_none() => login = Some(value()?.clone()),
            Some("--from") if from.is_none() => from = Some(word()?),
            Some("--to") => to.push(word()?),
            Some("--hostname") if name.is_none() => {
                name = Some(Domain::parse(&word()?).map_err(|_| USAGE)?);
            }
            Some("--implicit-tls") => implicit = true,
            Some("--dry-run") => dry_run = true,
            Some("--revocation") if revocation.is_none() => {
                revocation = Some(match word()?.as_str() {
                    "require" => Revocation::Require,
                    "if-available" => Revocation::IfAvailable,
                    "off" => Revocation::Off,
                    _ => return Err(USAGE),
                });
            }
            Some("--from-name") if compose.from_name.is_none() => compose.from_name = Some(word()?),
            Some("--cc") => compose.cc.push(word()?),
            Some("--bcc") => compose.bcc.push(word()?),
            Some("--subject") if compose.subject.is_none() => compose.subject = Some(word()?),
            Some("--text") if compose.text.is_none() => compose.text = Some(value()?.clone()),
            Some("--html") if compose.html.is_none() => compose.html = Some(value()?.clone()),
            Some("--attach") => {
                compose
                    .attach
                    .push(value().ok().filter(|v| *v != "-").ok_or(USAGE)?.clone());
            }
            Some(option) if option.len() > 1 && option.starts_with('-') => return Err(USAGE),
            _ if message.is_none() => message = Some(argument.clone()),
            _ => return Err(USAGE),
        }
    }
    if compose.given() {
        if message.is_some() {
            return Err(TWO_FORMS);
        }
        if !compose.has_body() {
            return Err("give the body of the message with --text, --html or --attach");
        }
    }
    let message = message.filter(|m| m != "-");
    // Standard input holds one thing: the message or one of its bodies, or the login.
    let piped = if compose.given() {
        compose.standard_input_bodies()
    } else {
        usize::from(message.is_none())
    };
    if piped + usize::from(login.as_ref().is_some_and(|l| l == "-")) > 1 {
        return Err(
            "standard input can be read for one of the message, --text, --html and --login",
        );
    }
    if to.is_empty() && compose.cc.is_empty() && compose.bcc.is_empty() {
        return Err(USAGE);
    }
    let server = if dry_run {
        None
    } else {
        let tls = if implicit {
            Tls::Implicit
        } else {
            Tls::StartTls
        };
        let mut server = Server::new(&host.ok_or(USAGE)?, tls, ca.ok_or(USAGE)?);
        server.port = port.unwrap_or(server.port);
        server.name = name;
        server.revocation = revocation.unwrap_or(server.revocation);
        Some(server)
    };
    Ok(Send {
        server,
        login,
        from: from.map(|f| if f == "<>" { String::new() } else { f }),
        to,
        message,
        compose,
    })
}

/// The message in `path`, or on standard input. A text file whose lines end in a line feed alone, as an editor on
/// Unix writes it, is given its carriage returns; one that holds any carriage return is left as it is.
fn read_message(path: Option<&OsString>) -> Result<Vec<u8>, String> {
    let mut message = Vec::new();
    let read = match path {
        Some(path) => {
            std::fs::File::open(path).and_then(|f| f.take(MAX_SEND + 1).read_to_end(&mut message))
        }
        None => std::io::stdin()
            .lock()
            .take(MAX_SEND + 1)
            .read_to_end(&mut message),
    };
    read.map_err(|e| format!("cannot read the message: {e}"))?;
    if message.len() as u64 > MAX_SEND {
        return Err("the message is over 64 MiB".into());
    }
    if message.is_empty() {
        return Err("the message is empty".into());
    }
    if !message.contains(&b'\r') {
        message = message
            .split(|&b| b == b'\n')
            .collect::<Vec<_>>()
            .join(&b"\r\n"[..]);
    }
    Ok(message)
}

/// `Ok(false)` when the message went to some of the recipients and not to all.
fn send_one(arguments: &[OsString]) -> Result<bool, String> {
    let Send {
        server,
        login,
        from,
        to,
        message,
        compose,
    } = send_arguments(arguments)?;
    // `--from` has to be said, `<>` included.
    let from = from.ok_or(USAGE)?;
    // A dry run reads no login.
    let server = match server {
        None => None,
        Some(mut server) => {
            server.login = match login {
                Some(file) if file == "-" => Some(
                    Login::read(std::io::stdin().lock())
                        .map_err(|e| format!("standard input: {e}"))?,
                ),
                Some(file) => Some(Login::from_file(file.as_ref())?),
                None => None,
            };
            Some(server)
        }
    };
    let Composed {
        message,
        sender,
        recipients,
    } = if compose.given() {
        compose.build(&from, &to)?
    } else {
        Composed {
            message: read_message(message.as_ref())?,
            sender: from,
            recipients: to,
        }
    };
    let Some(server) = server else {
        let mut out = std::io::stdout().lock();
        out.write_all(&message)
            .and_then(|()| out.flush())
            .map_err(|e| format!("cannot write the message: {e}"))?;
        return Ok(true);
    };
    let to: Vec<&str> = recipients.iter().map(String::as_str).collect();
    let from = Some(sender.as_str()).filter(|f| !f.is_empty());
    let sent = submit(&server, from, &to, &message).map_err(|e| format!("not sent: {e}"))?;
    for recipient in &sent.accepted {
        println!("sent to {recipient}");
    }
    for (recipient, reply) in &sent.refused {
        eprintln!(
            "not sent to {recipient}: {} {}",
            reply.code(),
            reply.lines().join(" ")
        );
    }
    Ok(sent.refused.is_empty())
}

fn run() -> Result<(), String> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.first().is_some_and(|a| a == "hash-password") {
        return match arguments.as_slice() {
            [_, account] => hash_password(account.to_str().ok_or(USAGE)?),
            _ => Err(USAGE.into()),
        };
    }
    if arguments
        .first()
        .is_some_and(|a| a == "unsubscribe-address")
    {
        return match arguments.as_slice() {
            [_, settings] => unsubscriber(&read_settings(settings)?),
            _ => Err(USAGE.into()),
        };
    }
    let mut path = None;
    let mut stop_on_eof = false;
    for argument in arguments {
        if argument == "--stop-on-stdin-eof" {
            stop_on_eof = true;
        } else if path.is_none() {
            path = Some(argument);
        } else {
            return Err(USAGE.into());
        }
    }
    let path = path.ok_or(USAGE)?;
    let settings = read_settings(&path)?;
    let mut store = DirStore::open(settings.store.clone()).map_err(|e| e.to_string())?;
    if let Some(bytes) = settings.max_account_bytes {
        store = store.with_byte_quota(bytes);
    }
    let has_tls = settings.tls.is_some();
    let host = Host::bind(settings, Arc::new(store)).map_err(|e| e.to_string())?;
    let addresses = host.local_addrs().map_err(|e| e.to_string())?;
    for (address, role) in addresses.into_iter().zip(host.roles()) {
        let kind = match (role.submission, role.implicit_tls) {
            _ if role.lmtp => " (LMTP)",
            (false, false) => "",
            (false, true) => " (TLS)",
            (true, false) => " (submission)",
            (true, true) => " (submission, TLS)",
        };
        println!("listening on {address}{kind}");
    }
    if !has_tls {
        eprintln!("no tls-certificate: mail arrives in clear text");
    }
    if stop_on_eof {
        let stop = host.stop_handle();
        std::thread::spawn(move || {
            let mut sink = [0u8; 256];
            while matches!(std::io::stdin().read(&mut sink), Ok(n) if n > 0) {}
            stop.stop();
        });
    }
    host.run();
    Ok(())
}

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.first().is_some_and(|a| a == "send") {
        return match send_one(&arguments[1..]) {
            Ok(true) => ExitCode::SUCCESS,
            // Some went and some did not.
            Ok(false) => ExitCode::from(2),
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        };
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
