//! `smtpkit-server <settings-file> [--stop-on-stdin-eof]`: receive mail for the configured mailboxes.
//!
//! `smtpkit-server hash-password <local@domain>` reads a password from standard input and prints the line for the
//! users file.

use std::io::{BufRead, Read};
use std::process::ExitCode;
use std::sync::Arc;

use smtpkit_server::auth::{DEFAULT_ITERATIONS, random_salt, users_line};
use smtpkit_server::driver::Host;
use smtpkit_server::policy::Settings;
use smtpkit_server::store::DirStore;
use smtpkit_server::{Account, unsubscribe_address};

const USAGE: &str = "usage: smtpkit-server <settings-file> [--stop-on-stdin-eof]
       smtpkit-server hash-password <local@domain>
       smtpkit-server unsubscribe-address <settings-file>";
/// No settings file needs to be larger than this.
const MAX_SETTINGS: u64 = 1 << 20;
/// Longest password line read.
const MAX_PASSWORD_LINE: u64 = 1024;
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
    let password = line.strip_suffix('\n').unwrap_or(&line);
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
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
