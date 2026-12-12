//! `smtpkit-server <settings-file> [--stop-on-stdin-eof]`: receive mail for the configured mailboxes.

use std::io::Read;
use std::process::ExitCode;
use std::sync::Arc;

use smtpkit_server::driver::Host;
use smtpkit_server::policy::Settings;
use smtpkit_server::store::DirStore;

const USAGE: &str = "usage: smtpkit-server <settings-file> [--stop-on-stdin-eof]";
/// No settings file needs to be larger than this.
const MAX_SETTINGS: u64 = 1 << 20;

fn run() -> Result<(), String> {
    let mut path = None;
    let mut stop_on_eof = false;
    for argument in std::env::args_os().skip(1) {
        if argument == "--stop-on-stdin-eof" {
            stop_on_eof = true;
        } else if path.is_none() {
            path = Some(argument);
        } else {
            return Err(USAGE.into());
        }
    }
    let path = path.ok_or(USAGE)?;
    let mut text = String::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(MAX_SETTINGS).read_to_string(&mut text))
        .map_err(|e| format!("cannot read the settings: {e}"))?;
    let settings = Settings::parse(&text).map_err(|e| e.to_string())?;
    let store = DirStore::open(settings.store.clone()).map_err(|e| e.to_string())?;
    let (plain, has_tls) = (settings.listen.len(), settings.tls.is_some());
    let host = Host::bind(settings, Arc::new(store)).map_err(|e| e.to_string())?;
    for (i, address) in host
        .local_addrs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .enumerate()
    {
        // The plain listeners come first.
        let kind = if i < plain { "" } else { " (TLS)" };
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
