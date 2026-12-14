//! The settings of the reports the server takes in and sends, and of one-click unsubscription. All of it is off
//! unless configured (`docs/config.md`).

use std::path::PathBuf;
use std::time::Duration;

use crate::Account;
use crate::policy::{Problem, account, domain_name, path};

/// The most list addresses.
const MAX_LISTS: usize = 64;
/// The longest URI prefix, so that the header field with its token stays within one line of 998 octets.
const MAX_PREFIX: usize = 200;
/// The most domains whose feedback reports count.
const MAX_REPORTERS: usize = 64;

/// A sender address whose mail is list mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSettings {
    /// The `From` address.
    pub address: Account,
    /// What the unsubscription URI starts with: `https://`, up to where the token goes.
    pub url: String,
}

/// Where feedback reports arrive, and whose count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedbackSettings {
    /// The local address the reports are sent to.
    pub address: Account,
    /// The domains, lower case, whose signed reports count, their subdomains included.
    pub reporters: Vec<String>,
}

/// The settings of this module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extras {
    /// The file of the key that seals tokens.
    pub seal_key: Option<PathBuf>,
    /// The senders of list mail.
    pub lists: Vec<ListSettings>,
    /// How feedback reports are taken in; without it, they are mail like any other.
    pub feedback: Option<FeedbackSettings>,
    /// The address DMARC aggregate reports are sent from; without it, none are made.
    pub dmarc_report: Option<Account>,
    /// The address TLS reports (RFC 8460) are sent from; without it, none are made.
    pub tls_report: Option<Account>,
    /// How long a stopping server still sends TLS reports.
    pub tls_report_stop_wait: Duration,
}

/// What the lines said, with the line of each entry.
#[derive(Default)]
pub(crate) struct Draft {
    seal_key: Option<PathBuf>,
    lists: Vec<(usize, ListSettings)>,
    feedback: Option<(usize, Account)>,
    reporters: Vec<String>,
    dmarc_report: Option<(usize, Account)>,
    tls_report: Option<(usize, Account)>,
    tls_report_stop_wait: Option<Duration>,
}

/// How long a stopping server sends TLS reports unless told, and the most it can be told.
const DEFAULT_STOP_WAIT: Duration = Duration::from_secs(30);
const MAX_STOP_WAIT: u64 = 600;

/// An `https` URI with a host, of characters that stand in `<...>` in a header field as they are.
fn is_prefix(url: &str) -> bool {
    url.len() <= MAX_PREFIX
        && url.strip_prefix("https://").is_some_and(|rest| {
            rest.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'[')
        })
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>\"'(),\\#".contains(&b))
}

impl Draft {
    pub(crate) fn line(&mut self, number: usize, key: &str, value: &str) -> Result<(), Problem> {
        match key {
            "seal-key" => {
                if self.seal_key.replace(path(value)?).is_some() {
                    return Err(Problem::Repeated);
                }
            }
            "unsubscribe" => {
                let (address, url) = value.split_once([' ', '\t']).ok_or(Problem::BadValue)?;
                let address = account(address)?;
                let url = url.trim_start();
                if !is_prefix(url) || self.lists.len() >= MAX_LISTS {
                    return Err(Problem::BadValue);
                }
                if self.lists.iter().any(|(_, l)| l.address == address) {
                    return Err(Problem::Repeated);
                }
                let url = url.to_owned();
                self.lists.push((number, ListSettings { address, url }));
            }
            "dmarc-report" => {
                let address = (number, account(value)?);
                if self.dmarc_report.replace(address).is_some() {
                    return Err(Problem::Repeated);
                }
            }
            "tls-report" => {
                let address = (number, account(value)?);
                if self.tls_report.replace(address).is_some() {
                    return Err(Problem::Repeated);
                }
            }
            "tls-report-stop-wait" => {
                let seconds: u64 = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=MAX_STOP_WAIT).contains(n))
                    .ok_or(Problem::BadValue)?;
                let wait = Duration::from_secs(seconds);
                if self.tls_report_stop_wait.replace(wait).is_some() {
                    return Err(Problem::Repeated);
                }
            }
            "feedback" => {
                if self.feedback.replace((number, account(value)?)).is_some() {
                    return Err(Problem::Repeated);
                }
            }
            "feedback-reporter" => {
                let domain = domain_name(value)?.as_str().to_ascii_lowercase();
                if self.reporters.contains(&domain) {
                    return Err(Problem::Repeated);
                }
                if self.reporters.len() >= MAX_REPORTERS {
                    return Err(Problem::BadValue);
                }
                self.reporters.push(domain);
            }
            _ => return Err(Problem::UnknownKey),
        }
        Ok(())
    }

    /// Check what refers to the rest of the settings. `delivers` says whether an address is a local one, `signed`
    /// whether a domain has a DKIM key, `relays` whether mail is sent on, `direct` whether that is to the recipients'
    /// exchangers and `checks` whether senders are checked.
    /// The error names a line, or a missing key.
    pub(crate) fn finish(
        self,
        delivers: impl Fn(&Account) -> bool,
        signed: impl Fn(&str) -> bool,
        relays: bool,
        direct: bool,
        checks: bool,
    ) -> Result<Extras, (Option<usize>, Problem)> {
        for (line, list) in &self.lists {
            if !delivers(&list.address) {
                return Err((Some(*line), Problem::UnknownTarget));
            }
            // RFC 8058 section 4: the fields MUST be signed.
            if !signed(list.address.domain()) {
                return Err((None, Problem::Missing("dkim")));
            }
        }
        let feedback = match self.feedback {
            Some((line, address)) => {
                if !delivers(&address) {
                    return Err((Some(line), Problem::UnknownTarget));
                }
                // Who sent a report is told by its signature, and only mail that left can be reported.
                let needed = [
                    (checks, "resolver"),
                    (relays, "relay-host"),
                    (!self.reporters.is_empty(), "feedback-reporter"),
                ];
                if let Some((_, key)) = needed.iter().find(|(met, _)| !met) {
                    return Err((None, Problem::Missing(key)));
                }
                Some(FeedbackSettings {
                    address,
                    reporters: self.reporters,
                })
            }
            None if self.reporters.is_empty() => None,
            None => return Err((None, Problem::Missing("feedback"))),
        };
        if (!self.lists.is_empty() || feedback.is_some()) && self.seal_key.is_none() {
            return Err((None, Problem::Missing("seal-key")));
        }
        if let Some((line, from)) = &self.dmarc_report {
            if !delivers(from) {
                return Err((Some(*line), Problem::UnknownTarget));
            }
            // RFC 9990 section 3.5.2: what is checked arrives here, and what is sent has to pass DMARC.
            let needed = [
                (checks, "resolver"),
                (relays, "relay-host"),
                (signed(from.domain()), "dkim"),
            ];
            if let Some((_, key)) = needed.iter().find(|(met, _)| !met) {
                return Err((None, Problem::Missing(key)));
            }
        }
        if let Some((line, from)) = &self.tls_report {
            if !delivers(from) {
                return Err((Some(*line), Problem::UnknownTarget));
            }
            // RFC 8460 section 3: only sessions with exchangers are reported, and a report by mail is signed.
            let needed = [(direct, "direct"), (signed(from.domain()), "dkim")];
            if let Some((_, key)) = needed.iter().find(|(met, _)| !met) {
                return Err((None, Problem::Missing(key)));
            }
        }
        if self.tls_report.is_none() && self.tls_report_stop_wait.is_some() {
            return Err((None, Problem::Missing("tls-report")));
        }
        Ok(Extras {
            tls_report: self.tls_report.map(|(_, from)| from),
            tls_report_stop_wait: self.tls_report_stop_wait.unwrap_or(DEFAULT_STOP_WAIT),
            dmarc_report: self.dmarc_report.map(|(_, from)| from),
            feedback,
            seal_key: self.seal_key,
            lists: self.lists.into_iter().map(|(_, l)| l).collect(),
        })
    }
}
