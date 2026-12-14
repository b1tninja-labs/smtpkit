//! The settings of what the server does about its users' own mail after it has left: one-click unsubscription. All
//! of it is off unless configured (`docs/config.md`).

use std::path::PathBuf;

use crate::Account;
use crate::policy::{Problem, account, path};

/// The most list addresses.
const MAX_LISTS: usize = 64;
/// The longest URI prefix, so that the header field with its token stays within one line of 998 octets.
const MAX_PREFIX: usize = 200;

/// A sender address whose mail is list mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSettings {
    /// The `From` address.
    pub address: Account,
    /// What the unsubscription URI starts with: `https://`, up to where the token goes.
    pub url: String,
}

/// The settings of this module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extras {
    /// The file of the key that seals tokens.
    pub seal_key: Option<PathBuf>,
    /// The senders of list mail.
    pub lists: Vec<ListSettings>,
}

/// What the lines said, with the line of each entry.
#[derive(Default)]
pub(crate) struct Draft {
    seal_key: Option<PathBuf>,
    lists: Vec<(usize, ListSettings)>,
}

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
            _ => return Err(Problem::UnknownKey),
        }
        Ok(())
    }

    /// Check what refers to the rest of the settings. `delivers` says whether an address is a local one, `signed`
    /// whether a domain has a DKIM key. The error names a line, or a missing key.
    pub(crate) fn finish(
        self,
        delivers: impl Fn(&Account) -> bool,
        signed: impl Fn(&str) -> bool,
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
        if !self.lists.is_empty() && self.seal_key.is_none() {
            return Err((None, Problem::Missing("seal-key")));
        }
        Ok(Extras {
            seal_key: self.seal_key,
            lists: self.lists.into_iter().map(|(_, l)| l).collect(),
        })
    }
}
