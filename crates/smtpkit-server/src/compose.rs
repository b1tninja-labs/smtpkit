//! The message `smtpkit-server send` writes itself, from `--subject`, `--text`, `--html`, `--attach` and the rest,
//! with `mxkit::message::builder`. The date, the `Message-ID` and the boundary seed come from the system's clock and
//! random source. No refusal quotes an argument: it may be a password put where none belongs.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use mxkit::message::address::{AddrSpec, Address, parse_address};
use mxkit::message::builder::{Attachment, Contact, Draft, MAX_PARTS};
use mxkit::message::date::DateTime;
use mxkit::message::structured::ListLimits;
use tlskit::tls::Random;
use tlskit_io::random::OsRandom;

/// The most octets of text, HTML and attached files together.
pub(crate) const MAX_FILES: u64 = 64 << 20;
/// Longest domain that is put into a `Message-ID` as it is.
const MAX_ID_DOMAIN: usize = 200;
/// The right side of a `Message-ID` when the domain of `From` cannot be it.
const NO_DOMAIN: &str = "smtpkit.invalid";

/// The extensions that have a media type of their own.
const TYPES: [(&str, &str); 12] = [
    ("csv", "text/csv"),
    ("gif", "image/gif"),
    ("htm", "text/html"),
    ("html", "text/html"),
    ("jpeg", "image/jpeg"),
    ("jpg", "image/jpeg"),
    ("json", "application/json"),
    ("md", "text/markdown"),
    ("pdf", "application/pdf"),
    ("png", "image/png"),
    ("txt", "text/plain"),
    ("zip", "application/zip"),
];

/// The options that have `send` write the message.
#[derive(Default)]
pub(crate) struct Compose {
    pub(crate) from_name: Option<String>,
    pub(crate) cc: Vec<String>,
    pub(crate) bcc: Vec<String>,
    pub(crate) subject: Option<String>,
    pub(crate) text: Option<OsString>,
    pub(crate) html: Option<OsString>,
    pub(crate) attach: Vec<OsString>,
}

/// A message and its envelope, as [`mxkit::message::builder::Envelope`] has it.
pub(crate) struct Composed {
    pub(crate) message: Vec<u8>,
    pub(crate) sender: String,
    pub(crate) recipients: Vec<String>,
}

impl Compose {
    /// Whether any of the options was given.
    pub(crate) fn given(&self) -> bool {
        self.from_name.is_some()
            || !self.cc.is_empty()
            || !self.bcc.is_empty()
            || self.subject.is_some()
            || self.has_body()
    }

    /// A subject alone is not taken for a message: a body meant to come from standard input would be left behind.
    pub(crate) fn has_body(&self) -> bool {
        self.text.is_some() || self.html.is_some() || !self.attach.is_empty()
    }

    /// How many options read standard input.
    pub(crate) fn standard_input_bodies(&self) -> usize {
        [&self.text, &self.html]
            .into_iter()
            .flatten()
            .filter(|path| *path == "-")
            .count()
    }

    /// Read the files and write the message from `from` to `to` and to those named here.
    pub(crate) fn build(&self, from: &str, to: &[String]) -> Result<Composed, String> {
        // Everything on the command line is checked before a file is read.
        let from = Contact::new(self.from_name.as_deref(), address("--from", from)?);
        let contacts = |option: &str, list: &[String]| {
            list.iter()
                .map(|text| Ok(Contact::new(None, address(option, text)?)))
                .collect::<Result<Vec<_>, String>>()
        };
        let to = contacts("--to", to)?;
        let cc = contacts("--cc", &self.cc)?;
        let bcc = contacts("--bcc", &self.bcc)?;
        if self.attach.len() > MAX_PARTS {
            return Err(format!("more than {MAX_PARTS} attachments"));
        }
        let names = self
            .attach
            .iter()
            .map(|path| {
                Path::new(path)
                    .file_name()
                    .and_then(OsStr::to_str)
                    .ok_or("--attach needs a file with a name that is Unicode")
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut left = MAX_FILES;
        let text = body("--text", self.text.as_deref(), &mut left)?;
        let html = body("--html", self.html.as_deref(), &mut left)?;
        let files = self
            .attach
            .iter()
            .map(|path| read("--attach", Some(path), &mut left))
            .collect::<Result<Vec<_>, _>>()?;

        let mut random = [0; 24];
        OsRandom
            .fill(&mut random)
            .map_err(|_| "the system gave no random octets")?;
        let (unique, seed) = random.split_at(16);
        let seed = u64::from_le_bytes(seed.try_into().map_err(|_| "no boundary seed")?);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .ok_or("the system clock is before 1970")?;
        let date = DateTime::from_unix_seconds(now, 0)
            .map_err(|_| "the system clock is past the year 9999")?;
        let domain = from.address.domain();
        let plain = domain.is_ascii() && !domain.starts_with('[') && domain.len() <= MAX_ID_DOMAIN;
        let id = format!(
            "{now}.{:032x}@{}",
            u128::from_le_bytes(unique.try_into().map_err(|_| "no identifier")?),
            if plain { domain } else { NO_DOMAIN },
        );

        let mut draft = Draft::new(from, date, &id, seed);
        draft.to = to;
        draft.cc = cc;
        draft.bcc = bcc;
        draft.subject = self.subject.as_deref().unwrap_or_default();
        draft.text = text.as_deref();
        draft.html = html.as_deref();
        draft.attachments = names
            .into_iter()
            .zip(&files)
            .map(|(name, data)| Attachment {
                name,
                media_type: media_type(name),
                data,
            })
            .collect();
        let built = draft
            .build()
            .map_err(|e| format!("cannot write the message: {e}"))?;
        Ok(Composed {
            message: built.message,
            sender: built.envelope.sender.to_string(),
            recipients: built
                .envelope
                .recipients
                .iter()
                .map(ToString::to_string)
                .collect(),
        })
    }
}

/// `local@domain` and nothing else: no name, no group, no line break.
fn address(option: &str, text: &str) -> Result<AddrSpec, String> {
    let refused = || format!("{option} is not a mail address (local@domain, without a name)");
    if text.chars().any(char::is_control) {
        return Err(refused());
    }
    match parse_address(text.as_bytes(), &ListLimits::default()) {
        Ok(Address::Mailbox(mailbox)) if mailbox.display_name.is_none() => Ok(mailbox.address),
        _ => Err(refused()),
    }
}

/// The octets of the file of `option`, `-` being standard input, taken off `left`.
fn read(option: &str, path: Option<&OsStr>, left: &mut u64) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    let most = *left + 1;
    match path {
        Some(path) if path != "-" => {
            std::fs::File::open(path).and_then(|f| f.take(most).read_to_end(&mut data))
        }
        _ => std::io::stdin().lock().take(most).read_to_end(&mut data),
    }
    .map_err(|e| format!("cannot read the file of {option}: {e}"))?;
    *left = left.checked_sub(data.len() as u64).ok_or_else(|| {
        format!(
            "the text, HTML and attached files are together over {} MiB",
            MAX_FILES >> 20
        )
    })?;
    Ok(data)
}

/// A text or HTML body, which is UTF-8; a byte order mark is not part of it.
fn body(option: &str, path: Option<&OsStr>, left: &mut u64) -> Result<Option<String>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let mut text = String::from_utf8(read(option, Some(path), left)?)
        .map_err(|_| format!("the file of {option} is not UTF-8"))?;
    if text.starts_with('\u{feff}') {
        text.drain(..'\u{feff}'.len_utf8());
    }
    Ok(Some(text))
}

fn media_type(name: &str) -> &'static str {
    let extension = Path::new(name)
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    TYPES
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(extension))
        .map_or("application/octet-stream", |(_, media_type)| media_type)
}
