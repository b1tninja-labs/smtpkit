//! DKIM signatures on what this host's own users submit.

use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use cryptokit::rsa::RsaPrivateKey;
use smtpkit::dkim::{DEFAULT_OVERSIGNED_FIELDS, SignOptions, Signer, sign};
use smtpkit::dmarc::author_mailboxes;

use crate::policy::DkimSettings;
use crate::spool::{self, Joined};

/// The most read of a key file.
const MAX_KEY_FILE: u64 = 64 * 1024;

/// One domain's key.
struct Keyed {
    domain: String,
    selector: String,
    key: RsaPrivateKey,
}

/// The keys of the domains this host signs for.
pub(crate) struct Signers(Vec<Keyed>);

impl Signers {
    /// Read the keys and make one signature with each, so that a bad key or selector stops the start and not a
    /// message.
    pub(crate) fn load(settings: &[DkimSettings]) -> Result<Self, String> {
        let mut signers = Vec::new();
        for one in settings {
            let signer = Keyed {
                domain: one.domain.clone(),
                selector: one.selector.clone(),
                key: read_key(&one.key)?,
            };
            let probe = format!("From: <postmaster@{}>\r\n\r\n", signer.domain);
            sign(probe.as_bytes(), &signer.key, &signer.options(None))
                .map_err(|e| format!("dkim key of {}: {e}", signer.domain))?;
            signers.push(signer);
        }
        Ok(Self(signers))
    }

    /// The `DKIM-Signature` field for a submitted `message`, or why it gets none. `own` says whether the submitter
    /// may send as an address: a signature vouches for `From`, so it is made only when `From` is theirs.
    ///
    /// `None` when its `From` domain has no key here. It fails only when the message cannot be read.
    pub(crate) fn sign(
        &self,
        message: &Joined<'_>,
        now: SystemTime,
        own: impl Fn(&str, &str) -> bool,
        oversigned: &[&str],
    ) -> io::Result<Option<Result<String, &'static str>>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        // The header section is all in what is held.
        let held = message.before.concat();
        let Ok(from) = author_mailboxes(&held) else {
            return Ok(Some(Err("no single readable From field")));
        };
        let Some(signer) = self
            .0
            .iter()
            .find(|s| from.iter().any(|m| m.domain == s.domain))
        else {
            return Ok(None);
        };
        let [author] = from.as_slice() else {
            return Ok(Some(Err("more than one From address")));
        };
        if !own(&author.local, &author.domain) {
            return Ok(Some(Err("From is not the submitter's address")));
        }
        let seconds = now.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
        let failed = |_| "signing failed";
        let oversigned: Vec<&str> = DEFAULT_OVERSIGNED_FIELDS
            .iter()
            .chain(oversigned)
            .copied()
            .collect();
        let options = SignOptions {
            oversigned_fields: &oversigned,
            ..signer.options(seconds)
        };
        let mut signing = match Signer::new(&signer.key, options) {
            Ok(signing) => signing,
            Err(e) => return Ok(Some(Err(failed(e)))),
        };
        signing.update(&held);
        if let Some(file) = message.file {
            spool::pieces(file, |piece| {
                signing.update(piece);
                Ok(())
            })?;
        }
        Ok(Some(signing.finish().map_err(failed)))
    }
}

impl Keyed {
    fn options(&self, timestamp: Option<u64>) -> SignOptions<'_> {
        SignOptions {
            timestamp,
            ..SignOptions::new(&self.domain, &self.selector)
        }
    }
}

/// An unencrypted PEM RSA key. No error carries anything from the file.
fn read_key(path: &Path) -> Result<RsaPrivateKey, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_KEY_FILE).read_to_string(&mut text))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let unusable = || {
        format!(
            "{} is not a usable unencrypted RSA private key",
            path.display()
        )
    };
    let Ok(pemkit::key::PrivateKey::Rsa(parts)) =
        pemkit::key::parse_pem(&text, pemkit::key::Options::default())
    else {
        return Err(unusable());
    };
    let key = RsaPrivateKey::from_be_bytes(&parts.n, &parts.e, &parts.d).map_err(|_| unusable())?;
    match key.check_pair() {
        Ok(true) => Ok(key),
        _ => Err(unusable()),
    }
}
