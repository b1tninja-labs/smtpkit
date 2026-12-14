//! Whether the server a relay connected to is the one it meant to reach: a certification path to an anchor the
//! operator named (RFC 5280 section 6, by `certpath`), the host name in the certificate (RFC 9525), and the
//! handshake signature under its key. All three, or the connection is given up, unless the TLS asked for is only
//! opportunistic (RFC 7435), where the outcome is noted and the connection goes on.
//!
//! **Revocation is not judged here.** The accepted path is kept, and the relay asks about it (`revocation`) before it
//! says anything over the connection.

use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use certpath::hostname::{self, Options, Reference};
use certpath::path_build::{self, Limits};
use certpath::revocation::AssumeNotRevoked;
use certpath::{CertView, Inputs, Purpose, TrustAnchor, validate};
use certpath_tlskit::TlskitVerifier;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::{Alert, sigverify};
use tlskit_pki::{pem, spki};

/// `id-kp-serverAuth`.
const SERVER_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
/// Most certificates of a server's chain looked at.
const MAX_CHAIN: usize = 10;
/// Most trust anchors, and the largest file of them.
const MAX_ANCHORS: usize = 500;
const MAX_ANCHOR_FILE: u64 = 4 << 20;

/// The certificates trusted to have issued the smarthost's.
#[derive(Clone)]
pub struct Anchors(Arc<Vec<Vec<u8>>>);

impl fmt::Debug for Anchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Anchors({})", self.0.len())
    }
}

impl Anchors {
    /// Read the PEM certificates of `file`, a single authority or a system's whole list. A certificate that cannot be
    /// read is left out, with a warning.
    ///
    /// # Errors
    ///
    /// A text naming the file, never its content: it cannot be read, or holds no certificate that can be.
    pub fn load(file: &Path) -> Result<Self, String> {
        use std::io::Read;
        let wrong = |what: &str| format!("{}: {what}", file.display());
        let mut text = String::new();
        std::fs::File::open(file)
            .and_then(|f| f.take(MAX_ANCHOR_FILE).read_to_string(&mut text))
            .map_err(|e| wrong(&e.to_string()))?;
        let blocks = pem::parse_all(&text).map_err(|_| wrong("not PEM"))?;
        let mut anchors: Vec<Vec<u8>> = blocks
            .into_iter()
            .filter(|b| b.label == "CERTIFICATE")
            .map(|b| b.data.clone())
            .collect();
        let policy = Inputs::new(0).read_policy;
        let found = anchors.len();
        anchors.retain(|a| CertView::read(a, &policy).is_ok());
        if anchors.len() < found {
            let skipped = found - anchors.len();
            eprintln!(
                "{}: {skipped} certificate(s) cannot be read and are not trusted",
                file.display()
            );
        }
        if anchors.is_empty() || anchors.len() > MAX_ANCHORS {
            return Err(wrong("no usable certificate, or too many"));
        }
        Ok(Self(Arc::new(anchors)))
    }
}

/// The path by which a certificate was accepted, as [`validate`] takes it, and the anchor it ends at.
#[derive(Debug, Clone)]
pub(crate) struct Accepted {
    pub path: Vec<Vec<u8>>,
    pub anchor: Vec<u8>,
}

/// Where a [`Verifier`] leaves its judgement of the certificate.
pub(crate) type Judged = Arc<Mutex<Option<Result<Accepted, Alert>>>>;

/// The judgement of one handshake with the host `name`.
#[derive(Debug)]
pub struct Verifier {
    anchors: Anchors,
    name: String,
    judged: Judged,
    /// Go on whatever the judgement is: for TLS that is opportunistic.
    lenient: bool,
}

impl Verifier {
    /// For a connection to `name`, a domain name or an IP address.
    pub(crate) fn new(anchors: Anchors, name: &str, judged: Judged, lenient: bool) -> Self {
        Self {
            anchors,
            name: name.to_owned(),
            judged,
            lenient,
        }
    }

    fn judge(&self, auth: &ServerAuth<'_>, now: SystemTime) -> Result<Accepted, Alert> {
        let time = now
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .ok_or(Alert::InternalError)?;
        let mut inputs = Inputs::new(time);
        inputs.purpose = Purpose {
            key_usage: None,
            extended_key_usage: Some(SERVER_AUTH),
            allow_any_extended_key_usage: false,
        };
        let read =
            |der| CertView::read(der, &inputs.read_policy).map_err(|_| Alert::BadCertificate);
        if auth.certificates.len() > MAX_CHAIN {
            return Err(Alert::BadCertificate);
        }
        let chain = auth
            .certificates
            .iter()
            .map(|der| read(der))
            .collect::<Result<Vec<_>, _>>()?;
        let leaf = chain.first().ok_or(Alert::BadCertificate)?;
        let anchors = self
            .anchors
            .0
            .iter()
            .map(|der| read(der).map(|c| TrustAnchor::from_certificate(&c)))
            .collect::<Result<Vec<_>, _>>()?;

        let found = path_build::find(
            leaf,
            &chain[1..],
            &anchors,
            &inputs,
            &Limits::default(),
            |candidate| {
                let path = candidate.path();
                let verified = validate(
                    &path,
                    &anchors[candidate.anchor],
                    &inputs,
                    &TlskitVerifier::default(),
                    &AssumeNotRevoked,
                );
                (verified.map(|_| ()), ())
            },
        );
        let Ok(found) = found else {
            return Err(Alert::UnknownCa);
        };
        let accepted = Accepted {
            path: found
                .candidate
                .path()
                .iter()
                .map(|der| der.to_vec())
                .collect(),
            anchor: self.anchors.0[found.candidate.anchor].clone(),
        };

        let address: Option<Vec<u8>> = self.name.parse::<IpAddr>().ok().map(|a| match a {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        });
        let reference = match &address {
            Some(octets) => Reference::Ip(octets),
            None => Reference::Dns(&self.name),
        };
        hostname::verify(leaf, &[reference], Options { wildcards: true })
            .map_err(|_| Alert::BadCertificate)?;

        let key = spki::public_key_of_certificate(auth.certificates[0])
            .map_err(|_| Alert::BadCertificate)?;
        if !key.admits_scheme(auth.scheme) {
            return Err(Alert::IllegalParameter);
        }
        sigverify::verify(
            auth.scheme,
            &key.material(),
            auth.signed_content,
            auth.signature,
            auth.version,
        )
        .map_err(|_| Alert::DecryptError)?;
        Ok(accepted)
    }
}

impl Authenticator for Verifier {
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let judged = self.judge(auth, SystemTime::now());
        let mut kept = self.judged.lock().unwrap_or_else(PoisonError::into_inner);
        let verdict = match &judged {
            Err(alert) if !self.lenient => Verdict::Reject(*alert),
            _ => Verdict::Accept,
        };
        *kept = Some(judged);
        verdict
    }
}
