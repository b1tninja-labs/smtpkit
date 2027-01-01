//! Whether the server a relay connected to is the one it meant to reach: a certification path to an anchor the
//! operator named (RFC 5280 section 6, by `certpath`), the host name in the certificate (RFC 9525), and the
//! handshake signature under its key. All three, or the connection is given up, unless the TLS asked for is only
//! opportunistic (RFC 7435), where the outcome is noted and the connection goes on.
//!
//! Under DANE (RFC 7672) the `TLSA` records of the server take the place of the anchors: the certificate itself
//! (`DANE-EE`, names and dates not looked at), or an authority in the chain it presents (`DANE-TA`, names and dates
//! looked at). The handshake signature is checked all the same.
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
use cryptokit::sha2::{sha256, sha512};
use smtpkit_resolver::Tlsa;
use tlskit::auth::{Authenticator, Proof, ServerAuth, Verdict};
use tlskit::tls::ConfigBuilder;
use tlskit::{Alert, sigverify};
use tlskit_io::random;
use tlskit_pki::verifier::TlskitVerifier;
use tlskit_pki::{pem, spki};

use crate::dane::{DANE_EE, DANE_TA, Dane};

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
        // A system's bundle has the name of each authority above it, which only the lenient reading takes. A byte
        // order mark would hide the first certificate in that text.
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let blocks = pem::parse_all_with(text, pem::Mode::Lenient).map_err(|_| wrong("not PEM"))?;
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

/// A TLS client for one connection to `name`, that judges the server's certificate into `judged`: by `anchors`, or by
/// `dane`'s records when there are some. With `lenient` the connection goes on whatever the judgement is.
pub(crate) fn client(
    anchors: &Anchors,
    name: &str,
    judged: &Judged,
    lenient: bool,
    dane: Option<&Arc<Dane>>,
) -> Result<tlskit::tls::Client<Verifier>, String> {
    // An address is not sent as a server name.
    let mut config = ConfigBuilder::default();
    config.server_name = name.parse::<IpAddr>().is_err().then(|| name.to_owned());
    let config = config.build().map_err(|e| format!("TLS: {e}"))?;
    let verifier = Verifier::new(anchors.clone(), name, Arc::clone(judged), lenient);
    let verifier = match dane {
        Some(records) => verifier.by_records(Arc::clone(records)),
        None => verifier,
    };
    tlskit::tls::Client::new(config, random::boxed(), verifier).map_err(|e| format!("TLS: {e}"))
}

/// The judgement of one handshake with the host `name`.
#[derive(Debug)]
pub struct Verifier {
    anchors: Anchors,
    name: String,
    judged: Judged,
    /// Go on whatever the judgement is: for TLS that is opportunistic.
    lenient: bool,
    /// Judge by these records, not by the anchors.
    dane: Option<Arc<Dane>>,
}

impl Verifier {
    /// For a connection to `name`, a domain name or an IP address.
    pub(crate) fn new(anchors: Anchors, name: &str, judged: Judged, lenient: bool) -> Self {
        Self {
            anchors,
            name: name.to_owned(),
            judged,
            lenient,
            dane: None,
        }
    }

    /// Judge by the `TLSA` records of the server.
    pub(crate) fn by_records(mut self, records: Arc<Dane>) -> Self {
        self.dane = Some(records);
        self
    }

    fn judge(&self, auth: &ServerAuth<'_>, now: SystemTime) -> Result<(Accepted, Proof), Alert> {
        if auth.certificates.is_empty() || auth.certificates.len() > MAX_CHAIN {
            return Err(Alert::BadCertificate);
        }
        let accepted = match &self.dane {
            None => {
                let anchors: Vec<&[u8]> = self.anchors.0.iter().map(Vec::as_slice).collect();
                certified(auth, now, &anchors, std::slice::from_ref(&self.name))?
            }
            Some(dane) => associated(auth, now, dane)?,
        };
        let proof = signed(auth)?;
        Ok((accepted, proof))
    }
}

/// Whether the key of the server's certificate signed this handshake.
fn signed(auth: &ServerAuth<'_>) -> Result<Proof, Alert> {
    let leaf = auth.certificates.first().ok_or(Alert::BadCertificate)?;
    let key = spki::public_key_of_certificate(leaf).map_err(|_| Alert::BadCertificate)?;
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
    .map_err(|_| Alert::DecryptError)
}

/// Whether `certificate` is the one a record is of (RFC 6698 section 2.1).
fn matches(record: &Tlsa, certificate: &[u8]) -> bool {
    let selected = match record.selector {
        0 => certificate,
        _ => match spki::spki_of_certificate(certificate) {
            Ok(key) => key,
            Err(_) => return false,
        },
    };
    match record.matching {
        0 => record.data == selected,
        1 => record.data == sha256(selected),
        _ => record.data == sha512(selected),
    }
}

/// RFC 7672 section 3.1: the server's certificate is one a record is of, or is issued under one.
fn associated(auth: &ServerAuth<'_>, now: SystemTime, dane: &Dane) -> Result<Accepted, Alert> {
    let leaf = auth.certificates[0];
    let ee = |r: &&Tlsa| r.usage == DANE_EE;
    if dane.records.iter().filter(ee).any(|r| matches(r, leaf)) {
        return Ok(Accepted {
            path: Vec::new(),
            anchor: Vec::new(),
        });
    }
    let authorities = || dane.records.iter().filter(|r| r.usage == DANE_TA);
    let mut anchors: Vec<&[u8]> = auth.certificates[1..]
        .iter()
        .copied()
        .filter(|c| authorities().any(|r| matches(r, c)))
        .collect();
    // A whole certificate in the DNS need not be sent (RFC 7671 section 5.2.2).
    anchors.extend(
        authorities()
            .filter(|r| r.selector == 0 && r.matching == 0)
            .map(|r| r.data.as_slice()),
    );
    if anchors.is_empty() {
        return Err(Alert::UnknownCa);
    }
    certified(auth, now, &anchors, &dane.names)
}

/// A certification path from the server's certificate to one of `trusted`, and one of `names` in it.
fn certified(
    auth: &ServerAuth<'_>,
    now: SystemTime,
    trusted: &[&[u8]],
    names: &[String],
) -> Result<Accepted, Alert> {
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
    let read = |der| CertView::read(der, &inputs.read_policy).map_err(|_| Alert::BadCertificate);
    let chain = auth
        .certificates
        .iter()
        .map(|der| read(der))
        .collect::<Result<Vec<_>, _>>()?;
    let leaf = chain.first().ok_or(Alert::BadCertificate)?;
    let anchors = trusted
        .iter()
        .map(|&der| read(der).map(|c| TrustAnchor::from_certificate(&c)))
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
        anchor: trusted[found.candidate.anchor].to_vec(),
    };

    let addresses: Vec<Option<Vec<u8>>> = names
        .iter()
        .map(|name| {
            name.parse::<IpAddr>().ok().map(|a| match a {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            })
        })
        .collect();
    let references: Vec<Reference<'_>> = names
        .iter()
        .zip(&addresses)
        .map(|(name, address)| match address {
            Some(octets) => Reference::Ip(octets),
            None => Reference::Dns(name),
        })
        .collect();
    hostname::verify(leaf, &references, Options { wildcards: true })
        .map_err(|_| Alert::BadCertificate)?;
    Ok(accepted)
}

impl Authenticator for Verifier {
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let judged = self.judge(auth, SystemTime::now());
        let mut kept = self.judged.lock().unwrap_or_else(PoisonError::into_inner);
        let (judged, verdict) = match judged {
            Ok((accepted, proof)) => (Ok(accepted), Verdict::Accept(proof)),
            Err(alert) if !self.lenient => (Err(alert), Verdict::Reject(alert)),
            // Opportunistic TLS goes on whatever was found. A signature that does verify is handed over as such; only
            // here, where the judgement asks for nothing, is one assumed.
            Err(alert) => {
                let proof =
                    signed(auth).unwrap_or_else(|_| Proof::dangerously_assume_signature_verified());
                (Err(alert), Verdict::Accept(proof))
            }
        };
        *kept = Some(judged);
        verdict
    }
}
