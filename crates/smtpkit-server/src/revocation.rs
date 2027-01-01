//! Whether a certificate of the smarthost's path has been revoked: the CRLs and OCSP answers its certificates point
//! at, fetched with `certpath-fetch` and judged by `certpath` (RFC 5280 section 6.3, RFC 6960).
//!
//! It is asked after the path, the name and the handshake signature have been accepted and before anything is said
//! over the connection, so what is fetched is what an authority the operator trusts put in a certificate. Every
//! certificate below the anchor is asked about.
//!
//! CRLs are kept in memory while they are current; an OCSP answer is asked for on every connection. Every exchange
//! and every body is bounded. The fetch runs on the sending thread, so a server that answers slowly delays the queue
//! and a stop of the server by as much as those bounds add up to.

use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use certpath::{CertView, Inputs, MissingInfo, Reason, TrustAnchor};
use certpath_cli::fetch::check::{Event, FetchOptions, fetch_and_check};
use certpath_cli::fetch::crl::{CrlCache, CrlPolicy};
use certpath_cli::fetch::http::{Client, Config, Limits};
use tlskit_pki::verifier::{TlskitDigests, TlskitVerifier};

use crate::policy::Revocation;
use crate::verify::{Accepted, Judged};

/// The largest CRL read.
const MAX_CRL: usize = 10 << 20;
/// What the cache holds.
const CACHED_CRLS: usize = 8;
const CACHED_OCTETS: usize = 32 << 20;
/// Most CRLs fetched for one certificate.
const CRLS_PER_CERTIFICATE: usize = 3;

/// What was found out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Finding {
    /// Not revoked, or not asked.
    Good,
    /// Some certificate is revoked.
    Revoked,
    /// No certificate is known to be revoked, but the status of one could not be established, and that is required.
    Unknown,
}

/// Asks about the certificates of an accepted path.
pub(crate) struct Checker {
    mode: Revocation,
    private: bool,
    cache: Mutex<CrlCache>,
}

impl fmt::Debug for Checker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Checker({:?})", self.mode)
    }
}

/// The client of one check. It is made where it is used: it cannot go between threads.
fn client(private: bool) -> Client {
    let limits = Limits {
        max_body: MAX_CRL,
        max_redirects: 2,
        connect_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(5),
        total_timeout: Duration::from_secs(10),
        ..Limits::default()
    };
    Client::new(Config {
        limits,
        allow_non_global: private,
        user_agent: "smtpkit".into(),
        ..Config::default()
    })
}

impl Checker {
    /// With `private`, addresses that are not public are fetched from too.
    pub(crate) fn new(mode: Revocation, private: bool) -> Self {
        Self {
            mode,
            private,
            cache: Mutex::new(CrlCache::new(CACHED_CRLS, CACHED_OCTETS)),
        }
    }

    /// What is found of the certificate a handshake left in `judged`; `None` when none was accepted.
    pub(crate) fn judged(&self, judged: &Judged) -> Option<Finding> {
        let accepted = judged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .and_then(Result::ok)?;
        Some(self.check(&accepted))
    }

    pub(crate) fn check(&self, accepted: &Accepted) -> Finding {
        let missing = match self.mode {
            Revocation::Off => return Finding::Good,
            Revocation::Require => MissingInfo::HardFail,
            Revocation::IfAvailable => MissingInfo::SoftFail,
        };
        let Some(time) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
        else {
            return Finding::Unknown;
        };
        let inputs = Inputs::new(time);
        let Ok(anchor) = CertView::read(&accepted.anchor, &inputs.read_policy) else {
            return Finding::Unknown;
        };
        let anchor = TrustAnchor::from_certificate(&anchor);
        let path: Vec<&[u8]> = accepted.path.iter().map(Vec::as_slice).collect();
        let options = FetchOptions {
            missing,
            crl: CrlPolicy {
                max_len: MAX_CRL,
                ..CrlPolicy::default()
            },
            max_rounds: 2,
            max_crls_per_certificate: CRLS_PER_CERTIFICATE,
            ..FetchOptions::default()
        };
        let verifier = TlskitVerifier::default();
        // Only this thread fetches, and a cache left by a panic is still a cache of verified-on-use CRLs.
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let checked = fetch_and_check(
            &client(self.private),
            &mut cache,
            &path,
            &anchor,
            &inputs,
            &verifier,
            &TlskitDigests,
            &options,
        );
        match checked.result {
            Ok(_) => {
                let fetched = &checked.fetched;
                let failed = fetched
                    .events
                    .iter()
                    .any(|(_, e)| matches!(e, Event::CrlFailed { .. } | Event::OcspFailed { .. }));
                if failed || (fetched.crls.is_empty() && fetched.ocsp.is_empty()) {
                    eprintln!(
                        "not all revocation status of the smarthost's certificate could be had; \
                         accepted as relay-revocation if-available says"
                    );
                }
                Finding::Good
            }
            Err(e) if e.reason == Reason::Revoked => Finding::Revoked,
            Err(_) => Finding::Unknown,
        }
    }
}
