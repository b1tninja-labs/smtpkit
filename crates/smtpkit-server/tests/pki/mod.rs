//! A certification authority made while the test runs, so that the smarthost's certificate can name a CRL on a port
//! this machine chose, and a loopback server of that CRL.
//!
//! The authority signs with the throwaway DKIM key; the certificate it issues carries the public key of the relay
//! test certificate, whose private key the smarthost already has. Nothing here is trusted outside these tests.

#![allow(dead_code)] // Each test binary uses its own part.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use cryptokit::rsa::{HashAlg, RsaPrivateKey};
use smtpkit::{base64_decode, base64_encode};

use crate::common::data;

/// The serial number of the certificate issued.
const SERIAL: u8 = 7;

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    // DER: a length below 128 in one octet, a longer one behind the count of its octets.
    let length = body.len().to_be_bytes();
    let skip = length.iter().take_while(|&&octet| octet == 0).count();
    let length = &length[skip.min(length.len() - 1)..];
    if body.len() >= 128 {
        out.push(0x80 | u8::try_from(length.len()).unwrap());
    }
    out.extend_from_slice(length);
    out.extend(body);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, parts)
}

fn oid(body: &[u8]) -> Vec<u8> {
    tlv(0x06, &[body])
}

fn integer(n: u8) -> Vec<u8> {
    tlv(0x02, &[&[n]])
}

/// `sha256WithRSAEncryption`.
fn algorithm() -> Vec<u8> {
    let sha256_rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
    seq(&[&oid(&sha256_rsa), &tlv(0x05, &[])])
}

fn name(common: &str) -> Vec<u8> {
    let attribute = seq(&[&oid(&[0x55, 4, 3]), &tlv(0x0c, &[common.as_bytes()])]);
    seq(&[&tlv(0x31, &[&attribute])])
}

fn utc(text: &str) -> Vec<u8> {
    tlv(0x17, &[text.as_bytes()])
}

fn extension(id: u8, critical: bool, value: &[u8]) -> Vec<u8> {
    let flag = if critical {
        tlv(0x01, &[&[0xff]])
    } else {
        Vec::new()
    };
    seq(&[&oid(&[0x55, 0x1d, id]), &flag, &tlv(0x04, &[value])])
}

fn signed(tbs: &[u8], key: &RsaPrivateKey) -> Vec<u8> {
    let digest = cryptokit::sha2::sha256(tbs);
    let signature = key.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    seq(&[tbs, &algorithm(), &tlv(0x03, &[&[0], &signature])])
}

fn certificate(
    subject: &str,
    spki: &[u8],
    serial: u8,
    extensions: &[Vec<u8>],
    key: &RsaPrivateKey,
) -> Vec<u8> {
    let tbs = seq(&[
        &tlv(0xa0, &[&integer(2)]),
        &integer(serial),
        &algorithm(),
        &name("smtpkit test authority"),
        &seq(&[&utc("200101000000Z"), &utc("400101000000Z")]),
        &name(subject),
        spki,
        &tlv(0xa3, &[&seq(&[&extensions.concat()])]),
    ]);
    signed(&tbs, key)
}

fn crl(revoked: bool, key: &RsaPrivateKey) -> Vec<u8> {
    let entries = if revoked {
        seq(&[&seq(&[&integer(SERIAL), &utc("250101000000Z")])])
    } else {
        Vec::new()
    };
    let number = extension(20, false, &integer(1));
    let tbs = seq(&[
        &integer(1),
        &algorithm(),
        &name("smtpkit test authority"),
        &utc("250101000000Z"),
        &utc("400101000000Z"),
        &entries,
        &tlv(0xa0, &[&seq(&[&number])]),
    ]);
    signed(&tbs, key)
}

fn pem(der: &[u8]) -> String {
    let text = base64_encode(der);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

fn authority_key() -> RsaPrivateKey {
    let text = std::fs::read_to_string(data("throwaway-dkim-key.pem")).unwrap();
    let Ok(pemkit::key::PrivateKey::Rsa(parts)) =
        pemkit::key::parse_pem(&text, pemkit::key::Options::default())
    else {
        panic!("not an RSA key")
    };
    RsaPrivateKey::from_be_bytes(&parts.n, &parts.e, &parts.d).unwrap()
}

/// The `SubjectPublicKeyInfo` of the relay test certificate, a P-256 key.
fn leaf_spki() -> Vec<u8> {
    let text = std::fs::read_to_string(data("relay-test-only-cert.pem")).unwrap();
    let der = tlskit_pki::pem::parse_all(&text)
        .unwrap()
        .remove(0)
        .data
        .clone();
    let start = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    ];
    let at = der.windows(start.len()).position(|w| w == start).unwrap();
    der[at..at + 91].to_vec()
}

/// The authority's own certificate.
fn authority_certificate(key: &RsaPrivateKey) -> Vec<u8> {
    let public = std::fs::read_to_string(data("throwaway-dkim-key.pub")).unwrap();
    let authority_spki = base64_decode(public.trim().as_bytes()).unwrap();
    certificate(
        "smtpkit test authority",
        &authority_spki,
        1,
        &[
            extension(19, true, &seq(&[&tlv(0x01, &[&[0xff]])])),
            // keyCertSign and cRLSign.
            extension(15, true, &tlv(0x03, &[&[1, 0x06]])),
        ],
        key,
    )
}

/// The authority, in PEM.
pub fn authority() -> String {
    pem(&authority_certificate(&authority_key()))
}

/// A certificate of the authority for `names`, over the key of the relay test certificate; it names no CRL.
pub fn issue(names: &[&str]) -> String {
    let server_auth = oid(&[0x2b, 6, 1, 5, 5, 7, 3, 1]);
    let names: Vec<Vec<u8>> = names
        .iter()
        .map(|name| tlv(0x82, &[name.as_bytes()]))
        .collect();
    pem(&certificate(
        "smtpkit test host",
        &leaf_spki(),
        SERIAL + 1,
        &[
            extension(17, false, &seq(&[&names.concat()])),
            extension(37, false, &seq(&[&server_auth])),
        ],
        &authority_key(),
    ))
}

/// The authority, its certificate for the smarthost at 127.0.0.1, and the server of its CRL.
pub struct Authority {
    pub anchor: String,
    pub certificate: String,
    pub asked: Arc<AtomicUsize>,
}

impl Authority {
    /// `crl_says_revoked` is what the CRL says of the certificate; `None` answers 404.
    pub fn start(crl_says_revoked: Option<bool>) -> Self {
        let key = authority_key();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!("http://{}/ca.crl", listener.local_addr().unwrap());

        let anchor = authority_certificate(&key);
        let server_auth = oid(&[0x2b, 6, 1, 5, 5, 7, 3, 1]);
        let point = tlv(0xa0, &[&tlv(0xa0, &[&tlv(0x86, &[uri.as_bytes()])])]);
        let leaf = certificate(
            "smtpkit test smarthost",
            &leaf_spki(),
            SERIAL,
            &[
                extension(17, false, &seq(&[&tlv(0x87, &[&[127, 0, 0, 1]])])),
                extension(37, false, &seq(&[&server_auth])),
                extension(31, false, &seq(&[&seq(&[&point])])),
            ],
            &key,
        );

        let body = crl_says_revoked.map(|revoked| crl(revoked, &key));
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let body = Mutex::new(body);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut octet = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") && stream.read(&mut octet).unwrap_or(0) == 1 {
                    request.push(octet[0]);
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let answer = match &*body.lock().unwrap() {
                    Some(crl) => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n",
                            crl.len()
                        );
                        [head.as_bytes(), crl].concat()
                    }
                    None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
                };
                let _ = stream.write_all(&answer);
            }
        });
        Self {
            anchor: pem(&anchor),
            certificate: pem(&leaf),
            asked,
        }
    }
}
