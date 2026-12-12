//! The TLS side of a connection, over `tlskit`'s combined TLS 1.3 and 1.2 server.
//!
//! `tlskit` documents its server roles as test peers (its decision D3). Its engines have had one hardening review and
//! no external audit (`ROADMAP.md`, D1).

use std::fmt;
use std::path::Path;

use tlskit::auth::SignatureScheme;
use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer, RsaPssSigner};
use tlskit::tls::{Event, Server, ServerTls13};
use tlskit::{tls12_server, tls13_server};
use tlskit_io::random;
use tlskit_pki::key::{self, PrivateKey};
use tlskit_pki::pem;

/// Largest certificate or key file read.
const MAX_PEM: u64 = 1 << 20;
/// Most certificates in a chain.
const MAX_CHAIN: usize = 10;

/// The certificate or key could not be used. The message names the file and never its content.
#[derive(Debug)]
pub struct TlsError(String);

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TlsError {}

/// The certificate chain and private key the server presents. `Debug` shows neither.
pub struct Identity {
    chain: Vec<Vec<u8>>,
    key_pem: String,
    rsa: bool,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Identity({} certificates, key redacted)",
            self.chain.len()
        )
    }
}

fn read(path: &Path) -> Result<String, TlsError> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_PEM).read_to_string(&mut text))
        .map_err(|e| TlsError(format!("cannot read {}: {e}", path.display())))?;
    Ok(text)
}

enum Signer13 {
    Rsa(RsaPssSigner),
    Ecdsa(EcdsaSigner),
}

impl tls13_server::Signer for Signer13 {
    fn scheme(&self) -> SignatureScheme {
        match self {
            Self::Rsa(s) => tls13_server::Signer::scheme(s),
            Self::Ecdsa(s) => tls13_server::Signer::scheme(s),
        }
    }

    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        match self {
            Self::Rsa(s) => tls13_server::Signer::sign(s, content),
            Self::Ecdsa(s) => tls13_server::Signer::sign(s, content),
        }
    }
}

/// The two signers one connection may need, from one reading of the key.
fn signers(
    key_pem: &str,
) -> Result<(Signer13, Box<dyn tls12_server::Signer + Send>), &'static str> {
    let load = || key::from_pem(key_pem).map_err(|_| "not a usable unencrypted private key");
    let unsupported = "only rsaEncryption and ECDSA P-256 or P-384 keys are supported";
    let first = match load()? {
        PrivateKey::Rsa(k) => Signer13::Rsa(RsaPssSigner::new(k, random::boxed())),
        PrivateKey::P256(k) => Signer13::Ecdsa(EcdsaSigner::p256(k)),
        PrivateKey::P384(k) => Signer13::Ecdsa(EcdsaSigner::p384(k)),
        _ => return Err(unsupported),
    };
    let second: Box<dyn tls12_server::Signer + Send> = match load()? {
        PrivateKey::Rsa(k) => Box::new(RsaPkcs1Signer::new(k)),
        PrivateKey::P256(k) => Box::new(EcdsaSigner::p256(k)),
        PrivateKey::P384(k) => Box::new(EcdsaSigner::p384(k)),
        _ => return Err(unsupported),
    };
    Ok((first, second))
}

impl Identity {
    /// Read a PEM chain, leaf first, and its unencrypted PEM key, and check that a server can be built from them.
    ///
    /// Whether the key belongs to the leaf certificate is not checked here: a client finds that out.
    ///
    /// # Errors
    ///
    /// [`TlsError`].
    pub fn load(certificate: &Path, key: &Path) -> Result<Self, TlsError> {
        let blocks = pem::parse_all(&read(certificate)?)
            .map_err(|_| TlsError(format!("{} is not PEM", certificate.display())))?;
        let chain: Vec<Vec<u8>> = blocks
            .iter()
            .filter(|b| b.label == "CERTIFICATE")
            .map(|b| b.data.clone())
            .collect();
        if chain.is_empty() || chain.len() > MAX_CHAIN {
            return Err(TlsError(format!(
                "{} must hold 1 to {MAX_CHAIN} certificates",
                certificate.display()
            )));
        }
        let key_pem = read(key)?;
        let rsa = matches!(key::from_pem(&key_pem), Ok(PrivateKey::Rsa(_)));
        let identity = Self {
            chain,
            key_pem,
            rsa,
        };
        identity
            .session()
            .map_err(|e| TlsError(format!("{}: {e}", key.display())))?;
        Ok(identity)
    }

    /// Whether the key is RSA. `tlskit`'s RSA signing has no blinding, so an ECDSA key is the better choice.
    #[must_use]
    pub fn is_rsa(&self) -> bool {
        self.rsa
    }

    /// A TLS server for one connection, with fresh ephemeral secrets.
    ///
    /// # Errors
    ///
    /// A description that holds no key material.
    pub fn session(&self) -> Result<Session, &'static str> {
        let (signer13, signer12) = signers(&self.key_pem)?;
        let tls13 = ServerTls13::new(
            tls13_server::ServerConfig {
                certificate_chain: self.chain.clone(),
                ..tls13_server::ServerConfig::default()
            },
            signer13,
        );
        let tls12 = tls12_server::ServerConfig::new(vec![tls12_server::Credential::ecdhe(
            self.chain.clone(),
            signer12,
        )]);
        let server = Server::new(Some(tls13), Some(tls12), random::boxed())
            .map_err(|_| "cannot start a TLS server")?;
        Ok(Session {
            server,
            established: false,
        })
    }
}

/// The IANA "TLS Cipher Suites" name of a suite this server can negotiate, else its code as `0x1234`, the two forms
/// RFC 8314 section 4.3 gives for a `Received` field.
#[must_use]
pub fn suite_name(code: u16) -> String {
    let name = match code {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        _ => return format!("0x{code:04X}"),
    };
    name.into()
}

/// What arriving octets turned into.
#[derive(Debug, Default)]
pub struct Received {
    /// Decrypted application data.
    pub plaintext: Vec<u8>,
    /// The handshake finished in this call.
    pub established: bool,
    /// The peer closed, or the handshake or a record failed: send what is pending and drop the connection.
    pub closed: bool,
}

/// One connection's TLS state.
pub struct Session {
    server: Server<Signer13>,
    established: bool,
}

impl Session {
    /// Feed octets from the socket. Afterwards send [`take_output`](Self::take_output), also when this closed.
    pub fn receive(&mut self, ciphertext: &[u8]) -> Received {
        let mut received = Received {
            closed: self.server.handle_input(ciphertext).is_err(),
            ..Received::default()
        };
        while let Some(event) = self.server.poll_event() {
            match event {
                Event::HandshakeComplete => {
                    self.established = true;
                    received.established = true;
                }
                Event::ApplicationData(data) => received.plaintext.extend_from_slice(&data),
                Event::PeerClosed => received.closed = true,
                _ => {}
            }
        }
        received.closed |= self.server.is_closed();
        received
    }

    /// Whether application data may flow.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.established
    }

    /// The negotiated cipher suite's name, once chosen.
    #[must_use]
    pub fn suite(&self) -> Option<String> {
        self.server.cipher_suite().map(suite_name)
    }

    /// Protect application data. `false` when the connection can no longer send.
    #[must_use]
    pub fn send(&mut self, data: &[u8]) -> bool {
        self.server.send_application_data(data).is_ok()
    }

    /// Queue `close_notify`.
    pub fn close(&mut self) {
        // Already closed is closed.
        let _ = self.server.close();
    }

    /// The octets to write to the socket.
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        self.server.take_output()
    }
}
