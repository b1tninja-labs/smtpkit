//! Tokens that only this server can make or read: `ChaCha20-Poly1305` (RFC 8439) under the key of `seal-key`, with a
//! random nonce, written in the URL-safe alphabet of RFC 4648 section 5 without padding.

use std::fmt;
use std::io::Read;
use std::path::Path;

use cryptokit::aead::Aead;
use cryptokit::chacha::ChaCha20Poly1305;
use smtpkit::{base64_decode, base64_encode};

const NONCE: usize = 12;
const TAG: usize = 16;
/// The longest text sealed: two addresses and what separates them, with room.
pub(crate) const MAX_TEXT: usize = 600;
/// The longest token [`Sealer::open`] looks at.
const MAX_TOKEN: usize = (NONCE + MAX_TEXT + TAG).div_ceil(3) * 4;
/// The longest key file read.
const MAX_KEY_FILE: u64 = 256;

/// The key. `Debug` does not show it.
pub(crate) struct Sealer(ChaCha20Poly1305);

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sealer(..)")
    }
}

impl Sealer {
    /// Read the key: 64 hexadecimal digits, as `openssl rand -hex 32` writes them. No error carries anything of
    /// the file.
    pub(crate) fn load(path: &Path) -> Result<Self, String> {
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(MAX_KEY_FILE).read_to_string(&mut text))
            .map_err(|e| format!("cannot read {}: {}", path.display(), e.kind()))?;
        Self::from_hex(text.trim()).ok_or_else(|| {
            format!(
                "{}: expected a key of 64 hexadecimal digits",
                path.display()
            )
        })
    }

    fn from_hex(text: &str) -> Option<Self> {
        if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
        }
        ChaCha20Poly1305::new(&key).ok().map(Self)
    }

    /// A token holding `text`, which [`open`](Self::open) gives back for the same `purpose` only. `None` for a text
    /// over [`MAX_TEXT`] or when the system gives no random octets.
    pub(crate) fn seal(&self, purpose: &str, text: &str) -> Option<String> {
        if text.len() > MAX_TEXT {
            return None;
        }
        let mut nonce = [0u8; NONCE];
        tlskit_io::random::boxed().fill(&mut nonce).ok()?;
        let mut data = text.as_bytes().to_vec();
        let mut tag = [0u8; TAG];
        self.0
            .seal_detached(&nonce, purpose.as_bytes(), &mut data, &mut tag)
            .ok()?;
        let all = [&nonce[..], &data, &tag].concat();
        Some(
            base64_encode(&all)
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_"),
        )
    }

    /// The text of a token this key sealed for `purpose`.
    pub(crate) fn open(&self, purpose: &str, token: &str) -> Option<String> {
        if token.len() > MAX_TOKEN || token.contains(['+', '/', '=']) {
            return None;
        }
        let mut standard = token.replace('-', "+").replace('_', "/");
        while standard.len() % 4 != 0 {
            standard.push('=');
        }
        let mut all = base64_decode(standard.as_bytes())?;
        if all.len() < NONCE + TAG {
            return None;
        }
        let tag = all.split_off(all.len() - TAG);
        let mut data = all.split_off(NONCE);
        self.0
            .open_detached(&all, purpose.as_bytes(), &mut data, &tag)
            .ok()?;
        String::from_utf8(data).ok()
    }
}

#[cfg(test)]
pub(crate) fn test_sealer(digit: char) -> Sealer {
    Sealer::from_hex(&String::from(digit).repeat(64)).expect("a key")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_opens_only_with_its_key_and_purpose_and_unchanged() {
        let sealer = test_sealer('7');
        let token = sealer.seal("a", "carol@remote.example").unwrap();
        assert!(!token.contains("carol"), "{token}");
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        );
        assert_eq!(
            sealer.open("a", &token).as_deref(),
            Some("carol@remote.example")
        );
        // The nonce is new each time.
        assert_ne!(sealer.seal("a", "carol@remote.example").unwrap(), token);
        assert_eq!(sealer.open("b", &token), None);
        assert_eq!(test_sealer('8').open("a", &token), None);
        for at in 0..token.len() {
            let mut changed = token.clone().into_bytes();
            changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
            let changed = String::from_utf8(changed).unwrap();
            // The last character of a base64 text may hold bits that are not part of the data.
            assert!(
                sealer.open("a", &changed).is_none() || at == token.len() - 1,
                "{at}"
            );
        }
    }

    #[test]
    fn hostile_tokens_and_keys_are_refused() {
        let sealer = test_sealer('7');
        let long = "A".repeat(MAX_TOKEN + 4);
        for token in [
            "",
            "A",
            "AAAA",
            "!!!!",
            "a+b/",
            "====",
            "\u{e9}\u{e9}",
            &long,
        ] {
            assert_eq!(sealer.open("a", token), None, "{token:.20}");
        }
        assert!(sealer.seal("a", &"x".repeat(MAX_TEXT + 1)).is_none());
        assert!(
            sealer
                .seal("a", &"x".repeat(MAX_TEXT))
                .is_some_and(|t| t.len() <= MAX_TOKEN)
        );
        for key in ["", "77", &"g".repeat(64), &"7".repeat(65), &"+7".repeat(32)] {
            assert!(Sealer::from_hex(key).is_none(), "{key}");
        }
        assert_eq!(format!("{sealer:?}"), "Sealer(..)");
    }
}
