//! Who may submit mail: the credential hook, `PLAIN` (RFC 4616), and the users file.
//!
//! No password is stored. A line of the users file holds what `SCRAM-SHA-256` would store (RFC 5802 section 2.1),
//! derived from the password with `mxkit::sasl`; `PLAIN` is checked by deriving it again from what was presented.
//! The line is still worth protecting: whoever reads it can try passwords against it at leisure.
//!
//! A password is prepared with `SASLprep` (RFC 4013) by `mxkit::sasl` before it is hashed, as RFC 4616 recommends. One
//! that preparation refuses, such as a character newer than Unicode 3.2, is refused rather than compared unprepared.

use std::collections::HashMap;
use std::fmt;

use smtpkit::sasl::{PlainRequest, ScramCredentials, ScramHash};
use smtpkit::{base64_decode, base64_encode};

use crate::Account;

/// The iteration count written for a new entry: the rule of thumb of RFC 7677 section 4.
pub const DEFAULT_ITERATIONS: u32 = 15_000;
/// Longest users file, in octets.
pub const MAX_USERS_FILE: u64 = 1 << 20;
const MECHANISM: &str = "SCRAM-SHA-256";
const SALT: usize = 16;

/// What the hook says about one name and password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The password is right: the client is this account.
    Accepted(Account),
    /// No such account or wrong password; the two are not told apart.
    Refused,
    /// The check could not be made now. The client is told to try later.
    Unavailable,
}

/// Where passwords are checked. It is called on the connection's thread, only inside TLS.
pub trait Credentials: Send + Sync {
    /// Check `password` for `username` as the client sent it. Take as long for an unknown name as for a known one.
    fn check(&self, username: &str, password: &[u8]) -> Verdict;
}

/// Decide one `PLAIN` message. A client that asks to act as anyone but itself is refused.
#[must_use]
pub fn check_plain(credentials: &dyn Credentials, message: &[u8]) -> Verdict {
    let Ok(request) = PlainRequest::parse(message) else {
        return Verdict::Refused;
    };
    let verdict = credentials.check(&request.authcid, request.password.as_bytes());
    match (&verdict, &request.authzid) {
        (Verdict::Accepted(account), Some(authzid))
            if account_of(authzid).as_ref() != Some(account) =>
        {
            Verdict::Refused
        }
        _ => verdict,
    }
}

/// `local@domain` as an account.
fn account_of(name: &str) -> Option<Account> {
    let (local, domain) = name.split_once('@')?;
    Account::new(local, domain).ok()
}

/// A line of the users file is wrong. No variant carries text from the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsersError {
    /// The line at fault, counted from 1.
    pub line: usize,
}

impl fmt::Display for UsersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "users file, line {}: bad or repeated entry", self.line)
    }
}

impl std::error::Error for UsersError {}

/// The accounts of a users file.
pub struct Users {
    entries: HashMap<Account, ScramCredentials>,
    /// Derived against when the name is unknown, so that it costs as much as a wrong password.
    decoy: ScramCredentials,
}

impl fmt::Debug for Users {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Users({} accounts)", self.entries.len())
    }
}

impl Users {
    /// Read the lines `account SCRAM-SHA-256 iterations salt stored-key server-key`, the last three in base64.
    /// Empty lines and lines starting with `#` are ignored.
    ///
    /// # Errors
    ///
    /// [`UsersError`].
    pub fn parse(text: &str) -> Result<Self, UsersError> {
        let mut entries = HashMap::new();
        let mut iterations = DEFAULT_ITERATIONS;
        let mut seen_any = false;
        // Some editors and shells put a byte order mark first.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (account, credentials) = entry(line).ok_or(UsersError { line: index + 1 })?;
            // The decoy costs what the dearest entry costs.
            iterations = if seen_any {
                iterations.max(credentials.iterations())
            } else {
                credentials.iterations()
            };
            seen_any = true;
            if entries.insert(account, credentials).is_some() {
                return Err(UsersError { line: index + 1 });
            }
        }
        let decoy = ScramCredentials::from_parts(
            ScramHash::Sha256,
            &[0; SALT],
            iterations,
            &[0; 32],
            &[0; 32],
        )
        .map_err(|_| UsersError { line: 0 })?;
        Ok(Self { entries, decoy })
    }

    /// The accounts that may log in.
    pub fn accounts(&self) -> impl Iterator<Item = &Account> {
        self.entries.keys()
    }
}

fn entry(line: &str) -> Option<(Account, ScramCredentials)> {
    let mut words = line.split_ascii_whitespace();
    let account = account_of(words.next()?)?;
    if words.next()? != MECHANISM {
        return None;
    }
    let iterations = words.next()?.parse().ok()?;
    let salt = base64_decode(words.next()?.as_bytes())?;
    let stored = base64_decode(words.next()?.as_bytes())?;
    let server = base64_decode(words.next()?.as_bytes())?;
    if words.next().is_some() || iterations < smtpkit::sasl::MIN_ITERATIONS {
        return None;
    }
    let credentials =
        ScramCredentials::from_parts(ScramHash::Sha256, &salt, iterations, &stored, &server)
            .ok()?;
    Some((account, credentials))
}

impl Credentials for Users {
    fn check(&self, username: &str, password: &[u8]) -> Verdict {
        let found = account_of(username).and_then(|a| self.entries.get_key_value(&a));
        let expected = found.map_or(&self.decoy, |(_, c)| c);
        let Ok(password) = std::str::from_utf8(password) else {
            return Verdict::Refused;
        };
        let Ok(presented) = ScramCredentials::derive(
            ScramHash::Sha256,
            password,
            expected.salt(),
            expected.iterations(),
        ) else {
            return Verdict::Refused;
        };
        let right = smtpkit::constant_time_eq(presented.stored_key(), expected.stored_key());
        match found {
            Some((account, _)) if right => Verdict::Accepted(account.clone()),
            _ => Verdict::Refused,
        }
    }
}

/// The users-file line for `account`, with a fresh random `salt`.
///
/// # Errors
///
/// `None` for a password that is empty or that `SASLprep` refuses.
#[must_use]
pub fn users_line(
    account: &Account,
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> Option<String> {
    let c = ScramCredentials::derive(ScramHash::Sha256, password, salt, iterations).ok()?;
    Some(format!(
        "{account} {MECHANISM} {iterations} {} {} {}",
        base64_encode(salt),
        base64_encode(c.stored_key()),
        base64_encode(c.server_key()),
    ))
}

/// A salt from the operating system.
///
/// # Errors
///
/// `None` when the system gives no random octets.
#[must_use]
pub fn random_salt() -> Option<[u8; SALT]> {
    let mut salt = [0; SALT];
    tlskit_io::random::boxed().fill(&mut salt).ok()?;
    Some(salt)
}
