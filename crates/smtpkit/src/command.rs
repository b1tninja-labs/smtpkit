//! SMTP commands, parsed and written (RFC 5321 section 4.1; `STARTTLS` RFC 3207, `AUTH` RFC 4954, `BDAT`
//! RFC 3030, `LHLO` RFC 2033).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use mxkit_core::base64;

use crate::address::{AddressError, Domain, Mailbox, PathArg, Recipient, take_path};
use crate::param::Param;

/// Longest command line without extensions, CRLF included (RFC 5321 section 4.5.3.1.4).
pub const MAX_COMMAND_LINE: usize = 512;
/// Longest line accepted for any command: `MAIL` grows by 26 for `SIZE` (RFC 1870), 500 for `AUTH=`
/// (RFC 4954), 10 for `SMTPUTF8` (RFC 6531), 11 for `REQUIRETLS` (RFC 8689), 9 and 107 for `RET` and `ENVID`
/// (RFC 3461), and 16 for `BODY=BINARYMIME` (RFC 3030).
pub const MAX_EXTENDED_COMMAND_LINE: usize = MAX_COMMAND_LINE + 26 + 500 + 10 + 11 + 9 + 107 + 16;
/// Longest `RCPT` line: 530 more for `ORCPT` and `NOTIFY` (RFC 3461 section 5.4).
const MAX_RCPT_LINE: usize = MAX_COMMAND_LINE + 530;
/// Longest line of an authentication exchange, CRLF included (RFC 4954 section 4).
pub const MAX_AUTH_LINE: usize = 12288;
/// Most parameters accepted on one `MAIL` or `RCPT`.
pub const MAX_PARAMS: usize = 16;

/// Base64 text of an authentication exchange. It may hold a password, so `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Wrap the encoded text as it goes on the wire.
    #[must_use]
    pub fn new(wire: Vec<u8>) -> Self {
        Self(wire)
    }

    /// The text as it is on the wire.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The decoded octets; a lone `=` means empty (RFC 4954 section 4).
    ///
    /// # Errors
    ///
    /// [`base64::DecodeError`] when the text is not canonical base64.
    pub fn decode(&self) -> Result<Vec<u8>, base64::DecodeError> {
        if self.0 == b"=" {
            Ok(Vec::new())
        } else {
            base64::decode(&self.0)
        }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Why a command was refused. No variant carries input, which may hold a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandError {
    /// The verb is not known.
    Unrecognized,
    /// Bad syntax, a control character, or a value that cannot be written as it stands.
    Syntax,
    /// The path of `MAIL` or `RCPT` was refused.
    Path(AddressError),
    /// A `MAIL` or `RCPT` parameter is malformed or there are more than [`MAX_PARAMS`].
    Parameter,
    /// The line is longer than the command allows.
    TooLong,
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecognized => f.write_str("command not recognised"),
            Self::Syntax => f.write_str("syntax error"),
            Self::Path(e) => e.fmt(f),
            Self::Parameter => f.write_str("bad parameter"),
            Self::TooLong => f.write_str("command line too long"),
        }
    }
}

impl core::error::Error for CommandError {}

/// One command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `HELO`.
    Helo(Domain),
    /// `EHLO`.
    Ehlo(Domain),
    /// `LHLO`, the LMTP greeting.
    Lhlo(Domain),
    /// `MAIL FROM:`; `None` is the null reverse path `<>`.
    Mail {
        /// The reverse path.
        from: Option<Mailbox>,
        /// ESMTP parameters.
        params: Vec<Param>,
    },
    /// `RCPT TO:`.
    Rcpt {
        /// The forward path.
        to: Recipient,
        /// ESMTP parameters.
        params: Vec<Param>,
    },
    /// `DATA`.
    Data,
    /// `RSET`.
    Rset,
    /// `VRFY`.
    Vrfy {
        /// The user name or mailbox asked about.
        user: String,
        /// The `SMTPUTF8` parameter of RFC 6531.
        smtputf8: bool,
    },
    /// `EXPN`.
    Expn {
        /// The list asked about.
        list: String,
        /// The `SMTPUTF8` parameter of RFC 6531.
        smtputf8: bool,
    },
    /// `HELP`.
    Help(Option<String>),
    /// `NOOP`.
    Noop(Option<String>),
    /// `QUIT`.
    Quit,
    /// `STARTTLS`.
    StartTls,
    /// `AUTH`.
    Auth {
        /// The SASL mechanism name, upper case.
        mechanism: String,
        /// The initial response, still encoded.
        initial: Option<Secret>,
    },
    /// `BDAT`.
    Bdat {
        /// Octets that follow the line.
        size: u64,
        /// Whether this is the last chunk.
        last: bool,
    },
}

/// Whether `name` is a SASL mechanism name (RFC 4422 section 3.1).
pub(crate) fn is_mechanism(name: &str) -> bool {
    (1..=20).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn parse_params(text: &str, utf8: bool) -> Result<Vec<Param>, CommandError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let list = text.strip_prefix(' ').ok_or(CommandError::Syntax)?;
    let mut out = Vec::new();
    for item in list.split(' ') {
        if out.len() == MAX_PARAMS {
            return Err(CommandError::Parameter);
        }
        out.push(Param::parse(item, utf8).ok_or(CommandError::Parameter)?);
    }
    Ok(out)
}

/// Split `FROM:<...> params` after checking the keyword.
fn path_command<'a>(
    args: &'a str,
    keyword: &str,
    utf8: bool,
) -> Result<(PathArg, &'a str), CommandError> {
    let head = args.get(..keyword.len()).ok_or(CommandError::Syntax)?;
    if !head.eq_ignore_ascii_case(keyword) {
        return Err(CommandError::Syntax);
    }
    take_path(&args[keyword.len()..], utf8).map_err(CommandError::Path)
}

/// `String [SP "SMTPUTF8"]` of `VRFY` and `EXPN`.
fn query(args: &str, utf8: bool) -> Result<(String, bool), CommandError> {
    let (text, flag) = match args.rsplit_once(' ') {
        Some((t, f)) if utf8 && f.eq_ignore_ascii_case("SMTPUTF8") => (t, true),
        _ => (args, false),
    };
    if text.is_empty() {
        return Err(CommandError::Syntax);
    }
    Ok((text.into(), flag))
}

fn domain(text: &str) -> Result<Domain, CommandError> {
    Domain::parse(text).map_err(|_| CommandError::Syntax)
}

fn greeting_domain(args: &str) -> Result<Domain, CommandError> {
    // Some clients add information after an address literal (RFC 5321 section 4.1.1.1).
    let name = match args.split_once("] ") {
        Some((literal, _)) if args.starts_with('[') => &args[..=literal.len()],
        _ => args,
    };
    domain(name)
}

fn auth(args: &str) -> Result<Command, CommandError> {
    let (mechanism, initial) = match args.split_once(' ') {
        Some((m, i)) => (m, Some(i)),
        None => (args, None),
    };
    let mechanism = mechanism.to_ascii_uppercase();
    if !is_mechanism(&mechanism) {
        return Err(CommandError::Syntax);
    }
    let initial = initial.map(|i| Secret(i.as_bytes().to_vec()));
    if initial
        .as_ref()
        .is_some_and(|i| i.0.is_empty() || i.decode().is_err())
    {
        return Err(CommandError::Syntax);
    }
    Ok(Command::Auth { mechanism, initial })
}

fn bdat(args: &str) -> Result<Command, CommandError> {
    let (size, last) = match args.split_once(' ') {
        Some((s, l)) if l.eq_ignore_ascii_case("LAST") => (s, true),
        Some(_) => return Err(CommandError::Syntax),
        None => (args, false),
    };
    if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CommandError::Syntax);
    }
    Ok(Command::Bdat {
        size: size.parse().map_err(|_| CommandError::Syntax)?,
        last,
    })
}

impl Command {
    /// Parse one line without its CRLF. `utf8` allows the internationalised forms of RFC 6531.
    ///
    /// Trailing white space is tolerated; no other deviation is. The verb's line limit applies.
    ///
    /// # Errors
    ///
    /// [`CommandError`].
    pub fn parse(line: &[u8], utf8: bool) -> Result<Self, CommandError> {
        if line.len() + 2 > MAX_EXTENDED_COMMAND_LINE {
            return Err(CommandError::TooLong);
        }
        let text = core::str::from_utf8(line).map_err(|_| CommandError::Syntax)?;
        let text = text.trim_end_matches([' ', '\t']);
        if text.chars().any(char::is_control) || (!utf8 && !text.is_ascii()) {
            return Err(CommandError::Syntax);
        }
        let (verb, args) = text.split_once(' ').unwrap_or((text, ""));
        let verb = verb.to_ascii_uppercase();
        let limit = match verb.as_str() {
            "MAIL" => MAX_EXTENDED_COMMAND_LINE,
            "RCPT" => MAX_RCPT_LINE,
            // RFC 6531 extends VRFY and EXPN with a parameter.
            "VRFY" | "EXPN" if utf8 => MAX_COMMAND_LINE + 10,
            _ => MAX_COMMAND_LINE,
        };
        if line.len() + 2 > limit {
            return Err(CommandError::TooLong);
        }
        let none = |command: Self| {
            if args.is_empty() {
                Ok(command)
            } else {
                Err(CommandError::Syntax)
            }
        };
        let optional = || (!args.is_empty()).then(|| String::from(args));
        Ok(match verb.as_str() {
            "EHLO" => Self::Ehlo(greeting_domain(args)?),
            "LHLO" => Self::Lhlo(greeting_domain(args)?),
            "HELO" => Self::Helo(domain(args)?),
            "MAIL" => {
                let (path, rest) = path_command(args, "FROM:", utf8)?;
                let from = match path {
                    PathArg::Null => None,
                    PathArg::Mailbox(m) => Some(m),
                    PathArg::Postmaster => return Err(CommandError::Path(AddressError::Syntax)),
                };
                Self::Mail {
                    from,
                    params: parse_params(rest, utf8)?,
                }
            }
            "RCPT" => {
                let (path, rest) = path_command(args, "TO:", utf8)?;
                let to = match path {
                    PathArg::Null => return Err(CommandError::Path(AddressError::Syntax)),
                    PathArg::Mailbox(m) => Recipient::Mailbox(m),
                    PathArg::Postmaster => Recipient::Postmaster,
                };
                Self::Rcpt {
                    to,
                    params: parse_params(rest, utf8)?,
                }
            }
            "DATA" => none(Self::Data)?,
            "RSET" => none(Self::Rset)?,
            "QUIT" => none(Self::Quit)?,
            "STARTTLS" => none(Self::StartTls)?,
            "VRFY" => {
                let (user, smtputf8) = query(args, utf8)?;
                Self::Vrfy { user, smtputf8 }
            }
            "EXPN" => {
                let (list, smtputf8) = query(args, utf8)?;
                Self::Expn { list, smtputf8 }
            }
            "HELP" => Self::Help(optional()),
            "NOOP" => Self::Noop(optional()),
            "AUTH" => auth(args)?,
            "BDAT" => bdat(args)?,
            _ => return Err(CommandError::Unrecognized),
        })
    }

    /// Append the command with its CRLF to `out`.
    ///
    /// What is written is parsed back and must give this command again, so a value holding CR, LF, NUL, a
    /// space in the wrong place or anything else that would change its meaning is refused.
    ///
    /// # Errors
    ///
    /// [`CommandError`]; `out` is unchanged.
    pub fn write(&self, out: &mut Vec<u8>, utf8: bool) -> Result<(), CommandError> {
        let line = self.line();
        if Self::parse(line.as_bytes(), utf8)? != *self {
            return Err(CommandError::Syntax);
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
        Ok(())
    }

    fn line(&self) -> String {
        let with = |verb: &str, arg: &Option<String>| match arg {
            Some(a) => format!("{verb} {a}"),
            None => verb.into(),
        };
        let params = |mut line: String, params: &[Param]| {
            for p in params {
                line.push(' ');
                line.push_str(&p.keyword);
                if let Some(v) = &p.value {
                    line.push('=');
                    line.push_str(v);
                }
            }
            line
        };
        let flag = |mut line: String, smtputf8: bool| {
            if smtputf8 {
                line.push_str(" SMTPUTF8");
            }
            line
        };
        match self {
            Self::Helo(d) => format!("HELO {d}"),
            Self::Ehlo(d) => format!("EHLO {d}"),
            Self::Lhlo(d) => format!("LHLO {d}"),
            Self::Mail { from, params: p } => {
                let from = from.as_ref().map(ToString::to_string).unwrap_or_default();
                params(format!("MAIL FROM:<{from}>"), p)
            }
            Self::Rcpt { to, params: p } => params(format!("RCPT TO:<{to}>"), p),
            Self::Data => "DATA".into(),
            Self::Rset => "RSET".into(),
            Self::Vrfy { user, smtputf8 } => flag(format!("VRFY {user}"), *smtputf8),
            Self::Expn { list, smtputf8 } => flag(format!("EXPN {list}"), *smtputf8),
            Self::Help(a) => with("HELP", a),
            Self::Noop(a) => with("NOOP", a),
            Self::Quit => "QUIT".into(),
            Self::StartTls => "STARTTLS".into(),
            Self::Auth { mechanism, initial } => {
                let mut line = format!("AUTH {mechanism}");
                if let Some(i) = initial {
                    line.push(' ');
                    line.push_str(&String::from_utf8_lossy(&i.0));
                }
                line
            }
            Self::Bdat { size, last: false } => format!("BDAT {size}"),
            Self::Bdat { size, last: true } => format!("BDAT {size} LAST"),
        }
    }
}
