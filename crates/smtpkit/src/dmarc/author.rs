//! The Author Domain: the one domain of the `From` field (RFC 9989 §5.3.1), read with the syntax of RFC 5322 §3.4 and
//! §4.4, the groups of RFC 6854 §2.1 and the UTF-8 of RFC 6532 §3.2.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::dmarc::name;

/// The longest `From` field body read, unfolded, in octets.
pub const MAX_FROM: usize = 8192;

/// The longest address field body [`check_address_field`] reads, unfolded, in octets.
pub const MAX_ADDRESS_FIELD: usize = 64 * 1024;

/// What an address field holds, for a submission server that must not let an unqualified domain out (RFC 6409
/// section 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressField {
    /// Every domain has at least two labels or is a domain literal; also a field that names no address.
    Qualified,
    /// Some address has a domain of one label.
    Unqualified,
    /// Not an address list, so nothing can be said of its domains: an address without a domain, for one.
    Unreadable,
}

/// Look at the domains of an address field: `From`, `To` and the others that hold an address list. `value` is what
/// follows the colon, unfolded. The routes of the obsolete syntax are ignored, as RFC 5322 section 4.4 asks.
#[must_use]
pub fn check_address_field(value: &[u8]) -> AddressField {
    let Ok(mut parser) = parser(value, MAX_ADDRESS_FIELD) else {
        return AddressField::Unreadable;
    };
    parser.qualification = Some(true);
    // An empty field, or one of commas alone, names nobody (RFC 5322 sections 3.6.3 and 4.5.3).
    if parser.tokens.iter().all(|t| *t == Token::Special(',')) {
        return AddressField::Qualified;
    }
    match (parser.address_list(), parser.qualification) {
        (Ok(()), Some(true)) => AddressField::Qualified,
        (Ok(()), _) => AddressField::Unqualified,
        (Err(_), _) => AddressField::Unreadable,
    }
}

/// Where the Author Domain comes from.
#[derive(Clone, Copy, Debug)]
pub enum Author<'a> {
    /// The header section of the message, with CRLF line ends. Anything after the first empty line is not read.
    Header(&'a [u8]),
    /// The body of every `From` field of the message (what follows the colon), folded or not. All of them must be
    /// given: a second one is an error.
    Fields(&'a [&'a [u8]]),
    /// A domain the caller has already extracted, for instance one of [`AuthorError::MultipleDomains`].
    Domain(&'a str),
}

/// Why a message has no single Author Domain. RFC 9989 §5.3.1 ends DMARC processing for such a message, and §11.5
/// warns that it is a way round DMARC which the receiver has to handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorError {
    /// The header section has a bare CR or LF, or a line that is not a field.
    MalformedHeader,
    /// There is no `From` field.
    MissingFrom,
    /// There is more than one `From` field.
    MultipleFromFields,
    /// The `From` field body is longer than [`MAX_FROM`].
    TooLong,
    /// The `From` field body is not an address list.
    Syntax,
    /// The `From` field names no address: an empty group.
    NoDomain,
    /// An address has a domain literal, not a domain name.
    DomainLiteral,
    /// The domain of an address is not a domain name.
    InvalidDomain,
    /// The addresses have different domains, listed in order of first appearance. A receiver may evaluate each with
    /// [`Author::Domain`] and apply the strictest policy among those that fail (RFC 9989 §11.5), limiting how many.
    MultipleDomains(Vec<String>),
}

impl fmt::Display for AuthorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MalformedHeader => "malformed header section",
            Self::MissingFrom => "no From field",
            Self::MultipleFromFields => "more than one From field",
            Self::TooLong => "From field too long",
            Self::Syntax => "malformed From field",
            Self::NoDomain => "From field without an address",
            Self::DomainLiteral => "From address with a domain literal",
            Self::InvalidDomain => "From address with an invalid domain",
            Self::MultipleDomains(_) => "From field with more than one domain",
        })
    }
}

impl core::error::Error for AuthorError {}

/// The Author Domain, as lower-case A-labels.
///
/// # Errors
///
/// See [`AuthorError`].
pub fn author_domain(author: Author<'_>) -> Result<String, AuthorError> {
    match author {
        Author::Header(header) => from_value(&from_field(header)?),
        Author::Fields([]) => Err(AuthorError::MissingFrom),
        Author::Fields([value]) => from_value(&unfold(value)?),
        Author::Fields(_) => Err(AuthorError::MultipleFromFields),
        Author::Domain(domain) => name::normalize(domain).ok_or(AuthorError::InvalidDomain),
    }
}

/// One address of a `From` field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorMailbox {
    /// The local part, without any quoting.
    pub local: String,
    /// The domain, as lower-case A-labels.
    pub domain: String,
}

/// Every address of the only `From` field of a header section, in order, members of groups included. Unlike
/// [`author_domain`], addresses in different domains are not an error.
///
/// # Errors
///
/// As [`author_domain`], [`AuthorError::MultipleDomains`] apart. An empty group gives no address and no error.
pub fn author_mailboxes(header: &[u8]) -> Result<Vec<AuthorMailbox>, AuthorError> {
    Ok(parse(&from_field(header)?)?.mailboxes)
}

/// The unfolded body of the only `From` field of a header section.
fn from_field(header: &[u8]) -> Result<Vec<u8>, AuthorError> {
    let mut rest = header;
    let mut from: Option<Vec<u8>> = None;
    let mut in_from = false;
    let mut any = false;
    while !rest.is_empty() {
        let end = rest.iter().position(|&b| b == b'\r' || b == b'\n');
        let line = &rest[..end.unwrap_or(rest.len())];
        rest = match end {
            None => &[],
            Some(at) if rest[at..].starts_with(b"\r\n") => &rest[at + 2..],
            Some(_) => return Err(AuthorError::MalformedHeader),
        };
        if line.is_empty() {
            break;
        }
        let body = if matches!(line[0], b' ' | b'\t') {
            if !any {
                return Err(AuthorError::MalformedHeader);
            }
            line
        } else {
            let colon = line
                .iter()
                .position(|&b| b == b':')
                .ok_or(AuthorError::MalformedHeader)?;
            // The obsolete syntax allows white space before the colon (RFC 5322 §4.5), and such a field still counts.
            let mut field = &line[..colon];
            while let [head @ .., b' ' | b'\t'] = field {
                field = head;
            }
            if field.is_empty() || !field.iter().all(u8::is_ascii_graphic) {
                return Err(AuthorError::MalformedHeader);
            }
            any = true;
            in_from = field.eq_ignore_ascii_case(b"from");
            if in_from {
                if from.is_some() {
                    return Err(AuthorError::MultipleFromFields);
                }
                from = Some(Vec::new());
            }
            &line[colon + 1..]
        };
        if let (true, Some(value)) = (in_from, from.as_mut()) {
            if value.len() + body.len() > MAX_FROM {
                return Err(AuthorError::TooLong);
            }
            value.extend_from_slice(body);
        }
    }
    from.ok_or(AuthorError::MissingFrom)
}

/// Remove the folding from one field body, and its final CRLF if it has one.
fn unfold(value: &[u8]) -> Result<Vec<u8>, AuthorError> {
    let mut rest = value.strip_suffix(b"\r\n").unwrap_or(value);
    // Folding adds two octets a line, each with at least one octet of white space.
    if rest.len() > MAX_FROM * 3 {
        return Err(AuthorError::TooLong);
    }
    let mut out = Vec::new();
    while let Some((&byte, tail)) = rest.split_first() {
        match byte {
            b'\r' if matches!(tail, [b'\n', b' ' | b'\t', ..]) => rest = &tail[1..],
            b'\r' | b'\n' => return Err(AuthorError::Syntax),
            _ => {
                out.push(byte);
                rest = tail;
            }
        }
    }
    if out.len() > MAX_FROM {
        return Err(AuthorError::TooLong);
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Atom(&'a str),
    /// A quoted string: what stands between the quotes, escapes and all.
    Quoted(&'a str),
    Literal,
    Special(char),
}

fn is_atext(c: char) -> bool {
    !c.is_ascii() && !c.is_control()
        || c.is_ascii_alphanumeric()
        || "!#$%&'*+-/=?^_`{|}~".contains(c)
}

/// The tokens of an unfolded structured field body, with white space and comments dropped.
fn tokens(text: &str) -> Result<Vec<Token<'_>>, AuthorError> {
    let mut out = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            ' ' | '\t' => {}
            '(' => {
                let mut depth = 1_usize;
                while depth > 0 {
                    match chars.next().ok_or(AuthorError::Syntax)?.1 {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        '\\' => {
                            chars.next().ok_or(AuthorError::Syntax)?;
                        }
                        _ => {}
                    }
                }
            }
            '"' => {
                let end = loop {
                    let (end, c) = chars.next().ok_or(AuthorError::Syntax)?;
                    match c {
                        '"' => break end,
                        '\\' => {
                            chars.next().ok_or(AuthorError::Syntax)?;
                        }
                        _ => {}
                    }
                };
                out.push(Token::Quoted(&text[at + 1..end]));
            }
            '[' => {
                loop {
                    match chars.next().ok_or(AuthorError::Syntax)?.1 {
                        ']' => break,
                        '[' => return Err(AuthorError::Syntax),
                        '\\' => {
                            chars.next().ok_or(AuthorError::Syntax)?;
                        }
                        _ => {}
                    }
                }
                out.push(Token::Literal);
            }
            '<' | '>' | '@' | ',' | ';' | ':' | '.' => out.push(Token::Special(c)),
            c if is_atext(c) => {
                let mut end = at + c.len_utf8();
                while let Some((next, c)) = chars.next_if(|&(_, c)| is_atext(c)) {
                    end = next + c.len_utf8();
                }
                out.push(Token::Atom(&text[at..end]));
            }
            _ => return Err(AuthorError::Syntax),
        }
    }
    Ok(out)
}

struct Parser<'a> {
    tokens: Vec<Token<'a>>,
    at: usize,
    domains: Vec<String>,
    mailboxes: Vec<AuthorMailbox>,
    /// `Some` when only qualification is asked: whether every domain so far is qualified. Nothing is collected then,
    /// and domain literals are allowed.
    qualification: Option<bool>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<Token<'a>> {
        self.tokens.get(self.at).copied()
    }

    fn next(&mut self) -> Option<Token<'a>> {
        let token = self.peek();
        self.at += 1;
        token
    }

    fn eat(&mut self, special: char) -> bool {
        let found = self.peek() == Some(Token::Special(special));
        if found {
            self.at += 1;
        }
        found
    }

    fn expect(&mut self, special: char) -> Result<(), AuthorError> {
        if self.eat(special) {
            Ok(())
        } else {
            Err(AuthorError::Syntax)
        }
    }

    /// A `mailbox`, or a `group` if `groups` allows one.
    fn address(&mut self, groups: bool) -> Result<(), AuthorError> {
        let start = self.at;
        while matches!(
            self.peek(),
            Some(Token::Atom(_) | Token::Quoted(_) | Token::Special('.'))
        ) {
            self.at += 1;
        }
        let words = &self.tokens[start..self.at];
        let phrase = !matches!(words.first(), Some(Token::Special(_)));
        // local-part = word *("." word)
        let local = words.len() % 2 == 1
            && words
                .iter()
                .enumerate()
                .all(|(i, t)| (*t == Token::Special('.')) == (i % 2 == 1));
        let empty = words.is_empty();
        let written = if local { unquote(words) } else { String::new() };
        match self.next() {
            Some(Token::Special('<')) if phrase => self.angle(),
            Some(Token::Special('@')) if local => self.domain(Some(written)),
            Some(Token::Special(':')) if groups && phrase && !empty => self.group(),
            _ => Err(AuthorError::Syntax),
        }
    }

    /// What follows `<`, with the obsolete route that is to be ignored.
    fn angle(&mut self) -> Result<(), AuthorError> {
        if matches!(self.peek(), Some(Token::Special('@' | ','))) {
            while self.eat(',') {}
            self.expect('@')?;
            self.domain(None)?;
            while self.eat(',') {
                if self.eat('@') {
                    self.domain(None)?;
                }
            }
            self.expect(':')?;
        }
        let start = self.at;
        let mut word = false;
        loop {
            match self.next() {
                Some(Token::Atom(_) | Token::Quoted(_)) if !word => word = true,
                Some(Token::Special('.')) if word => word = false,
                Some(Token::Special('@')) if word => break,
                _ => return Err(AuthorError::Syntax),
            }
        }
        // The `@` that ended the loop is not part of the local part.
        let written = unquote(&self.tokens[start..self.at - 1]);
        self.domain(Some(written))?;
        self.expect('>')
    }

    /// A `domain`, of the address whose local part is `local`; `None` for those of a route.
    fn domain(&mut self, local: Option<String>) -> Result<(), AuthorError> {
        let mut text = String::new();
        match self.next() {
            Some(Token::Atom(atom)) => text.push_str(atom),
            Some(Token::Literal) if local.is_some() && self.qualification.is_none() => {
                return Err(AuthorError::DomainLiteral);
            }
            Some(Token::Literal) => return Ok(()),
            _ => return Err(AuthorError::Syntax),
        }
        while self.eat('.') {
            let Some(Token::Atom(atom)) = self.next() else {
                return Err(AuthorError::Syntax);
            };
            text.push('.');
            text.push_str(atom);
        }
        if let Some(local) = local {
            let domain = name::normalize(&text).ok_or(AuthorError::InvalidDomain)?;
            if let Some(qualified) = &mut self.qualification {
                *qualified &= domain.contains('.');
                return Ok(());
            }
            if !self.domains.contains(&domain) {
                self.domains.push(domain.clone());
            }
            self.mailboxes.push(AuthorMailbox { local, domain });
        }
        Ok(())
    }

    fn group(&mut self) -> Result<(), AuthorError> {
        loop {
            while self.eat(',') {}
            if self.eat(';') {
                return Ok(());
            }
            self.address(false)?;
            if !self.eat(',') {
                return self.expect(';');
            }
        }
    }

    fn address_list(&mut self) -> Result<(), AuthorError> {
        let mut any = false;
        loop {
            while self.eat(',') {}
            if self.peek().is_none() {
                return if any {
                    Ok(())
                } else {
                    Err(AuthorError::Syntax)
                };
            }
            self.address(true)?;
            any = true;
            if self.peek().is_some() {
                self.expect(',')?;
            }
        }
    }
}

/// The local part that these words and dots spell.
fn unquote(words: &[Token<'_>]) -> String {
    let mut out = String::new();
    for word in words {
        match word {
            Token::Atom(atom) => out.push_str(atom),
            Token::Quoted(inside) => {
                let mut chars = inside.chars();
                while let Some(c) = chars.next() {
                    out.extend(if c == '\\' { chars.next() } else { Some(c) });
                }
            }
            Token::Special(c) => out.push(*c),
            Token::Literal => {}
        }
    }
    out
}

fn from_value(value: &[u8]) -> Result<String, AuthorError> {
    let mut parser = parse(value)?;
    match parser.domains.len() {
        0 => Err(AuthorError::NoDomain),
        1 => parser.domains.pop().ok_or(AuthorError::NoDomain),
        _ => Err(AuthorError::MultipleDomains(parser.domains)),
    }
}

/// A parser over one field body of at most `max` octets.
fn parser(value: &[u8], max: usize) -> Result<Parser<'_>, AuthorError> {
    if value.len() > max {
        return Err(AuthorError::TooLong);
    }
    let text = core::str::from_utf8(value).map_err(|_| AuthorError::Syntax)?;
    if text.contains(['\0', '\r', '\n']) {
        return Err(AuthorError::Syntax);
    }
    Ok(Parser {
        tokens: tokens(text)?,
        at: 0,
        domains: Vec::new(),
        mailboxes: Vec::new(),
        qualification: None,
    })
}

/// Read a `From` field body as an address list.
fn parse(value: &[u8]) -> Result<Parsed, AuthorError> {
    let mut parser = parser(value, MAX_FROM)?;
    parser.address_list()?;
    Ok(Parsed {
        domains: parser.domains,
        mailboxes: parser.mailboxes,
    })
}

struct Parsed {
    domains: Vec<String>,
    mailboxes: Vec<AuthorMailbox>,
}
