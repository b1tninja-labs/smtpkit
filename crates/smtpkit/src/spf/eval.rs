//! The `check_host()` function (RFC 7208 §4) and its mechanisms (§5).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::lookup::{Lookup, LookupError, ascii_form};

use crate::spf::macros::{Values, expand_domain, expand_explanation, uses};
use crate::spf::record::{self, Hosts, Mechanism, Record};
use crate::spf::{
    Client, Explanation, MAX_INPUT, MAX_LOOKUP_TERMS, MAX_NAMES, MAX_VOID_LOOKUPS, Outcome,
    Problem, SpfResult,
};

/// A record was found and evaluated.
struct Found {
    result: SpfResult,
    mechanism: Option<String>,
    /// For a fail: the `exp` of the record that gave it, and the domain of that record.
    exp: Option<(String, String)>,
}

/// The state of one check, shared by the evaluations that `include` and `redirect` start.
struct Check<'a, L: ?Sized> {
    lookup: &'a mut L,
    client: &'a Client<'a>,
    ip: IpAddr,
    local: &'a str,
    sender_domain: &'a str,
    lookups: u8,
    voids: u8,
    /// The validated names of the address, once asked for, and whether the `PTR` question was void.
    validated: Option<(Vec<String>, bool)>,
}

/// Whether a name can be asked about: labels of 1 to 63 octets, 253 in all, and no control characters.
fn is_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.len() <= 253
        && name.split('.').all(|label| (1..=63).contains(&label.len()))
        && !name.chars().any(char::is_control)
}

/// Whether `<domain>` is one that §4.3 lets a record be looked for at: well formed and of more than one label.
fn is_checkable(domain: &str) -> bool {
    let name = domain.strip_suffix('.').unwrap_or(domain);
    is_name(name)
        && name.contains('.')
        && name.bytes().all(|b| b.is_ascii_graphic())
        && !name.starts_with('[')
}

/// Whether the first `length` bits of the two are the same. Both are `width` bits.
fn same_prefix(one: u128, other: u128, width: u32, length: u8) -> bool {
    (one ^ other)
        .checked_shr(width - u32::from(length))
        .is_none_or(|difference| difference == 0)
}

pub(crate) fn run<L: Lookup + ?Sized>(
    lookup: &mut L,
    client: &Client<'_>,
    domain: &str,
    sender: &str,
) -> Outcome {
    // Every U-label is an A-label before it is looked up or expanded by a macro (RFC 8616 §4). The local-part
    // stays as it is.
    let domain = ascii_form(domain);
    let domain: &str = &domain;
    let helo = ascii_form(client.helo);
    let client = &Client {
        helo: &helo,
        ..*client
    };
    // A name that cannot be looked up is "none" whatever else is wrong (§4.3).
    if !is_checkable(domain) {
        return Outcome::plain(SpfResult::None);
    }
    if sender.len() > MAX_INPUT {
        return Outcome::error(Problem::SenderTooLong);
    }
    let (local, sender_domain) = sender.rsplit_once('@').unwrap_or(("", sender));
    let sender_domain = ascii_form(sender_domain);
    let sender_domain: &str = &sender_domain;
    let mut check = Check {
        lookup,
        client,
        // A client on an IPv4-mapped address is an IPv4 client (§5).
        ip: client.ip.to_canonical(),
        local: if local.is_empty() {
            "postmaster"
        } else {
            local
        },
        sender_domain: sender_domain.strip_suffix('.').unwrap_or(sender_domain),
        lookups: 0,
        voids: 0,
        validated: None,
    };
    match check.domain(domain) {
        Ok(None) => Outcome::plain(SpfResult::None),
        Ok(Some(found)) => {
            let explanation = (found.result == SpfResult::Fail).then(|| check.explain(found.exp));
            Outcome {
                result: found.result,
                mechanism: found.mechanism,
                explanation,
                problem: None,
            }
        }
        Err(problem) => Outcome::error(problem),
    }
}

impl<L: Lookup + ?Sized> Check<'_, L> {
    /// Evaluate the record of `domain`. `Ok(None)` is the result "none".
    fn domain(&mut self, domain: &str) -> Result<Option<Found>, Problem> {
        if !is_checkable(domain) {
            return Ok(None);
        }
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        let records = match self.lookup.txt(domain) {
            Ok(records) => records,
            Err(LookupError::Temporary) => return Err(Problem::Dns),
            Err(LookupError::NoSuchDomain | LookupError::BadName) => return Ok(None),
        };
        let mut selected = records.iter().filter(|record| record::is_spf(record));
        let Some(text) = selected.next() else {
            return Ok(None);
        };
        if selected.next().is_some() {
            return Err(Problem::MultipleRecords);
        }
        let record = record::parse(text).ok_or(Problem::Syntax)?;
        self.record(domain, &record).map(Some)
    }

    fn record(&mut self, domain: &str, record: &Record<'_>) -> Result<Found, Problem> {
        for directive in &record.directives {
            if self.matches(domain, &directive.mechanism)? {
                let exp = record
                    .exp
                    .filter(|_| directive.qualifier == SpfResult::Fail)
                    .map(|spec| (spec.to_string(), domain.to_string()));
                return Ok(Found {
                    result: directive.qualifier,
                    mechanism: Some(directive.text.to_string()),
                    exp,
                });
            }
        }
        // A record with `all` has matched by now, so this is never reached with a `redirect` to be ignored (§6.1).
        let default = Found {
            result: SpfResult::Neutral,
            mechanism: None,
            exp: None,
        };
        let Some(spec) = record.redirect else {
            return Ok(default);
        };
        self.count_term()?;
        let Some(target) = self.target(domain, Some(spec))? else {
            return Ok(default);
        };
        self.domain(&target)?.ok_or(Problem::RedirectWithoutRecord)
    }

    /// Count a term that causes DNS queries (§4.6.4).
    fn count_term(&mut self) -> Result<(), Problem> {
        if self.lookups >= MAX_LOOKUP_TERMS {
            return Err(Problem::TooManyLookups);
        }
        self.lookups += 1;
        Ok(())
    }

    /// Count a term some query of which had no answer records (§4.6.4). `counted` holds the term to once.
    fn count_void(&mut self, counted: &mut bool) -> Result<(), Problem> {
        if !*counted {
            *counted = true;
            self.voids = self.voids.saturating_add(1);
            if self.voids > MAX_VOID_LOOKUPS {
                return Err(Problem::TooManyVoidLookups);
            }
        }
        Ok(())
    }

    /// The records of a query a mechanism makes. "No such domain" is no records (§5).
    fn answer<T>(
        &mut self,
        answer: Result<Vec<T>, LookupError>,
        counted: &mut bool,
    ) -> Result<Vec<T>, Problem> {
        let records = match answer {
            Ok(records) => records,
            Err(LookupError::NoSuchDomain) => Vec::new(),
            Err(LookupError::BadName) => return Ok(Vec::new()),
            Err(LookupError::Temporary) => return Err(Problem::Dns),
        };
        if records.is_empty() {
            self.count_void(counted)?;
        }
        Ok(records)
    }

    /// The `<target-name>` of a term. `None` when it has macros that cannot be expanded, so that it matches nothing.
    fn target(&mut self, domain: &str, spec: Option<&str>) -> Result<Option<String>, Problem> {
        let Some(spec) = spec else {
            return Ok(Some(domain.to_string()));
        };
        let validated = if uses(spec, b'p') {
            // `%{p}` counts against the limit as `ptr` does.
            self.count_term()?;
            self.validated_name(domain)
        } else {
            String::new()
        };
        Ok(expand_domain(spec, &self.values(domain, &validated)))
    }

    fn values<'v>(&'v self, domain: &'v str, validated: &'v str) -> Values<'v> {
        let bounded = |name: &'v str| {
            if name.len() > MAX_INPUT {
                "unknown"
            } else {
                name
            }
        };
        Values {
            local: self.local,
            sender_domain: self.sender_domain,
            domain,
            ip: self.ip,
            helo: bounded(self.client.helo),
            validated,
            receiver: bounded(self.client.receiver.unwrap_or("unknown")),
            timestamp: self.client.timestamp,
        }
    }

    fn matches(&mut self, domain: &str, mechanism: &Mechanism<'_>) -> Result<bool, Problem> {
        match *mechanism {
            Mechanism::All => Ok(true),
            Mechanism::Ip4(network, length) => Ok(match self.ip {
                IpAddr::V4(ip) => same_prefix(
                    u128::from(u32::from(ip)),
                    u128::from(u32::from(network)),
                    32,
                    length,
                ),
                IpAddr::V6(_) => false,
            }),
            Mechanism::Ip6(network, length) => Ok(match self.ip {
                IpAddr::V6(ip) => same_prefix(u128::from(ip), u128::from(network), 128, length),
                IpAddr::V4(_) => false,
            }),
            Mechanism::Include(spec) => self.include(domain, spec),
            Mechanism::A(ref hosts) => self.a(domain, hosts),
            Mechanism::Mx(ref hosts) => self.mx(domain, hosts),
            Mechanism::Ptr(spec) => self.ptr(domain, spec),
            Mechanism::Exists(spec) => self.exists(domain, spec),
        }
    }

    /// The `<target-name>` of a term that asks for records, if it is a name that can be asked about.
    fn queried(&mut self, domain: &str, spec: Option<&str>) -> Result<Option<String>, Problem> {
        self.count_term()?;
        Ok(self.target(domain, spec)?.filter(|name| is_name(name)))
    }

    /// The table of §5.2.
    fn include(&mut self, domain: &str, spec: &str) -> Result<bool, Problem> {
        self.count_term()?;
        let Some(target) = self.target(domain, Some(spec))? else {
            return Ok(false);
        };
        let found = self.domain(&target)?.ok_or(Problem::IncludeWithoutRecord)?;
        Ok(found.result == SpfResult::Pass)
    }

    /// Whether the client's address is one of `name`'s, within the prefix length of its family.
    fn has_address(
        &mut self,
        name: &str,
        v4: u8,
        v6: u8,
        counted: &mut bool,
    ) -> Result<bool, Problem> {
        match self.ip {
            IpAddr::V4(ip) => {
                let answer = self.lookup.ipv4(name);
                let ip = u128::from(u32::from(ip));
                Ok(self
                    .answer(answer, counted)?
                    .into_iter()
                    .any(|address| same_prefix(ip, u128::from(u32::from(address)), 32, v4)))
            }
            IpAddr::V6(ip) => {
                let answer = self.lookup.ipv6(name);
                let ip = u128::from(ip);
                Ok(self
                    .answer(answer, counted)?
                    .into_iter()
                    .any(|address| same_prefix(ip, u128::from(address), 128, v6)))
            }
        }
    }

    fn a(&mut self, domain: &str, hosts: &Hosts<'_>) -> Result<bool, Problem> {
        let Some(target) = self.queried(domain, hosts.domain)? else {
            return Ok(false);
        };
        self.has_address(&target, hosts.v4, hosts.v6, &mut false)
    }

    fn mx(&mut self, domain: &str, hosts: &Hosts<'_>) -> Result<bool, Problem> {
        let Some(target) = self.queried(domain, hosts.domain)? else {
            return Ok(false);
        };
        let mut counted = false;
        let answer = self.lookup.mx(&target);
        let exchanges = self.answer(answer, &mut counted)?;
        if exchanges.len() > MAX_NAMES {
            return Err(Problem::TooManyMxRecords);
        }
        // There are no implicit MX rules (§5.4). The "." of a null MX is not a name to ask about.
        for exchange in exchanges.iter().filter(|name| is_name(name)) {
            if self.has_address(exchange, hosts.v4, hosts.v6, &mut counted)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn exists(&mut self, domain: &str, spec: &str) -> Result<bool, Problem> {
        let Some(target) = self.queried(domain, Some(spec))? else {
            return Ok(false);
        };
        // An `A` query even for an IPv6 client (§5.7).
        let answer = self.lookup.ipv4(&target);
        Ok(!self.answer(answer, &mut false)?.is_empty())
    }

    fn ptr(&mut self, domain: &str, spec: Option<&str>) -> Result<bool, Problem> {
        let Some(target) = self.queried(domain, spec)? else {
            return Ok(false);
        };
        let target = target.strip_suffix('.').unwrap_or(&target);
        let (names, void) = self.validated_names();
        let matched = names.iter().any(|name| is_within(name, target));
        if void {
            self.count_void(&mut false)?;
        }
        Ok(matched)
    }

    /// The names of the address that have the address (§5.5), without trailing dots. DNS errors leave names out.
    fn validated_names(&mut self) -> (Vec<String>, bool) {
        if let Some(known) = &self.validated {
            return known.clone();
        }
        let (names, void) = match self.lookup.ptr(self.ip) {
            Ok(names) => {
                let void = names.is_empty();
                (names, void)
            }
            Err(error) => (Vec::new(), error == LookupError::NoSuchDomain),
        };
        let mut validated = Vec::new();
        // Records beyond the first ten are ignored (§4.6.4).
        for name in names.iter().take(MAX_NAMES).filter(|name| is_name(name)) {
            let has_it = match self.ip {
                IpAddr::V4(ip) => self.lookup.ipv4(name).is_ok_and(|all| all.contains(&ip)),
                IpAddr::V6(ip) => self.lookup.ipv6(name).is_ok_and(|all| all.contains(&ip)),
            };
            if has_it {
                validated.push(String::from(name.strip_suffix('.').unwrap_or(name)));
            }
        }
        self.validated = Some((validated.clone(), void));
        (validated, void)
    }

    /// What `%{p}` expands to (§7.3).
    fn validated_name(&mut self, domain: &str) -> String {
        let (names, _) = self.validated_names();
        names
            .iter()
            .find(|name| name.eq_ignore_ascii_case(domain))
            .or_else(|| names.iter().find(|name| is_within(name, domain)))
            .or_else(|| names.first())
            .map_or_else(|| String::from("unknown"), Clone::clone)
    }

    /// The explanation of a fail (§6.2).
    fn explain(&mut self, exp: Option<(String, String)>) -> Explanation {
        exp.and_then(|(spec, domain)| self.published_explanation(&spec, domain))
            .unwrap_or_else(|| Explanation {
                text: self.client.default_explanation.to_string(),
                domain: None,
            })
    }

    fn published_explanation(&mut self, spec: &str, domain: String) -> Option<Explanation> {
        // This lookup and any `%{p}` in it are after evaluation, so neither counts against its limits.
        let validated = if uses(spec, b'p') {
            self.validated_name(&domain)
        } else {
            String::new()
        };
        let target = expand_domain(spec, &self.values(&domain, &validated))?;
        if !is_name(&target) {
            return None;
        }
        let records = self.lookup.txt(&target).ok()?;
        let [record] = records.as_slice() else {
            return None;
        };
        let record = core::str::from_utf8(record).ok()?;
        let validated = if uses(record, b'p') {
            self.validated_name(&domain)
        } else {
            String::new()
        };
        let text = expand_explanation(record, &self.values(&domain, &validated))?;
        Some(Explanation {
            text,
            domain: Some(domain),
        })
    }
}

/// Whether `name` is `domain` or below it.
fn is_within(name: &str, domain: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    name == domain || name.ends_with(&format!(".{domain}"))
}
