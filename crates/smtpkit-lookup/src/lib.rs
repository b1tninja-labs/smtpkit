//! The DNS questions mail authentication asks, so that SPF, DKIM and DMARC can be evaluated with no I/O: the caller
//! supplies a [`Lookup`], over the network or, in tests, a [`MemoryLookup`].
//!
//! Names are presentation-format domain names; a trailing dot is optional and case does not matter. An answer with no
//! records of the type asked for is an empty list, which is not the same as [`LookupError::NoSuchDomain`].

#![no_std]

extern crate alloc;

mod idna;

pub use idna::{ascii_form, to_ascii};

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Why a question has no list of records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupError {
    /// The name does not exist (RCODE 3).
    NoSuchDomain,
    /// No answer now: a timeout, a server failure or a refusal. Asking again later may work.
    Temporary,
    /// The name is not a domain name that can be asked about.
    BadName,
}

/// The questions. Each follows `CNAME` chains; an implementation bounds them.
pub trait Lookup {
    /// The `TXT` records, each as its character strings joined with nothing between them.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    fn txt(&mut self, name: &str) -> Result<Vec<Vec<u8>>, LookupError>;

    /// The `A` records.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    fn ipv4(&mut self, name: &str) -> Result<Vec<Ipv4Addr>, LookupError>;

    /// The `AAAA` records.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    fn ipv6(&mut self, name: &str) -> Result<Vec<Ipv6Addr>, LookupError>;

    /// The exchange names of the `MX` records, most preferred first. A null MX is the single name `.`.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    fn mx(&mut self, name: &str) -> Result<Vec<String>, LookupError>;

    /// The `PTR` names of an address.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    fn ptr(&mut self, address: IpAddr) -> Result<Vec<String>, LookupError>;
}

/// The fields of an `SOA` record (RFC 1035 section 3.3.13). The names are presentation format without the trailing
/// dot; a dot inside a label, as the mailbox in `RNAME` can have, is written `\.`. The times are in seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    /// `MNAME`: the primary name server.
    pub mname: String,
    /// `RNAME`: the mailbox of the person responsible, as a domain name.
    pub rname: String,
    /// The version number of the zone.
    pub serial: u32,
    /// When a secondary refreshes the zone.
    pub refresh: u32,
    /// When a failed refresh is tried again.
    pub retry: u32,
    /// When the zone stops being authoritative without a refresh.
    pub expire: u32,
    /// The `MINIMUM` field.
    pub minimum: u32,
}

/// One `CAA` record (RFC 8659 section 4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caa {
    /// The flags octet as published. Its reserved bits are to be ignored: see [`Caa::critical`].
    pub flags: u8,
    /// The property tag, ASCII letters and digits in the case published. Tags are matched without regard to case.
    pub tag: String,
    /// The property value, any octets.
    pub value: Vec<u8>,
}

impl Caa {
    /// Whether the Issuer Critical flag, the most significant bit, is set.
    #[must_use]
    pub const fn critical(&self) -> bool {
        self.flags & 0x80 != 0
    }
}

/// Questions for a caller that looks at what a domain publishes, beside those of [`Lookup`], which checking mail
/// does not need. Each follows `CNAME` chains, as [`Lookup`] does; an implementation bounds them.
///
/// A name that exists without the record is an empty answer, a name that does not exist is
/// [`LookupError::NoSuchDomain`], and [`LookupError::Temporary`] says that nothing is known.
pub trait RecordLookup {
    /// The `MX` records as preference and exchange, most preferred (lowest) first. A null MX (RFC 7505 section 3) is
    /// preference 0 with the exchange `.`; records are returned as published, a null MX beside others included.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    fn mx_preferences(&mut self, name: &str) -> Result<Vec<(u16, String)>, LookupError>;

    /// The `SOA` record at `name`, which the top of a zone has and no other name does: `None` for those. An alias is
    /// followed, so for one the record is that of the name it leads to.
    ///
    /// # Errors
    ///
    /// See [`LookupError`].
    fn soa(&mut self, name: &str) -> Result<Option<Soa>, LookupError>;

    /// The `CAA` records at `name` itself: the tree is not climbed. A caller after the Relevant Resource Record Set of
    /// RFC 8659 section 3 asks again for each parent while the answer is empty or [`LookupError::NoSuchDomain`], and
    /// stops at [`LookupError::Temporary`].
    ///
    /// # Errors
    ///
    /// See [`LookupError`]. A set with a record that cannot be read is [`LookupError::Temporary`], never a shorter
    /// set.
    fn caa(&mut self, name: &str) -> Result<Vec<Caa>, LookupError>;
}

/// Records held in memory, for tests. A name exists once anything is added under it or below it; every other name is
/// [`LookupError::NoSuchDomain`].
#[derive(Debug, Default)]
pub struct MemoryLookup {
    txt: BTreeMap<String, Vec<Vec<u8>>>,
    ipv4: BTreeMap<String, Vec<Ipv4Addr>>,
    ipv6: BTreeMap<String, Vec<Ipv6Addr>>,
    mx: BTreeMap<String, Vec<(u16, String)>>,
    soa: BTreeMap<String, Vec<Soa>>,
    caa: BTreeMap<String, Vec<Caa>>,
    ptr: BTreeMap<IpAddr, Vec<String>>,
    names: BTreeSet<String>,
    failing: BTreeSet<String>,
    failing_ptr: BTreeSet<IpAddr>,
    /// Every name asked about, in order, for counting lookups.
    pub asked: Vec<String>,
}

fn key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl MemoryLookup {
    fn add(&mut self, name: &str) -> String {
        let name = key(name);
        let mut rest = name.as_str();
        loop {
            self.names.insert(rest.to_string());
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => break,
            }
        }
        name
    }

    /// Add a `TXT` record.
    pub fn add_txt(&mut self, name: &str, record: impl AsRef<[u8]>) {
        let name = self.add(name);
        self.txt
            .entry(name)
            .or_default()
            .push(record.as_ref().to_vec());
    }

    /// Add an `A` record.
    pub fn add_ipv4(&mut self, name: &str, address: Ipv4Addr) {
        let name = self.add(name);
        self.ipv4.entry(name).or_default().push(address);
    }

    /// Add an `AAAA` record.
    pub fn add_ipv6(&mut self, name: &str, address: Ipv6Addr) {
        let name = self.add(name);
        self.ipv6.entry(name).or_default().push(address);
    }

    /// Add an `MX` record with preference 10, or 0 for the null MX `.`; records of one preference are returned in the
    /// order added.
    pub fn add_mx(&mut self, name: &str, exchange: &str) {
        let preference = if exchange == "." { 0 } else { 10 };
        self.add_mx_preference(name, preference, exchange);
    }

    /// Add an `MX` record with its preference.
    pub fn add_mx_preference(&mut self, name: &str, preference: u16, exchange: &str) {
        let name = self.add(name);
        let records = self.mx.entry(name).or_default();
        records.push((preference, exchange.to_string()));
        // Stable: equal preferences keep the order added.
        records.sort_by_key(|&(preference, _)| preference);
    }

    /// Set the `SOA` record of a name, in place of any set before.
    pub fn add_soa(&mut self, name: &str, soa: Soa) {
        let name = self.add(name);
        self.soa.insert(name, alloc::vec![soa]);
    }

    /// Add a `CAA` record.
    pub fn add_caa(&mut self, name: &str, caa: Caa) {
        let name = self.add(name);
        self.caa.entry(name).or_default().push(caa);
    }

    /// Add a `PTR` record for an address.
    pub fn add_ptr(&mut self, address: IpAddr, name: &str) {
        self.ptr.entry(address).or_default().push(name.to_string());
    }

    /// Make every question about `name` fail with [`LookupError::Temporary`].
    pub fn fail(&mut self, name: &str) {
        self.failing.insert(key(name));
    }

    /// Make the reverse question about `address` fail with [`LookupError::Temporary`].
    pub fn fail_ptr(&mut self, address: IpAddr) {
        self.failing_ptr.insert(address);
    }

    fn find<T: Clone>(
        names: &BTreeSet<String>,
        failing: &BTreeSet<String>,
        records: &BTreeMap<String, Vec<T>>,
        asked: &mut Vec<String>,
        name: &str,
    ) -> Result<Vec<T>, LookupError> {
        let name = key(name);
        asked.push(name.clone());
        if failing.contains(&name) {
            return Err(LookupError::Temporary);
        }
        if !names.contains(&name) {
            return Err(LookupError::NoSuchDomain);
        }
        Ok(records.get(&name).cloned().unwrap_or_default())
    }
}

impl Lookup for MemoryLookup {
    fn txt(&mut self, name: &str) -> Result<Vec<Vec<u8>>, LookupError> {
        Self::find(&self.names, &self.failing, &self.txt, &mut self.asked, name)
    }

    fn ipv4(&mut self, name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
        Self::find(
            &self.names,
            &self.failing,
            &self.ipv4,
            &mut self.asked,
            name,
        )
    }

    fn ipv6(&mut self, name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
        Self::find(
            &self.names,
            &self.failing,
            &self.ipv6,
            &mut self.asked,
            name,
        )
    }

    fn mx(&mut self, name: &str) -> Result<Vec<String>, LookupError> {
        Ok(self
            .mx_preferences(name)?
            .into_iter()
            .map(|(_, exchange)| exchange)
            .collect())
    }

    fn ptr(&mut self, address: IpAddr) -> Result<Vec<String>, LookupError> {
        self.asked.push(address.to_string());
        if self.failing_ptr.contains(&address) {
            return Err(LookupError::Temporary);
        }
        self.ptr
            .get(&address)
            .cloned()
            .ok_or(LookupError::NoSuchDomain)
    }
}

impl RecordLookup for MemoryLookup {
    fn mx_preferences(&mut self, name: &str) -> Result<Vec<(u16, String)>, LookupError> {
        Self::find(&self.names, &self.failing, &self.mx, &mut self.asked, name)
    }

    fn soa(&mut self, name: &str) -> Result<Option<Soa>, LookupError> {
        let records = Self::find(&self.names, &self.failing, &self.soa, &mut self.asked, name)?;
        Ok(records.into_iter().next())
    }

    fn caa(&mut self, name: &str) -> Result<Vec<Caa>, LookupError> {
        Self::find(&self.names, &self.failing, &self.caa, &mut self.asked, name)
    }
}
