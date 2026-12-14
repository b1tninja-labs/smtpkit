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

/// Records held in memory, for tests. A name exists once anything is added under it or below it; every other name is
/// [`LookupError::NoSuchDomain`].
#[derive(Debug, Default)]
pub struct MemoryLookup {
    txt: BTreeMap<String, Vec<Vec<u8>>>,
    ipv4: BTreeMap<String, Vec<Ipv4Addr>>,
    ipv6: BTreeMap<String, Vec<Ipv6Addr>>,
    mx: BTreeMap<String, Vec<String>>,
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

    /// Add an `MX` record; records are returned in the order added.
    pub fn add_mx(&mut self, name: &str, exchange: &str) {
        let name = self.add(name);
        self.mx.entry(name).or_default().push(exchange.to_string());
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
        Self::find(&self.names, &self.failing, &self.mx, &mut self.asked, name)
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
