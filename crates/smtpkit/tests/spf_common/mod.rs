use core::net::IpAddr;

use smtpkit::lookup::MemoryLookup;
use smtpkit::spf::{Client, Outcome, check_host};

pub fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// `TXT` records by owner name.
pub fn zone(records: &[(&str, &str)]) -> MemoryLookup {
    let mut dns = MemoryLookup::default();
    for (name, record) in records {
        dns.add_txt(name, record);
    }
    dns
}

/// Check `someone@example.com` against the record of `example.com`.
pub fn check(dns: &mut MemoryLookup, address: &str) -> Outcome {
    let client = Client::new(ip(address), "mail.example.com");
    check_host(dns, &client, "example.com", "someone@example.com")
}
