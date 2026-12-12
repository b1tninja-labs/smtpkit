//! `smtp.host.limits`: the limiter and the rate floor, with the time passed in.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::thread;
use std::time::{Duration, Instant};

use smtpkit_server::limits::{Limiter, LimitsConfig, RateFloor, Refusal};

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn v4(n: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n))
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn small() -> LimitsConfig {
    LimitsConfig {
        max_connections: 4,
        max_per_peer: 2,
        messages_per_window: 3,
        octets_per_window: 1000,
        commands_per_window: 5,
        max_tracked_peers: 8,
        window: secs(60),
        ..LimitsConfig::default()
    }
}

#[test]
fn connections_are_bounded_in_total_and_per_peer() {
    let limiter = Limiter::new(small());
    let now = Instant::now();
    let a1 = limiter.connect(v4(1), now).unwrap();
    let _a2 = limiter.connect(v4(1), now).unwrap();
    assert_eq!(
        limiter.connect(v4(1), now).unwrap_err(),
        Refusal::PeerConnections
    );
    let _b = limiter.connect(v4(2), now).unwrap();
    let _c = limiter.connect(v4(3), now).unwrap();
    assert_eq!(
        limiter.connect(v4(4), now).unwrap_err(),
        Refusal::ServerFull
    );
    assert_eq!(limiter.open_connections(), 4);
    drop(a1);
    assert_eq!(limiter.open_connections(), 3);
    limiter.connect(v4(1), now).unwrap();
}

#[test]
fn ipv6_is_grouped_by_its_64_bit_prefix_and_mapped_ipv4_is_ipv4() {
    let limiter = Limiter::new(small());
    let now = Instant::now();
    let a = limiter.connect(ip("2001:db8:1:2::1"), now).unwrap();
    let b = limiter
        .connect(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"), now)
        .unwrap();
    assert_eq!(
        limiter.connect(ip("2001:db8:1:2::3"), now).unwrap_err(),
        Refusal::PeerConnections
    );
    let other = limiter.connect(ip("2001:db8:1:3::1"), now).unwrap();
    drop((a, b, other));

    let _c = limiter.connect(ip("192.0.2.1"), now).unwrap();
    let _d = limiter.connect(ip("::ffff:192.0.2.1"), now).unwrap();
    assert_eq!(
        limiter.connect(ip("192.0.2.1"), now).unwrap_err(),
        Refusal::PeerConnections
    );
    // Mapped addresses are not all one /64.
    limiter.connect(ip("::ffff:192.0.2.2"), now).unwrap();
}

#[test]
fn messages_and_octets_are_bounded_per_window_across_connections() {
    let limiter = Limiter::new(small());
    let start = Instant::now();
    let permit = limiter.connect(v4(1), start).unwrap();
    permit.message(600, start).unwrap();
    assert_eq!(permit.message(401, start), Err(Refusal::Octets));
    assert_eq!(permit.message(u64::MAX, start), Err(Refusal::Octets));
    permit.message(400, start).unwrap();
    permit.message(0, start).unwrap();
    assert_eq!(permit.message(0, start), Err(Refusal::Messages));
    drop(permit);

    // Reconnecting does not reset the count, and another peer has its own.
    let again = limiter.connect(v4(1), start + secs(59)).unwrap();
    assert_eq!(again.message(1, start + secs(59)), Err(Refusal::Messages));
    let other = limiter.connect(v4(2), start).unwrap();
    other.message(1000, start).unwrap();
    again.message(1000, start + secs(60)).unwrap();
}

#[test]
fn commands_are_bounded_per_window() {
    let limiter = Limiter::new(small());
    let start = Instant::now();
    let permit = limiter.connect(v4(1), start).unwrap();
    for _ in 0..5 {
        permit.command(start).unwrap();
    }
    assert_eq!(permit.command(start), Err(Refusal::Commands));
    drop(permit);
    let again = limiter.connect(v4(1), start + secs(1)).unwrap();
    assert_eq!(again.command(start + secs(1)), Err(Refusal::Commands));
    again.command(start + secs(60)).unwrap();
}

#[test]
fn many_distinct_peers_do_not_grow_the_table_or_erase_a_heavy_sender() {
    let limiter = Limiter::new(small());
    let now = Instant::now();
    let heavy = limiter.connect(v4(1), now).unwrap();
    for _ in 0..3 {
        heavy.message(1, now).unwrap();
    }
    drop(heavy);
    let held = limiter.connect(v4(2), now).unwrap();
    held.command(now).unwrap();

    for n in 100..5000 {
        let permit = limiter.connect(v4(n), now).unwrap();
        permit.command(now).unwrap();
        drop(permit);
        let v6 = IpAddr::V6(Ipv6Addr::from_bits(u128::from(n) << 64));
        limiter.connect(v6, now).unwrap().command(now).unwrap();
        assert!(limiter.tracked_peers() <= 8);
    }

    let heavy = limiter.connect(v4(1), now).unwrap();
    assert_eq!(heavy.message(1, now), Err(Refusal::Messages));
    // The open connection kept its record.
    for _ in 0..4 {
        held.command(now).unwrap();
    }
    assert_eq!(held.command(now), Err(Refusal::Commands));
}

#[test]
fn a_peer_that_did_nothing_is_not_remembered() {
    let limiter = Limiter::new(small());
    let now = Instant::now();
    for n in 0..100 {
        drop(limiter.connect(v4(n), now).unwrap());
    }
    assert_eq!(limiter.tracked_peers(), 0);
}

#[test]
fn a_table_smaller_than_the_connection_limit_still_counts_every_connection() {
    let limiter = Limiter::new(LimitsConfig {
        max_tracked_peers: 0,
        ..small()
    });
    let now = Instant::now();
    let permits: Vec<_> = (0..4)
        .map(|n| limiter.connect(v4(n), now).unwrap())
        .collect();
    assert_eq!(limiter.tracked_peers(), 4);
    assert_eq!(
        limiter.connect(v4(9), now).unwrap_err(),
        Refusal::ServerFull
    );
    drop(permits);
    assert_eq!(limiter.open_connections(), 0);
}

#[test]
fn threads_share_one_count() {
    let limiter = Limiter::new(LimitsConfig {
        max_connections: 64,
        max_per_peer: 64,
        messages_per_window: 100,
        ..LimitsConfig::default()
    });
    let now = Instant::now();
    let accepted: usize = thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let limiter = &limiter;
                scope.spawn(move || {
                    let permit = limiter.connect(v4(1), now).unwrap();
                    (0..50).filter(|_| permit.message(1, now).is_ok()).count()
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).sum()
    });
    assert_eq!(accepted, 100);
    assert_eq!(limiter.open_connections(), 0);
}

fn floor() -> (RateFloor, Instant) {
    let config = LimitsConfig {
        min_data_rate: 100,
        data_grace: secs(60),
        ..LimitsConfig::default()
    };
    let start = Instant::now();
    (RateFloor::new(&config, start), start)
}

#[test]
fn a_slow_transfer_is_found_after_the_grace() {
    let (mut floor, start) = floor();
    assert!(!floor.too_slow(start + secs(60)));
    floor.record(6099);
    assert!(floor.too_slow(start + secs(61)));
    floor.record(1);
    assert!(!floor.too_slow(start + secs(61)));
    assert!(floor.too_slow(start + secs(62)));
    floor.record(u64::MAX);
    assert!(!floor.too_slow(start + secs(1 << 30)));
}

#[test]
fn a_fast_start_does_not_buy_a_long_trickle() {
    let (mut floor, start) = floor();
    floor.record(10 << 20);
    let mut found = None;
    for t in 1..=600 {
        floor.record(1);
        floor.checkpoint(start + secs(t));
        if floor.too_slow(start + secs(t)) {
            found = Some(t);
            break;
        }
    }
    assert_eq!(found, Some(121));
}

#[test]
fn a_steady_transfer_passes_and_checkpoints_give_no_free_time() {
    let (mut floor, start) = floor();
    for t in 1..=600 {
        floor.record(100);
        floor.checkpoint(start + secs(t));
        assert!(!floor.too_slow(start + secs(t)), "at {t}");
    }
    // Nothing more arrives: the checkpoints do not restart the grace.
    let found = (601..=900).find(|&t| {
        floor.checkpoint(start + secs(t));
        floor.too_slow(start + secs(t))
    });
    assert_eq!(found, Some(661));
}

#[test]
fn the_default_command_timeout_meets_the_server_minimum() {
    // RFC 5321 section 4.5.3.2.7: at least 5 minutes while awaiting the next command.
    assert!(LimitsConfig::default().command_timeout >= secs(300));
}
