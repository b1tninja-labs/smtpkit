//! The sockets: one message sent to one server, and what comes back handed to the caller until it takes one. What to
//! send, to whom, over which transport and for how long is dnskit's stub resolver's business.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use dnskit::client::Transport;
use dnskit::stream::{self, Reassembler};

/// Send `message` to `server` and wait at most `timeout`. `taken` gets each message received from that server and
/// says whether it was the answer. Returns when it was, or when there is nothing more to wait for.
pub(crate) fn exchange(
    server: SocketAddr,
    transport: Transport,
    message: &[u8],
    timeout: Duration,
    buffer: &mut [u8],
    taken: impl FnMut(&[u8]) -> bool,
) {
    // The stub learns of a timeout or a broken connection by being asked what is next.
    let Some(end) = Instant::now().checked_add(timeout) else {
        return;
    };
    match transport {
        Transport::Udp => over_udp(server, message, end, buffer, taken),
        Transport::Tcp => over_tcp(server, message, end, buffer, taken),
    };
}

/// The time left before `end`, or `None` when it has passed.
fn remaining(end: Instant) -> Option<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
}

fn over_udp(
    server: SocketAddr,
    message: &[u8],
    end: Instant,
    buffer: &mut [u8],
    mut taken: impl FnMut(&[u8]) -> bool,
) -> Option<()> {
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    // A new socket for each send, so the operating system picks its source port; connected, so it hands over only
    // what comes from the server's address and port (RFC 5452 9.1, 9.2).
    let socket = UdpSocket::bind(local).ok()?;
    socket.connect(server).ok()?;
    socket.send(message).ok()?;
    loop {
        socket.set_read_timeout(Some(remaining(end)?)).ok()?;
        let length = match socket.recv(buffer) {
            Ok(length) => length,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if taken(buffer.get(..length)?) {
            return Some(());
        }
    }
}

fn over_tcp(
    server: SocketAddr,
    message: &[u8],
    end: Instant,
    buffer: &mut [u8],
    mut taken: impl FnMut(&[u8]) -> bool,
) -> Option<()> {
    let mut connection = TcpStream::connect_timeout(&server, remaining(end)?).ok()?;
    connection.set_write_timeout(Some(remaining(end)?)).ok()?;
    connection.write_all(&stream::frame(message).ok()?).ok()?;
    let mut messages = Reassembler::default();
    loop {
        connection.set_read_timeout(Some(remaining(end)?)).ok()?;
        let length = match connection.read(buffer) {
            Ok(0) => return None,
            Ok(length) => length,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        let mut input = buffer.get(..length)?;
        while let Some(message) = messages.next_message(&mut input).ok()? {
            if taken(&message) {
                return Some(());
            }
        }
    }
}
