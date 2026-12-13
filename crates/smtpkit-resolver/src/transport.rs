//! One query to one server: UDP, then TCP when the answer is truncated.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use dnskit::client::{Outcome, Pending, Query, Response, Transport};
use dnskit::stream::{self, Reassembler};

/// The time left before `end`, or `None` when it has passed.
fn remaining(end: Instant) -> Option<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
}

/// `timeout` from now, never past `deadline`.
fn until(timeout: Duration, deadline: Instant) -> Instant {
    Instant::now()
        .checked_add(timeout)
        .map_or(deadline, |end| end.min(deadline))
}

/// Send `query` to `server` and wait for the answer to it. `None` is every way of not getting one.
pub(crate) fn exchange(
    server: SocketAddr,
    query: &Query,
    timeout: Duration,
    deadline: Instant,
    buffer: &mut [u8],
) -> Option<Response> {
    let request = query.encode().ok()?;
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    // A new socket for each query, so the operating system picks its source port; connected, so it hands over only
    // what comes from the server's address and port (RFC 5452 9.1, 9.2).
    let socket = UdpSocket::bind(local).ok()?;
    socket.connect(server).ok()?;
    socket.send(&request).ok()?;
    let pending = Pending::from_query(server, Transport::Udp, query);
    let end = until(timeout, deadline);
    loop {
        socket.set_read_timeout(Some(remaining(end)?)).ok()?;
        let length = match socket.recv(buffer) {
            Ok(length) => length,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        match pending.check(&server, Transport::Udp, buffer.get(..length)?) {
            Outcome::Ignore(_) => {}
            Outcome::Response(response) => return Some(*response),
            Outcome::RetryOverTcp(_) => {
                let end = until(timeout, deadline);
                return over_tcp(server, query, &request, end, buffer);
            }
        }
    }
}

fn over_tcp(
    server: SocketAddr,
    query: &Query,
    request: &[u8],
    end: Instant,
    buffer: &mut [u8],
) -> Option<Response> {
    let mut connection = TcpStream::connect_timeout(&server, remaining(end)?).ok()?;
    connection.set_write_timeout(Some(remaining(end)?)).ok()?;
    connection.write_all(&stream::frame(request).ok()?).ok()?;
    let pending = Pending::from_query(server, Transport::Tcp, query);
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
            if let Outcome::Response(response) = pending.check(&server, Transport::Tcp, &message) {
                // There is nothing larger than TCP to ask over, so a truncated answer here is no answer.
                return (!response.truncated).then_some(*response);
            }
        }
    }
}
