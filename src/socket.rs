//! Source-port binding shared by the blocking and Tokio transports.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

const RESERVED_PORT_MIN: u16 = 600;
const RESERVED_PORT_MAX: u16 = 1023;
const RESERVED_PORT_COUNT: usize = (RESERVED_PORT_MAX - RESERVED_PORT_MIN + 1) as usize;
static NEXT_RESERVED_PORT: AtomicUsize = AtomicUsize::new(0);

fn unspecified_addr(remote: SocketAddr, port: u16) -> SocketAddr {
    if remote.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
    }
}

/// Bind exclusively to a reserved source port, without an ephemeral fallback.
/// The rotating start avoids repeatedly choosing ports held in TCP TIME_WAIT.
pub(crate) fn bind_reserved_port(
    remote: SocketAddr,
    mut bind: impl FnMut(SocketAddr) -> io::Result<()>,
) -> io::Result<()> {
    let start = NEXT_RESERVED_PORT.fetch_add(1, Ordering::Relaxed) % RESERVED_PORT_COUNT;
    for offset in 0..RESERVED_PORT_COUNT {
        let port = RESERVED_PORT_MAX - ((start + offset) % RESERVED_PORT_COUNT) as u16;
        match bind(unspecified_addr(remote, port)) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => continue,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "cannot bind a reserved source port (600..=1023): {err}; \
                         the process needs permission to bind privileged ports \
                         (root or CAP_NET_BIND_SERVICE on Linux)"
                    ),
                ));
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "all reserved source ports (600..=1023) are in use",
    ))
}

pub(crate) fn bind_udp(remote: SocketAddr, reserved_port: bool) -> io::Result<UdpSocket> {
    if !reserved_port {
        return UdpSocket::bind(unspecified_addr(remote, 0));
    }
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(remote),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    bind_reserved_port(remote, |local| socket.bind(&local.into()))?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::Auth;
    use std::collections::HashSet;
    use std::time::Duration;

    // Unprivileged CI still verifies that the real transport rejects the
    // request explicitly; privileged test runs additionally inspect the peer.
    fn reserved_or_permission<T>(result: crate::Result<T>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(crate::Error::Io(err)) if err.kind() == io::ErrorKind::PermissionDenied => {
                assert!(err.to_string().contains("reserved source port"));
                None
            }
            Err(err) => panic!("unexpected reserved-port connection error: {err}"),
        }
    }

    fn available_loopback<T>(host: &str, result: io::Result<T>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(err) if host == "::1" => {
                eprintln!("IPv6 loopback unavailable: {err}");
                None
            }
            Err(err) => panic!("cannot bind IPv4 test listener: {err}"),
        }
    }

    #[test]
    fn blocking_tcp_reserved_source_port_reaches_peer() {
        for host in ["127.0.0.1", "::1"] {
            let Some(listener) = available_loopback(host, std::net::TcpListener::bind((host, 0)))
            else {
                continue;
            };
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let client = crate::rpc::RpcClient::connect_with_reserved_port(
                addr,
                Auth::none(),
                Some(Duration::from_secs(1)),
                true,
            );
            if let Some(client) = reserved_or_permission(client) {
                let (_, peer) = listener.accept().unwrap();
                assert!((600..=1023).contains(&peer.port()));
                assert_eq!(client.local_addr().unwrap(), peer);
            } else {
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }

    #[test]
    fn blocking_udp_reserved_source_port_reaches_peer() {
        for host in ["127.0.0.1", "::1"] {
            let Some(receiver) = available_loopback(host, UdpSocket::bind((host, 0))) else {
                continue;
            };
            receiver
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let client = crate::v3::blocking_rpc::RpcClient::connect_transport_with_reserved_port(
                receiver.local_addr().unwrap(),
                Auth::none(),
                Some(Duration::from_secs(1)),
                crate::v3::Transport::Udp,
                true,
            );
            if let Some(crate::v3::blocking_rpc::RpcClient::Udp { socket, .. }) =
                reserved_or_permission(client)
            {
                socket.send(b"reserved").unwrap();
                let mut payload = [0; 8];
                let (len, peer) = receiver.recv_from(&mut payload).unwrap();
                assert_eq!(&payload[..len], b"reserved");
                assert!((600..=1023).contains(&peer.port()));
                assert_eq!(socket.local_addr().unwrap(), peer);
            }
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(flavor = "current_thread")]
    async fn tokio_tcp_reserved_source_port_reaches_peer() {
        for host in ["127.0.0.1", "::1"] {
            let Some(listener) =
                available_loopback(host, ::tokio::net::TcpListener::bind((host, 0)).await)
            else {
                continue;
            };
            let client = crate::tokio_rpc::RpcClient::connect_with_reserved_port(
                listener.local_addr().unwrap(),
                Auth::none(),
                Some(Duration::from_secs(1)),
                true,
            )
            .await;
            if let Some(client) = reserved_or_permission(client) {
                let (_, peer) = ::tokio::time::timeout(Duration::from_secs(1), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                assert!((600..=1023).contains(&peer.port()));
                assert_eq!(client.local_addr().unwrap(), peer);
            } else {
                assert!(
                    ::tokio::time::timeout(Duration::from_millis(10), listener.accept())
                        .await
                        .is_err()
                );
            }
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(flavor = "current_thread")]
    async fn tokio_udp_reserved_source_port_reaches_peer() {
        for host in ["127.0.0.1", "::1"] {
            let Some(receiver) =
                available_loopback(host, ::tokio::net::UdpSocket::bind((host, 0)).await)
            else {
                continue;
            };
            let client = crate::v3::tokio_rpc::RpcClient::connect_transport_with_reserved_port(
                receiver.local_addr().unwrap(),
                Auth::none(),
                Some(Duration::from_secs(1)),
                crate::v3::Transport::Udp,
                true,
            )
            .await;
            if let Some(crate::v3::tokio_rpc::RpcClient::Udp { socket, .. }) =
                reserved_or_permission(client)
            {
                socket.send(b"reserved").await.unwrap();
                let mut payload = [0; 8];
                let (len, peer) = ::tokio::time::timeout(
                    Duration::from_secs(1),
                    receiver.recv_from(&mut payload),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(&payload[..len], b"reserved");
                assert!((600..=1023).contains(&peer.port()));
                assert_eq!(socket.local_addr().unwrap(), peer);
            }
        }
    }

    #[test]
    fn reserved_bind_skips_occupied_ports_in_both_address_families() {
        for remote in ["127.0.0.1:2049", "[::1]:2049"] {
            let remote: SocketAddr = remote.parse().unwrap();
            let mut attempts = Vec::new();
            bind_reserved_port(remote, |local| {
                assert_eq!(local.is_ipv4(), remote.is_ipv4());
                assert!(local.ip().is_unspecified());
                assert!((600..=1023).contains(&local.port()));
                attempts.push(local.port());
                if attempts.len() < 3 {
                    Err(io::ErrorKind::AddrInUse.into())
                } else {
                    Ok(())
                }
            })
            .unwrap();
            assert_eq!(attempts.len(), 3);
            assert_eq!(attempts.iter().collect::<HashSet<_>>().len(), 3);
        }
    }

    #[test]
    fn reserved_bind_exhaustion_never_falls_back_to_an_ephemeral_port() {
        let mut attempted = HashSet::new();
        let err = bind_reserved_port("127.0.0.1:2049".parse().unwrap(), |local| {
            assert!(attempted.insert(local.port()));
            Err(io::ErrorKind::AddrInUse.into())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(attempted, (600..=1023).collect());
    }

    #[test]
    fn reserved_bind_permission_failure_stops_without_fallback() {
        let mut attempts = 0;
        let err = bind_reserved_port("127.0.0.1:2049".parse().unwrap(), |local| {
            assert!((600..=1023).contains(&local.port()));
            attempts += 1;
            Err(io::ErrorKind::PermissionDenied.into())
        })
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("CAP_NET_BIND_SERVICE"));
    }
}
