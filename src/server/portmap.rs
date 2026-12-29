//! Read-only portmapper v2 / rpcbind v3-v4 discovery for the embedded services.
use super::{RpcError, Shared};
use crate::v3::Transport;
use crate::xdr::{Decoder, Encoder};
use std::net::SocketAddr;

const SERVICES: &[(u32, u32)] = &[
    (100000, 2),
    (100000, 3),
    (100000, 4),
    (100003, 2),
    (100003, 3),
    (100003, 4),
    (100005, 1),
    (100005, 3),
    (100011, 1),
    (100011, 2),
    (100021, 4),
    (100024, 1),
    (100227, 3),
];

fn service_address(shared: &Shared, program: u32) -> SocketAddr {
    if program == 100000 {
        shared.rpcbind_address.unwrap_or(shared.address)
    } else {
        shared.address
    }
}

fn port(shared: &Shared, program: u32, version: u32, transport: Transport) -> u32 {
    if !registered(shared, program, version, transport) {
        return 0;
    }
    u32::from(service_address(shared, program).port())
}

fn registered(shared: &Shared, program: u32, version: u32, transport: Transport) -> bool {
    SERVICES.contains(&(program, version))
        && (shared.options.nfsv2 || !matches!((program, version), (100003, 2) | (100005, 1)))
        && (program != 100011 || shared.quota.is_some())
        && (program != 100227 || shared.fs.supports_posix_acl())
        && (transport == Transport::Tcp
            || (shared.options.udp && (program, version) != (100003, 4)))
        && (!shared
            .distributed
            .as_ref()
            .is_some_and(|runtime| runtime.is_data())
            || program == 100000
            || (program, version) == (100003, 4))
}

fn registrations(shared: &Shared) -> impl Iterator<Item = (u32, u32, Transport)> {
    SERVICES.iter().flat_map(move |&(program, version)| {
        [Transport::Tcp, Transport::Udp]
            .into_iter()
            .filter(move |&transport| registered(shared, program, version, transport))
            .map(move |transport| (program, version, transport))
    })
}

fn network_id(transport: Transport, address: SocketAddr) -> &'static str {
    match (transport, address.is_ipv4()) {
        (Transport::Tcp, true) => "tcp",
        (Transport::Tcp, false) => "tcp6",
        (Transport::Udp, true) => "udp",
        (Transport::Udp, false) => "udp6",
    }
}

fn universal(
    shared: &Shared,
    local: SocketAddr,
    program: u32,
    version: u32,
    transport: Transport,
) -> String {
    let port = port(shared, program, version, transport);
    let service = service_address(shared, program);
    // Only wildcard listeners inherit the interface through which the request
    // arrived. An explicitly bound service may use another local interface.
    let ip = if service.ip().is_unspecified() && service.is_ipv4() == local.is_ipv4() {
        local.ip()
    } else {
        service.ip()
    };
    if port == 0 || ip.is_unspecified() {
        return String::new();
    }
    format!("{ip}.{}.{}", port >> 8, port & 255)
}

pub(super) fn dispatch(
    shared: &Shared,
    local: SocketAddr,
    udp: bool,
    version: u32,
    procedure: u32,
    args: &[u8],
) -> Result<Vec<u8>, RpcError> {
    let transport = if udp { Transport::Udp } else { Transport::Tcp };
    let mut d = Decoder::new(args);
    let mut e = Encoder::new();
    match (version, procedure) {
        (_, 0) => d.finish()?,
        (2, 1..=3) => {
            let program = d.read_u32()?;
            let version = d.read_u32()?;
            let protocol = d.read_u32()?;
            d.read_u32()?;
            d.finish()?;
            e.write_u32(match (procedure, protocol) {
                (3, 6) => port(shared, program, version, Transport::Tcp),
                (3, 17) => port(shared, program, version, Transport::Udp),
                _ => 0,
            });
        }
        (2, 4) => {
            d.finish()?;
            for (program, version, service_transport) in registrations(shared) {
                e.write_bool(true);
                e.write_u32(program);
                e.write_u32(version);
                e.write_u32(service_transport.protocol());
                e.write_u32(port(shared, program, version, service_transport));
            }
            e.write_bool(false);
        }
        (3 | 4, 1..=3) | (4, 9) => {
            let program = d.read_u32()?;
            let version = d.read_u32()?;
            d.read_string(32)?;
            d.read_string(1024)?;
            d.read_string(255)?;
            d.finish()?;
            if matches!(procedure, 1 | 2) {
                e.write_bool(false);
            } else {
                // RFC 1833: GETADDR and GETVERSADDR infer the transport from
                // the request; GETADDR may return another registered version.
                let version = if procedure == 3 && !registered(shared, program, version, transport)
                {
                    SERVICES
                        .iter()
                        .filter(|(p, v)| *p == program && registered(shared, *p, *v, transport))
                        .map(|(_, v)| *v)
                        .max()
                        .unwrap_or(version)
                } else {
                    version
                };
                let address = if local.is_ipv4() == service_address(shared, program).is_ipv4() {
                    universal(shared, local, program, version, transport)
                } else {
                    String::new()
                };
                e.write_string(&address, 1024)?;
            }
        }
        (3 | 4, 4) => {
            d.finish()?;
            for (program, version, service_transport) in registrations(shared) {
                let netid = network_id(service_transport, service_address(shared, program));
                let address = universal(shared, local, program, version, service_transport);
                if address.is_empty() {
                    continue;
                }
                e.write_bool(true);
                e.write_u32(program);
                e.write_u32(version);
                e.write_string(netid, 32)?;
                e.write_string(&address, 1024)?;
                e.write_string("nfs", 255)?;
            }
            e.write_bool(false);
        }
        (3 | 4, 6) => {
            d.finish()?;
            e.write_u32(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as u32,
            );
        }
        _ => return Err(RpcError::ProcedureUnavailable),
    }
    Ok(e.into_bytes())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::server::{LocalFileSystem, Server};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    fn rpc(
        stream: &mut TcpStream,
        program: u32,
        version: u32,
        procedure: u32,
        args: &[u8],
    ) -> Vec<u8> {
        let mut call = Encoder::new();
        for word in [7, 0, 2, program, version, procedure, 0, 0, 0, 0] {
            call.write_u32(word);
        }
        call.write_fixed_opaque(args);
        let data = call.into_bytes();
        stream
            .write_all(&(0x8000_0000 | data.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&data).unwrap();
        let mut header = [0; 4];
        stream.read_exact(&mut header).unwrap();
        let mut reply = vec![0; (u32::from_be_bytes(header) & 0x7fff_ffff) as usize];
        stream.read_exact(&mut reply).unwrap();
        reply
    }
    fn getaddr(version: u32, netid: &str) -> Vec<u8> {
        let mut args = Encoder::new();
        args.write_u32(100003);
        args.write_u32(version);
        for text in [netid, "", ""] {
            args.write_string(text, 1024).unwrap();
        }
        args.into_bytes()
    }
    fn body(reply: &[u8]) -> Decoder<'_> {
        let mut d = Decoder::new(reply);
        for expected in [7, 1, 0, 0, 0, 0] {
            assert_eq!(d.read_u32().unwrap(), expected);
        }
        d
    }

    #[test]
    fn discovery_uses_service_interface_and_excludes_nfs_on_secondary_listener() {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "nfs-rpcbind-audit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        let server = Server::builder(LocalFileSystem::new(&path).unwrap())
            .rpcbind("127.0.0.1:0".parse().unwrap())
            .bind("127.0.0.2:0")
            .unwrap();
        let mut discovery = TcpStream::connect(server.rpcbind_addr().unwrap()).unwrap();
        discovery
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let expected = format!(
            "127.0.0.2.{}.{}",
            server.local_addr().port() >> 8,
            server.local_addr().port() & 255
        );
        // GETADDR infers TCP from the transport, even with a different netid,
        // and can find an available version when the requested version is absent.
        let reply = rpc(&mut discovery, 100000, 4, 3, &getaddr(99, "udp"));
        assert_eq!(body(&reply).read_string(1024).unwrap(), expected);
        let reply = rpc(&mut discovery, 100000, 4, 9, &getaddr(99, "tcp"));
        assert_eq!(body(&reply).read_string(1024).unwrap(), "");
        let reply = rpc(&mut discovery, 100000, 4, 9, &getaddr(4, "tcp"));
        assert_eq!(body(&reply).read_string(1024).unwrap(), expected);
        let reply = rpc(&mut discovery, 100003, 4, 0, &[]);
        assert_eq!(&reply[20..24], &1u32.to_be_bytes()); // PROG_UNAVAIL
        let mut nfs = TcpStream::connect(server.local_addr()).unwrap();
        nfs.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        body(&rpc(&mut nfs, 100003, 4, 0, &[])).finish().unwrap();
        server.shutdown().unwrap();
        std::fs::remove_dir_all(path).unwrap();
    }
}
