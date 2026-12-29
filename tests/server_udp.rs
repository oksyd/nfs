#![cfg(all(feature = "server", target_os = "linux"))]

use nfs::server::{LocalFileSystem, Server, ServerBuilder};
use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

struct Export(PathBuf);

impl Export {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nfs-udp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn builder(&self) -> ServerBuilder {
        Server::builder(LocalFileSystem::new(&self.0).unwrap())
            .udp(true)
            .root_squash(false)
    }
}

impl Drop for Export {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "blocking")]
#[test]
fn udp_large_io_mount_and_locks_interoperate_with_tcp() -> nfs::Result<()> {
    use nfs::v3::{Transport, blocking::ClientBuilder};
    let export = Export::new();
    let server = export.builder().bind("127.0.0.1:0")?;
    let port = server.local_addr().port();
    let client = |transport| {
        ClientBuilder::new("127.0.0.1", "/export")
            .transport(transport)
            .mount_port(port)
            .nfs_port(port)
            .nlm_port(port)
            .timeout(Some(Duration::from_secs(3)))
            .connect()
    };
    let mut udp = client(Transport::Udp)?;
    let mut tcp = client(Transport::Tcp)?;
    let udp_info = udp.fsinfo().unwrap();
    assert_eq!(udp_info.read_max, 60 * 1024);
    assert_eq!(udp_info.write_max, 60 * 1024);
    assert_eq!(udp_info.dir_preferred, 60 * 1024);
    assert_eq!(tcp.fsinfo().unwrap().read_max, 1024 * 1024);

    let payload: Vec<_> = (0..300_123).map(|i| (i % 251) as u8).collect();
    udp.mkdir("/data", 0o755)?;
    udp.write("/data/file", &payload)?;
    assert_eq!(tcp.read("/data/file")?, payload);
    assert_eq!(udp.read("/data/file")?, payload);
    let lock = udp.lock("/data/file", true, 42, 7)?;
    assert!(tcp.test_lock("/data/file", true, 45, 1)?.is_some());
    udp.unlock(&lock)?;
    assert!(tcp.test_lock("/data/file", true, 45, 1)?.is_none());
    udp.rename("/data/file", "/data/moved")?;
    assert_eq!(udp.read_dir("/data")?[0].name, "moved");
    udp.remove("/data/moved")?;
    udp.rmdir("/data")?;
    udp.unmount()?;
    tcp.unmount()?;
    server.shutdown()
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn udp_tokio_obeys_per_server_io_limit_and_readonly() -> nfs::Result<()> {
    let export = Export::new();
    let payload = vec![0x7f; 120_005];
    fs::write(export.0.join("file"), &payload)?;
    let server = export
        .builder()
        .max_io_size(4096)
        .read_only(true)
        .bind("127.0.0.1:0")?;
    let port = server.local_addr().port();
    let mut udp = nfs::v3::tokio::ClientBuilder::new("127.0.0.1", "/export")
        .transport(nfs::v3::Transport::Udp)
        .mount_port(port)
        .nfs_port(port)
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .await?;
    assert_eq!(udp.fsinfo().unwrap().read_max, 4096);
    assert_eq!(udp.read("/file").await?, payload);
    assert!(udp.remove("/file").await.unwrap_err().is_read_only());
    udp.unmount().await?;
    server.shutdown()
}

// These RPC calls use independent wire encoding so that malformed and
// duplicate inputs can be exercised without a client-side retry policy.
fn words(values: &[u32]) -> Vec<u8> {
    values.iter().copied().flat_map(u32::to_be_bytes).collect()
}

fn opaque(bytes: &[u8]) -> Vec<u8> {
    let mut encoded = words(&[bytes.len() as u32]);
    encoded.extend(bytes);
    encoded.resize(encoded.len().next_multiple_of(4), 0);
    encoded
}

fn request(program: u32, version: u32, procedure: u32) -> Vec<u8> {
    // SAFETY: these calls have no preconditions and only return our own IDs.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    words(&[
        7, 0, 2, program, version, procedure, 1, 20, 0, 0, uid, gid, 0, 0, 0,
    ])
}

fn socket(address: SocketAddr) -> UdpSocket {
    let bind = if address.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let socket = UdpSocket::bind(bind).unwrap();
    socket.connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
}

fn exchange(socket: &UdpSocket, request: &[u8]) -> Vec<u8> {
    socket.send(request).unwrap();
    let mut reply = vec![0; 65_507];
    let len = socket.recv(&mut reply).unwrap();
    reply.truncate(len);
    assert_eq!(reply[..8], words(&[7, 1]));
    reply
}

fn success(socket: &UdpSocket, request: &[u8]) -> Vec<u8> {
    let reply = exchange(socket, request);
    assert_eq!(reply[..24], words(&[7, 1, 0, 0, 0, 0]));
    reply[24..].to_vec()
}

fn get_port(socket: &UdpSocket, program: u32, version: u32, protocol: u32) -> u32 {
    let mut args = request(100000, 2, 3);
    args.extend(words(&[program, version, protocol, 0]));
    u32::from_be_bytes(success(socket, &args).try_into().unwrap())
}

fn get_address(socket: &UdpSocket, version: u32) -> Vec<u8> {
    let mut args = request(100000, 4, 9);
    args.extend(words(&[100003, version]));
    args.extend(opaque(b"tcp")); // GETVERSADDR infers UDP from this datagram.
    args.extend(words(&[0, 0]));
    success(socket, &args)
}

#[test]
fn udp_discovery_uses_destination_address_and_only_advertises_registered_services() {
    let export = Export::new();
    let server = export
        .builder()
        .allowed_clients(["127.0.0.1".parse().unwrap()])
        .rpcbind("0.0.0.0:0".parse().unwrap())
        .bind("0.0.0.0:0")
        .unwrap();
    let service = server.local_addr();
    let discovery = server.rpcbind_addr().unwrap();
    let peer = socket(SocketAddr::from(([127, 0, 0, 2], discovery.port())));
    let port = u32::from(service.port());
    for (program, version) in [(100003, 3), (100005, 3), (100021, 4), (100024, 1)] {
        assert_eq!(get_port(&peer, program, version, 17), port);
    }
    assert_eq!(get_port(&peer, 100000, 2, 17), u32::from(discovery.port()));
    assert_eq!(get_port(&peer, 100003, 4, 6), port);
    assert_eq!(get_port(&peer, 100003, 4, 17), 0);
    assert_eq!(get_port(&peer, 100011, 1, 17), 0);
    let expected = format!("127.0.0.2.{}.{}", port >> 8, port & 255);
    assert_eq!(get_address(&peer, 3), opaque(expected.as_bytes()));
    assert_eq!(get_address(&peer, 4), opaque(b""));
    let dump = success(&peer, &request(100000, 2, 4));
    let (entries, remainder) = dump.as_chunks::<20>();
    assert!(
        entries
            .iter()
            .any(|entry| entry[..] == words(&[1, 100003, 3, 17, port]))
    );
    assert_eq!(remainder, [0; 4]);
    assert_eq!(exchange(&peer, &request(100003, 3, 0))[20..], words(&[1]));
    let main = socket(SocketAddr::from(([127, 0, 0, 2], service.port())));
    assert_eq!(
        exchange(&main, &request(100003, 4, 0))[20..],
        words(&[2, 3, 3])
    );
    // Short, non-RPC traffic must not terminate the worker.
    main.send(&[1, 2, 3]).unwrap();
    assert!(success(&main, &request(100003, 3, 0)).is_empty());
    server.shutdown().unwrap();
    assert!(UdpSocket::bind(service).is_ok());
    assert!(UdpSocket::bind(discovery).is_ok());
}

#[test]
fn udp_discovery_ipv6_wildcard_listener() {
    if UdpSocket::bind("[::1]:0").is_err() {
        return; // IPv6 is unavailable on some CI hosts.
    }
    let export = Export::new();
    let server = export
        .builder()
        .allowed_clients(["::1".parse().unwrap()])
        .bind("[::]:0")
        .unwrap();
    let port = server.local_addr().port();
    let peer = socket(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)));
    let expected = format!("::1.{}.{}", port >> 8, port & 255);
    assert_eq!(get_address(&peer, 3), opaque(expected.as_bytes()));
    server.shutdown().unwrap();
}

#[test]
fn udp_retransmit_matches_exact_peer_and_call_bytes() {
    let export = Export::new();
    let server = export.builder().bind("127.0.0.1:0").unwrap();
    let peer = socket(server.local_addr());
    let mut mount = request(100005, 3, 1);
    mount.extend(opaque(b"/export"));
    let body = success(&peer, &mount);
    assert_eq!(&body[..4], [0; 4]);
    let fh_len = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
    let remove = |name: &[u8]| {
        let mut call = request(100003, 3, 12);
        call.extend(opaque(&body[8..8 + fh_len]));
        call.extend(opaque(name));
        call
    };
    let path = export.0.join("first");
    fs::write(&path, "first").unwrap();
    let call = remove(b"first");
    let result = success(&peer, &call);
    assert_eq!(result[..4], [0; 4]);
    assert!(!path.exists());
    fs::write(&path, "replacement").unwrap();
    assert_eq!(success(&peer, &call), result);
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
    let second = export.0.join("second");
    fs::write(&second, b"bytes").unwrap();
    assert_eq!(success(&peer, &remove(b"second"))[..4], [0; 4]);
    assert!(!second.exists());
    let another = socket(server.local_addr());
    assert_eq!(success(&another, &call)[..4], [0; 4]);
    assert!(!path.exists());
    let stats = server.statistics();
    assert_eq!(stats.udp_calls, 5);
    assert_eq!(stats.duplicates, 1);
    assert_eq!(stats.v3_operations, 3);
    server.shutdown().unwrap();
}

#[test]
fn udp_rate_limit_drops_excess_datagrams() {
    let export = Export::new();
    let server = export
        .builder()
        .requests_per_second(1)
        .bind("127.0.0.1:0")
        .unwrap();
    let peer = socket(server.local_addr());
    let null = request(100003, 3, 0);
    success(&peer, &null);
    peer.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    peer.send(&null).unwrap();
    assert!(matches!(
        peer.recv(&mut [0; 64]).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    assert_eq!(server.statistics().rate_limited, 1);
    server.shutdown().unwrap();
}

#[test]
fn udp_replay_cannot_outlive_export_permissions() {
    use nfs::server::Export as Entry;
    let root = Export::new();
    let entry = Entry::new(
        "/export",
        LocalFileSystem::new(&root.0).unwrap(),
        vec!["127.0.0.0/8(insecure,rw,no_root_squash)".parse().unwrap()],
    );
    let server = Server::from_exports(vec![entry.clone()])
        .unwrap()
        .udp(true)
        .bind("127.0.0.1:0")
        .unwrap();
    let peer = socket(server.local_addr());
    let mut mount = request(100005, 3, 1);
    mount.extend(opaque(b"/export"));
    let body = success(&peer, &mount);
    assert_eq!(body[..4], [0; 4]);
    let fh_len = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
    let mut remove = request(100003, 3, 12);
    remove.extend(opaque(&body[8..8 + fh_len]));
    remove.extend(opaque(b"data"));
    let path = root.0.join("data");
    fs::write(&path, b"before").unwrap();
    assert_eq!(success(&peer, &remove)[..4], [0; 4]);
    fs::write(&path, b"after").unwrap();
    server
        .reload_exports(vec![entry.clone().with_rules(vec![
            "127.0.0.1(insecure,ro,no_root_squash)".parse().unwrap(),
        ])])
        .unwrap();
    assert_eq!(success(&peer, &remove)[..4], 30u32.to_be_bytes()); // NFS3ERR_ROFS
    assert_eq!(fs::read(path).unwrap(), b"after");
    server
        .reload_exports(vec![
            entry.with_rules(vec!["127.0.0.2(insecure)".parse().unwrap()]),
        ])
        .unwrap();
    assert_ne!(success(&peer, &mount)[..4], [0; 4]);
    server.shutdown().unwrap();
}

#[test]
fn udp_disabled_by_default_and_explicit_port_conflicts_fail_closed() {
    let export = Export::new();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let server = Server::builder(LocalFileSystem::new(&export.0).unwrap())
        .bind(addr)
        .unwrap();
    server.shutdown().unwrap();
    assert!(
        matches!(export.builder().bind(addr), Err(nfs::Error::Io(e)) if e.kind() == std::io::ErrorKind::AddrInUse)
    );
}

#[test]
fn udp_obeys_ip_allowlist_and_reserved_port_requirement() {
    let export = Export::new();
    let server = export
        .builder()
        .allowed_clients(["127.0.0.2".parse().unwrap()])
        .bind("127.0.0.1:0")
        .unwrap();
    let peer = socket(server.local_addr());
    peer.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    peer.send(&request(100003, 3, 0)).unwrap();
    assert!(matches!(
        peer.recv(&mut [0; 64]).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    server.shutdown().unwrap();
    let server = export
        .builder()
        .require_reserved_port(true)
        .bind("127.0.0.1:0")
        .unwrap();
    let peer = socket(server.local_addr());
    let mut mount = request(100005, 3, 1);
    mount.extend(opaque(b"/export"));
    assert_eq!(exchange(&peer, &mount), words(&[7, 1, 1, 1, 5]));
    server.shutdown().unwrap();
}

#[cfg(all(feature = "blocking", feature = "kerberos"))]
#[test]
#[ignore = "requires the disposable MIT Kerberos realm"]
fn udp_rpcsec_gss_all_services_and_auth_sys_rejection() -> nfs::Result<()> {
    use nfs::rpcsec_gss::{GssConfig, GssService};
    use nfs::server::{Credentials, GssServerConfig};
    use std::os::unix::fs::PermissionsExt;

    let export = Export::new();
    fs::set_permissions(&export.0, fs::Permissions::from_mode(0o777))?;
    let service_name = "nfs@nfs-kerberos.test";
    let config = GssServerConfig::kerberos(
        service_name,
        Some(std::path::Path::new("/etc/krb5.keytab")),
        |principal: &str| {
            if principal != "root@NFS.TEST" {
                return Err(nfs::Error::Protocol("unmapped test principal".into()));
            }
            Ok(Credentials {
                uid: 12345,
                gid: 23456,
                groups: Vec::new(),
            })
        },
    )?;
    let server = export.builder().rpcsec_gss(config).bind("127.0.0.1:0")?;
    let port = server.local_addr().port();
    let client = || {
        nfs::v3::blocking::ClientBuilder::new("127.0.0.1", "/export")
            .transport(nfs::v3::Transport::Udp)
            .nfs_port(port)
            .mount_port(port)
            .timeout(Some(Duration::from_secs(3)))
    };
    let payload: Vec<_> = (0..145_123).map(|i| (i % 197) as u8).collect();
    for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
        let mut udp = client()
            .gss_auth(GssConfig::kerberos(service_name, service)?)
            .connect()?;
        assert_eq!(udp.fsinfo().unwrap().read_max, 60 * 1024);
        udp.write("/protected", &payload)?;
        assert_eq!(udp.read("/protected")?, payload);
        udp.remove("/protected")?;
        udp.unmount()?;
    }
    if let Ok(mut unauthenticated) = client().connect() {
        assert!(unauthenticated.write("/blocked", b"no").is_err());
    }
    assert!(!export.0.join("blocked").exists());
    server.shutdown()
}
