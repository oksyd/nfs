#![cfg(all(feature = "server", feature = "blocking", target_os = "linux"))]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nfs::server::{LocalFileSystem, Server};

struct Export(PathBuf);

impl Export {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nfs-server-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn start(&self, read_only: bool) -> Server {
        Server::builder(LocalFileSystem::new(&self.0).unwrap())
            .read_only(read_only)
            .root_squash(false)
            .export_path("/export")
            .bind("127.0.0.1:0")
            .unwrap()
    }
}

impl Drop for Export {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn v3(server: &Server) -> nfs::v3::blocking::Client {
    nfs::v3::blocking::ClientBuilder::from_target("127.0.0.1:/export")
        .unwrap()
        .mount_port(server.local_addr().port())
        .nfs_port(server.local_addr().port())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap()
}

fn v4(server: &Server) -> nfs::v4::blocking::Client {
    nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap()
}

#[test]
fn both_protocols_share_files_and_namespace_mutations() {
    let export = Export::new();
    let server = export.start(false);
    let mut three = v3(&server);
    let mut four = v4(&server);
    assert_eq!(four.minor_version(), 2);
    let payload: Vec<u8> = (0..300_017).map(|i| (i % 251) as u8).collect();
    three.mkdir("/data", 0o755).unwrap();
    three.write("/data/first", &payload).unwrap();
    assert_eq!(four.read("/export/data/first").unwrap(), payload);
    four.rename("/export/data/first", "/export/data/second")
        .unwrap();
    assert_eq!(three.read("/data/second").unwrap(), payload);
    four.write_at("/export/data/second", 7, b"changed").unwrap();
    let mut expected = payload;
    expected[7..14].copy_from_slice(b"changed");
    assert_eq!(three.read("/data/second").unwrap(), expected);
    four.hard_link("/export/data/second", "/export/data/hard")
        .unwrap();
    three.symlink("/data/link", "second").unwrap();
    assert_eq!(four.read_link("/export/data/link").unwrap(), "second");
    four.truncate("/export/data/hard", 23).unwrap();
    assert_eq!(three.read("/data/second").unwrap(), expected[..23]);
    assert_eq!(
        fs::read(export.0.join("data/second")).unwrap(),
        expected[..23]
    );
    let names: Vec<_> = four
        .read_dir("/export/data")
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert!(names.contains(&"hard".to_owned()));
    assert!(names.contains(&"second".to_owned()));
    three.remove("/data/link").unwrap();
    four.remove("/export/data/hard").unwrap();
    four.remove("/export/data/second").unwrap();
    three.rmdir("/data").unwrap();
    four.shutdown().unwrap();
    three.unmount().unwrap();
    server.shutdown().unwrap();
}

#[test]
fn read_only_export_rejects_both_protocols_without_modification() {
    let export = Export::new();
    fs::write(export.0.join("existing"), b"unchanged").unwrap();
    let server = export.start(true);
    let mut three = v3(&server);
    let mut four = v4(&server);
    assert_eq!(three.read("/existing").unwrap(), b"unchanged");
    assert_eq!(four.read("/export/existing").unwrap(), b"unchanged");
    assert!(three.write("/existing", b"bad").unwrap_err().is_read_only());
    assert!(
        four.write("/export/existing", b"bad")
            .unwrap_err()
            .is_read_only()
    );
    assert!(three.mkdir("/new", 0o755).unwrap_err().is_read_only());
    assert!(four.remove("/export/existing").unwrap_err().is_read_only());
    assert_eq!(fs::read(export.0.join("existing")).unwrap(), b"unchanged");
    assert!(!export.0.join("new").exists());
    four.shutdown().unwrap();
    three.unmount().unwrap();
    server.shutdown().unwrap();
}

#[test]
fn default_root_squash_rejects_read_of_another_owners_private_file() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let export = Export::new();
    // A daemon already running as the anonymous identity owns the mapped file.
    if fs::metadata(&export.0).unwrap().uid() == 65534 {
        return;
    }
    fs::set_permissions(&export.0, fs::Permissions::from_mode(0o755)).unwrap();
    let private = export.0.join("private");
    fs::write(&private, b"private").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    let server = Server::builder(LocalFileSystem::new(&export.0).unwrap())
        .bind("127.0.0.1:0")
        .unwrap();
    let auth = nfs::AuthSys::new("root-client", 0, 0, vec![]);
    let mut three = nfs::v3::blocking::ClientBuilder::from_target("127.0.0.1:/export")
        .unwrap()
        .mount_port(server.local_addr().port())
        .nfs_port(server.local_addr().port())
        .auth_sys(auth.clone())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    let mut four = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .auth_sys(auth)
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    assert!(three.read("/private").unwrap_err().is_permission_denied());
    assert!(
        four.read("/export/private")
            .unwrap_err()
            .is_permission_denied()
    );
    four.shutdown().unwrap();
    three.unmount().unwrap();
    server.shutdown().unwrap();
}

fn call(xid: u32, program: u32, version: u32, procedure: u32) -> Vec<u8> {
    // Independent RPC wire construction (AUTH_NONE) for transport/error tests.
    [xid, 0, 2, program, version, procedure, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect()
}

fn reply(stream: &mut TcpStream) -> Vec<u8> {
    let mut marker = [0; 4];
    stream.read_exact(&mut marker).unwrap();
    let size = u32::from_be_bytes(marker);
    assert_ne!(size & 0x8000_0000, 0);
    let mut body = vec![0; (size & 0x7fff_ffff) as usize];
    stream.read_exact(&mut body).unwrap();
    body
}

fn send(stream: &mut TcpStream, record: &[u8]) -> Vec<u8> {
    stream
        .write_all(&(0x8000_0000 | record.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(record).unwrap();
    reply(stream)
}

fn opaque(value: &[u8]) -> Vec<u8> {
    let mut result = (value.len() as u32).to_be_bytes().to_vec();
    result.extend_from_slice(value);
    result.resize(result.len().next_multiple_of(4), 0);
    result
}

fn sys_call(xid: u32, procedure: u32, uid: u32, gid: u32) -> Vec<u8> {
    let mut record = [xid, 0, 2, 100003, 3, procedure, 1]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    let auth = [0, 0, uid, gid, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    record.extend(opaque(&auth));
    record.extend([0; 8]);
    record
}

#[test]
fn rejects_reserved_identity_values_and_fabricated_handles() {
    let export = Export::new();
    let server = export.start(false);
    let mut stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for (uid, gid) in [(u32::MAX, 0), (0, u32::MAX)] {
        let response = send(&mut stream, &sys_call(50, 1, uid, gid));
        assert_eq!(
            &response[8..],
            &[1, 1, 1]
                .into_iter()
                .flat_map(u32::to_be_bytes)
                .collect::<Vec<_>>()
        );
    }
    let mut mount = call(51, 100005, 3, 1);
    mount.extend(opaque(b"/export"));
    let mounted = send(&mut stream, &mount);
    assert_eq!(&mounted[24..28], &[0; 4]);
    let size = u32::from_be_bytes(mounted[28..32].try_into().unwrap()) as usize;
    let mut handle = mounted[32..32 + size].to_vec();
    let mut getattr = sys_call(52, 1, 0, 0);
    getattr.extend(opaque(&handle));
    assert_eq!(&send(&mut stream, &getattr)[24..28], &[0; 4]);
    handle[8] ^= 1; // Keep the real server epoch, forge only the object token.
    let mut forged = sys_call(53, 1, 0, 0);
    forged.extend(opaque(&handle));
    assert_eq!(
        &send(&mut stream, &forged)[24..28],
        &10001_u32.to_be_bytes()
    );
    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn duplicate_remove_after_intervening_call_replays_original_success() {
    let export = Export::new();
    fs::write(export.0.join("victim"), b"data").unwrap();
    let server = export.start(false);
    let mut stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut mount = call(40, 100005, 3, 1);
    mount.extend(opaque(b"/export"));
    let mounted = send(&mut stream, &mount);
    assert_eq!(&mounted[24..28], &[0; 4]);
    let handle_size = u32::from_be_bytes(mounted[28..32].try_into().unwrap()) as usize;
    let handle = &mounted[32..32 + handle_size];
    let mut remove = [41, 0, 2, 100003, 3, 12, 1]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    // Timestamp, empty hostname, current uid/gid, empty supplementary groups.
    let auth = [
        0,
        0,
        unsafe { libc::geteuid() },
        unsafe { libc::getegid() },
        0,
    ]
    .into_iter()
    .flat_map(u32::to_be_bytes)
    .collect::<Vec<_>>();
    remove.extend(opaque(&auth));
    remove.extend([0; 8]); // AUTH_NONE verifier
    remove.extend(opaque(handle));
    remove.extend(opaque(b"victim"));
    let removed = send(&mut stream, &remove);
    assert_eq!(&removed[24..28], &[0; 4]);
    assert!(!export.0.join("victim").exists());
    send(&mut stream, &call(42, 100003, 3, 0));
    assert_eq!(send(&mut stream, &remove), removed);
    // Recreate the target outside NFS. A retransmit over a new connection
    // must never unlink the replacement.
    drop(stream);
    fs::write(export.0.join("victim"), b"replacement").unwrap();
    let mut stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(send(&mut stream, &remove), removed);
    assert_eq!(fs::read(export.0.join("victim")).unwrap(), b"replacement");
    fs::remove_file(export.0.join("victim")).unwrap();
    // A new request does execute and observes NOENT.
    remove[..4].copy_from_slice(&43_u32.to_be_bytes());
    assert_eq!(&send(&mut stream, &remove)[24..28], &2_u32.to_be_bytes());
    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn incomplete_request_expires_without_stopping_the_listener() {
    let export = Export::new();
    let server = Server::builder(LocalFileSystem::new(&export.0).unwrap())
        .request_timeout(Duration::from_millis(100))
        .bind("127.0.0.1:0")
        .unwrap();
    let mut partial = TcpStream::connect(server.local_addr()).unwrap();
    partial
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    partial.write_all(&[0x80, 0]).unwrap();
    let before = Instant::now();
    assert!(matches!(partial.read(&mut [0]), Ok(0)));
    assert!(before.elapsed() < Duration::from_secs(2));
    let mut healthy = TcpStream::connect(server.local_addr()).unwrap();
    healthy
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(send(&mut healthy, &call(44, 100003, 3, 0)).len(), 24);
    drop(healthy);
    server.shutdown().unwrap();
}

#[test]
fn rpc_handles_fragmentation_version_errors_and_repeated_requests() {
    let export = Export::new();
    let server = export.start(false);
    let mut stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let record = call(17, 100003, 3, 0);
    // Fragment boundaries are independent of RPC word boundaries.
    stream.write_all(&3_u32.to_be_bytes()).unwrap();
    stream.write_all(&record[..3]).unwrap();
    stream
        .write_all(&(0x8000_0000 | (record.len() - 3) as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&record[3..]).unwrap();
    let first = reply(&mut stream);
    assert_eq!(
        first,
        [17, 1, 0, 0, 0, 0]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>()
    );
    assert_eq!(send(&mut stream, &record), first);
    stream
        .write_all(&(record.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&record).unwrap();
    stream.write_all(&0x8000_0000_u32.to_be_bytes()).unwrap();
    assert_eq!(reply(&mut stream), first);
    let unavailable = send(&mut stream, &call(18, 999999, 1, 0));
    assert_eq!(
        u32::from_be_bytes(unavailable[20..24].try_into().unwrap()),
        1
    );
    let mismatch = send(&mut stream, &call(19, 100003, 99, 0));
    assert_eq!(
        &mismatch[20..],
        &[2, 3, 4]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>()
    );
    let anonymous = send(&mut stream, &call(20, 100003, 3, 1));
    assert_eq!(
        &anonymous[8..],
        &[1, 1, 5]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>()
    );
    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn shutdown_interrupts_idle_and_partial_requests() {
    let export = Export::new();
    let server = export.start(false);
    let mut idle = TcpStream::connect(server.local_addr()).unwrap();
    idle.write_all(&[0x80, 0]).unwrap();
    std::thread::sleep(Duration::from_millis(40));
    let before = Instant::now();
    server.shutdown().unwrap();
    assert!(before.elapsed() < Duration::from_secs(2));
    idle.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    assert!(matches!(idle.read(&mut [0]), Ok(0) | Err(_)));
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn tokio_clients_interoperate_with_the_same_server() {
    let export = Export::new();
    let server = export.start(false);
    let mut three = nfs::v3::tokio::ClientBuilder::from_target("127.0.0.1:/export")
        .unwrap()
        .mount_port(server.local_addr().port())
        .nfs_port(server.local_addr().port())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .await
        .unwrap();
    let mut four = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .await
        .unwrap();
    three.write("/async", b"from v3").await.unwrap();
    assert_eq!(four.read("/export/async").await.unwrap(), b"from v3");
    four.write("/export/async", b"from v4").await.unwrap();
    assert_eq!(three.read("/async").await.unwrap(), b"from v4");
    three.unmount().await.unwrap();
    four.shutdown().await.unwrap();
    server.shutdown().unwrap();
}

#[test]
fn rpcbind_discovers_services_on_a_separate_listener() {
    let export = Export::new();
    let server = Server::builder(LocalFileSystem::new(&export.0).unwrap())
        .rpcbind("127.0.0.1:0".parse().unwrap())
        .require_reserved_port(true)
        .bind("127.0.0.1:0")
        .unwrap();
    let mut stream = TcpStream::connect(server.rpcbind_addr().unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for (xid, program, version, protocol, expected) in [
        (81, 100003, 3, 6, server.local_addr().port()),
        (82, 100005, 3, 6, server.local_addr().port()),
        (83, 100021, 4, 6, server.local_addr().port()),
        (84, 100024, 1, 6, server.local_addr().port()),
        (85, 100000, 2, 6, server.rpcbind_addr().unwrap().port()),
        (86, 100003, 3, 17, 0),
        (87, 100003, 99, 6, 0),
    ] {
        let mut request = call(xid, 100000, 2, 3);
        request.extend(
            [program, version, protocol, 0]
                .into_iter()
                .flat_map(u32::to_be_bytes),
        );
        assert_eq!(
            &send(&mut stream, &request)[24..],
            &u32::from(expected).to_be_bytes()
        );
    }
    let mut request = call(88, 100000, 4, 3);
    request.extend([100021, 4].into_iter().flat_map(u32::to_be_bytes));
    request.extend(opaque(b"tcp"));
    request.extend(opaque(b""));
    request.extend(opaque(b""));
    let port = server.local_addr().port();
    assert_eq!(
        &send(&mut stream, &request)[24..],
        &opaque(format!("127.0.0.1.{}.{}", port >> 8, port & 255).as_bytes())
    );
    drop(stream);
    server.shutdown().unwrap();
}

#[test]
fn v42_storage_operations_have_real_filesystem_effects() {
    use nfs::v4::{AppDataBlock, IoAdviceType, ReadPlusContent, Status};
    let export = Export::new();
    let server = export.start(false);
    let mut client = v4(&server);
    client.write("/export/sparse", &vec![0x5a; 65536]).unwrap();
    client.allocate("/export/sparse", 65536, 65536).unwrap();
    assert_eq!(fs::metadata(export.0.join("sparse")).unwrap().len(), 131072);
    client.deallocate("/export/sparse", 16384, 32768).unwrap();
    let mut expected = vec![0x5a; 65536];
    expected[16384..49152].fill(0);
    expected.resize(131072, 0);
    assert_eq!(client.read("/export/sparse").unwrap(), expected);
    let data = client
        .read_plus("/export/sparse", 0, expected.len() as u32)
        .unwrap();
    let mut reconstructed = vec![0; expected.len()];
    let mut cursor = 0;
    for segment in data.contents {
        match segment {
            ReadPlusContent::Data { offset, data } => {
                assert_eq!(offset as usize, cursor);
                reconstructed[cursor..cursor + data.len()].copy_from_slice(&data);
                cursor += data.len();
            }
            ReadPlusContent::Hole { offset, length } => {
                assert_eq!(offset as usize, cursor);
                cursor += length as usize;
            }
        }
    }
    assert!(data.eof);
    assert_eq!(cursor, expected.len());
    assert_eq!(reconstructed, expected);
    assert_eq!(client.seek_data("/export/sparse", 0).unwrap(), Some(0));
    assert_eq!(client.seek_hole("/export/sparse", 0).unwrap(), Some(16384));
    let advice = client
        .io_advise("/export/sparse", 0, 65536, &[IoAdviceType::Sequential])
        .unwrap();
    assert!(advice.hints.contains(IoAdviceType::Sequential.as_u32()));
    client.write("/export/copy", b"").unwrap();
    let copied = client
        .copy_range_offload("/export/sparse", "/export/copy", 7, 3, 65536)
        .unwrap();
    assert_eq!(copied.response.unwrap().count, 65536);
    let mut expected_copy = vec![0; 3];
    expected_copy.extend(&expected[7..65543]);
    assert_eq!(fs::read(export.0.join("copy")).unwrap(), expected_copy);
    client.write("/export/clone", b"").unwrap();
    match client.clone_range("/export/sparse", "/export/clone", 0, 0, 65536) {
        Ok(()) => assert_eq!(fs::read(export.0.join("clone")).unwrap(), expected[..65536]),
        Err(nfs::Error::NfsV4 {
            status: Status::NotSupported,
            ..
        }) => {
            assert!(fs::read(export.0.join("clone")).unwrap().is_empty());
        }
        result => panic!("unexpected clone outcome: {result:?}"),
    }
    client.write("/export/repeated", b"").unwrap();
    let block = AppDataBlock {
        offset: 0,
        block_size: 32,
        block_count: 100,
        block_number_offset: 8,
        block_number: 42,
        pattern_offset: 0,
        pattern: b"pattern!".to_vec(),
    };
    assert_eq!(
        client.write_same("/export/repeated", block).unwrap().count,
        3200
    );
    let repeated = fs::read(export.0.join("repeated")).unwrap();
    for (i, block) in repeated.as_chunks::<32>().0.iter().enumerate() {
        assert_eq!(&block[..8], b"pattern!");
        assert_eq!(&block[8..16], &(42 + i as u64).to_be_bytes());
        assert_eq!(&block[16..], &[0; 16]);
    }
    client.shutdown().unwrap();
    server.shutdown().unwrap();
}

/// Run explicitly with NFS_SERVER_SOAK_SECONDS=300 (or longer) for sustained
/// cross-protocol I/O, reconnects, dropped/partial records and resource checks.
#[test]
#[ignore = "sustained socket/concurrency test; configurable with NFS_SERVER_SOAK_SECONDS"]
fn concurrent_reconnect_and_fault_soak() {
    use std::sync::{Arc, atomic::AtomicBool};
    let duration = Duration::from_secs(
        std::env::var("NFS_SERVER_SOAK_SECONDS")
            .ok()
            .map(|s| s.parse().expect("integer seconds"))
            .unwrap_or(60),
    );
    // Durable writes can queue behind other workers on slow backing storage.
    // Keep deadlines finite, with a separate short-deadline framing regression.
    let timeout = Duration::from_secs(
        std::env::var("NFS_SERVER_SOAK_TIMEOUT_SECONDS")
            .ok()
            .map(|s| s.parse().expect("integer seconds"))
            .unwrap_or(30),
    );
    let export = Export::new();
    let server = Server::builder(LocalFileSystem::new(&export.0).unwrap())
        .root_squash(false)
        .max_connections(64)
        .request_timeout(timeout)
        .bind("127.0.0.1:0")
        .unwrap();
    let address = server.local_addr();
    let done = Arc::new(AtomicBool::new(false));
    let faults_done = done.clone();
    let fault = std::thread::spawn(move || {
        while !faults_done.load(Ordering::Acquire) {
            if let Ok(mut stream) = TcpStream::connect(address) {
                let _ = stream.write_all(&[0x80, 0, 0, 64, 0, 1, 2]);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let deadline = Instant::now() + duration;
    let workers: Vec<_> = (0..8)
        .map(|worker| {
            std::thread::spawn(move || {
                let mut cycles = 0u64;
                while Instant::now() < deadline {
                    let payload: Vec<_> = (0..65537)
                        .map(|index| (index as u64 ^ cycles ^ worker) as u8)
                        .collect();
                    let path = format!("/worker-{worker}");
                    let renamed = format!("{path}-renamed");
                    if worker % 2 == 0 {
                        let mut client =
                            nfs::v3::blocking::ClientBuilder::from_target("127.0.0.1:/export")
                                .unwrap()
                                .mount_port(address.port())
                                .nfs_port(address.port())
                                .timeout(Some(timeout))
                                .connect()
                                .unwrap();
                        client.write(&path, &payload).unwrap();
                        assert_eq!(client.read(&path).unwrap(), payload);
                        client.rename(&path, &renamed).unwrap();
                        client.remove(&renamed).unwrap();
                        client.unmount().unwrap();
                    } else {
                        let mut client = nfs::v4::blocking::Client::builder("127.0.0.1")
                            .port(address.port())
                            .initial_path("/export")
                            .timeout(Some(timeout))
                            .connect()
                            .unwrap();
                        let path = format!("/export{path}");
                        let renamed = format!("/export{renamed}");
                        client.write(&path, &payload).unwrap();
                        assert_eq!(client.read(&path).unwrap(), payload);
                        client.rename(&path, &renamed).unwrap();
                        client.remove(&renamed).unwrap();
                        client.shutdown().unwrap();
                    }
                    cycles += 1;
                }
                assert!(cycles > 0);
                cycles
            })
        })
        .collect();
    let results: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
    done.store(true, Ordering::Release);
    fault.join().unwrap();
    for result in &results {
        assert!(result.is_ok(), "soak worker failed");
    }
    let total: u64 = results.into_iter().map(Result::unwrap).sum();
    assert_eq!(fs::read_dir(&export.0).unwrap().count(), 0);
    server.shutdown().unwrap();
    eprintln!(
        "soak: {total} completed write/read/rename/remove cycles in {duration:?}, 8 workers plus dropped RPC records"
    );
}
