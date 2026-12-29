#![cfg(all(feature = "server", target_os = "linux"))]

use nfs::server::{LocalFileSystem, Server};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(3);

fn null(stream: &mut TcpStream, xid: u32) {
    let mut record = [0x8000_0028, xid, 0, 2, 100003, 3, 0, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    stream.write_all(&record).unwrap();
    record.resize(28, 0);
    stream.read_exact(&mut record).unwrap();
    assert_eq!(&record[4..8], &xid.to_be_bytes());
    assert_eq!(&record[24..28], &[0; 4]);
}

#[test]
fn admin_can_measure_and_disconnect_a_rate_limited_client() {
    let server = Server::builder(LocalFileSystem::new(std::env::temp_dir()).unwrap())
        .requests_per_second(1)
        .bind("127.0.0.1:0")
        .unwrap();
    let mut first = TcpStream::connect(server.local_addr()).unwrap();
    first.set_read_timeout(Some(TIMEOUT)).unwrap();
    null(&mut first, 1);
    let mut second = TcpStream::connect(server.local_addr()).unwrap();
    second.set_read_timeout(Some(TIMEOUT)).unwrap();
    null(&mut second, 2);
    let stats = server.statistics();
    assert_eq!(stats.tcp_calls, 2);
    assert_eq!(stats.received_bytes, 80);
    assert_eq!(stats.reply_bytes, 48);
    assert_eq!(stats.rate_limited, 1);
    assert_eq!(stats.connections, 2);
    let connections = server.connections();
    assert_eq!(connections[0].peer, first.local_addr().unwrap());
    assert_eq!(connections[0].local, server.local_addr());
    assert!(server.disconnect(connections[0].id).unwrap());
    assert_eq!(first.read(&mut [0; 1]).unwrap(), 0);
    let start = Instant::now();
    while server.connections().len() != 1 {
        assert!(start.elapsed() < TIMEOUT);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!server.disconnect(connections[0].id).unwrap());
    let report = server.prometheus();
    assert!(report.contains("nfs_server_connections 1\n"));
    assert!(
        report
            .contains("# TYPE nfs_server_tcp_calls_total counter\nnfs_server_tcp_calls_total 2\n")
    );
    server.shutdown().unwrap();
}

#[cfg(feature = "blocking")]
#[test]
fn io_stats_audit_and_mount_dump_follow_live_operations() {
    use std::sync::{Arc, Mutex};
    let path = std::env::temp_dir().join(format!("nfs-management-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let server = Server::builder(LocalFileSystem::new(&path).unwrap())
        .audit(move |e| sink.lock().unwrap().push(e))
        .root_squash(false)
        .bind("127.0.0.1:0")
        .unwrap();
    let port = server.local_addr().port();
    let mut client = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
        .nfs_port(port)
        .mount_port(port)
        .timeout(Some(TIMEOUT))
        .connect()
        .unwrap();
    let mounts = server.mounts();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].path, "/export");
    let remote_mounts =
        nfs::v3::blocking::list_mounts_with_mount_port("127.0.0.1", port, Some(TIMEOUT)).unwrap();
    assert_eq!(remote_mounts[0].host, "127.0.0.1");
    assert_eq!(remote_mounts[0].directory, "/export");
    client.write("/input", b"server metrics").unwrap();
    let mut v4 = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(port)
        .initial_path("/export")
        .timeout(Some(TIMEOUT))
        .connect()
        .unwrap();
    assert_eq!(v4.read("/export/input").unwrap(), b"server metrics");
    assert!(client.getattr("/missing").is_err());
    let stats = server.statistics();
    assert_eq!(stats.read_bytes, 14);
    assert_eq!(stats.write_bytes, 14);
    assert!(stats.read_operations > 0 && stats.write_operations > 0);
    assert!(stats.operation_errors > 0);
    assert!(stats.v3_operations > 0 && stats.v4_operations > 0);
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.version == 4 && e.operation == 25 && e.status == 0)
    );
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.version == 3 && e.status != 0)
    );
    client.unmount().unwrap();
    assert!(server.mounts().is_empty());
    server.shutdown().unwrap();
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pending_connection_survives_worker_saturation() {
    let server = Server::builder(LocalFileSystem::new(std::env::temp_dir()).unwrap())
        .max_connections(1)
        .bind("127.0.0.1:0")
        .unwrap();
    let mut first = TcpStream::connect(server.local_addr()).unwrap();
    first.set_read_timeout(Some(TIMEOUT)).unwrap();
    null(&mut first, 1);
    let mut queued = TcpStream::connect(server.local_addr()).unwrap();
    queued.set_read_timeout(Some(TIMEOUT)).unwrap();
    let request = [0x8000_0028u32, 2, 0, 2, 100003, 3, 0, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    queued.write_all(&request).unwrap();
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(server.statistics().connections, 1);
    drop(first);
    let mut reply = [0u8; 28];
    queued.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[4..8], &2u32.to_be_bytes());
    assert_eq!(&reply[24..], [0; 4]);
    server.shutdown().unwrap();
}
