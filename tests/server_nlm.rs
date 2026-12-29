#![cfg(all(
    feature = "server",
    feature = "blocking",
    feature = "protocol",
    target_os = "linux"
))]
use nfs::server::{LocalFileSystem, Server};
use nfs::v3::nlm::NlmClient;
use nfs::v3::{NlmLock, NlmLockRequest, NlmStatus, Transport};
use nfs::xdr::{Decoder, Encoder};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

struct Fixture {
    root: PathBuf,
    server: Server,
    handle: nfs::v3::FileHandle,
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "nfs-nlm-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("file"), b"lock this file").unwrap();
        let server = Server::builder(LocalFileSystem::new(&root).unwrap())
            .root_squash(false)
            .bind("127.0.0.1:0")
            .unwrap();
        let port = server.local_addr().port();
        let mut client = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
            .nfs_port(port)
            .mount_port(port)
            .timeout(Some(Duration::from_secs(2)))
            .connect()
            .unwrap();
        let handle = client.file_handle("/file").unwrap();
        Self {
            root,
            server,
            handle,
        }
    }
    fn client(&self) -> NlmClient {
        NlmClient::connect(
            self.server.local_addr(),
            nfs::AuthSys::new("test", 0, 0, vec![]),
            Some(Duration::from_secs(2)),
            Transport::Tcp,
        )
        .unwrap()
    }
    fn request(&self, owner: u8, block: bool, state: i32) -> NlmLockRequest {
        NlmLockRequest {
            lock: NlmLock {
                caller_name: "untrusted-name.invalid".into(),
                file_handle: self.handle.clone(),
                owner: vec![owner],
                process_id: i32::from(owner),
                offset: 0,
                length: 0,
            },
            exclusive: true,
            block,
            reclaim: false,
            monitor_state: state,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn nlm_conflicts_partial_unlock_and_cancel() {
    let fixture = Fixture::new();
    let mut first = fixture.client();
    let mut second = fixture.client();
    let owner = fixture.request(1, false, 0);
    assert_eq!(
        first.lock_request(&owner, false).unwrap(),
        NlmStatus::Granted
    );
    let holder = second
        .test_range(fixture.handle.clone(), true, 0, 20)
        .unwrap()
        .unwrap();
    assert_eq!(holder.owner, vec![1]);
    assert_eq!(holder.length, 0);
    let mut partial = owner.lock.clone();
    partial.offset = 10;
    partial.length = 20;
    first.unlock_request(&partial).unwrap();
    assert!(
        second
            .test_range(fixture.handle.clone(), true, 10, 20)
            .unwrap()
            .is_none()
    );
    assert!(
        second
            .test_range(fixture.handle.clone(), true, 30, 1)
            .unwrap()
            .is_some()
    );
    let waiter = fixture.request(2, true, 0);
    assert_eq!(
        second.lock_request(&waiter, false).unwrap(),
        NlmStatus::Blocked
    );
    assert_eq!(
        second.cancel(&waiter.lock, true, true).unwrap(),
        NlmStatus::Granted
    );
    first.unlock_request(&owner.lock).unwrap();
    assert!(
        second
            .test_range(fixture.handle.clone(), true, 0, 0)
            .unwrap()
            .is_none()
    );
}

#[test]
#[ignore = "requires a Linux user namespace mapping UID 12345 (run in the Docker test container)"]
fn named_posix_acl_controls_nlm_and_nfs_access() {
    use std::os::fd::AsRawFd;
    let fixture = Fixture::new();
    let file = fs::File::open(fixture.root.join("file")).unwrap();
    let uid = 12345;
    let auth = nfs::AuthSys::new("acl", uid, uid, vec![]);
    let mut locks = NlmClient::connect(
        fixture.server.local_addr(),
        auth.clone(),
        Some(Duration::from_secs(2)),
        Transport::Tcp,
    )
    .unwrap();
    let port = fixture.server.local_addr().port();
    let mut files = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
        .nfs_port(port)
        .mount_port(port)
        .auth_sys(auth)
        .timeout(Some(Duration::from_secs(2)))
        .connect()
        .unwrap();
    let set_acl = |named: u16, other: u16| {
        let mut value = 2_u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in [
            (1_u16, 6_u16, u32::MAX),
            (2, named, uid),
            (4, 0, u32::MAX),
            (16, 6, u32::MAX),
            (32, other, u32::MAX),
        ] {
            value.extend(tag.to_le_bytes());
            value.extend(permissions.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        // A real Linux POSIX ACL catches mode-only checks: the named user's
        // permissions override OTHER, and the group mode bits are the ACL mask.
        assert_eq!(
            unsafe {
                libc::fsetxattr(
                    file.as_raw_fd(),
                    c"system.posix_acl_access".as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
    };
    let mut request = fixture.request(1, false, 0);
    set_acl(0, 6);
    for exclusive in [false, true] {
        request.exclusive = exclusive;
        assert_eq!(
            locks.lock_request(&request, false).unwrap(),
            NlmStatus::Failed
        );
    }
    assert_eq!(files.access("/file", 1 | 4).unwrap().access, 0);
    set_acl(4, 0);
    request.exclusive = false;
    assert_eq!(
        locks.lock_request(&request, false).unwrap(),
        NlmStatus::Granted
    );
    locks.unlock_request(&request.lock).unwrap();
    request.exclusive = true;
    assert_eq!(
        locks.lock_request(&request, false).unwrap(),
        NlmStatus::Failed
    );
    assert_eq!(files.access("/file", 1 | 4).unwrap().access, 1);
}

fn rpc(
    address: std::net::SocketAddr,
    program: u32,
    version: u32,
    procedure: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut e = Encoder::new();
    for value in [123, 0, 2, program, version, procedure, 0, 0, 0, 0] {
        e.write_u32(value);
    }
    let mut request = e.into_bytes();
    request.extend_from_slice(body);
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .write_all(&(0x8000_0000 | request.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&request).unwrap();
    let mut marker = [0; 4];
    stream.read_exact(&mut marker).unwrap();
    let mut reply = vec![0; (u32::from_be_bytes(marker) & 0x7fff_ffff) as usize];
    stream.read_exact(&mut reply).unwrap();
    let mut d = Decoder::new(&reply);
    for expected in [123, 1, 0, 0, 0, 0] {
        assert_eq!(d.read_u32().unwrap(), expected);
    }
    reply[d.position()..].to_vec()
}

#[test]
fn monitored_client_reboot_releases_its_locks() {
    let fixture = Fixture::new();
    let mut client = fixture.client();
    let owner = fixture.request(1, false, 1);
    assert_eq!(
        client.lock_request(&owner, true).unwrap(),
        NlmStatus::Granted
    );
    assert!(
        client
            .test_range(fixture.handle.clone(), true, 0, 0)
            .unwrap()
            .is_some()
    );
    let mut notice = Encoder::new();
    notice.write_string("untrusted-name.invalid", 1024).unwrap();
    notice.write_i32(3);
    assert!(rpc(fixture.server.local_addr(), 100024, 1, 6, notice.as_slice()).is_empty());
    assert!(
        client
            .test_range(fixture.handle.clone(), true, 0, 0)
            .unwrap()
            .is_none()
    );
    let mut next = fixture.request(2, false, 3);
    assert_eq!(
        client.lock_request(&next, true).unwrap(),
        NlmStatus::Granted
    );
    next.monitor_state = 5;
    next.lock.owner = vec![3];
    assert_eq!(
        client.lock_request(&next, true).unwrap(),
        NlmStatus::Granted
    );
    client.unlock_request(&next.lock).unwrap();
}

#[test]
fn lock_ownership_binds_uid_and_unlinked_files_can_still_be_unlocked() {
    let fixture = Fixture::new();
    let mut owner = fixture.client();
    let request = fixture.request(1, false, 0);
    assert_eq!(
        owner.lock_request(&request, false).unwrap(),
        NlmStatus::Granted
    );
    let mut other = NlmClient::connect(
        fixture.server.local_addr(),
        nfs::AuthSys::new("test", 12345, 12345, vec![]),
        Some(Duration::from_secs(2)),
        Transport::Tcp,
    )
    .unwrap();
    other.unlock_request(&request.lock).unwrap();
    assert!(
        owner
            .test_range(fixture.handle.clone(), true, 0, 0)
            .unwrap()
            .is_some()
    );
    fs::remove_file(fixture.root.join("file")).unwrap();
    owner.unlock_request(&request.lock).unwrap();
}

#[test]
fn nfs4_and_nlm_use_the_same_advisory_lock_table() {
    let fixture = Fixture::new();
    let mut nlm = fixture.client();
    let mut four = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(fixture.server.local_addr().port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(2)))
        .connect()
        .unwrap();
    let token = four.write_lock("/export/file", 0, 100).unwrap();
    assert!(
        nlm.test_range(fixture.handle.clone(), true, 50, 10)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        nlm.lock(fixture.handle.clone(), true, 50, 10),
        Err(nfs::Error::Nlm {
            status: NlmStatus::Denied
        })
    ));
    four.unlock(token).unwrap();
    let token = nlm.lock(fixture.handle.clone(), true, 0, 100).unwrap();
    assert!(four.write_lock("/export/file", 50, 10).is_err());
    nlm.unlock(&token).unwrap();
    four.shutdown().unwrap();
}

#[test]
#[ignore = "binds port 111; run only inside the disposable server test container"]
fn blocked_lock_delivers_granted_callback_only_to_actual_peer() {
    use std::net::{SocketAddr, TcpListener};
    use std::time::Instant;
    fn accept(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let until = Instant::now() + Duration::from_secs(8);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    return stream;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "callback did not arrive");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("{error}"),
            }
        }
    }
    fn request(stream: &mut TcpStream) -> (u32, Vec<u8>) {
        let mut marker = [0; 4];
        stream.read_exact(&mut marker).unwrap();
        let mut record = vec![0; (u32::from_be_bytes(marker) & 0x7fff_ffff) as usize];
        stream.read_exact(&mut record).unwrap();
        (u32::from_be_bytes(record[..4].try_into().unwrap()), record)
    }
    fn reply(stream: &mut TcpStream, xid: u32, body: &[u8]) {
        let mut e = Encoder::new();
        for value in [xid, 1, 0, 0, 0, 0] {
            e.write_u32(value);
        }
        let mut response = e.into_bytes();
        response.extend_from_slice(body);
        stream
            .write_all(&(0x8000_0000 | response.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    }
    let binder = TcpListener::bind("127.0.0.1:111").unwrap();
    let callback = TcpListener::bind("127.0.0.1:0").unwrap();
    let callback_address: SocketAddr = callback.local_addr().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    let bind_worker = std::thread::spawn(move || {
        for _ in 0..2 {
            let mut stream = accept(&binder);
            let (xid, bytes) = request(&mut stream);
            assert_eq!(
                u32::from_be_bytes(bytes[12..16].try_into().unwrap()),
                100000
            );
            let mut d = Decoder::new(&bytes[40..]);
            assert_eq!(d.read_u32().unwrap(), 100021);
            assert_eq!(d.read_u32().unwrap(), 4);
            assert_eq!(d.read_u32().unwrap(), 6);
            reply(
                &mut stream,
                xid,
                &u32::from(callback_address.port()).to_be_bytes(),
            );
        }
    });
    let callback_worker = std::thread::spawn(move || {
        for stage in 0..2 {
            let mut stream = accept(&callback);
            let (xid, bytes) = request(&mut stream);
            assert_eq!(
                u32::from_be_bytes(bytes[12..16].try_into().unwrap()),
                100021
            );
            assert_eq!(u32::from_be_bytes(bytes[20..24].try_into().unwrap()), 5);
            let mut d = Decoder::new(&bytes[40..]);
            let cookie = d.read_opaque(1024).unwrap().to_vec();
            assert!(d.read_bool().unwrap());
            // This intentionally unresolvable name must never be used for routing.
            assert_eq!(d.read_string(1024).unwrap(), "untrusted-name.invalid");
            let mut e = Encoder::new();
            e.write_opaque(&cookie, 1024).unwrap();
            if stage == 1 {
                ready_tx.send(stage).unwrap();
                finish_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            }
            e.write_u32(if stage == 0 { 0 } else { 1 });
            reply(&mut stream, xid, e.as_slice());
            if stage == 0 {
                ready_tx.send(stage).unwrap();
            }
        }
    });
    let fixture = Fixture::new();
    let mut first = fixture.client();
    let mut second = fixture.client();
    let owner = fixture.request(1, false, 0);
    let waiter = fixture.request(2, true, 0);
    assert_eq!(
        first.lock_request(&owner, false).unwrap(),
        NlmStatus::Granted
    );
    assert_eq!(
        second.lock_request(&waiter, false).unwrap(),
        NlmStatus::Blocked
    );
    first.unlock_request(&owner.lock).unwrap();
    assert_eq!(ready_rx.recv_timeout(Duration::from_secs(3)).unwrap(), 0);
    assert!(
        first
            .test_range(fixture.handle.clone(), true, 0, 0)
            .unwrap()
            .is_some()
    );
    second.unlock_request(&waiter.lock).unwrap();
    assert!(
        first
            .test_range(fixture.handle.clone(), true, 0, 0)
            .unwrap()
            .is_none()
    );
    // A read-to-write upgrade was granted internally but its callback has not
    // been acknowledged. Cancelling must restore the older shared lock.
    let mut shared_one = fixture.request(1, false, 0);
    shared_one.exclusive = false;
    let mut shared_two = fixture.request(2, false, 0);
    shared_two.exclusive = false;
    assert_eq!(
        first.lock_request(&shared_one, false).unwrap(),
        NlmStatus::Granted
    );
    assert_eq!(
        second.lock_request(&shared_two, false).unwrap(),
        NlmStatus::Granted
    );
    let upgrade = fixture.request(1, true, 0);
    assert_eq!(
        first.lock_request(&upgrade, false).unwrap(),
        NlmStatus::Blocked
    );
    second.unlock_request(&shared_two.lock).unwrap();
    assert_eq!(ready_rx.recv_timeout(Duration::from_secs(3)).unwrap(), 1);
    assert_eq!(
        first.cancel(&upgrade.lock, true, true).unwrap(),
        NlmStatus::Granted
    );
    assert!(
        second
            .test_range(fixture.handle.clone(), false, 0, 0)
            .unwrap()
            .is_none()
    );
    assert!(
        second
            .test_range(fixture.handle.clone(), true, 0, 0)
            .unwrap()
            .is_some()
    );
    finish_tx.send(()).unwrap();
    bind_worker.join().unwrap();
    callback_worker.join().unwrap();
    first.unlock_request(&shared_one.lock).unwrap();
}

#[test]
#[ignore = "requires Docker CAP_DAC_READ_SEARCH and a tmpfs mounted at /export"]
fn monitored_locks_reclaim_with_old_handles_after_server_restart() {
    let root = PathBuf::from(format!("/export/nlm-recovery-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let export = root.join("files");
    fs::create_dir(&export).unwrap();
    fs::write(export.join("file"), b"survives restart").unwrap();
    let backend_state = root.join("handles");
    let protocol_state = root.join("protocol");
    let start = || {
        Server::builder(LocalFileSystem::with_persistent_handles(&export, &backend_state).unwrap())
            .state_directory(&protocol_state)
            .root_squash(false)
            .bind("0.0.0.0:0")
            .unwrap()
    };
    let server = start();
    let mut nfs = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
        .nfs_port(server.local_addr().port())
        .mount_port(server.local_addr().port())
        .timeout(Some(Duration::from_secs(2)))
        .connect()
        .unwrap();
    let handle = nfs.file_handle("/file").unwrap();
    let mut request = NlmLockRequest {
        lock: NlmLock {
            caller_name: "127.0.0.1".into(),
            file_handle: handle,
            owner: b"persisted-owner".to_vec(),
            process_id: 77,
            offset: 0,
            length: 0,
        },
        exclusive: true,
        block: false,
        reclaim: false,
        monitor_state: 1,
    };
    let mut client = NlmClient::connect(
        server.local_addr(),
        nfs::AuthSys::new("test", 0, 0, vec![]),
        Some(Duration::from_secs(2)),
        Transport::Tcp,
    )
    .unwrap();
    assert_eq!(
        client.lock_request(&request, true).unwrap(),
        NlmStatus::Granted
    );
    let persisted = fs::read(protocol_state.join("nlm-monitor")).unwrap();
    let mut record = Decoder::new(&persisted);
    assert_eq!(record.read_u32().unwrap(), 2);
    record.read_i32().unwrap();
    assert_eq!(record.read_u32().unwrap(), 1);
    assert_eq!(record.read_string(64).unwrap(), "127.0.0.1");
    record.read_string(1024).unwrap();
    record.read_i32().unwrap();
    assert_eq!(
        record.read_string(1024).unwrap(),
        "127.0.0.1",
        "wildcard listener must persist the actual reachable local address for NSM"
    );
    record.finish().unwrap();
    let mut stat = Encoder::new();
    stat.write_string("127.0.0.1", 1024).unwrap();
    let before = rpc(server.local_addr(), 100024, 1, 1, stat.as_slice());
    drop(client);
    drop(nfs);
    server.shutdown().unwrap();
    let server = start();
    let after = rpc(server.local_addr(), 100024, 1, 1, stat.as_slice());
    assert_ne!(before, after, "NSM reboot generation must advance durably");
    let mut client = NlmClient::connect(
        server.local_addr(),
        nfs::AuthSys::new("test", 0, 0, vec![]),
        Some(Duration::from_secs(2)),
        Transport::Tcp,
    )
    .unwrap();
    assert_eq!(
        client.lock_request(&request, true).unwrap(),
        NlmStatus::DeniedGracePeriod
    );
    request.reclaim = true;
    assert_eq!(
        client.lock_request(&request, true).unwrap(),
        NlmStatus::Granted
    );
    client.unlock_request(&request.lock).unwrap();
    drop(client);
    server.shutdown().unwrap();
    fs::remove_dir_all(root).unwrap();
}
