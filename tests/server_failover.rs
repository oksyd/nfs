#![cfg(all(target_os = "linux", feature = "server"))]

use nfs::server::{LocalFileSystem, Server, failover::Standby};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct Fixture(PathBuf);

impl Fixture {
    fn new(parent: impl AsRef<std::path::Path>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = parent.as_ref().join(format!(
            "nfs-standby-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn contention_is_nonblocking_and_volatile_handles_are_rejected() {
    let state = Fixture::new(std::env::temp_dir());
    let export = Fixture::new(std::env::temp_dir());
    let standby = Standby::new(&state.0).unwrap();
    let lock = fs::File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(state.0.join("lock"))
        .unwrap();
    lock.try_lock().unwrap();
    assert!(
        standby
            .try_activate("127.0.0.1:0", |_| panic!("standby opened backend"))
            .unwrap()
            .is_none()
    );
    drop(lock);
    let result = standby.try_activate("127.0.0.1:0", |_| {
        Ok(Server::builder(LocalFileSystem::new(&export.0)?))
    });
    assert!(
        matches!(result, Err(nfs::Error::Protocol(message)) if message.contains("persistent file handles"))
    );
    assert!(!state.0.join("active-epoch").exists());
    let server = Server::builder(LocalFileSystem::new(&export.0).unwrap())
        .bind("127.0.0.1:0")
        .unwrap();
    assert_eq!(server.active_epoch().unwrap(), None);
    server.shutdown().unwrap();
}

#[test]
fn replaced_or_missing_shared_state_is_not_recreated() {
    let fixture = Fixture::new(std::env::temp_dir());
    let state = fixture.0.join("shared");
    assert!(Standby::new(&state).is_err());
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let standby = Standby::new(&state).unwrap();
    fs::rename(&state, fixture.0.join("lost")).unwrap();
    assert!(standby.try_activate("127.0.0.1:0", |_| panic!()).is_err());
    assert!(!state.exists());
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    assert!(standby.try_activate("127.0.0.1:0", |_| panic!()).is_err());
}

#[cfg(feature = "blocking")]
mod live {
    use super::*;
    use nfs::v3::nlm::NlmClient;
    use nfs::v3::{NlmLock, NlmLockRequest, NlmStatus, Transport};
    use std::net::SocketAddr;
    use std::path::Path;
    use std::process::{Child, Command};
    use std::time::{Duration, Instant};

    const TIMEOUT: Duration = Duration::from_secs(10);
    const POLL: Duration = Duration::from_millis(20);

    fn run_node(root: &Path, name: &str) {
        let standby = Standby::new(root.join("state")).unwrap();
        let start = Instant::now();
        let mut announced = false;
        loop {
            assert!(start.elapsed() < TIMEOUT * 3);
            let server = standby
                .try_activate("127.0.0.1:0", |handles| {
                    let fs = LocalFileSystem::with_persistent_handles(root.join("data"), handles)?;
                    Ok(Server::builder(fs).root_squash(false))
                })
                .unwrap();
            if let Some(server) = server {
                let epoch = server.active_epoch().unwrap().unwrap();
                fs::write(
                    root.join(format!("{name}-active-{epoch}")),
                    server.local_addr().to_string(),
                )
                .unwrap();
                while !root.join(format!("{name}-stop")).exists() {
                    if server.active_epoch().is_err() {
                        assert!(server.wait().is_err());
                        return;
                    }
                    assert!(start.elapsed() < TIMEOUT * 3);
                    std::thread::sleep(POLL);
                }
                server.shutdown().unwrap();
                return;
            }
            if !announced {
                fs::write(root.join(format!("{name}-standby")), b"waiting").unwrap();
                announced = true;
            }
            std::thread::sleep(POLL);
        }
    }

    struct Node(Child);

    impl Node {
        fn start(root: &Path, name: &str) -> Self {
            Self(
                Command::new(std::env::current_exe().unwrap())
                    .args(["--ignored", "--exact", "live::takeover", "--nocapture"])
                    .env("NFS_TEST_NODE_ROOT", root)
                    .env("NFS_TEST_NODE_NAME", name)
                    .spawn()
                    .unwrap(),
            )
        }

        fn wait_for(&mut self, path: PathBuf) -> String {
            let start = Instant::now();
            loop {
                if let Ok(value) = fs::read_to_string(&path)
                    && !value.is_empty()
                {
                    return value;
                }
                assert!(self.0.try_wait().unwrap().is_none(), "node exited early");
                assert!(start.elapsed() < TIMEOUT, "timeout waiting for {path:?}");
                std::thread::sleep(POLL);
            }
        }

        fn wait_for_stop(&mut self) {
            let start = Instant::now();
            loop {
                if let Some(status) = self.0.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                assert!(start.elapsed() < TIMEOUT);
                std::thread::sleep(POLL);
            }
        }
    }

    impl Drop for Node {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub(super) fn locks(address: SocketAddr) -> NlmClient {
        NlmClient::connect(
            address,
            nfs::AuthSys::new("test", 0, 0, vec![]),
            Some(Duration::from_secs(2)),
            Transport::Tcp,
        )
        .unwrap()
    }

    #[test]
    #[ignore = "requires Linux CAP_DAC_READ_SEARCH and NFS_TEST_FAILOVER_ROOT on tmpfs"]
    fn takeover() {
        if let Ok(name) = std::env::var("NFS_TEST_NODE_NAME") {
            return run_node(
                Path::new(&std::env::var("NFS_TEST_NODE_ROOT").unwrap()),
                &name,
            );
        }
        let fixture = Fixture::new(std::env::var_os("NFS_TEST_FAILOVER_ROOT").unwrap());
        let root = &fixture.0;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("state"))
            .unwrap();
        fs::create_dir(root.join("data")).unwrap();
        fs::write(root.join("data/file"), b"takeover").unwrap();
        let mut first = Node::start(root, "a");
        let address: SocketAddr = first.wait_for(root.join("a-active-1")).parse().unwrap();
        let mut second = Node::start(root, "b");
        second.wait_for(root.join("b-standby"));
        let mut client = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
            .nfs_port(address.port())
            .mount_port(address.port())
            .timeout(Some(Duration::from_secs(2)))
            .connect()
            .unwrap();
        let mut request = NlmLockRequest {
            lock: NlmLock {
                caller_name: "127.0.0.1".into(),
                file_handle: client.file_handle("/file").unwrap(),
                owner: b"handoff".to_vec(),
                process_id: 77,
                offset: 0,
                length: 0,
            },
            exclusive: true,
            block: false,
            reclaim: false,
            monitor_state: 1,
        };
        assert_eq!(
            locks(address).lock_request(&request, true).unwrap(),
            NlmStatus::Granted
        );
        let identity_path = root.join("state/protocol/v4-server-identity");
        let identity = fs::read(&identity_path).unwrap();
        assert!(!root.join("b-active-2").exists());
        first.0.kill().unwrap();
        first.0.wait().unwrap();
        let address = second.wait_for(root.join("b-active-2")).parse().unwrap();
        assert_eq!(fs::read(&identity_path).unwrap(), identity);
        let mut nlm = locks(address);
        assert_eq!(
            nlm.lock_request(&request, true).unwrap(),
            NlmStatus::DeniedGracePeriod
        );
        request.reclaim = true;
        assert_eq!(
            nlm.lock_request(&request, true).unwrap(),
            NlmStatus::Granted
        );
        nlm.unlock_request(&request.lock).unwrap();
        let mut third = Node::start(root, "c");
        third.wait_for(root.join("c-standby"));
        fs::write(root.join("b-stop"), []).unwrap();
        second.wait_for_stop();
        let address: SocketAddr = third.wait_for(root.join("c-active-3")).parse().unwrap();
        assert_eq!(fs::read(&identity_path).unwrap(), identity);
        fs::rename(root.join("state/lock"), root.join("state/detached-lock")).unwrap();
        third.wait_for_stop();
        assert!(std::net::TcpStream::connect_timeout(&address, POLL).is_err());
        let result =
            Standby::new(root.join("state"))
                .unwrap()
                .try_activate("127.0.0.1:0", |handles| {
                    Ok(Server::builder(LocalFileSystem::with_persistent_handles(
                        root.join("data"),
                        handles,
                    )?))
                });
        assert!(
            result.is_err(),
            "a replacement lock must not start another service"
        );
    }
}

#[test]
fn multi_export_recovery_rejects_volatile_roots() {
    let state = Fixture::new(std::env::temp_dir());
    let data = Fixture::new(std::env::temp_dir());
    let build = || {
        Server::from_exports(vec![nfs::server::Export::new(
            "/public",
            LocalFileSystem::new(&data.0).unwrap(),
            vec!["*(ro,insecure)".parse().unwrap()],
        )])
        .unwrap()
    };
    assert!(
        build()
            .state_directory(state.0.join("recovery"))
            .bind("127.0.0.1:0")
            .is_err()
    );
    assert!(
        Standby::new(&state.0)
            .unwrap()
            .try_activate("127.0.0.1:0", |_| Ok(build()))
            .is_err()
    );
    assert!(!state.0.join("active-epoch").exists());
}

#[cfg(all(feature = "blocking", feature = "protocol"))]
mod tables {
    use super::*;
    use nfs::server::{
        Export,
        distributed::{Config, DataServer},
    };
    use nfs::v3::protocol::{FileHandle, Nfs3Client};

    fn files() -> Fixture {
        let root = Fixture::new(std::env::var_os("NFS_TEST_FAILOVER_ROOT").unwrap());
        for name in ["a", "b", "state"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.0.join(name))
                .unwrap();
            fs::write(root.0.join(name).join("same"), name).unwrap();
        }
        root
    }
    fn table(root: &Fixture, persistent: bool) -> Vec<Export> {
        ["a", "b"]
            .into_iter()
            .map(|name| {
                let data = root.0.join(name);
                let fs = if persistent {
                    LocalFileSystem::with_persistent_handles(
                        data,
                        root.0.join("state").join(format!("handles-{name}")),
                    )
                    .unwrap()
                } else {
                    LocalFileSystem::new(data).unwrap()
                };
                Export::new(
                    format!("/share/{name}"),
                    fs,
                    vec!["127.0.0.1(rw,insecure,no_root_squash)".parse().unwrap()],
                )
            })
            .collect()
    }
    fn handle(server: &Server, name: &str) -> FileHandle {
        let port = server.local_addr().port();
        let mut client = nfs::v3::blocking::Client::builder("127.0.0.1", format!("/share/{name}"))
            .nfs_port(port)
            .mount_port(port)
            .connect()
            .unwrap();
        client.file_handle("/same").unwrap()
    }
    fn rpc(server: &Server) -> Nfs3Client {
        Nfs3Client::connect(server.local_addr(), nfs::AuthSys::current()).unwrap()
    }
    #[test]
    #[ignore = "requires CAP_DAC_READ_SEARCH and a native handle filesystem"]
    fn durable_table_preserves_handles_and_rechecks_authorization() {
        let root = files();
        let mut unsafe_entries = table(&root, true);
        unsafe_entries.push(Export::new(
            "/bad",
            LocalFileSystem::new(root.0.join("state")).unwrap(),
            vec!["*(ro,insecure)".parse().unwrap()],
        ));
        assert!(
            Server::from_exports(unsafe_entries)
                .unwrap()
                .bind("127.0.0.1:0")
                .is_err()
        );
        let dir = root.0.join("state/protocol");
        let start = |entries| {
            Server::from_exports(entries)
                .unwrap()
                .state_directory(&dir)
                .bind("127.0.0.1:0")
        };
        let first = start(table(&root, true)).unwrap();
        let a = handle(&first, "a");
        let b = handle(&first, "b");
        assert_ne!(a, b);
        first.shutdown().unwrap();
        fs::rename(root.0.join("a/same"), root.0.join("a/renamed")).unwrap();
        let mut entries = table(&root, true);
        entries.reverse();
        let second = start(entries.clone()).unwrap();
        let mut client = rpc(&second);
        assert_eq!(client.read(&b, 0, 32).unwrap().data, b"b");
        assert_eq!(client.read(&a, 0, 32).unwrap().data, b"a");
        let mut forged = a.as_bytes().to_vec();
        forged[..16].copy_from_slice(&b.as_bytes()[..16]);
        assert!(client.getattr(&FileHandle::new(forged).unwrap()).is_err());
        assert!(second.reload_exports(vec![entries[0].clone()]).is_err());
        entries[1] = entries[1]
            .clone()
            .with_rules(vec!["192.0.2.1(ro,insecure)".parse().unwrap()]);
        second.reload_exports(entries).unwrap();
        assert!(client.getattr(&a).is_err());
        assert_eq!(client.read(&b, 0, 32).unwrap().data, b"b");
        drop(client);
        second.shutdown().unwrap();
        let mut entries = table(&root, true);
        entries.pop();
        assert!(start(entries).is_err());
        assert!(
            Server::builder(LocalFileSystem::new(root.0.join("a")).unwrap())
                .state_directory(&dir)
                .bind("127.0.0.1:0")
                .is_err()
        );
        fs::remove_file(dir.join("export-roots.xdr")).unwrap();
        assert!(start(table(&root, true)).is_err());
    }

    #[test]
    #[ignore = "requires CAP_DAC_READ_SEARCH and a native handle filesystem"]
    fn multi_export_handoff_preserves_opaque_handles() {
        let root = files();
        let standby = Standby::new(root.0.join("state")).unwrap();
        let first = standby
            .try_activate("127.0.0.1:0", |_| Server::from_exports(table(&root, true)))
            .unwrap()
            .unwrap();
        let a = handle(&first, "a");
        let b = handle(&first, "b");
        use nfs::v3::{NlmLock, NlmLockRequest, NlmStatus};
        let mut request = NlmLockRequest {
            lock: NlmLock {
                caller_name: "127.0.0.1".into(),
                file_handle: a.clone(),
                owner: b"two-exports".to_vec(),
                process_id: 222,
                offset: 0,
                length: 1,
            },
            exclusive: true,
            block: false,
            reclaim: false,
            monitor_state: 1,
        };
        assert_eq!(
            live::locks(first.local_addr())
                .lock_request(&request, true)
                .unwrap(),
            NlmStatus::Granted
        );
        assert!(
            standby
                .try_activate("127.0.0.1:0", |_| panic!())
                .unwrap()
                .is_none()
        );
        first.shutdown().unwrap();
        let second = standby
            .try_activate("127.0.0.1:0", |_| {
                let mut entries = table(&root, true);
                entries.reverse();
                Server::from_exports(entries)
            })
            .unwrap()
            .unwrap();
        assert_eq!(second.active_epoch().unwrap(), Some(2));
        let mut nlm = live::locks(second.local_addr());
        assert_eq!(
            nlm.lock_request(&request, true).unwrap(),
            NlmStatus::DeniedGracePeriod
        );
        request.reclaim = true;
        assert_eq!(
            nlm.lock_request(&request, true).unwrap(),
            NlmStatus::Granted
        );
        nlm.unlock_request(&request.lock).unwrap();
        let mut client = rpc(&second);
        assert_eq!(client.read(&a, 0, 32).unwrap().data, b"a");
        assert_eq!(client.read(&b, 0, 32).unwrap().data, b"b");
        drop(client);
        second.shutdown().unwrap();
    }

    #[test]
    #[ignore = "requires CAP_DAC_READ_SEARCH and a native handle filesystem"]
    fn distributed_table_enforces_data_server_rules() {
        let root = files();
        let control = root.0.join("control");
        let id = [11; 16];
        let mut entries = table(&root, false);
        entries.reverse();
        let ds = Server::from_exports(entries.clone())
            .unwrap()
            .distributed_pnfs(Config::data(&control, id))
            .bind("127.0.0.1:0")
            .unwrap();
        let mds = Server::from_exports(table(&root, false))
            .unwrap()
            .distributed_pnfs(Config::metadata(
                &control,
                vec![DataServer {
                    id,
                    address: ds.local_addr(),
                }],
            ))
            .bind("127.0.0.1:0")
            .unwrap();
        let mut client = nfs::v4::blocking::Client::builder("127.0.0.1")
            .port(mds.local_addr().port())
            .initial_path("/share/a")
            .timeout(Some(std::time::Duration::from_secs(5)))
            .connect()
            .unwrap();
        assert_eq!(client.read_pnfs_range("/share/a/same", 0, 1).unwrap(), b"a");
        assert_eq!(client.read_pnfs_range("/share/b/same", 0, 1).unwrap(), b"b");
        client.write_pnfs_at("/share/b/same", 0, b"new").unwrap();
        assert_eq!(fs::read(root.0.join("b/same")).unwrap(), b"new");
        entries[0] = entries[0].clone().with_rules(vec![
            "127.0.0.1(ro,insecure,no_root_squash)".parse().unwrap(),
        ]);
        ds.reload_exports(entries.clone()).unwrap();
        assert!(client.write_pnfs_at("/share/b/same", 0, b"BAD").is_err());
        assert_eq!(fs::read(root.0.join("b/same")).unwrap(), b"new");
        entries[0] = entries[0]
            .clone()
            .with_rules(vec!["192.0.2.1(ro,insecure)".parse().unwrap()]);
        ds.reload_exports(entries).unwrap();
        assert!(client.read_pnfs_range("/share/b/same", 0, 1).is_err());
        assert_eq!(client.read_pnfs_range("/share/a/same", 0, 1).unwrap(), b"a");
        client.shutdown().unwrap();
        mds.shutdown().unwrap();
        ds.shutdown().unwrap();
    }
}
