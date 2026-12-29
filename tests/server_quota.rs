#![cfg(all(feature = "server", target_os = "linux"))]

use nfs::server::quota::{LinuxQuota, Quota, QuotaProvider, QuotaSubject};
use nfs::server::{LocalFileSystem, Server};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

struct Fixture;

impl QuotaProvider for Fixture {
    fn get_quota(&self, export: &str, account: QuotaSubject) -> io::Result<Option<Quota>> {
        assert_eq!(export, "/vol/data");
        let mut quota = Quota {
            active: true,
            hard_bytes: 10_240,
            soft_bytes: 8192,
            used_bytes: 2049,
            hard_files: 100,
            soft_files: 80,
            used_files: 75,
            space_grace_seconds: 10,
            file_grace_seconds: 20,
        };
        match account {
            QuotaSubject::User(42 | 65534) => {}
            QuotaSubject::Group(43) => quota.active = false,
            QuotaSubject::Group(44) => {
                quota.hard_bytes = 1 << 42;
                quota.used_files = u64::MAX;
            }
            QuotaSubject::User(50) => return Err(io::ErrorKind::PermissionDenied.into()),
            QuotaSubject::User(51) => return Err(io::ErrorKind::Other.into()),
            QuotaSubject::User(52) => return Ok(None),
            _ => panic!("unexpected quota lookup for {account:?}"),
        }
        Ok(Some(quota))
    }
}

fn call(
    address: SocketAddr,
    program: u32,
    version: u32,
    procedure: u32,
    uid: Option<u32>,
    args: &[u8],
) -> Vec<u32> {
    static NEXT: AtomicU32 = AtomicU32::new(10);
    let xid = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut words = vec![xid, 0, 2, program, version, procedure];
    if let Some(uid) = uid {
        words.extend([1, 24, 0, 0, uid, 43, 1, 44]);
    } else {
        words.extend([0, 0]);
    }
    words.extend([0, 0]);
    let mut data: Vec<u8> = words.into_iter().flat_map(u32::to_be_bytes).collect();
    data.extend_from_slice(args);
    let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .write_all(&(0x8000_0000 | data.len() as u32).to_be_bytes())
        .unwrap();
    socket.write_all(&data).unwrap();
    let mut header = [0; 4];
    socket.read_exact(&mut header).unwrap();
    let length = u32::from_be_bytes(header) ^ 0x8000_0000;
    assert!(length <= 256 && length.is_multiple_of(4));
    let mut reply = vec![0; length as usize];
    socket.read_exact(&mut reply).unwrap();
    let words: Vec<_> = reply
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_be_bytes)
        .collect();
    assert_eq!(&words[..2], &[xid, 1]);
    words[2..].to_vec()
}

fn query(path: &str, account: &[u32]) -> Vec<u8> {
    let mut data = (path.len() as u32).to_be_bytes().to_vec();
    data.extend_from_slice(path.as_bytes());
    data.resize(data.len().next_multiple_of(4), 0);
    data.extend(account.iter().flat_map(|word| word.to_be_bytes()));
    data
}

fn getport(server: &Server, version: u32) -> u32 {
    let args: Vec<u8> = [100011, version, 6, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect();
    let reply = call(server.rpcbind_addr().unwrap(), 100000, 2, 3, None, &args);
    assert_eq!(&reply[..4], &[0; 4]);
    reply[4]
}

fn start(enabled: bool, squash: bool) -> Server {
    let builder = Server::builder(LocalFileSystem::new(std::env::temp_dir()).unwrap())
        .export_path("/vol/data")
        .root_squash(squash)
        .read_only(true)
        .rpcbind("127.0.0.1:0".parse().unwrap());
    let builder = if enabled {
        builder.quota(Fixture)
    } else {
        builder
    };
    builder.bind("127.0.0.1:0").unwrap()
}

#[test]
fn discover_and_query_user_and_group_quotas() {
    let server = start(true, true);
    let addr = server.local_addr();
    for version in [1, 2] {
        assert_eq!(getport(&server, version), u32::from(addr.port()));
        assert_eq!(call(addr, 100011, version, 0, None, &[]), [0; 4]);
    }
    // v1 user and v2 typed user, including Linux's NFSv4 relative path.
    for (version, args) in [
        (1, query("/vol/data", &[42])),
        (2, query("vol/data", &[0, 42])),
    ] {
        assert_eq!(
            call(addr, 100011, version, 1, Some(42), &args),
            [0, 0, 0, 0, 1, 1024, 1, 10, 8, 3, 100, 80, 75, 10, 20]
        );
    }
    let primary = query("/vol/data/", &[1, 43]);
    assert_eq!(
        call(addr, 100011, 2, 1, Some(42), &primary),
        [0, 0, 0, 0, 1, 1024, 0, 10, 8, 3, 100, 80, 75, 10, 20]
    );
    assert_eq!(
        call(addr, 100011, 2, 2, Some(42), &primary),
        [0, 0, 0, 0, 2]
    );
    let secondary = query("/vol/data", &[1, 44]);
    assert_eq!(
        call(addr, 100011, 2, 2, Some(42), &secondary),
        [
            0,
            0,
            0,
            0,
            1,
            2048,
            1,
            1 << 31,
            4,
            2,
            100,
            80,
            u32::MAX,
            10,
            20
        ]
    );
    server.shutdown().unwrap();
}

#[test]
fn policy_and_errors_are_checked_before_returning_quota_data() {
    let server = start(true, true);
    let addr = server.local_addr();
    let user = |id| query("/vol/data", &[id]);
    let get = |uid, args: &[u8]| call(addr, 100011, 1, 1, Some(uid), args);
    for (uid, args) in [
        (0, user(42)),
        (0, user(0)),
        (42, user(43)),
        (42, query("/not-exported", &[42])),
        (42, query("/vol/data/../data", &[42])),
        (50, user(50)),
    ] {
        assert_eq!(get(uid, &args), [0, 0, 0, 0, 3]);
    }
    assert_eq!(&get(0, &user(65534))[..5], &[0, 0, 0, 0, 1]);
    assert_eq!(get(51, &user(51)), [0, 0, 0, 5]);
    assert_eq!(get(52, &user(52)), [0, 0, 0, 0, 2]);
    assert_eq!(get(42, &query("/vol/data", &[42, 0])), [0, 0, 0, 4]);
    assert_eq!(call(addr, 100011, 1, 1, None, &user(42)), [1, 1, 5]);
    assert_eq!(
        call(addr, 100011, 2, 1, Some(42), &query("/vol/data", &[1, 45])),
        [0, 0, 0, 0, 3]
    );
    assert_eq!(call(addr, 100011, 2, 3, Some(42), &[]), [0, 0, 0, 3]);
    assert_eq!(call(addr, 100011, 3, 0, None, &[]), [0, 0, 0, 2, 1, 2]);
    server.shutdown().unwrap();

    let server = start(true, false);
    assert_eq!(
        &call(server.local_addr(), 100011, 1, 1, Some(0), &user(42))[..5],
        &[0, 0, 0, 0, 1]
    );
    server.shutdown().unwrap();
}

#[test]
fn no_discovery_or_quota_service_without_a_provider() {
    let server = start(false, true);
    assert_eq!(getport(&server, 1), 0);
    assert_eq!(getport(&server, 2), 0);
    assert_eq!(
        call(server.local_addr(), 100011, 1, 0, None, &[]),
        [0, 0, 0, 1]
    );
    server.shutdown().unwrap();
}

#[test]
fn quota_policy_applies_per_export_and_refreshes_after_reload() {
    use nfs::server::{ClientRule, Export, ExportPolicy};
    let make_rule = |selector: &str| {
        ClientRule::new(
            selector,
            ExportPolicy {
                all_squash: true,
                anonuid: 42,
                anongid: 43,
                require_reserved_port: false,
                ..ExportPolicy::default()
            },
        )
        .unwrap()
    };
    let export = Export::new(
        "/vol/data",
        LocalFileSystem::new(std::env::temp_dir()).unwrap(),
        vec![make_rule("127.0.0.0/8")],
    );
    let server = Server::from_exports(vec![export.clone()])
        .unwrap()
        .quota(Fixture)
        .bind("127.0.0.1:0")
        .unwrap();
    let get = |kind, id| {
        call(
            server.local_addr(),
            100011,
            2,
            1,
            Some(0),
            &query("/vol/data", &[kind, id]),
        )
    };
    assert_eq!(&get(0, 42)[..5], &[0, 0, 0, 0, 1]);
    assert_eq!(get(0, 0), [0, 0, 0, 0, 3]);
    assert_eq!(get(1, 44), [0, 0, 0, 0, 3]);
    server
        .reload_exports(vec![export.with_rules(vec![make_rule("192.0.2.*")])])
        .unwrap();
    assert_eq!(get(0, 42), [0, 0, 0, 0, 3]);
    server.shutdown().unwrap();
}

#[test]
fn linux_quota_registers_only_named_directories() {
    let path = std::env::temp_dir();
    let mut provider = LinuxQuota::new("/one", &path).unwrap();
    provider.add_export("/two", &path).unwrap();
    assert!(provider.add_export("/one", &path).is_err());
    assert!(provider.add_export("/../three", &path).is_err());
    assert!(
        provider
            .add_export("/three", std::env::current_exe().unwrap())
            .is_err()
    );
    assert_eq!(
        provider
            .get_quota("/unknown", QuotaSubject::User(42))
            .unwrap(),
        None
    );
}

#[test]
#[ignore = "set NFS_TEST_QUOTA_ROOT to a disposable Linux directory with active user and group quotas"]
fn linux_user_and_group_accounting() {
    let path = std::path::PathBuf::from(std::env::var_os("NFS_TEST_QUOTA_ROOT").unwrap());
    let provider = LinuxQuota::new("/export", &path).unwrap();
    let server = Server::builder(LocalFileSystem::new(&path).unwrap())
        .quota(provider)
        .bind("127.0.0.1:0")
        .unwrap();
    let file = path.join(format!("nfs-quota-{}", std::process::id()));
    let mut fd = std::fs::File::create_new(&file).unwrap();
    fd.write_all(&[7; 8192]).unwrap();
    fd.sync_all().unwrap();
    std::os::unix::fs::chown(&file, Some(42), Some(43)).unwrap();
    for account in [[0, 42], [1, 43]] {
        let reply = call(
            server.local_addr(),
            100011,
            2,
            2,
            Some(42),
            &query("/export", &account),
        );
        assert_eq!(&reply[..7], &[0, 0, 0, 0, 1, 1024, 1]);
        assert!(reply[9] >= 8);
        assert!(reply[12] >= 1);
    }
    std::fs::remove_file(file).unwrap();
    server.shutdown().unwrap();
}

#[test]
#[ignore = "requires a disposable Linux filesystem with user and group quotas"]
fn linux_limits_preserve_usage() -> io::Result<()> {
    use nfs::quota::QuotaUpdate;
    let root = std::path::PathBuf::from(std::env::var_os("NFS_TEST_QUOTA_ROOT").unwrap());
    let provider = LinuxQuota::new("/export", &root)?;
    let file = root.join(format!("nfs-limits-{}", std::process::id()));
    let mut fd = std::fs::File::create_new(&file)?;
    fd.write_all(&[42; 8192])?;
    fd.sync_all()?;
    std::os::unix::fs::chown(&file, Some(88), Some(89))?;
    for account in [QuotaSubject::User(88), QuotaSubject::Group(89)] {
        let before = provider.get_quota("/export", account)?.unwrap();
        let limits = Quota {
            hard_bytes: 1024 * 1024,
            soft_bytes: 512 * 1024,
            hard_files: 32,
            soft_files: 16,
            ..Default::default()
        };
        let after = provider
            .set_quota("/export", account, QuotaUpdate::Limits(limits), true)?
            .unwrap();
        assert_eq!(
            (
                after.hard_bytes,
                after.soft_bytes,
                after.hard_files,
                after.soft_files
            ),
            (1024 * 1024, 512 * 1024, 32, 16)
        );
        assert!(after.used_bytes >= 8192 && after.used_files >= 1);
        assert_eq!(
            (after.used_bytes, after.used_files),
            (before.used_bytes, before.used_files)
        );
        provider.set_quota("/export", account, QuotaUpdate::Limits(before), true)?;
    }
    std::fs::remove_file(file)
}

#[cfg(feature = "blocking")]
#[test]
fn quota_client_auth_and_legacy_queries() -> nfs::Result<()> {
    use nfs::quota::{Client, Options, QuotaUpdate};
    let server = Server::builder(LocalFileSystem::new(std::env::temp_dir())?)
        .export_path("/vol/data")
        .root_squash(false)
        .writable_quota(Fixture, "root@NFS.TEST")
        .bind("127.0.0.1:0")?;
    for legacy_v1 in [false, true] {
        let mut client = Client::connect(
            server.local_addr(),
            Options {
                auth: nfs::Auth::sys(nfs::AuthSys::new("test", 0, 0, vec![])),
                legacy_v1,
                ..Default::default()
            },
        )?;
        let user = QuotaSubject::User(42);
        let q = client.get_quota("/vol/data", user, false)?.unwrap();
        assert_eq!((q.used_bytes, q.soft_bytes), (3072, 8192));
        assert_eq!(
            client.get_quota("vol/data", QuotaSubject::User(52), false)?,
            None
        );
        let group = client.get_quota("/vol/data", QuotaSubject::Group(43), true);
        if legacy_v1 {
            assert!(group.is_err());
        } else {
            assert_eq!(group?, None);
        }
        assert!(
            client
                .set_quota("/vol/data", user, QuotaUpdate::Limits(q), false)
                .unwrap_err()
                .is_permission_denied()
        );
        for bytes in [1, 1 << 42] {
            assert!(matches!(
                client.set_quota(
                    "/vol/data",
                    user,
                    QuotaUpdate::Limits(Quota {
                        hard_bytes: bytes,
                        ..q
                    }),
                    false
                ),
                Err(nfs::Error::Protocol(_))
            ));
        }
    }
    server.shutdown()
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn quota_client_udp() -> nfs::Result<()> {
    use nfs::quota::{AsyncClient, Options};
    let server = Server::builder(LocalFileSystem::new(std::env::temp_dir())?)
        .export_path("/vol/data")
        .udp(true)
        .quota(Fixture)
        .bind("127.0.0.1:0")?;
    let mut client = AsyncClient::connect(
        server.local_addr(),
        Options {
            auth: nfs::Auth::sys(nfs::AuthSys::new("test", 42, 44, vec![])),
            transport: nfs::v3::Transport::Udp,
            ..Default::default()
        },
    )
    .await?;
    let record = client
        .get_quota("vol/data", QuotaSubject::Group(44), true)
        .await?
        .unwrap();
    assert_eq!(record.hard_bytes, 1 << 42);
    assert!(
        client
            .get_quota("/vol/data", QuotaSubject::User(123), false)
            .await
            .unwrap_err()
            .is_permission_denied()
    );
    server.shutdown()
}
