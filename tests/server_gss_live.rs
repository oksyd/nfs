//! Run inside the disposable docker/kerberos realm with --ignored.
#![cfg(all(
    feature = "server",
    feature = "kerberos",
    feature = "blocking",
    target_os = "linux"
))]

use nfs::rpcsec_gss::{GssConfig, GssService};
use nfs::server::{Credentials, GssServerConfig, LocalFileSystem, Server};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::Duration;

#[test]
#[ignore = "requires a disposable MIT KDC, root credential cache, and NFS keytab"]
fn kerberos_acceptor_all_services_both_nfs_versions() -> nfs::Result<()> {
    let path = std::env::temp_dir().join(format!("nfs-server-gss-{}", std::process::id()));
    fs::create_dir(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o777))?;
    let config = GssServerConfig::kerberos(
        "nfs@nfs-kerberos.test",
        Some(std::path::Path::new("/etc/krb5.keytab")),
        |principal: &str| {
            if principal != "root@NFS.TEST" {
                return Err(nfs::Error::Protocol("unmapped Kerberos principal".into()));
            }
            Ok(Credentials {
                uid: 12345,
                gid: 23456,
                groups: vec![34567],
            })
        },
    )?;
    let server = Server::builder(LocalFileSystem::new(&path)?)
        .rpcsec_gss(config)
        .root_squash(false)
        .bind("127.0.0.1:0")?;
    let port = server.local_addr().port();
    for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
        eprintln!("NFSv3 {service:?}: connect");
        let auth = || GssConfig::kerberos("nfs@nfs-kerberos.test", service);
        let mut three = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
            .nfs_port(port)
            .mount_port(port)
            .gss_auth(auth()?)
            .timeout(Some(Duration::from_secs(5)))
            .connect()?;
        let name = format!("/gss-v3-{}", service as u32);
        let data: Vec<u8> = (0..150_017).map(|n| (n % 251) as u8).collect();
        eprintln!("NFSv3 {service:?}: write");
        three.write(&name, &data)?;
        eprintln!("NFSv3 {service:?}: read");
        assert_eq!(three.read(&name)?, data);
        let metadata = fs::metadata(path.join(&name[1..]))?;
        assert_eq!((metadata.uid(), metadata.gid()), (12345, 23456));
        three.remove(&name)?;
        three.unmount()?;
        eprintln!("NFSv4 {service:?}: connect");
        let mut four = nfs::v4::blocking::Client::builder("127.0.0.1")
            .port(port)
            .initial_path("/export")
            .gss_auth(auth()?)
            .machine_credentials(service != GssService::None)
            .max_minor_version(if service == GssService::Integrity {
                1
            } else {
                2
            })
            .automatic_lease_renewal(true)
            .session_slots(2)
            .read_size(32768)
            .timeout(Some(Duration::from_secs(5)))
            .connect()?;
        let name = format!("/export/gss-v4-{}", service as u32);
        eprintln!("NFSv4 {service:?}: write");
        four.write(&name, &data)?;
        eprintln!("NFSv4 {service:?}: read");
        assert_eq!(four.read(&name)?, data);
        assert_eq!(four.session_slots(), 2);
        assert_eq!(
            matches!(
                four.state_protection(),
                nfs::v4::StateProtection::MachineCredentials(_)
            ),
            service != GssService::None
        );
        assert!(four.set_ssv(vec![0; 32], vec![0; 32]).is_err());
        four.reconnect()?;
        assert_eq!(four.read_range_parallel(&name, 0, data.len() as u64)?, data);
        let metadata = fs::metadata(path.join(format!("gss-v4-{}", service as u32)))?;
        assert_eq!((metadata.uid(), metadata.gid()), (12345, 23456));
        four.remove(&name)?;
        eprintln!("NFSv4 {service:?}: shutdown");
        four.shutdown()?;
    }
    // GSS-only exports must never fall back to a client-supplied AUTH_SYS UID.
    assert!(
        nfs::v4::blocking::Client::builder("127.0.0.1")
            .port(port)
            .initial_path("/export")
            .timeout(Some(Duration::from_secs(2)))
            .connect()
            .is_err()
    );
    server.shutdown()?;
    fs::remove_dir_all(path)?;
    Ok(())
}

#[test]
#[ignore = "requires the disposable MIT Kerberos realm"]
fn kerberos_rejects_unmapped_principals_and_disallowed_services() -> nfs::Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let path = std::env::temp_dir().join(format!("nfs-gss-policy-{}", std::process::id()));
    fs::create_dir(&path)?;
    let called = Arc::new(AtomicBool::new(false));
    let observed = called.clone();
    let config = GssServerConfig::kerberos(
        "nfs@nfs-kerberos.test",
        Some(std::path::Path::new("/etc/krb5.keytab")),
        move |principal: &str| {
            assert_eq!(principal, "root@NFS.TEST");
            observed.store(true, Ordering::SeqCst);
            Err(nfs::Error::Protocol(
                "principal has no local account".into(),
            ))
        },
    )?
    .services([GssService::Privacy])?;
    let server = Server::builder(LocalFileSystem::new(&path)?)
        .rpcsec_gss(config)
        .bind("127.0.0.1:0")?;
    let connect = |service| {
        nfs::v4::blocking::Client::builder("127.0.0.1")
            .port(server.local_addr().port())
            .initial_path("/export")
            .gss_auth(GssConfig::kerberos("nfs@nfs-kerberos.test", service).unwrap())
            .timeout(Some(Duration::from_secs(3)))
            .connect()
    };
    assert!(connect(GssService::Integrity).is_err());
    assert!(!called.load(Ordering::SeqCst));
    assert!(connect(GssService::Privacy).is_err());
    assert!(called.load(Ordering::SeqCst));
    server.shutdown()?;
    fs::remove_dir_all(path)?;
    Ok(())
}

#[test]
#[ignore = "requires the disposable MIT Kerberos realm"]
fn security_flavors_match_export_discovery_and_data_access() -> nfs::Result<()> {
    use nfs::server::Export;
    use nfs::v4::{RpcGssService, SecInfo};
    let service = "nfs@nfs-kerberos.test";
    let config = GssServerConfig::kerberos(
        service,
        Some(std::path::Path::new("/etc/krb5.keytab")),
        |name: &str| {
            assert_eq!(name, "root@NFS.TEST");
            Ok(Credentials {
                uid: 12345,
                gid: 23456,
                groups: vec![],
            })
        },
    )?
    .require_gss(false);
    let root = std::env::temp_dir().join(format!("nfs-secinfo-{}", std::process::id()));
    for name in ["public", "private"] {
        fs::create_dir_all(root.join(name))?;
        fs::write(root.join(name).join("test"), name)?;
    }
    let text = format!(
        "/public={0}/public *(ro,insecure,sec=sys)\n/private={0}/private *(ro,insecure,sec=krb5p)",
        root.display()
    );
    let server = Server::from_exports(Export::parse(&text)?)?
        .rpcsec_gss(config)
        .bind("127.0.0.1:0")?;
    let port = server.local_addr().port();
    let v4 = || {
        nfs::v4::blocking::Client::builder("127.0.0.1")
            .port(port)
            .timeout(Some(Duration::from_secs(4)))
    };
    let mut sys = v4().initial_path("/public").connect()?;
    assert_eq!(sys.secinfo("/public")?, [SecInfo::AuthSys]);
    assert_eq!(sys.secinfo_current("/public")?, [SecInfo::AuthSys]);
    let flavors = sys.secinfo("/private")?;
    assert!(matches!(
        &flavors[..],
        [SecInfo::RpcSecGss {
            service: RpcGssService::Privacy,
            ..
        }]
    ));
    assert!(sys.read("/private/test").is_err());
    assert_eq!(sys.read("/public/test")?, b"public");
    sys.shutdown()?;
    for level in [GssService::Integrity, GssService::Privacy] {
        let auth = || GssConfig::kerberos(service, level);
        let result = v4().initial_path("/private").gss_auth(auth()?).connect();
        let v3 = nfs::v3::blocking::Client::builder("127.0.0.1", "/private")
            .mount_port(port)
            .nfs_port(port)
            .gss_auth(auth()?)
            .timeout(Some(Duration::from_secs(4)))
            .connect();
        if level == GssService::Integrity {
            assert!(
                result
                    .and_then(|mut client| client.read("/private/test"))
                    .is_err()
            );
            assert!(v3.and_then(|mut client| client.read("/test")).is_err());
        } else {
            let mut client = result?;
            assert_eq!(client.secinfo_current("/private")?, flavors);
            assert_eq!(client.read("/private/test")?, b"private");
            assert!(client.read("/public/test").is_err());
            client.shutdown()?;
            assert_eq!(v3?.read("/test")?, b"private");
        }
    }
    server.shutdown()?;
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
#[ignore = "requires the disposable MIT Kerberos realm"]
fn protected_quota_administration() -> nfs::Result<()> {
    use nfs::quota::{Client, Options, Quota, QuotaSubject, QuotaUpdate};
    use nfs::server::quota::QuotaProvider;
    use std::io;
    use std::sync::Mutex;
    struct Records(Mutex<Quota>);
    impl QuotaProvider for Records {
        fn get_quota(&self, _: &str, _: QuotaSubject) -> io::Result<Option<Quota>> {
            Ok(Some(*self.0.lock().unwrap()))
        }
        fn set_quota(
            &self,
            export: &str,
            account: QuotaSubject,
            update: QuotaUpdate,
            active: bool,
        ) -> io::Result<Option<Quota>> {
            assert_eq!(export, "/export");
            assert_eq!(account, QuotaSubject::Group(45));
            assert!(active);
            let QuotaUpdate::Limits(q) = update else {
                panic!("expected limits")
            };
            let mut state = self.0.lock().unwrap();
            state.hard_bytes = q.hard_bytes;
            state.soft_files = q.soft_files;
            Ok(Some(*state))
        }
    }
    let name = "nfs@nfs-kerberos.test";
    for (admin, squash, read_only, service, allowed) in [
        ("root@NFS.TEST", false, false, GssService::Integrity, true),
        ("root@NFS.TEST", false, false, GssService::Privacy, true),
        ("root@NFS.TEST", false, false, GssService::None, false),
        ("other@NFS.TEST", false, false, GssService::Privacy, false),
        ("root@NFS.TEST", true, false, GssService::Privacy, false),
        ("root@NFS.TEST", false, true, GssService::Privacy, false),
    ] {
        let config = GssServerConfig::kerberos(
            name,
            Some(std::path::Path::new("/etc/krb5.keytab")),
            |p: &str| {
                assert_eq!(p, "root@NFS.TEST");
                Ok(Credentials {
                    uid: 0,
                    gid: 45,
                    groups: Vec::new(),
                })
            },
        )?;
        let server = Server::builder(LocalFileSystem::new(std::env::temp_dir())?)
            .rpcsec_gss(config)
            .root_squash(squash)
            .read_only(read_only)
            .writable_quota(
                Records(Mutex::new(Quota {
                    used_files: 11,
                    active: true,
                    ..Default::default()
                })),
                admin,
            )
            .bind("127.0.0.1:0")?;
        let mut client = Client::connect(
            server.local_addr(),
            Options {
                auth: nfs::Auth::Gss(GssConfig::kerberos(name, service)?),
                ..Default::default()
            },
        )?;
        let group = QuotaSubject::Group(45);
        let limits = QuotaUpdate::Limits(Quota {
            hard_bytes: 1 << 30,
            soft_files: 100,
            ..Default::default()
        });
        let result = client.set_quota("/export", group, limits, true);
        if allowed {
            let record = result?.unwrap();
            assert_eq!(
                (record.hard_bytes, record.soft_files, record.used_files),
                (1 << 30, 100, 11)
            );
            assert_eq!(client.get_quota("/export", group, true)?, Some(record));
        } else {
            assert!(result.unwrap_err().is_permission_denied());
            assert_eq!(
                client
                    .get_quota("/export", group, true)?
                    .unwrap()
                    .hard_bytes,
                0
            );
        }
        server.shutdown()?;
    }
    Ok(())
}

#[test]
#[ignore = "requires disposable docker/kerberos KDC, root cache, and NFS keytab"]
fn managed_gss_callbacks_recall_delegations() -> nfs::Result<()> {
    managed_callbacks(false)
}

#[test]
#[ignore = "requires a disposable MIT KDC with the NFS service credential cache and keytab"]
fn managed_gss_direct_callbacks_recall_delegations() -> nfs::Result<()> {
    // Run the two roles under a service ticket in an isolated child so this
    // test cannot change other tests' default credential cache.
    if std::env::var_os("NFS_TEST_MANAGED_DIRECT_CHILD").is_some() {
        return managed_callbacks(true);
    }
    let path =
        std::env::temp_dir().join(format!("nfs-managed-direct-{}.ccache", std::process::id()));
    let cache = format!("FILE:{}", path.display());
    let status = std::process::Command::new("kinit")
        .args([
            "-c",
            &cache,
            "-kt",
            "/etc/krb5.keytab",
            "nfs/nfs-kerberos.test@NFS.TEST",
        ])
        .status()?;
    assert!(status.success());
    let result = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--ignored",
            "--exact",
            "managed_gss_direct_callbacks_recall_delegations",
        ])
        .env("NFS_TEST_MANAGED_DIRECT_CHILD", "1")
        .env("KRB5CCNAME", cache)
        .status();
    let _ = fs::remove_file(path);
    assert!(result?.success());
    Ok(())
}

fn managed_callbacks(direct: bool) -> nfs::Result<()> {
    let principal = if direct {
        "nfs/nfs-kerberos.test@NFS.TEST"
    } else {
        "root@NFS.TEST"
    };
    let path =
        std::env::temp_dir().join(format!("nfs-callback-gss-{direct}-{}", std::process::id()));
    fs::create_dir(&path)?;
    fs::write(path.join("file"), b"one")?;
    let name = "nfs@nfs-kerberos.test";
    let keytab = Some(std::path::Path::new("/etc/krb5.keytab"));
    let mut config = GssServerConfig::kerberos(name, keytab, move |peer: &str| {
        assert_eq!(peer, principal);
        Ok(Credentials {
            uid: 0,
            gid: 0,
            groups: vec![],
        })
    })?;
    if direct {
        for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
            config = config.direct_callback(
                principal,
                "127.0.0.1".parse().unwrap(),
                GssConfig::kerberos(name, service)?,
            );
        }
    }
    let server = Server::builder(LocalFileSystem::new(&path)?)
        .rpcsec_gss(config)
        .delegations(true)
        .root_squash(false)
        .bind("127.0.0.1:0")?;
    for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
        let client = |managed| {
            let mut builder = nfs::v4::blocking::Client::builder("127.0.0.1")
                .port(server.local_addr().port())
                .initial_path("/export")
                .gss_auth(GssConfig::kerberos(name, service)?)
                .managed_delegations(managed)
                .machine_credentials(!direct && service != GssService::None)
                .timeout(Some(Duration::from_secs(5)));
            if direct && managed {
                builder =
                    builder
                        .max_minor_version(0)
                        .callback_gss(nfs::v4::callback::DirectGss::new(
                            nfs::rpcsec_gss::kerberos_acceptor(name, keytab)?,
                            principal,
                            service,
                        ));
            }
            builder.connect()
        };
        let mut reader = client(true)?;
        let mut writer = client(false)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let grant = loop {
            if let Some(grant) = reader.request_read_delegation("/export/file")? {
                break grant;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "missing grant for {service:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        writer.write("/export/file", b"two")?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !grant.is_returned() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(grant.is_recalled() && grant.is_returned());
        assert_eq!(reader.read("/export/file")?, b"two");
        reader.shutdown()?;
        writer.shutdown()?;
    }
    #[cfg(feature = "tokio")]
    if !direct {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let client = |managed| -> nfs::Result<_> {
                    Ok(nfs::v4::tokio::Client::builder("127.0.0.1")
                        .port(server.local_addr().port())
                        .initial_path("/export")
                        .max_minor_version(1)
                        .gss_auth(GssConfig::kerberos(name, GssService::Privacy)?)
                        .managed_delegations(managed)
                        .timeout(Some(Duration::from_secs(5))))
                };
                let mut reader = client(true)?.connect().await?;
                let mut writer = client(false)?.connect().await?;
                let grant = reader
                    .request_read_delegation("/export/file")
                    .await?
                    .expect("v4.1 grant");
                writer.write("/export/file", b"async").await?;
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !grant.is_returned() && std::time::Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert!(grant.is_recalled() && grant.is_returned());
                assert_eq!(reader.read("/export/file").await?, b"async");
                reader.shutdown().await?;
                writer.shutdown().await?;
                Ok::<_, nfs::Error>(())
            })?;
    }
    server.shutdown()?;
    fs::remove_dir_all(path)?;
    Ok(())
}

#[cfg(feature = "ssv")]
#[test]
#[ignore = "requires the disposable MIT Kerberos realm"]
fn kerberos_ssv_private_bootstrap_refresh_and_bind() -> nfs::Result<()> {
    let path = std::env::temp_dir().join(format!("nfs-ssv-{}", std::process::id()));
    fs::create_dir(&path)?;
    let data = vec![7; 131072];
    fs::write(path.join("file"), &data)?;
    let name = "nfs@nfs-kerberos.test";
    let config = GssServerConfig::kerberos(
        name,
        Some(std::path::Path::new("/etc/krb5.keytab")),
        |p: &str| {
            assert_eq!(p, "root@NFS.TEST");
            Ok(Credentials {
                uid: 0,
                gid: 0,
                groups: vec![],
            })
        },
    )?;
    let start = |port| {
        Server::builder(LocalFileSystem::new(&path)?)
            .root_squash(false)
            .rpcsec_gss(config.clone())
            .bind(("127.0.0.1", port))
    };
    let server = start(0)?;
    let auth = || GssConfig::kerberos(name, GssService::Privacy);
    let port = server.local_addr().port();
    let mut client = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(port)
        .initial_path("/export")
        .max_minor_version(1)
        .owner_id(b"ssv-live".to_vec())
        .client_owner_verifier([3; 8])
        .gss_auth(auth()?)
        .secret_state_verifier(true)
        .session_slots(3)
        .read_size(32768)
        .timeout(Some(Duration::from_secs(5)))
        .connect()?;
    assert!(matches!(
        client.state_protection(),
        nfs::v4::StateProtection::SecretStateVerifier(_)
    ));
    for protected in [true, false] {
        let attempt = nfs::v4::blocking::Client::builder("127.0.0.1")
            .port(port)
            .initial_path("/export")
            .max_minor_version(1)
            .owner_id(b"ssv-live".to_vec())
            .client_owner_verifier([3; 8])
            .gss_auth(auth()?)
            .machine_credentials(protected)
            .timeout(Some(Duration::from_secs(5)))
            .connect();
        assert!(matches!(
            attempt,
            Err(nfs::Error::NfsV4 {
                status: nfs::v4::Status::ClidInUse,
                ..
            })
        ));
    }
    client.rotate_ssv()?;
    client.bind_conn_to_session(nfs::v4::ChannelDirFromClient::Fore)?;
    assert!(client.set_ssv(vec![1; 32], vec![0; 32]).is_err());
    assert_eq!(
        client.read_range_parallel("/export/file", 0, data.len() as u64)?,
        data
    );
    client.reconnect()?;
    client.rotate_ssv()?;
    assert_eq!(client.read("/export/file")?, data);
    let old = client.session_id();
    server.shutdown()?;
    let server = start(port)?;
    client.reconnect()?;
    assert_ne!(old, client.session_id());
    client.rotate_ssv()?;
    client.bind_conn_to_session(nfs::v4::ChannelDirFromClient::Fore)?;
    assert_eq!(client.read("/export/file")?, data);
    client.destroy_client_id()?;
    #[cfg(feature = "tokio")]
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut client = nfs::v4::tokio::Client::builder("127.0.0.1")
                .port(port)
                .initial_path("/export")
                .gss_auth(auth()?)
                .secret_state_verifier(true)
                .session_slots(2)
                .read_size(32768)
                .automatic_lease_renewal(true)
                .timeout(Some(Duration::from_secs(5)))
                .connect()
                .await?;
            client.rotate_ssv().await?;
            assert_eq!(
                client
                    .read_range_parallel("/export/file", 0, data.len() as u64)
                    .await?,
                data
            );
            client.destroy_client_id().await
        })?;
    server.shutdown()?;
    fs::remove_dir_all(path)?;
    Ok(())
}
