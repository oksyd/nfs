#![cfg(all(feature = "server", feature = "blocking", target_os = "linux"))]

use nfs::server::{CopyConfig, CopyPeer, LocalFileSystem, Server};
use nfs::v4::blocking::Client;
use nfs::v4::{NetLoc, Status};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct Export(PathBuf);
impl Export {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nfs-copy-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Export {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
fn auth() -> nfs::Auth {
    nfs::Auth::Sys(nfs::AuthSys::current())
}
fn client(server: &Server, callbacks: bool) -> Client {
    Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .managed_offloads(callbacks)
        .max_minor_version(2)
        .timeout(Some(Duration::from_secs(5)))
        .connect()
        .unwrap()
}
fn wait(client: &mut Client, id: nfs::v4::StateId) -> nfs::v4::OffloadStatusResult {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let result = client.offload_status(id).unwrap();
        if result.complete.is_some() {
            return result;
        }
        assert!(Instant::now() < deadline, "COPY did not finish");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_callback(client: &Client, id: nfs::v4::StateId) -> nfs::v4::OffloadStatusResult {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(result) = client.offload_completion(id) {
            return result;
        }
        assert!(
            Instant::now() < deadline,
            "verified CB_OFFLOAD was not received"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn two_servers_copy_notify_async_copy_and_callback_completion() {
    let source = Export::new();
    let target = Export::new();
    let payload: Vec<_> = (0..300_017).map(|n| (n % 251) as u8).collect();
    std::fs::write(source.0.join("source"), &payload).unwrap();
    std::fs::write(target.0.join("target"), b"").unwrap();
    let a = address();
    let b = address();
    let source_location = NetLoc::Name("source.example".into());
    let destination = NetLoc::Name("destination.example".into());
    let uid = nfs::AuthSys::current().uid;
    let source_server = Server::builder(LocalFileSystem::new(&source.0).unwrap())
        .root_squash(false)
        .copy_offload(
            CopyConfig::new()
                .allow_insecure_auth_sys(true)
                .advertise(vec![source_location.clone()])
                .peer(CopyPeer::new(destination.clone(), b, auth(), uid)),
        )
        .bind(a)
        .unwrap();
    let target_server = Server::builder(LocalFileSystem::new(&target.0).unwrap())
        .root_squash(false)
        .copy_offload(
            CopyConfig::new()
                .allow_insecure_auth_sys(true)
                .peer(CopyPeer::new(source_location, a, auth(), uid)),
        )
        .bind(b)
        .unwrap();
    let mut origin = client(&source_server, false);
    let mut receiver = client(&target_server, true);
    let fh = origin.file_handle("/export/source").unwrap();
    let notification = origin.copy_notify("/export/source", destination).unwrap();
    let result = receiver
        .copy_from(&fh, &notification, "/export/target", 7, 11, 250_013)
        .unwrap();
    let id = result
        .response
        .unwrap()
        .callback_id
        .expect("asynchronous copy");
    let result = wait_callback(&receiver, id);
    assert_eq!(receiver.offload_status(id).unwrap(), result);
    assert_eq!(result.complete, Some(Status::Ok));
    assert_eq!(result.count, 250_013);
    std::thread::sleep(Duration::from_millis(200)); // Callback acknowledgement releases server state.
    assert_eq!(receiver.offload_status(id).unwrap(), result);
    let bytes = std::fs::read(target.0.join("target")).unwrap();
    assert_eq!(&bytes[..11], &[0; 11]);
    assert_eq!(&bytes[11..], &payload[7..250_020]);
    receiver.offload_cancel(id).unwrap();
    origin.offload_cancel(notification.stateid).unwrap();
    receiver.shutdown().unwrap();
    origin.shutdown().unwrap();
    target_server.shutdown().unwrap();
    source_server.shutdown().unwrap();
}

#[test]
fn local_async_cancel_stops_writes_and_keeps_durable_prefix() {
    let export = Export::new();
    std::fs::File::create(export.0.join("source"))
        .unwrap()
        .set_len(256 * 1024 * 1024)
        .unwrap();
    std::fs::write(export.0.join("target"), b"").unwrap();
    let server = Server::builder(LocalFileSystem::new(&export.0).unwrap())
        .root_squash(false)
        .max_io_size(4096)
        .bind("127.0.0.1:0")
        .unwrap();
    let mut copy = client(&server, true);
    let result = copy
        .copy_range_offload_with_options(
            "/export/source",
            "/export/target",
            0,
            0,
            256 * 1024 * 1024,
            true,
            false,
            Vec::new(),
        )
        .unwrap();
    let id = result.response.unwrap().callback_id.unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = copy.offload_status(id).unwrap();
        if status.count > 0 {
            break;
        }
        assert!(
            status.complete.is_none(),
            "COPY failed before first byte: {status:?}"
        );
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    copy.offload_cancel(id).unwrap();
    let stopped = std::fs::metadata(export.0.join("target")).unwrap().len();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        stopped,
        std::fs::metadata(export.0.join("target")).unwrap().len()
    );
    assert!(stopped > 0 && stopped < 256 * 1024 * 1024);
    copy.shutdown().unwrap();
    server.shutdown().unwrap();
}

#[test]
fn remote_copy_requires_explicit_partner_and_private_rpc_by_default() {
    let source = Export::new();
    std::fs::write(source.0.join("file"), b"private").unwrap();
    let remote = NetLoc::Name("allowed.example".into());
    let server = Server::builder(LocalFileSystem::new(&source.0).unwrap())
        .root_squash(false)
        .copy_offload(
            CopyConfig::new()
                .advertise(vec![NetLoc::Name("source.example".into())])
                .peer(CopyPeer::new(
                    remote.clone(),
                    address(),
                    auth(),
                    nfs::AuthSys::current().uid,
                )),
        )
        .bind("127.0.0.1:0")
        .unwrap();
    let mut c = client(&server, false);
    assert!(matches!(
        c.copy_notify("/export/file", remote),
        Err(nfs::Error::NfsV4 {
            status: Status::WrongSec,
            ..
        })
    ));
    c.shutdown().unwrap();
    server.shutdown().unwrap();
}

#[cfg(feature = "kerberos")]
#[test]
#[ignore = "requires disposable docker/kerberos KDC, root cache, and NFS keytab"]
fn kerberos_private_interserver_copy_and_downgrade_rejection() {
    use nfs::rpcsec_gss::{GssConfig, GssService};
    use nfs::server::{Credentials, GssServerConfig};
    let source = Export::new();
    let target = Export::new();
    let payload = vec![0x65; 90_013];
    std::fs::write(source.0.join("source"), &payload).unwrap();
    std::fs::write(target.0.join("target"), b"").unwrap();
    let a = address();
    let b = address();
    let source_location = NetLoc::Name("source.example".into());
    let destination = NetLoc::Name("destination.example".into());
    let gss = |service| GssConfig::kerberos("nfs@nfs-kerberos.test", service).unwrap();
    let security = || {
        GssServerConfig::kerberos(
            "nfs@nfs-kerberos.test",
            Some(std::path::Path::new("/etc/krb5.keytab")),
            |principal: &str| {
                if principal != "root@NFS.TEST" {
                    return Err(nfs::Error::Protocol("unmapped principal".into()));
                }
                Ok(Credentials {
                    uid: 0,
                    gid: 0,
                    groups: Vec::new(),
                })
            },
        )
        .unwrap()
        .require_gss(false)
    };
    let source_server = Server::builder(LocalFileSystem::new(&source.0).unwrap())
        .root_squash(false)
        .rpcsec_gss(security())
        .copy_offload(
            CopyConfig::new()
                .advertise(vec![source_location.clone()])
                .peer(CopyPeer::new(
                    destination.clone(),
                    b,
                    nfs::Auth::Gss(gss(GssService::Privacy)),
                    0,
                )),
        )
        .bind(a)
        .unwrap();
    let target_server = Server::builder(LocalFileSystem::new(&target.0).unwrap())
        .root_squash(false)
        .rpcsec_gss(security().require_gss(true))
        .copy_offload(CopyConfig::new().peer(CopyPeer::new(
            source_location,
            a,
            nfs::Auth::Gss(gss(GssService::Privacy)),
            0,
        )))
        .bind(b)
        .unwrap();
    for service in [None, Some(GssService::Integrity)] {
        let mut builder = Client::builder("127.0.0.1")
            .port(a.port())
            .initial_path("/export")
            .max_minor_version(2)
            .timeout(Some(Duration::from_secs(5)));
        if let Some(service) = service {
            builder = builder.gss_auth(gss(service));
        }
        let mut c = builder.connect().unwrap();
        assert!(matches!(
            c.copy_notify("/export/source", destination.clone()),
            Err(nfs::Error::NfsV4 {
                status: Status::WrongSec,
                ..
            })
        ));
        c.shutdown().unwrap();
    }
    let connect = |port, callbacks| {
        Client::builder("127.0.0.1")
            .port(port)
            .initial_path("/export")
            .max_minor_version(2)
            .managed_offloads(callbacks)
            .gss_auth(gss(GssService::Privacy))
            .timeout(Some(Duration::from_secs(10)))
            .connect()
            .unwrap()
    };
    let mut origin = connect(a.port(), false);
    let mut receiver = connect(b.port(), true);
    let fh = origin.file_handle("/export/source").unwrap();
    let token = origin.copy_notify("/export/source", destination).unwrap();
    let copy = receiver
        .copy_from(&fh, &token, "/export/target", 0, 0, 0)
        .unwrap();
    let id = copy.response.unwrap().callback_id.unwrap();
    assert_eq!(wait_callback(&receiver, id).complete, Some(Status::Ok));
    assert_eq!(
        receiver.offload_status(id).unwrap().complete,
        Some(Status::Ok)
    );
    assert_eq!(std::fs::read(target.0.join("target")).unwrap(), payload);
    receiver.offload_cancel(id).unwrap();
    origin.offload_cancel(token.stateid).unwrap();
    receiver.shutdown().unwrap();
    origin.shutdown().unwrap();
    target_server.shutdown().unwrap();
    source_server.shutdown().unwrap();
}

#[test]
fn source_tokens_expire_revoke_and_reject_unconfigured_partners() {
    let source = Export::new();
    let target = Export::new();
    std::fs::write(source.0.join("source"), b"secret").unwrap();
    std::fs::write(target.0.join("target"), b"").unwrap();
    let a = address();
    let b = address();
    let location = NetLoc::Name("source".into());
    let destination = NetLoc::Name("target".into());
    let uid = nfs::AuthSys::current().uid;
    let source_server = Server::builder(LocalFileSystem::new(&source.0).unwrap())
        .root_squash(false)
        .copy_offload(
            CopyConfig::new()
                .allow_insecure_auth_sys(true)
                .advertise(vec![location.clone()])
                .notification_lease(Duration::from_millis(100))
                .peer(CopyPeer::new(destination.clone(), b, auth(), uid)),
        )
        .bind(a)
        .unwrap();
    let target_server = Server::builder(LocalFileSystem::new(&target.0).unwrap())
        .root_squash(false)
        .copy_offload(
            CopyConfig::new()
                .allow_insecure_auth_sys(true)
                .peer(CopyPeer::new(location, a, auth(), uid)),
        )
        .bind(b)
        .unwrap();
    let mut origin = client(&source_server, false);
    let mut receiver = client(&target_server, true);
    assert!(matches!(
        origin.copy_notify("/export/source", NetLoc::Name("unknown".into())),
        Err(nfs::Error::NfsV4 {
            status: Status::OffloadDenied,
            ..
        })
    ));
    let fh = origin.file_handle("/export/source").unwrap();
    let expired = origin
        .copy_notify("/export/source", destination.clone())
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let id = receiver
        .copy_from(&fh, &expired, "/export/target", 0, 0, 0)
        .unwrap()
        .response
        .unwrap()
        .callback_id
        .unwrap();
    let outcome = wait(&mut receiver, id);
    assert_eq!(outcome.count, 0);
    assert!(matches!(
        outcome.complete,
        Some(Status::PartnerNoAuth | Status::BadStateId)
    ));
    receiver.offload_cancel(id).unwrap();
    // A discarded expired token cannot prevent renewing authorization on its original OPEN.
    let current = origin.copy_notify("/export/source", destination).unwrap();
    origin.offload_cancel(current.stateid).unwrap();
    let id = receiver
        .copy_from(&fh, &current, "/export/target", 0, 0, 0)
        .unwrap()
        .response
        .unwrap()
        .callback_id
        .unwrap();
    assert_eq!(wait(&mut receiver, id).complete, Some(Status::BadStateId));
    assert_eq!(std::fs::metadata(target.0.join("target")).unwrap().len(), 0);
    receiver.offload_cancel(id).unwrap();
    // Expired stateids are expected to be absent; shutdown still releases held OPENs.
    origin.shutdown().unwrap();
    receiver.shutdown().unwrap();
    target_server.shutdown().unwrap();
    source_server.shutdown().unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn tokio_two_servers_copy_to_eof_and_receive_verified_callback() {
    let source = Export::new();
    let target = Export::new();
    let bytes = vec![0x52; 100_029];
    std::fs::write(source.0.join("source"), &bytes).unwrap();
    std::fs::write(target.0.join("target"), b"").unwrap();
    let a = address();
    let b = address();
    let uid = nfs::AuthSys::current().uid;
    let location = NetLoc::Name("source".into());
    let destination = NetLoc::Name("target".into());
    let source_server = Server::builder(LocalFileSystem::new(&source.0).unwrap())
        .root_squash(false)
        .copy_offload(
            CopyConfig::new()
                .allow_insecure_auth_sys(true)
                .advertise(vec![location.clone()])
                .peer(CopyPeer::new(destination.clone(), b, auth(), uid)),
        )
        .bind(a)
        .unwrap();
    let target_server = Server::builder(LocalFileSystem::new(&target.0).unwrap())
        .root_squash(false)
        .copy_offload(
            CopyConfig::new()
                .allow_insecure_auth_sys(true)
                .peer(CopyPeer::new(location, a, auth(), uid)),
        )
        .bind(b)
        .unwrap();
    let mut origin = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(a.port())
        .initial_path("/export")
        .max_minor_version(2)
        .timeout(Some(Duration::from_secs(5)))
        .connect()
        .await
        .unwrap();
    let mut receiver = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(b.port())
        .initial_path("/export")
        .max_minor_version(2)
        .managed_offloads(true)
        .timeout(Some(Duration::from_secs(5)))
        .connect()
        .await
        .unwrap();
    let handle = origin.file_handle("/export/source").await.unwrap();
    let token = origin
        .copy_notify("/export/source", destination)
        .await
        .unwrap();
    let id = receiver
        .copy_from(&handle, &token, "/export/target", 0, 0, 0)
        .await
        .unwrap()
        .response
        .unwrap()
        .callback_id
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(done) = receiver.offload_completion(id) {
            assert_eq!(done.complete, Some(Status::Ok));
            assert_eq!(done.count, bytes.len() as u64);
            break;
        }
        assert!(Instant::now() < deadline, "Tokio callback did not complete");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        receiver.offload_status(id).await.unwrap().complete,
        Some(Status::Ok)
    );
    assert_eq!(std::fs::read(target.0.join("target")).unwrap(), bytes);
    receiver.offload_cancel(id).await.unwrap();
    origin.offload_cancel(token.stateid).await.unwrap();
    receiver.shutdown().await.unwrap();
    origin.shutdown().await.unwrap();
    target_server.shutdown().unwrap();
    source_server.shutdown().unwrap();
}

#[test]
fn verified_copy_completion_and_delegation_recall_share_backchannel() {
    let export = Export::new();
    std::fs::write(export.0.join("source"), vec![7; 131_072]).unwrap();
    std::fs::write(export.0.join("target"), b"").unwrap();
    std::fs::write(export.0.join("delegated"), b"before").unwrap();
    let server = Server::builder(LocalFileSystem::new(&export.0).unwrap())
        .root_squash(false)
        .delegations(true)
        .max_io_size(4096)
        .bind("127.0.0.1:0")
        .unwrap();
    let mut owner = client(&server, true);
    let grant = owner
        .request_read_delegation("/export/delegated")
        .unwrap()
        .unwrap();
    let mut writer = client(&server, false);
    let id = owner
        .copy_range_offload_with_options(
            "/export/source",
            "/export/target",
            0,
            0,
            131_072,
            true,
            false,
            Vec::new(),
        )
        .unwrap()
        .response
        .unwrap()
        .callback_id
        .unwrap();
    let writer = std::thread::spawn(move || {
        writer.write("/export/delegated", b"after").unwrap();
        writer.shutdown().unwrap();
    });
    assert_eq!(wait_callback(&owner, id).complete, Some(Status::Ok));
    writer.join().unwrap();
    assert!(grant.is_recalled());
    assert!(grant.is_returned());
    assert_eq!(owner.read("/export/delegated").unwrap(), b"after");
    owner.offload_cancel(id).unwrap();
    owner.shutdown().unwrap();
    server.shutdown().unwrap();
}
