#![cfg(all(feature = "server", feature = "blocking", target_os = "linux"))]

use nfs::server::{LocalFileSystem, Server};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

struct Export(PathBuf);
impl Export {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nfs-server-delegation-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("file"), b"original").unwrap();
        Self(path)
    }
    fn start(&self, delegations: bool) -> Server {
        Server::builder(LocalFileSystem::new(&self.0).unwrap())
            .root_squash(false)
            .delegations(delegations)
            .bind("127.0.0.1:0")
            .unwrap()
    }
}
impl Drop for Export {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn client(server: &Server, managed: bool) -> nfs::v4::blocking::Client {
    nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .managed_delegations(managed)
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap()
}
fn returned(grant: &nfs::v4::delegation::ManagedDelegation) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !grant.is_returned() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(grant.is_recalled());
    assert!(grant.is_returned());
    assert!(!grant.is_valid());
}

fn directory_args() -> nfs::v4::GetDirDelegationArgs {
    let delay = nfs::v4::NfsTime {
        seconds: 0,
        nseconds: 0,
    };
    nfs::v4::GetDirDelegationArgs {
        signal_deleg_avail: true,
        notification_types: nfs::v4::Bitmap::from_attrs(&[0, 1, 2, 3, 4, 5]).unwrap(),
        child_attr_delay: delay,
        dir_attr_delay: delay,
        child_attributes: nfs::v4::Bitmap::from_attrs(&[1]).unwrap(),
        dir_attributes: nfs::v4::Bitmap::from_attrs(&[3]).unwrap(),
    }
}

fn directory(reader: &mut nfs::v4::blocking::Client, path: &str) -> nfs::v4::StateId {
    let result = reader.get_dir_delegation(path, directory_args()).unwrap();
    let nfs::v4::GetDirDelegationResult::Granted {
        stateid,
        notification,
        child_attributes,
        dir_attributes,
        ..
    } = result
    else {
        panic!("expected a synchronous directory delegation")
    };
    assert!(notification.is_empty() && child_attributes.is_empty() && dir_attributes.is_empty());
    assert_eq!(reader.test_stateid(stateid).unwrap(), nfs::v4::Status::Ok);
    stateid
}

#[test]
fn directory_delegation_recalled_before_v4_and_v3_namespace_changes() {
    use nfs::v4::{GetDirDelegationResult, Status};
    let export = Export::new();
    let server = export.start(true);
    let mut reader = client(&server, true);
    let mut writer = client(&server, false);
    let mut three = nfs::v3::blocking::ClientBuilder::from_target("127.0.0.1:/export")
        .unwrap()
        .nfs_port(server.local_addr().port())
        .mount_port(server.local_addr().port())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    let grant = directory(&mut reader, "/export");
    assert_eq!(
        reader
            .get_dir_delegation("/export", directory_args())
            .unwrap(),
        GetDirDelegationResult::Unavailable {
            will_signal_deleg_avail: false
        }
    );
    assert!(
        writer
            .get_dir_delegation("/export", directory_args())
            .is_err()
    );
    assert!(
        reader
            .get_dir_delegation("/export/file", directory_args())
            .is_err()
    );
    assert!(writer.return_delegation("/export", grant).is_err());
    assert!(reader.return_delegation("/export/file", grant).is_err());
    // Reads, child attribute changes, and the holder's own changes preserve a grant.
    three.metadata("/file").unwrap();
    writer.set_mode("/export/file", 0o640).unwrap();
    reader.mkdir("/export/subdir", 0o700).unwrap();
    writer.mkdir("/export/subdir/child", 0o700).unwrap();
    assert_eq!(reader.test_stateid(grant).unwrap(), Status::Ok);
    writer.mkdir("/export/other", 0o700).unwrap();
    assert_eq!(reader.test_stateid(grant).unwrap(), Status::BadStateId);
    let grant = directory(&mut reader, "/export/other");
    writer.rmdir("/export/other").unwrap();
    assert_eq!(reader.test_stateid(grant).unwrap(), Status::BadStateId);
    let grant = directory(&mut reader, "/export");
    three.mkdir("/from-v3", 0o755).unwrap();
    assert_eq!(reader.test_stateid(grant).unwrap(), Status::BadStateId);
    let grant = directory(&mut reader, "/export");
    reader.return_delegation("/export", grant).unwrap();
    assert_eq!(reader.test_stateid(grant).unwrap(), Status::BadStateId);
    three.unmount().unwrap();
    reader.shutdown().unwrap();
    writer.shutdown().unwrap();
    server.shutdown().unwrap();
}
#[test]
fn read_delegation_recalled_over_backchannel_before_other_client_write() {
    let export = Export::new();
    let server = export.start(true);
    let mut writer = client(&server, false);
    let mut reader = client(&server, true);
    let grant = reader
        .request_read_delegation("/export/file")
        .unwrap()
        .expect("negotiated read delegation");
    assert!(grant.is_valid());
    writer.write("/export/file", b"changed").unwrap();
    returned(&grant);
    assert_eq!(reader.read("/export/file").unwrap(), b"changed");
    reader.shutdown().unwrap();
    writer.shutdown().unwrap();
    server.shutdown().unwrap();
}
#[test]
fn disabled_delegations_decline_without_affecting_reads() {
    let export = Export::new();
    let server = export.start(false);
    let mut reader = client(&server, true);
    assert!(
        reader
            .request_read_delegation("/export/file")
            .unwrap()
            .is_none()
    );
    assert_eq!(reader.read("/export/file").unwrap(), b"original");
    reader.shutdown().unwrap();
    server.shutdown().unwrap();
}
#[test]
fn read_delegation_is_recalled_before_v3_writer_changes_data() {
    let export = Export::new();
    let server = export.start(true);
    let mut reader = client(&server, true);
    let mut writer = nfs::v3::blocking::ClientBuilder::from_target("127.0.0.1:/export")
        .unwrap()
        .nfs_port(server.local_addr().port())
        .mount_port(server.local_addr().port())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    let grant = reader
        .request_read_delegation("/export/file")
        .unwrap()
        .expect("read delegation");
    writer.write("/file", b"v3-write").unwrap();
    returned(&grant);
    assert_eq!(std::fs::read(export.0.join("file")).unwrap(), b"v3-write");
    reader.shutdown().unwrap();
    writer.unmount().unwrap();
    server.shutdown().unwrap();
}

#[test]
fn explicit_delegation_wants_and_refusals() -> nfs::Result<()> {
    use nfs::v4::{
        OPEN4_SHARE_ACCESS_WANT_CANCEL as CANCEL, OPEN4_SHARE_ACCESS_WANT_READ_DELEG as READ,
        OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG as WRITE, OpenDelegation, WhyNoDelegation,
    };
    let export = Export::new();
    let path = "/export/file";
    let server = export.start(true);
    let mut c = client(&server, true);
    assert!(c.want_delegation(path, 0).is_err());
    let OpenDelegation::NoneExt(reason) = c.want_delegation("/export", READ)? else {
        panic!("expected directory refusal")
    };
    assert_eq!(reason.why, WhyNoDelegation::IsDirectory);
    let OpenDelegation::Read(grant) = c.want_delegation(path, READ)? else {
        panic!("expected read grant")
    };
    let OpenDelegation::NoneExt(reason) = c.want_delegation(path, WRITE)? else {
        panic!("unexpected upgrade")
    };
    assert_eq!(reason.why, WhyNoDelegation::NotSupportedUpgrade);
    c.return_delegation(path, grant.stateid)?;
    let OpenDelegation::Write(grant) = c.want_delegation(path, WRITE)? else {
        panic!("expected write grant")
    };
    c.return_delegation(path, grant.stateid)?;
    let OpenDelegation::NoneExt(reason) = c.want_delegation(path, CANCEL)? else {
        panic!("expected cancellation")
    };
    assert_eq!(reason.why, WhyNoDelegation::Cancelled);
    c.shutdown()?;
    let mut old = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .max_minor_version(0)
        .initial_path("/export")
        .connect()?;
    old.purge_delegations()?;
    old.purge_delegations()?;
    old.shutdown()?;
    server.shutdown()?;
    let server = export.start(false);
    let mut c = client(&server, false);
    let OpenDelegation::NoneExt(reason) = c.want_delegation(path, READ)? else {
        panic!("expected refusal")
    };
    assert_eq!(reason.server_will_signal_avail, Some(false));
    c.shutdown()?;
    server.shutdown()
}

#[test]
fn writeback_flush_and_recall_are_ordered() -> nfs::Result<()> {
    let export = Export::new();
    let server = export.start(true);
    let path = "/export/file";
    let mut writer = client(&server, true);
    let grant = writer
        .request_write_delegation(path)?
        .expect("write delegation");
    grant.write_at(0, b"ABCD")?;
    grant.write_at(2, b"EF")?;
    assert!(grant.write_at(u64::MAX, b"X").is_err());
    assert_eq!(std::fs::read(export.0.join("file"))?, b"original");
    grant.flush()?;
    assert_eq!(std::fs::read(export.0.join("file"))?, b"ABEFinal");
    grant.write_at(8, &vec![9; 150_000])?;
    let mut other = client(&server, false);
    let data = other.read(path)?;
    assert_eq!(&data[..8], b"ABEFinal");
    assert_eq!(data[8..], vec![9; 150_000]);
    assert!(grant.is_returned());
    assert!(grant.write_at(0, b"late").is_err());
    assert!(!grant.is_lost());
    other.shutdown()?;
    writer.shutdown()?;
    server.shutdown()
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn async_writeback_finishes_on_shutdown() -> nfs::Result<()> {
    let export = Export::new();
    let server = export.start(true);
    let mut writer = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .managed_delegations(true)
        .connect()
        .await?;
    let grant = writer
        .request_write_delegation("/export/file")
        .await?
        .unwrap();
    grant.write_at(5, b"write")?;
    writer.shutdown().await?;
    assert!(grant.is_returned());
    assert_eq!(std::fs::read(export.0.join("file"))?, b"origiwrite");
    server.shutdown()
}
