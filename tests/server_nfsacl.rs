//! Linux/Solaris NFSACL v3 service, transport discovery and enforcement.
#![cfg(all(
    feature = "server",
    any(feature = "blocking", feature = "tokio"),
    target_os = "linux"
))]
use nfs::Result;
use nfs::server::{LocalFileSystem, Server};
use nfs::v3::{PosixAcl, PosixAcls};
use std::os::unix::fs::PermissionsExt;
use std::{fs, path::PathBuf, time::Duration};

struct Root(PathBuf);
impl Root {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "nfs-acl3-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&path)?;
        let root = Self(path);
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o755))?;
        fs::write(root.0.join("file"), b"contents")?;
        fs::set_permissions(root.0.join("file"), fs::Permissions::from_mode(0o600))?;
        fs::create_dir(root.0.join("dir"))?;
        Ok(root)
    }
    fn start(&self) -> Result<Server> {
        Server::builder(LocalFileSystem::new(&self.0)?)
            .root_squash(false)
            .rpcbind("127.0.0.1:0".parse().unwrap())
            .udp(true)
            .bind("127.0.0.1:0")
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn extended() -> PosixAcls {
    let mut access = PosixAcl::from_mode(0o600);
    // Single-ID user namespaces can only persist their mapped UID and GID.
    let local = nfs::AuthSys::current();
    access.users.insert(local.uid, 7);
    access.groups.insert(local.gid, 7);
    access.mask = Some(4);
    PosixAcls {
        access,
        default_acl: None,
    }
}

#[cfg(feature = "blocking")]
#[test]
fn discovers_acl_and_enforces_effective_permissions() -> Result<()> {
    use nfs::{
        AuthSys, Error,
        v3::{NfsStatus, blocking::Client},
    };
    let root = Root::new()?;
    let server = root.start()?;
    let make = || {
        Client::builder("127.0.0.1", "/export")
            .rpcbind_port(server.rpcbind_addr().unwrap().port())
            .timeout(Some(Duration::from_secs(4)))
    };
    let mut owner = make().connect()?;
    let mut user = make()
        .auth_sys(AuthSys::new(
            "reader",
            2147473650,
            AuthSys::current().gid,
            vec![],
        ))
        .connect()?;
    assert!(user.read("/file").is_err());
    let plain = owner.get_posix_acl("/file")?;
    assert_eq!(plain.access, PosixAcl::from_mode(0o600));
    let acl = extended();
    owner.set_posix_acl("/file", &acl)?;
    assert_eq!(owner.get_posix_acl("/file")?, acl);
    assert_eq!(owner.metadata("/file")?.mode & 0o777, 0o640);
    assert_eq!(user.read("/file")?, b"contents");
    assert!(user.write_at("/file", 0, b"change").is_err());
    assert!(matches!(
        user.set_posix_acl("/file", &plain),
        Err(Error::Nfs {
            status: NfsStatus::Perm,
            ..
        })
    ));
    let mut invalid = acl.clone();
    invalid.access.mask = None;
    assert!(owner.set_posix_acl("/file", &invalid).is_err());
    invalid = acl.clone();
    invalid.default_acl = Some(acl.access.clone());
    assert!(owner.set_posix_acl("/file", &invalid).is_err());
    assert_eq!(owner.get_posix_acl("/file")?, acl);
    owner.set_posix_acl("/file", &plain)?;
    assert_eq!(owner.get_posix_acl("/file")?, plain);
    assert!(user.read("/file").is_err());
    user.unmount()?;
    owner.unmount()
}

#[cfg(feature = "blocking")]
#[test]
fn export_rules_apply_to_acl_operations() -> Result<()> {
    use nfs::{
        Error,
        server::Export,
        v3::{NfsStatus, blocking::Client},
    };
    let root = Root::new()?;
    let server = Server::from_exports(Export::parse(&format!(
        "/share={} *(ro,insecure,no_root_squash)",
        root.0.display()
    ))?)?
    .bind("127.0.0.1:0")?;
    let port = server.local_addr().port();
    let mut client = Client::builder("127.0.0.1", "/share")
        .mount_port(port)
        .nfs_port(port)
        .acl_port(port)
        .timeout(Some(Duration::from_secs(4)))
        .connect()?;
    assert_eq!(
        client.get_posix_acl("/file")?.access,
        PosixAcl::from_mode(0o600)
    );
    assert!(matches!(
        client.set_posix_acl("/file", &extended()),
        Err(Error::Nfs {
            status: NfsStatus::ReadOnlyFs,
            ..
        })
    ));
    client.unmount()
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn udp_default_acl_inherits_then_clears() -> Result<()> {
    let root = Root::new()?;
    let server = root.start()?;
    let mut client = nfs::v3::tokio::Client::builder("127.0.0.1", "/export")
        .transport(nfs::v3::Transport::Udp)
        .rpcbind_port(server.rpcbind_addr().unwrap().port())
        .timeout(Some(Duration::from_secs(4)))
        .connect()
        .await?;
    let base = client.get_posix_acl("/dir").await?;
    let mut changed = base.clone();
    changed.default_acl = Some(extended().access);
    client.set_posix_acl("/dir", &changed).await?;
    assert_eq!(client.get_posix_acl("/dir").await?, changed);
    client.mkdir("/dir/child", 0o755).await?;
    let child = client.get_posix_acl("/dir/child").await?;
    assert_eq!(child.default_acl, changed.default_acl);
    assert_eq!(child.access.users, extended().access.users);
    client.set_posix_acl("/dir", &base).await?;
    assert_eq!(client.get_posix_acl("/dir").await?, base);
    client.unmount().await
}
