//! NFSv4 named attributes are independent of RFC 8276 extended attributes.
#![cfg(all(
    feature = "server",
    any(feature = "blocking", feature = "tokio"),
    target_os = "linux"
))]
use nfs::Result;
use nfs::server::{LocalFileSystem, Server};
use std::fs;
#[cfg(feature = "blocking")]
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

const OBJECT: &str = "/export/file";

struct Roots {
    base: PathBuf,
    export: PathBuf,
    private: PathBuf,
}

impl Roots {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!(
            "nfs-named-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap()
        ));
        let export = base.join("export");
        let private = base.join("private");
        fs::create_dir(&base).unwrap();
        fs::create_dir(&export).unwrap();
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&export, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(export.join("file"), b"content").unwrap();
        Self {
            base,
            export,
            private,
        }
    }
    fn fs(&self) -> Result<LocalFileSystem> {
        LocalFileSystem::new(&self.export)?.with_named_attributes(&self.private)
    }
    fn start(&self, read_only: bool) -> Result<Server> {
        Server::builder(self.fs()?)
            .read_only(read_only)
            .root_squash(false)
            .bind("127.0.0.1:0")
    }
    #[cfg(feature = "blocking")]
    fn uid(&self) -> u32 {
        fs::metadata(self.export.join("file")).unwrap().uid()
    }
}
impl Drop for Roots {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[cfg(feature = "blocking")]
mod sync {
    use super::*;
    use nfs::server::{Credentials, FileSystem};
    use nfs::v3::NfsStatus;
    use nfs::v4::{FileType, Status, blocking::Client};
    use nfs::{AuthSys, Error};

    fn client(server: &Server, max_minor: u32) -> Result<Client> {
        Client::builder("127.0.0.1")
            .port(server.local_addr().port())
            .initial_path("/export")
            .max_minor_version(max_minor)
            .timeout(Some(Duration::from_secs(5)))
            .connect()
    }

    #[test]
    fn openattr_stores_files_outside_export_and_persists_across_restart() -> Result<()> {
        let roots = Roots::new();
        let server = roots.start(false)?;
        let mut c = client(&server, 2)?;
        assert!(!c.has_named_attributes(OBJECT)?);
        assert!(!c.named_attr_exists(OBJECT, "comment")?);
        c.write_named_attr(OBJECT, "comment", b"first")?;
        assert!(c.has_named_attributes(OBJECT)?);
        assert_eq!(
            c.named_attr_metadata(OBJECT, "comment")?.file_type,
            Some(FileType::NamedAttr)
        );
        assert_eq!(c.read_named_attr(OBJECT, "comment")?, b"first");
        c.append_named_attr(OBJECT, "comment", b" value")?;
        assert_eq!(c.read_named_attr(OBJECT, "comment")?, b"first value");
        c.truncate_named_attr(OBJECT, "comment", 5)?;
        c.write_named_attr_atomic(OBJECT, "comment", b"second")?;
        c.rename_named_attr(OBJECT, "comment", "label")?;
        assert_eq!(c.read_named_attr(OBJECT, "label")?, b"second");
        assert_eq!(c.read_named_attrs(OBJECT)?[0].name, "label");
        assert_eq!(c.read(OBJECT)?, b"content");
        assert_eq!(fs::read_dir(&roots.export)?.count(), 1);
        c.hard_link(OBJECT, "/export/alias")?;
        assert_eq!(c.read_named_attr("/export/alias", "label")?, b"second");
        c.rename(OBJECT, "/export/moved")?;
        c.shutdown()?;
        server.shutdown()?;

        let server = roots.start(false)?;
        let mut c = client(&server, 0)?;
        assert_eq!(c.read_named_attr("/export/moved", "label")?, b"second");
        c.remove_named_attr("/export/moved", "label")?;
        assert!(!c.has_named_attributes("/export/alias")?);
        c.write_named_attr("/export/moved", "new", b"attribute")?;
        c.remove("/export/moved")?;
        assert_eq!(c.read_named_attr("/export/alias", "new")?, b"attribute");
        c.remove("/export/alias")?;
        assert_eq!(fs::read_dir(&roots.private)?.count(), 2);
        c.write_named_attr("/export", "test", b"directory")?;
        assert_eq!(c.read_named_attr("/export", "test")?, b"directory");
        c.shutdown()?;
        server.shutdown()
    }

    #[test]
    fn owner_and_export_policy_guard_access_and_directory_creation() -> Result<()> {
        let roots = Roots::new();
        let server = roots.start(true)?;
        let mut c = client(&server, 2)?;
        assert!(
            c.write_named_attr(OBJECT, "key", b"no")
                .unwrap_err()
                .is_read_only()
        );
        c.shutdown()?;
        server.shutdown()?;
        let server = roots.start(false)?;
        let mut c = client(&server, 2)?;
        c.write_named_attr(OBJECT, "key", b"private")?;
        let mut other = Client::builder("127.0.0.1")
            .port(server.local_addr().port())
            .initial_path("/export")
            .auth_sys(AuthSys::new(
                "localhost",
                roots.uid().wrapping_add(1).max(1),
                1000,
                vec![],
            ))
            .timeout(Some(Duration::from_secs(5)))
            .connect()?;
        assert!(
            other
                .read_named_attr(OBJECT, "key")
                .unwrap_err()
                .is_permission_denied()
        );
        assert!(
            other
                .read_named_attrs(OBJECT)
                .unwrap_err()
                .is_permission_denied()
        );
        assert!(
            other
                .write_named_attr(OBJECT, "key", b"change")
                .unwrap_err()
                .is_permission_denied()
        );
        other.shutdown()?;
        c.shutdown()?;
        server.shutdown()?;
        let server = roots.start(true)?;
        let mut c = client(&server, 1)?;
        assert_eq!(c.read_named_attr(OBJECT, "key")?, b"private");
        assert!(
            c.remove_named_attr(OBJECT, "key")
                .unwrap_err()
                .is_read_only()
        );
        c.shutdown()?;
        server.shutdown()?;
        let disabled = Server::builder(LocalFileSystem::new(&roots.export)?)
            .root_squash(false)
            .bind("127.0.0.1:0")?;
        let mut c = client(&disabled, 2)?;
        assert!(matches!(
            c.read_named_attrs(OBJECT),
            Err(Error::NfsV4 {
                status: Status::NotSupported,
                ..
            })
        ));
        c.shutdown()?;
        disabled.shutdown()
    }

    #[test]
    fn forged_handles_and_cross_namespace_mutations_do_not_expose_sidecars() -> Result<()> {
        let roots = Roots::new();
        let nested = roots.export.join("state");
        fs::create_dir(&nested)?;
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700))?;
        assert!(
            LocalFileSystem::new(&roots.export)?
                .with_named_attributes(&nested)
                .is_err()
        );
        let fs = roots.fs()?;
        assert!(roots.fs().is_err());
        let cred = Credentials {
            uid: roots.uid(),
            gid: fs::metadata(&roots.export)?.gid(),
            groups: vec![],
        };
        let other = Credentials {
            uid: roots.uid().wrapping_add(1).max(1),
            ..cred.clone()
        };
        let node = fs.lookup(fs.root(), "file", &cred).unwrap();
        let dir = fs.open_attr(node, true, &cred).unwrap();
        assert_eq!(fs.lookup(dir, "..", &cred).unwrap(), node);
        assert_eq!(fs.readdir(dir, &other), Err(NfsStatus::Access));
        assert_eq!(fs.open_attr(dir, true, &cred), Err(NfsStatus::NotSupported));
        assert_eq!(
            fs.rename(fs.root(), "file", dir, "alias", &cred),
            Err(NfsStatus::Xdev)
        );
        assert_eq!(fs.link(node, dir, "alias", &cred), Err(NfsStatus::Xdev));
        assert_eq!(fs::read(roots.export.join("file"))?, b"content");
        Ok(())
    }
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn async_openattr_streams_and_lists_named_attributes() -> Result<()> {
    let roots = Roots::new();
    let server = roots.start(false)?;
    let mut c = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(5)))
        .connect()
        .await?;
    c.write_named_attr(OBJECT, "key", b"async").await?;
    assert!(c.has_named_attributes(OBJECT).await?);
    assert_eq!(c.read_named_attrs(OBJECT).await?[0].name, "key");
    assert_eq!(c.read_named_attr(OBJECT, "key").await?, b"async");
    c.remove_named_attr(OBJECT, "key").await?;
    assert!(!c.named_attr_exists(OBJECT, "key").await?);
    c.shutdown().await?;
    server.shutdown()
}
