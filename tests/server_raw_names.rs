//! Lossless directory entries, mutations and symlink targets over loopback RPC.
#![cfg(all(
    feature = "server",
    any(feature = "blocking", feature = "tokio"),
    target_os = "linux"
))]

use nfs::Result;
use nfs::path::{from_bytes, to_bytes};
use nfs::server::{LocalFileSystem, Server};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

struct Root(PathBuf);

impl Root {
    fn start() -> Result<(Self, Server)> {
        let path = std::env::temp_dir().join(format!(
            "nfs-names-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&path)?;
        let root = Self(path);
        let server = Server::builder(LocalFileSystem::new(&root.0)?)
            .root_squash(false)
            .bind("127.0.0.1:0")?;
        Ok((root, server))
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "blocking")]
#[test]
fn raw_names_survive_v3_v4_and_linux_without_collisions() -> Result<()> {
    let (root, server) = Root::start()?;
    let port = server.local_addr().port();
    let timeout = Some(Duration::from_secs(5));
    let mut v3 = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
        .mount_port(port)
        .nfs_port(port)
        .timeout(timeout)
        .connect()?;
    let mut v4 = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(port)
        .initial_path("/export")
        .timeout(timeout)
        .connect()?;
    let raw = [0xff; 255];
    let original = from_bytes(&raw)?;
    let long_path = format!("/export/{original}");
    fs::write(root.0.join(OsStr::from_bytes(&raw)), b"existing")?;
    assert_eq!(v4.read(&long_path)?, b"existing");
    v3.write("/%ff", b"literal")?;
    v3.mkdir(&from_bytes(b"/\xfe")?, 0o755)?;
    let file = from_bytes(b"/\xfe/\xff")?;
    v3.write(&file, b"bytes")?;
    v4.write(&from_bytes(b"/export/\xff")?, b"raw")?;
    assert_eq!(v4.read("/export/%ff")?, b"literal");
    assert_eq!(v3.read(&from_bytes(b"/\xff")?)?, b"raw");
    let listed = v3
        .read_dir("/")?
        .into_iter()
        .map(|entry| entry.name)
        .collect::<Vec<_>>();
    assert!(listed.contains(&original));
    assert!(listed.contains(&from_bytes(b"\xff")?));
    assert!(listed.contains(&"%ff".to_string()));
    let children = v4.read_dir(&from_bytes(b"/export/\xfe")?)?;
    assert_eq!(to_bytes(&children[0].name)?, b"\xff");
    assert_eq!(v4.read(&format!("/export{file}"))?, b"bytes");
    let link = from_bytes(b"/export/\x80")?;
    v4.symlink(&link, &file)?;
    assert_eq!(v3.read_link(&from_bytes(b"/\x80")?)?, file);
    v3.symlink(&from_bytes(b"/\x81")?, &file)?;
    assert_eq!(v4.read_link(&from_bytes(b"/export/\x81")?)?, file);
    v3.hard_link(&file, &from_bytes(b"/\x82")?)?;
    v4.rename(&from_bytes(b"/export/\x82")?, &from_bytes(b"/export/\x83")?)?;
    assert_eq!(fs::read(root.0.join(OsStr::from_bytes(b"\x83")))?, b"bytes");
    v4.remove(&long_path)?;
    v3.remove(&file)?;
    v4.rmdir(&from_bytes(b"/export/\xfe")?)?;
    for invalid in [
        "/\x002e2e",
        "/\x00ff2f2e2e",
        "/\x00ff00",
        "/\x0000",
        "/\x0041",
        "/\x00FF",
        "/../escape",
    ] {
        assert!(matches!(
            v3.write(invalid, b"x"),
            Err(nfs::Error::InvalidPath(_))
        ));
        assert!(matches!(
            v4.write(&format!("/export{invalid}"), b"x"),
            Err(nfs::Error::InvalidPath(_))
        ));
    }
    v3.unmount()?;
    v4.shutdown()?;
    server.shutdown()
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn tokio_paths_and_link_targets_roundtrip_across_versions() -> Result<()> {
    let (root, server) = Root::start()?;
    let port = server.local_addr().port();
    let timeout = Some(Duration::from_secs(5));
    let mut v3 = nfs::v3::tokio::Client::builder("127.0.0.1", "/export")
        .mount_port(port)
        .nfs_port(port)
        .timeout(timeout)
        .connect()
        .await?;
    let mut v4 = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(port)
        .initial_path("/export")
        .timeout(timeout)
        .connect()
        .await?;
    let raw = b"invalid-\xc0\xaf";
    let name = from_bytes(raw)?;
    v4.write(&format!("/export/{name}"), b"test").await?;
    assert_eq!(fs::read(root.0.join(OsStr::from_bytes(raw)))?, b"test");
    assert_eq!(v3.read(&name).await?, b"test");
    assert_eq!(to_bytes(&v4.read_dir("/export").await?[0].name)?, raw);
    assert_eq!(v3.read_dir("/").await?[0].name, name);
    v4.symlink("/export/link", &name).await?;
    assert_eq!(to_bytes(&v3.read_link("/link").await?)?, raw);
    v3.remove(&name).await?;
    v3.unmount().await?;
    v4.shutdown().await?;
    server.shutdown()
}
