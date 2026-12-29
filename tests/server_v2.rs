#![cfg(all(
    feature = "server",
    target_os = "linux",
    any(feature = "blocking", feature = "tokio")
))]
use nfs::{
    server::{LocalFileSystem, Server},
    v2::Options,
    v3::Transport,
};
use std::path::PathBuf;

struct Directory(PathBuf);
impl Directory {
    fn start(case: &str, enabled: bool, read_only: bool) -> nfs::Result<(Self, Server, Options)> {
        let path = std::env::temp_dir().join(format!("nfs-v2-{case}-{}", std::process::id()));
        std::fs::create_dir(&path)?;
        let dir = Self(path);
        let server = Server::builder(LocalFileSystem::new(&dir.0)?)
            .nfsv2(enabled)
            .root_squash(false)
            .read_only(read_only)
            .udp(true)
            .bind("127.0.0.1:0")?;
        let port = Some(server.local_addr().port());
        let options = Options {
            nfs_port: port,
            mount_port: port,
            ..Default::default()
        };
        Ok((dir, server, options))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
const TARGET: &str = "127.0.0.1:/export";

#[cfg(feature = "blocking")]
#[test]
fn v2_tcp_udp_regular_operations() -> nfs::Result<()> {
    use nfs::v2::blocking::Client;
    use nfs::v3::SetAttr;
    let (dir, server, mut opts) = Directory::start("io", true, false)?;
    for transport in [Transport::Tcp, Transport::Udp] {
        opts.transport = transport;
        let mut c = Client::connect_with_options(TARGET, opts.clone())?;
        assert_eq!(c.statfs()?.transfer_size, 8192);
        c.mkdir("/nested", 0o755)?;
        let raw = nfs::path::from_bytes(b"nested/name-\xff")?;
        let mut data: Vec<_> = (0..34353).map(|i| (i % 239) as u8).collect();
        c.write(&raw, &data)?;
        c.write_at(&raw, 8190, b"test")?;
        data[8190..8194].copy_from_slice(b"test");
        assert_eq!(c.read(&raw)?, data);
        assert_eq!(c.read_range(&raw, 8177, 20001)?, data[8177..28178]);
        assert_eq!(c.getattr(&raw)?.size, data.len() as u64);
        c.setattr(&raw, &SetAttr::size(400))?;
        assert_eq!(c.read(&raw)?, data[..400]);
        c.link(&raw, "hard")?;
        c.rename("hard", "renamed")?;
        c.symlink("renamed", "link")?;
        assert_eq!(c.readlink("link")?, "renamed");
        assert_eq!(c.read_dir("/")?, ["link", "nested", "renamed"]);
        c.remove("link")?;
        c.remove(&raw)?;
        c.rmdir("nested")?;
        assert_eq!(std::fs::read(dir.0.join("renamed"))?, data[..400]);
        c.write("renamed", b"abc")?;
        assert_eq!(c.read("renamed")?, b"abc");
        c.remove("renamed")?;
        assert!(c.getattr("renamed").unwrap_err().is_not_found());
        assert!(c.write("../bad", b"").is_err());
        c.unmount()?;
    }
    assert!(server.statistics().v2_operations > 30);
    server.shutdown()
}

#[cfg(feature = "blocking")]
#[test]
fn legacy_service_requires_opt_in_and_respects_readonly() -> nfs::Result<()> {
    use nfs::v2::blocking::Client;
    let (_dir, server, opts) = Directory::start("off", false, false)?;
    assert!(Client::connect_with_options(TARGET, opts).is_err());
    server.shutdown()?;
    let (dir, server, opts) = Directory::start("ro", true, true)?;
    std::fs::write(dir.0.join("data"), b"before")?;
    let mut c = Client::connect_with_options(TARGET, opts)?;
    assert!(c.write("data", b"after").is_err());
    assert!(c.remove("data").is_err());
    assert_eq!(c.read("data")?, b"before");
    c.unmount()?;
    server.shutdown()
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn async_legacy_multi_page_directory() -> nfs::Result<()> {
    let (dir, server, mut opts) = Directory::start("pages", true, false)?;
    opts.transport = Transport::Udp;
    for i in 0..400 {
        std::fs::write(dir.0.join(format!("long-name-{i:04}")), [])?;
    }
    let mut c = nfs::v2::tokio::Client::connect_with_options(TARGET, opts).await?;
    let names = c.read_dir("/").await?;
    assert_eq!(names.len(), 400);
    assert_eq!(names[399], "long-name-0399");
    c.write("file", b"async").await?;
    assert_eq!(c.read("file").await?, b"async");
    c.unmount().await?;
    server.shutdown()
}
