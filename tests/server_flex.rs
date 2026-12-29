#![cfg(all(
    feature = "server",
    any(feature = "blocking", feature = "tokio"),
    target_os = "linux"
))]
use nfs::server::{LocalFileSystem, Server};
use nfs::v4::LayoutType::FlexFiles;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

struct Root(PathBuf);
impl Root {
    fn new(kind: &str) -> Self {
        let root = std::env::temp_dir().join(format!("nfs-flex-{kind}-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("file"), vec![4; 65536]).unwrap();
        Self(root)
    }
    fn start(&self) -> Server {
        Server::builder(LocalFileSystem::new(&self.0).unwrap())
            .pnfs(true)
            .max_io_size(8192)
            .root_squash(false)
            .bind("127.0.0.1:0")
            .unwrap()
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_flex_files_direct_io() -> nfs::Result<()> {
    let root = Root::new("blocking");
    let server = root.start();
    let mut client = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(5)))
        .connect()?;
    assert_eq!(
        client.read_pnfs_range_with_layout("/export/file", 4, 80000, FlexFiles)?,
        vec![4; 65532]
    );
    client.write_pnfs_at_with_layout("/export/file", 2, &vec![5; 20000], FlexFiles)?;
    assert_eq!(&fs::read(root.0.join("file"))?[2..20002], vec![5; 20000]);
    client.shutdown()
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_flex_files_direct_io() -> nfs::Result<()> {
    let root = Root::new("tokio");
    let server = root.start();
    let mut client = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(5)))
        .max_minor_version(1)
        .connect()
        .await?;
    client
        .write_pnfs_at_with_layout("/export/file", 65530, &vec![5; 16000], FlexFiles)
        .await?;
    assert_eq!(
        client
            .read_pnfs_range_with_layout("/export/file", 65530, 18000, FlexFiles)
            .await?,
        vec![5; 16000]
    );
    client.shutdown().await
}
