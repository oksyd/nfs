#![cfg(all(
    feature = "server",
    target_os = "linux",
    any(feature = "blocking", feature = "tokio")
))]
use nfs::server::{LocalFileSystem, Server};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct Files(PathBuf);
impl Files {
    fn new(name: &str) -> nfs::Result<(Self, Server, Vec<u8>)> {
        let root = std::env::temp_dir().join(format!("nfs-slots-{name}-{}", std::process::id()));
        std::fs::create_dir(&root)?;
        let files = Self(root);
        let data = (0..113_599).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        std::fs::write(files.0.join("data"), &data)?;
        let server = Server::builder(LocalFileSystem::new(&files.0)?)
            .root_squash(false)
            .bind("127.0.0.1:0")?;
        Ok((files, server, data))
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "blocking")]
#[test]
fn consecutive_parallel_reads_share_a_session() -> nfs::Result<()> {
    let (_files, server, data) = Files::new("blocking")?;
    for minor in [0, 1, 2] {
        let count = Arc::new(AtomicUsize::new(0));
        let observer = count.clone();
        let mut c = nfs::v4::blocking::Client::builder("127.0.0.1")
            .max_minor_version(minor)
            .port(server.local_addr().port())
            .session_slots(8)
            .read_size(8192)
            .on_connection(move |_, _| {
                observer.fetch_add(1, Ordering::Relaxed);
            })
            .connect()?;
        assert_eq!(c.session_slots(), if minor == 0 { 1 } else { 4 });
        let id = c.session_id();
        let opens = count.load(Ordering::Relaxed);
        assert_eq!(
            c.read_range_parallel("/export/data", 517, 140000)?,
            data[517..]
        );
        assert_eq!(count.load(Ordering::Relaxed) - opens, c.session_slots() - 1);
        assert_eq!(
            c.read_range_parallel("/export/data", 1024, 23000)?,
            data[1024..24024]
        );
        assert!(c.read_range_parallel("/export/data", u64::MAX, 4).is_err());
        assert_eq!(id, c.session_id());
        assert_eq!(c.read("/export/data")?, data);
        c.shutdown()?;
    }
    server.shutdown()
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn async_multislot_reuses_counters() -> nfs::Result<()> {
    let (_files, server, data) = Files::new("async")?;
    let count = Arc::new(AtomicUsize::new(0));
    let observer = count.clone();
    let mut c = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .on_connection(move |_, _| {
            observer.fetch_add(1, Ordering::Relaxed);
        })
        .session_slots(3)
        .read_size(4096)
        .connect()
        .await?;
    assert_eq!(c.session_slots(), 3);
    assert_eq!(
        c.read_range_parallel("/export/data", 0, 120000).await?,
        data
    );
    assert!(
        c.read_range_parallel("/export/data", 120000, 13000)
            .await?
            .is_empty()
    );
    assert_eq!(count.load(Ordering::Relaxed), 5);
    assert_eq!(
        c.read_range_parallel("/export/data", 3, 65536).await?,
        data[3..65539]
    );
    c.shutdown().await?;
    server.shutdown()
}
