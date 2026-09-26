//! Live minor-zero interoperability checks, enabled by NFS_RS_V4_HOST.
#[cfg(any(feature = "blocking", feature = "tokio"))]
use nfs::Result;

#[cfg(feature = "blocking")]
#[test]
fn live_v40_blocking_crud_lock_reconnect() -> Result<()> {
    let Ok(host) = std::env::var("NFS_RS_V4_HOST") else {
        return Ok(());
    };
    let prefix = std::env::var("NFS_RS_V4_PREFIX").unwrap_or_else(|_| "/".into());
    let root = format!(
        "{}/v40-blocking-{}",
        prefix.trim_end_matches('/'),
        std::process::id()
    );
    let file = format!("{root}/file");
    let copied = format!("{root}/copy");
    let mut client = nfs::v4::blocking::Client::builder(&host)
        .max_minor_version(0)
        .automatic_lease_renewal(true)
        .connect()?;
    assert_eq!(client.minor_version(), 0);
    let outcome: Result<()> = (|| {
        client.mkdir(&root, 0o755)?;
        client.write(&file, b"v40 data")?;
        assert_eq!(client.read(&file)?, b"v40 data");
        client.copy(&file, &copied)?;
        assert_eq!(client.read(&copied)?, b"v40 data");
        let lock = client.write_lock(&file, 0, 8)?;
        client.renew()?;
        client.reconnect()?;
        assert!(!lock.is_lost());
        client.unlock(lock)?;
        client.write_at(&file, 4, b"test")?;
        assert_eq!(client.read(&file)?, b"v40 test");
        Ok(())
    })();
    let cleanup = client.remove_all_if_exists(&root);
    let shutdown = client.shutdown();
    outcome?;
    cleanup?;
    shutdown
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn live_v40_tokio_crud_lock_reconnect() -> Result<()> {
    let Ok(host) = std::env::var("NFS_RS_V4_HOST") else {
        return Ok(());
    };
    let prefix = std::env::var("NFS_RS_V4_PREFIX").unwrap_or_else(|_| "/".into());
    let root = format!(
        "{}/v40-tokio-{}",
        prefix.trim_end_matches('/'),
        std::process::id()
    );
    let file = format!("{root}/file");
    let copied = format!("{root}/copy");
    let mut client = nfs::v4::tokio::Client::builder(&host)
        .max_minor_version(0)
        .automatic_lease_renewal(true)
        .connect()
        .await?;
    assert_eq!(client.minor_version(), 0);
    let outcome: Result<()> = async {
        client.mkdir(&root, 0o755).await?;
        client.write(&file, b"v40 data").await?;
        assert_eq!(client.read(&file).await?, b"v40 data");
        client.copy(&file, &copied).await?;
        assert_eq!(client.read(&copied).await?, b"v40 data");
        let lock = client.write_lock(&file, 0, 8).await?;
        client.renew().await?;
        client.reconnect().await?;
        assert!(!lock.is_lost());
        client.unlock(lock).await?;
        client.write_at(&file, 4, b"test").await?;
        assert_eq!(client.read(&file).await?, b"v40 test");
        Ok(())
    }
    .await;
    let cleanup = client.remove_all_if_exists(&root).await;
    let shutdown = client.shutdown().await;
    outcome?;
    cleanup?;
    shutdown
}
