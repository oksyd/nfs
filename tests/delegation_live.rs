//! Live server recall checks. NFS_RS_REQUIRE_DELEGATION makes a declined grant fail.
#[cfg(any(feature = "blocking", feature = "tokio"))]
use nfs::Result;

#[cfg(feature = "blocking")]
#[test]
fn live_managed_delegation_recall_blocking() -> Result<()> {
    let Ok(host) = std::env::var("NFS_RS_V4_HOST") else {
        return Ok(());
    };
    let prefix = std::env::var("NFS_RS_V4_PREFIX").unwrap_or_else(|_| "/".into());
    for minor in [0, 2] {
        let path = format!(
            "{}/delegation-blocking-{}-{minor}",
            prefix.trim_end_matches('/'),
            std::process::id()
        );
        let mut writer = nfs::v4::blocking::Client::builder(&host)
            .max_minor_version(minor)
            .connect()?;
        writer.write(&path, b"original")?;
        let mut reader = nfs::v4::blocking::Client::builder(&host)
            .max_minor_version(minor)
            .managed_delegations(true)
            .connect()?;
        let result = (|| -> Result<()> {
            let mut delegation = None;
            for _ in 0..30 {
                delegation = reader.request_read_delegation(&path)?;
                if delegation.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if let Some(grant) = delegation {
                assert!(grant.is_valid());
                // Reader remains idle while its independent callback and return
                // workers satisfy the writer's conflicting OPEN.
                writer.write(&path, b"changed")?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !grant.is_returned() && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(grant.is_recalled());
                assert!(grant.is_returned());
                assert!(!grant.is_valid());
                assert_eq!(reader.read(&path)?, b"changed");
            } else {
                assert!(
                    std::env::var("NFS_RS_REQUIRE_DELEGATION").is_err(),
                    "server declined a read delegation for minor {minor}"
                );
            }
            Ok(())
        })();
        let reader_shutdown = reader.shutdown();
        let cleanup = writer.remove(&path);
        let writer_shutdown = writer.shutdown();
        result?;
        reader_shutdown?;
        cleanup?;
        writer_shutdown?;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn live_managed_delegation_recall_tokio() -> Result<()> {
    let Ok(host) = std::env::var("NFS_RS_V4_HOST") else {
        return Ok(());
    };
    let prefix = std::env::var("NFS_RS_V4_PREFIX").unwrap_or_else(|_| "/".into());
    for minor in [0, 2] {
        let path = format!(
            "{}/delegation-tokio-{}-{minor}",
            prefix.trim_end_matches('/'),
            std::process::id()
        );
        let mut writer = nfs::v4::tokio::Client::builder(&host)
            .max_minor_version(minor)
            .connect()
            .await?;
        writer.write(&path, b"original").await?;
        let mut reader = nfs::v4::tokio::Client::builder(&host)
            .max_minor_version(minor)
            .managed_delegations(true)
            .connect()
            .await?;
        let result: Result<()> = async {
            let mut delegation = None;
            for _ in 0..30 {
                delegation = reader.request_read_delegation(&path).await?;
                if delegation.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if let Some(grant) = delegation {
                assert!(grant.is_valid());
                writer.write(&path, b"changed").await?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !grant.is_returned() && std::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                assert!(grant.is_recalled());
                assert!(grant.is_returned());
                assert!(!grant.is_valid());
                assert_eq!(reader.read(&path).await?, b"changed");
            } else {
                assert!(
                    std::env::var("NFS_RS_REQUIRE_DELEGATION").is_err(),
                    "server declined a read delegation for minor {minor}"
                );
            }
            Ok(())
        }
        .await;
        let reader_shutdown = reader.shutdown().await;
        let cleanup = writer.remove(&path).await;
        let writer_shutdown = writer.shutdown().await;
        result?;
        reader_shutdown?;
        cleanup?;
        writer_shutdown?;
    }
    Ok(())
}
