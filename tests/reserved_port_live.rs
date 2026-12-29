//! Regression tests against an AUTH_SYS export configured with `secure`.
//! Set NFS_RS_SECURE_V3_TARGET and/or NFS_RS_SECURE_V4_HOST to opt in.
//! The test process needs permission to bind ports below 1024. These tests
//! deliberately verify that ordinary ephemeral-port connections are denied.
#![cfg(any(feature = "blocking", feature = "tokio"))]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nfs::v3::Transport;
use nfs::{Error, Result};

fn configured(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn path(kind: &str) -> String {
    let prefix = std::env::var("NFS_RS_SECURE_PREFIX").unwrap_or_else(|_| "/".into());
    format!(
        "{}/reserved-{kind}-{}-{}",
        prefix.trim_end_matches('/'),
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

fn assert_root_getattr_denied(error: Error) {
    assert!(
        matches!(
            error,
            Error::NfsV4 {
                operation: "GETATTR",
                status: nfs::v4::Status::Perm
            }
        ),
        "expected the secure-export GETATTR regression, got {error}"
    );
}

#[cfg(feature = "blocking")]
#[test]
fn secure_v3_blocking_tcp_udp_reconnect_and_locks() -> Result<()> {
    let Some(target) = configured("NFS_RS_SECURE_V3_TARGET") else {
        return Ok(());
    };
    for transport in [Transport::Tcp, Transport::Udp] {
        let builder = nfs::v3::blocking::ClientBuilder::from_target(&target)?
            .transport(transport)
            .timeout(Some(Duration::from_secs(5)));
        let denied = builder
            .clone()
            .connect()
            .expect_err("secure export must reject high source ports");
        assert!(denied.is_permission_denied(), "{denied}");
        let mut client = builder.reserved_port(true).connect()?;
        let path = path("v3-blocking");
        let payload = vec![0x59; 192 * 1024 + 17];
        let outcome: Result<()> = (|| {
            client.write(&path, &payload)?;
            assert_eq!(client.read(&path)?, payload);
            let lock = client.lock(&path, true, 0, 100)?;
            client.reconnect()?;
            client.unlock(&lock)?;
            assert_eq!(client.read(&path)?, payload);
            Ok(())
        })();
        let cleanup = client.remove(&path);
        let unmount = client.unmount();
        outcome?;
        cleanup?;
        unmount?;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn secure_v3_tokio_tcp_udp_reconnect_and_locks() -> Result<()> {
    let Some(target) = configured("NFS_RS_SECURE_V3_TARGET") else {
        return Ok(());
    };
    for transport in [Transport::Tcp, Transport::Udp] {
        let builder = nfs::v3::tokio::ClientBuilder::from_target(&target)?
            .transport(transport)
            .timeout(Some(Duration::from_secs(5)));
        let denied = builder
            .clone()
            .connect()
            .await
            .expect_err("secure export must reject high source ports");
        assert!(denied.is_permission_denied(), "{denied}");
        let mut client = builder.reserved_port(true).connect().await?;
        let path = path("v3-tokio");
        let payload = vec![0x63; 192 * 1024 + 17];
        let outcome: Result<()> = async {
            client.write(&path, &payload).await?;
            assert_eq!(client.read(&path).await?, payload);
            let lock = client.lock(&path, true, 0, 100).await?;
            client.reconnect().await?;
            client.unlock(&lock).await?;
            assert_eq!(client.read(&path).await?, payload);
            Ok(())
        }
        .await;
        let cleanup = client.remove(&path).await;
        let unmount = client.unmount().await;
        outcome?;
        cleanup?;
        unmount?;
    }
    Ok(())
}

#[cfg(feature = "blocking")]
#[test]
fn secure_v4_blocking_minor_versions_and_reconnect() -> Result<()> {
    let Some(host) = configured("NFS_RS_SECURE_V4_HOST") else {
        return Ok(());
    };
    for minor in [0, 2] {
        let builder = nfs::v4::blocking::Client::builder(&host)
            .max_minor_version(minor)
            .timeout(Some(Duration::from_secs(5)));
        assert_root_getattr_denied(
            builder
                .clone()
                .connect()
                .expect_err("secure export must reject high source ports"),
        );
        let mut client = builder
            .initial_path(std::env::var("NFS_RS_SECURE_PREFIX").unwrap_or_else(|_| "/".into()))
            .reserved_port(true)
            .automatic_lease_renewal(true)
            .connect()?;
        let path = path("v4-blocking");
        let payload = vec![0xa7; 192 * 1024 + 17];
        let outcome: Result<()> = (|| {
            client.write(&path, &payload)?;
            assert_eq!(client.read(&path)?, payload);
            let lock = client.write_lock(&path, 0, 100)?;
            client.reconnect()?;
            assert!(!lock.is_lost());
            client.unlock(lock)?;
            assert_eq!(client.read(&path)?, payload);
            Ok(())
        })();
        let cleanup = client.remove(&path);
        let shutdown = client.shutdown();
        outcome?;
        cleanup?;
        shutdown?;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn secure_v4_tokio_minor_versions_and_reconnect() -> Result<()> {
    let Some(host) = configured("NFS_RS_SECURE_V4_HOST") else {
        return Ok(());
    };
    for minor in [0, 2] {
        let builder = nfs::v4::tokio::Client::builder(&host)
            .max_minor_version(minor)
            .timeout(Some(Duration::from_secs(5)));
        assert_root_getattr_denied(
            builder
                .clone()
                .connect()
                .await
                .expect_err("secure export must reject high source ports"),
        );
        let mut client = builder
            .initial_path(std::env::var("NFS_RS_SECURE_PREFIX").unwrap_or_else(|_| "/".into()))
            .reserved_port(true)
            .automatic_lease_renewal(true)
            .connect()
            .await?;
        let path = path("v4-tokio");
        let payload = vec![0xb2; 192 * 1024 + 17];
        let outcome: Result<()> = async {
            client.write(&path, &payload).await?;
            assert_eq!(client.read(&path).await?, payload);
            let lock = client.write_lock(&path, 0, 100).await?;
            client.reconnect().await?;
            assert!(!lock.is_lost());
            client.unlock(lock).await?;
            assert_eq!(client.read(&path).await?, payload);
            Ok(())
        }
        .await;
        let cleanup = client.remove(&path).await;
        let shutdown = client.shutdown().await;
        outcome?;
        cleanup?;
        shutdown?;
    }
    Ok(())
}
