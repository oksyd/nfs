//! Concurrency and cancellation checks against a configured live NFS server.
#[cfg(any(feature = "blocking", feature = "tokio"))]
use nfs::{Result, RetryPolicy};
#[cfg(any(feature = "blocking", feature = "tokio"))]
use std::time::Duration;

#[cfg(any(feature = "blocking", feature = "tokio"))]
fn record(writer: u8, index: u8) -> Vec<u8> {
    let mut data = vec![b'a' + writer; 257];
    data[0] = writer;
    data[1] = index;
    data
}
#[cfg(any(feature = "blocking", feature = "tokio"))]
fn verify(data: &[u8]) {
    assert_eq!(data.len(), 4 * 6 * 257);
    let mut seen = std::collections::BTreeSet::new();
    for chunk in data.as_chunks::<257>().0 {
        assert_eq!(chunk.as_slice(), record(chunk[0], chunk[1]));
        assert!(chunk[0] < 4 && chunk[1] < 6);
        assert!(seen.insert((chunk[0], chunk[1])), "duplicate record");
    }
    assert_eq!(seen.len(), 24);
}

#[cfg(feature = "blocking")]
#[test]
fn live_locked_append_preserves_concurrent_records_blocking() -> Result<()> {
    let Ok(host) = std::env::var("NFS_RS_V4_HOST") else {
        return Ok(());
    };
    for minor in [0, 2] {
        let prefix = std::env::var("NFS_RS_V4_PREFIX").unwrap_or_else(|_| "/".into());
        let path = format!(
            "{}/locked-append-blocking-{}-{minor}",
            prefix.trim_end_matches('/'),
            std::process::id()
        );
        let mut client = nfs::v4::blocking::Client::builder(&host)
            .max_minor_version(minor)
            .connect()?;
        client.write(&path, b"")?;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let workers: Vec<_> = (0..4)
            .map(|writer| {
                let host = host.clone();
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || -> Result<()> {
                    let mut client = nfs::v4::blocking::Client::builder(&host)
                        .max_minor_version(minor)
                        .write_size(64)
                        .retry_policy(RetryPolicy::new(
                            50,
                            Duration::from_millis(1),
                            Duration::from_millis(20),
                        ))
                        .connect()?;
                    barrier.wait();
                    for index in 0..6 {
                        let bytes = record(writer, index);
                        let written = if index % 2 == 0 {
                            client.append_locked(&path, &bytes)?
                        } else {
                            client.append_from_reader_locked(
                                &path,
                                &mut std::io::Cursor::new(bytes),
                            )?
                        };
                        assert_eq!(written, 257);
                    }
                    client.shutdown()
                })
            })
            .collect();
        let mut result = Ok(());
        for worker in workers {
            if let Err(error) = worker.join().unwrap() {
                result = Err(error);
            }
        }
        let contents = client.read(&path);
        let cleanup = client.remove(&path);
        let shutdown = client.shutdown();
        result?;
        verify(&contents?);
        cleanup?;
        shutdown?;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn live_locked_append_preserves_concurrent_records_tokio() -> Result<()> {
    let Ok(host) = std::env::var("NFS_RS_V4_HOST") else {
        return Ok(());
    };
    for minor in [0, 2] {
        let prefix = std::env::var("NFS_RS_V4_PREFIX").unwrap_or_else(|_| "/".into());
        let path = format!(
            "{}/locked-append-tokio-{}-{minor}",
            prefix.trim_end_matches('/'),
            std::process::id()
        );
        let mut client = nfs::v4::tokio::Client::builder(&host)
            .max_minor_version(minor)
            .connect()
            .await?;
        client.write(&path, b"").await?;
        let mut workers = Vec::new();
        for writer in 0..4 {
            let host = host.clone();
            let path = path.clone();
            workers.push(tokio::spawn(async move {
                let mut client = nfs::v4::tokio::Client::builder(&host)
                    .max_minor_version(minor)
                    .write_size(64)
                    .retry_policy(RetryPolicy::new(
                        50,
                        Duration::from_millis(1),
                        Duration::from_millis(20),
                    ))
                    .connect()
                    .await?;
                for index in 0..6 {
                    let bytes = record(writer, index);
                    let written = if index % 2 == 0 {
                        client.append_locked(&path, &bytes).await?
                    } else {
                        client
                            .append_from_reader_locked(&path, std::io::Cursor::new(bytes))
                            .await?
                    };
                    assert_eq!(written, 257);
                }
                client.shutdown().await
            }));
        }
        let mut result = Ok(());
        for worker in workers {
            if let Err(error) = worker.await.unwrap() {
                result = Err(error);
            }
        }
        let contents = client.read(&path).await;
        let cleanup = client.remove(&path).await;
        let shutdown = client.shutdown().await;
        result?;
        verify(&contents?);
        cleanup?;
        shutdown?;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn live_cancelled_locked_append_releases_lock_while_reader_pending() -> Result<()> {
    let Ok(host) = std::env::var("NFS_RS_V4_HOST") else {
        return Ok(());
    };
    let prefix = std::env::var("NFS_RS_V4_PREFIX").unwrap_or_else(|_| "/".into());
    let path = format!(
        "{}/locked-append-cancel-{}",
        prefix.trim_end_matches('/'),
        std::process::id()
    );
    let mut observer = nfs::v4::tokio::Client::connect(&host).await?;
    observer.write(&path, b"").await?;
    let mut appender = nfs::v4::tokio::Client::connect(&host).await?;
    let (reader, _pending_writer) = tokio::io::duplex(16);
    let task_path = path.clone();
    let task =
        tokio::spawn(async move { appender.append_from_reader_locked(&task_path, reader).await });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if observer
            .test_lock(&path, nfs::v4::LockType::Write, 0, u64::MAX)
            .await?
            .is_some()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "append worker did not acquire lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let lock = loop {
        match observer.write_lock(&path, 0, u64::MAX).await {
            Ok(lock) => break lock,
            Err(nfs::Error::NfsV4 {
                status: nfs::v4::Status::Denied,
                ..
            }) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "cancelled append leaked whole-file lock"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => return Err(error),
        }
    };
    observer.unlock(lock).await?;
    assert!(observer.read(&path).await?.is_empty());
    observer.remove(&path).await?;
    observer.shutdown().await
}
