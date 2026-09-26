#![cfg(any(feature = "blocking", feature = "tokio"))]
use nfs::v3::{NlmStatus, Transport};
use nfs::{Error, Result};

fn target() -> Option<String> {
    std::env::var("NFS_RS_V3_TARGET")
        .ok()
        .filter(|value| !value.is_empty())
}
fn filename(kind: &str) -> String {
    format!(
        "/nlm-udp-{kind}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

#[cfg(feature = "blocking")]
#[test]
fn live_v3_blocking_udp_and_nlm_when_configured() -> Result<()> {
    let Some(target) = target() else {
        return Ok(());
    };
    let path = filename("blocking");
    let mut first = nfs::v3::blocking::ClientBuilder::from_target(&target)?
        .transport(Transport::Udp)
        .connect()?;
    let mut second = nfs::v3::blocking::ClientBuilder::from_target(&target)?
        .transport(Transport::Tcp)
        .connect()?;
    let payload = vec![0x5a; 200_123];
    first.write(&path, &payload)?;
    assert_eq!(second.read(&path)?, payload);
    let token = first.lock(&path, true, 0, 100)?;
    let holder = second
        .test_lock(&path, true, 0, 100)?
        .expect("held lock must conflict");
    assert!(holder.exclusive);
    assert!(matches!(
        second.lock(&path, true, 0, 100),
        Err(Error::Nlm {
            status: NlmStatus::Denied
        })
    ));
    first.reconnect()?;
    first.unlock(&token)?;
    assert!(second.test_lock(&path, true, 0, 100)?.is_none());
    let shared_a = first.lock(&path, false, 0, 0)?;
    let shared_b = second.lock(&path, false, 0, 0)?;
    first.unlock(&shared_a)?;
    second.unlock(&shared_b)?;
    // A second client using the same transport and OS process must have a
    // distinct NLM svid, otherwise Linux treats both as the same owner.
    let mut third = nfs::v3::blocking::Client::connect(&target)?;
    let exclusive = second.lock(&path, true, 0, 0)?;
    assert!(matches!(
        third.append_locked(&path, b"denied"),
        Err(Error::Nlm {
            status: NlmStatus::Denied
        })
    ));
    second.unlock(&exclusive)?;
    assert_eq!(third.append_locked(&path, b"tail")?, 4);
    let mut reader = &b"reader"[..];
    assert_eq!(third.append_from_reader_locked(&path, &mut reader)?, 6);
    assert!(third.read(&path)?.ends_with(b"tailreader"));
    third.unmount()?;
    first.remove(&path)?;
    first.unmount()?;
    second.unmount()?;
    Ok(())
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn live_v3_tokio_udp_and_nlm_when_configured() -> Result<()> {
    let Some(target) = target() else {
        return Ok(());
    };
    let path = filename("tokio");
    let mut first = nfs::v3::tokio::ClientBuilder::from_target(&target)?
        .transport(Transport::Udp)
        .connect()
        .await?;
    let mut second = nfs::v3::tokio::ClientBuilder::from_target(&target)?
        .transport(Transport::Tcp)
        .connect()
        .await?;
    let payload = vec![0x5a; 200_123];
    first.write(&path, &payload).await?;
    assert_eq!(second.read(&path).await?, payload);
    let token = first.lock(&path, true, 0, 100).await?;
    let holder = second
        .test_lock(&path, true, 0, 100)
        .await?
        .expect("held lock must conflict");
    assert!(holder.exclusive);
    assert!(matches!(
        second.lock(&path, true, 0, 100).await,
        Err(Error::Nlm {
            status: NlmStatus::Denied
        })
    ));
    first.reconnect().await?;
    first.unlock(&token).await?;
    assert!(second.test_lock(&path, true, 0, 100).await?.is_none());
    let shared_a = first.lock(&path, false, 0, 0).await?;
    let shared_b = second.lock(&path, false, 0, 0).await?;
    first.unlock(&shared_a).await?;
    second.unlock(&shared_b).await?;
    // A second client using the same transport and OS process must have a
    // distinct NLM svid, otherwise Linux treats both as the same owner.
    let mut third = nfs::v3::tokio::Client::connect(&target).await?;
    let exclusive = second.lock(&path, true, 0, 0).await?;
    assert!(matches!(
        third.append_locked(&path, b"denied").await,
        Err(Error::Nlm {
            status: NlmStatus::Denied
        })
    ));
    second.unlock(&exclusive).await?;
    assert_eq!(third.append_locked(&path, b"tail").await?, 4);
    let mut reader = &b"reader"[..];
    assert_eq!(
        third.append_from_reader_locked(&path, &mut reader).await?,
        6
    );
    assert!(third.read(&path).await?.ends_with(b"tailreader"));
    third.unmount().await?;
    first.remove(&path).await?;
    first.unmount().await?;
    second.unmount().await?;
    Ok(())
}
