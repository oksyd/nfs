//! Kerberos interoperability tests against docker/kerberos (MIT KDC + Ganesha).
//!
//! Run the compiled test binary inside the disposable Kerberos container with
//! `NFS_GSS_LIVE=1` to use its credential cache and system GSS library.
//! See the Kerberos job in `.github/workflows/nfs-live.yml` for the setup.
//! TCP covers krb5, krb5i and krb5p. Set `NFS_GSS_UDP_LIVE=1` only with a
//! server that supports RPCSEC_GSS over UDP. The bundled Ganesha fixture
//! rejects those requests.
#![cfg(all(feature = "kerberos", any(feature = "blocking", feature = "tokio")))]

use nfs::rpcsec_gss::{GssConfig, GssService};
use std::time::Duration;

fn enabled() -> bool {
    if std::env::var_os("NFS_GSS_LIVE").is_none() {
        eprintln!("skipping Kerberos live test: set NFS_GSS_LIVE=1 inside docker/kerberos");
        false
    } else {
        true
    }
}

fn auth(service: GssService) -> nfs::Result<GssConfig> {
    GssConfig::kerberos("nfs@nfs-kerberos.test", service)
}

fn transports() -> Vec<nfs::v3::Transport> {
    let mut transports = vec![nfs::v3::Transport::Tcp];
    if std::env::var_os("NFS_GSS_UDP_LIVE").is_some() {
        transports.push(nfs::v3::Transport::Udp);
    }
    transports
}

#[cfg(feature = "blocking")]
#[test]
fn kerberos_v4_blocking_all_protection_modes() -> nfs::Result<()> {
    if !enabled() {
        return Ok(());
    }
    for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
        let mut client = nfs::v4::blocking::Client::builder("127.0.0.1")
            .gss_auth(auth(service)?)
            .timeout(Some(Duration::from_secs(10)))
            .connect()?;
        let path = format!("/export/krb5-blocking-{}", service as u32);
        client.write(&path, b"authenticated NFS data")?;
        assert_eq!(client.read(&path)?, b"authenticated NFS data");
        client.remove(&path)?;
        client.shutdown()?;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn kerberos_v4_tokio_all_protection_modes() -> nfs::Result<()> {
    if !enabled() {
        return Ok(());
    }
    for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
        let mut client = nfs::v4::tokio::Client::builder("127.0.0.1")
            .gss_auth(auth(service)?)
            .timeout(Some(Duration::from_secs(10)))
            .connect()
            .await?;
        let path = format!("/export/krb5-tokio-{}", service as u32);
        client.write(&path, b"authenticated async NFS data").await?;
        assert_eq!(client.read(&path).await?, b"authenticated async NFS data");
        client.remove(&path).await?;
        client.shutdown().await?;
    }
    Ok(())
}

#[cfg(feature = "blocking")]
#[test]
fn kerberos_v3_blocking_all_protection_modes() -> nfs::Result<()> {
    if !enabled() {
        return Ok(());
    }
    for transport in transports() {
        for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
            let mut client = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
                .transport(transport)
                .gss_auth(auth(service)?)
                .timeout(Some(Duration::from_secs(10)))
                .connect()?;
            let path = format!("/krb5-v3-blocking-{}", service as u32);
            client.write(&path, b"authenticated NFSv3 data")?;
            assert_eq!(client.read(&path)?, b"authenticated NFSv3 data");
            client.remove(&path)?;
            client.unmount()?;
        }
    }
    Ok(())
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn kerberos_v3_tokio_all_protection_modes() -> nfs::Result<()> {
    if !enabled() {
        return Ok(());
    }
    for transport in transports() {
        for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
            let mut client = nfs::v3::tokio::Client::builder("127.0.0.1", "/export")
                .transport(transport)
                .gss_auth(auth(service)?)
                .timeout(Some(Duration::from_secs(10)))
                .connect()
                .await?;
            let path = format!("/krb5-v3-tokio-{}", service as u32);
            client
                .write(&path, b"authenticated async NFSv3 data")
                .await?;
            assert_eq!(client.read(&path).await?, b"authenticated async NFSv3 data");
            client.remove(&path).await?;
            client.unmount().await?;
        }
    }
    Ok(())
}
