//! Exercises monitored NLM against a local rpc.statd and remote NFS server.
//! Set NFS_RS_NSM_WAIT_FILE to pause while an external harness restarts the server.
use nfs::v3::nsm::{MonitoredNlmClient, NsmConfig};
use std::net::ToSocketAddrs;
use std::time::{Duration, Instant};
fn main() -> nfs::Result<()> {
    let server = std::env::var("NFS_RS_NSM_SERVER").unwrap_or_else(|_| "127.0.0.1".into());
    let caller = std::env::var("NFS_RS_NSM_CALLER").unwrap_or_else(|_| "localhost".into());
    let address = (server.as_str(), 32768).to_socket_addrs()?.next().unwrap();
    let mut config = NsmConfig::new(&server, address, caller);
    config.recovery_timeout = Duration::from_secs(15);
    let manager = MonitoredNlmClient::connect(config)?;
    let mut nfs = nfs::v3::blocking::Client::builder(&server, "/srv/nfs-rs/export").connect()?;
    let path = format!("/nsm-probe-{}", std::process::id());
    nfs.write(&path, b"monitored lock")?;
    let handle = nfs.file_handle(&path)?;
    let token = manager.lock(handle, true, 0, 0)?;
    assert!(nfs.test_lock(&path, true, 0, 0)?.is_some());
    println!(
        "NSM_LOCK_HELD callback={} local_state={}",
        manager.callback_address(),
        manager.local_monitor_state()
    );
    if let Ok(wait_file) = std::env::var("NFS_RS_NSM_WAIT_FILE") {
        let start = Instant::now();
        while !std::path::Path::new(&wait_file).exists() {
            assert!(
                start.elapsed() < Duration::from_secs(180),
                "server restart harness timed out"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        while manager.is_recovering() {
            assert!(start.elapsed() < Duration::from_secs(180));
            std::thread::sleep(Duration::from_millis(20));
        }
        token.check()?;
        nfs.reconnect()?;
        assert!(
            nfs.test_lock(&path, true, 0, 0)?.is_some(),
            "server lost a lock reported as held"
        );
        println!("NSM_LOCK_RECOVERED");
    }
    manager.unlock(&token)?;
    assert!(nfs.test_lock(&path, true, 0, 0)?.is_none());
    manager.shutdown()?;
    nfs.remove(&path)?;
    nfs.unmount()?;
    println!("NSM_LOCK_RELEASED");
    Ok(())
}
