//! Active/passive NFS on coherent shared storage. See server::failover for
//! fencing and storage requirements. Send SIGTERM for a planned handoff.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This example requires Linux.");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use nfs::server::{LocalFileSystem, Server, failover::Standby};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    static STOP: AtomicBool = AtomicBool::new(false);
    extern "C" fn stop(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }

    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 4 || matches!(args[0].as_str(), "-h" | "--help") {
        eprintln!("Usage: failover BIND_ADDRESS NFS_SERVICE_NAME DIRECTORY SHARED_STATE_DIR");
        eprintln!("Each node must use the same export, service name and private state directory.");
        eprintln!("For example: failover 127.0.0.1:12049 files.example.com /srv/data /srv/state");
        if args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help") {
            return Ok(());
        }
        std::process::exit(2);
    }
    let address: std::net::SocketAddr = args[0].parse()?;
    let standby = Standby::new(&args[3])?;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: the handler has C signal ABI and only sets a static atomic.
        if unsafe { libc::signal(signal, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    eprintln!("Standby for {}", args[1]);
    while !STOP.load(Ordering::Relaxed) {
        let Some(server) = standby.try_activate(address, |handles| {
            let fs = LocalFileSystem::with_persistent_handles(&args[2], handles)?;
            Ok(Server::builder(fs).nsm_name(&args[1]))
        })?
        else {
            std::thread::sleep(Duration::from_millis(250));
            continue;
        };
        let epoch = server.active_epoch()?.ok_or("missing active epoch")?;
        eprintln!(
            "Active epoch {epoch}, serving /export at {}",
            server.local_addr()
        );
        while !STOP.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(250));
            server.active_epoch()?;
        }
        server.shutdown()?;
        eprintln!("Released epoch {epoch}");
    }
    Ok(())
}
