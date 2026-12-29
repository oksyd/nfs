//! Copy between two configured NFSv4.2 servers, including asynchronous completion.
use nfs::v4::{NetLoc, Status, blocking::Client};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

fn connect(address: SocketAddr, callbacks: bool) -> nfs::Result<Client> {
    Client::builder(address.ip().to_string())
        .port(address.port())
        .initial_path("/export")
        .max_minor_version(2)
        .managed_offloads(callbacks)
        .automatic_lease_renewal(true)
        .timeout(Some(Duration::from_secs(10)))
        .connect()
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 5 {
        return Err("Usage: copy_offload SOURCE_IP:PORT SOURCE_PATH TARGET_IP:PORT TARGET_PATH TARGET_COPY_NAME\nBoth servers must configure matching CopyPeer locations. This example uses AUTH_SYS and requires explicit allow_insecure_auth_sys(true) on a trusted network.".into());
    }
    let mut source = connect(args[0].parse()?, false)?;
    let mut target = connect(args[2].parse()?, true)?;
    let handle = source.file_handle(&args[1])?;
    let size = source
        .getattr(&args[1])?
        .size
        .ok_or("source GETATTR omitted size")?;
    let notify = source.copy_notify(&args[1], NetLoc::Name(args[4].clone()))?;
    let mut task = None;
    let copied = (|| -> Result<u64, Box<dyn std::error::Error>> {
        target.write(&args[3], &[])?;
        let copy = target.copy_from(&handle, &notify, &args[3], 0, 0, 0)?;
        let response = copy.response.ok_or("COPY returned no write response")?;
        task = response.callback_id;
        if let Some(stateid) = task {
            let deadline = Instant::now() + Duration::from_secs(300);
            loop {
                let status = target.offload_status(stateid)?;
                if let Some(complete) = status.complete {
                    if complete != Status::Ok {
                        return Err(format!(
                            "COPY failed after {} bytes: {complete:?}",
                            status.count
                        )
                        .into());
                    }
                    return Ok(status.count);
                }
                if Instant::now() >= deadline {
                    return Err("COPY exceeded five-minute deadline".into());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        Ok(response.count)
    })();
    let cancel_target = task.map(|id| target.offload_cancel(id)).transpose();
    let cancel_source = source.offload_cancel(notify.stateid);
    let copied = copied?;
    cancel_target?;
    cancel_source?;
    if copied != size {
        return Err(format!("short copy: {copied}/{size} bytes").into());
    }
    // Verification is deliberately separate from the server-to-server transfer.
    let mut offset = 0;
    while offset < size {
        let amount = (size - offset).min(128 * 1024);
        let expected = source.read_range(&args[1], offset, amount)?;
        let actual = target.read_range(&args[3], offset, amount)?;
        if expected != actual || actual.len() as u64 != amount {
            return Err(format!("copy verification failed at byte {offset}").into());
        }
        offset += amount;
    }
    println!(
        "Copied and verified {copied} bytes: {} -> {}",
        args[1], args[3]
    );
    source.shutdown()?;
    target.shutdown()?;
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("copy_offload: {error}");
        std::process::exit(1);
    }
}
