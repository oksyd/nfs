//! Stream an NFS file into a same-named file in the current directory.
//!
//! Usage:
//!   cargo run --example download -- v3 127.0.0.1:/export /documents/report.pdf
//!   cargo run --example download -- v4 127.0.0.1 /export/documents/report.pdf
//!   cargo run --example download -- v4 127.0.0.1:/export /documents/report.pdf

use std::fs::File;
use std::path::{Component, Path};
use std::process::ExitCode;
use std::time::Duration;

use nfs::{Error, Result};

const USAGE: &str = "Usage:
  cargo run --example download -- [OPTIONS] v2 HOST:/EXPORT /REMOTE/FILE
  cargo run --example download -- [OPTIONS] v3 HOST:/EXPORT /REMOTE/FILE
  cargo run --example download -- [OPTIONS] v4 HOST /REMOTE/FILE
  cargo run --example download -- [OPTIONS] v4 HOST:/PREFIX /REMOTE/FILE

The v2 or v3 path is relative to the export. With v4, use the full path from the
server's NFSv4 root, or HOST:/PREFIX to prepend /PREFIX to /REMOTE/FILE.
The file is saved in the current directory using its remote filename.
Existing files are never overwritten.

--timeout-secs N  Positive socket connect/read/write timeout (default: 5).
--nfs-port PORT   NFS TCP port (v2/v3: discover; v4: default 2049).
--mount-port PORT MOUNT TCP port (v2/v3 only; default: discover).
--resvport        Bind a reserved source port (600..=1023) for secure exports.
                 May require root or CAP_NET_BIND_SERVICE on Linux.
For a v2 or v3 SSH tunnel, set both ports to skip portmapper discovery.
SSH forwarding does not preserve this source port on the final connection.
DNS lookup and the complete download can take longer than this timeout.
Replace HOST and the paths with your actual NFS server and file.";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if is_timeout(&error) {
                eprintln!("download: I/O timed out: {error}");
            } else {
                eprintln!("download: {error}");
            }
            ExitCode::FAILURE
        }
    }
}

fn is_timeout(error: &Error) -> bool {
    match error {
        // Blocking socket timeouts can be reported as WouldBlock on Unix.
        Error::Io(error) => matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ),
        Error::OutcomeUnknown(error) => is_timeout(error),
        Error::Cleanup { primary, .. } => is_timeout(primary),
        _ => false,
    }
}

fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut positionals = Vec::new();
    let mut timeout_secs = 5u64;
    let mut nfs_port = None;
    let mut mount_port = None;
    let mut reserved_port = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--timeout-secs" => {
                timeout_secs = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .filter(|value| *value > 0)
                    .ok_or_else(|| {
                        Error::Protocol("--timeout-secs requires a positive integer".into())
                    })?;
            }
            "--nfs-port" | "--mount-port" => {
                let port = args
                    .next()
                    .and_then(|value| value.parse::<u16>().ok())
                    .filter(|port| *port > 0)
                    .ok_or_else(|| {
                        Error::Protocol(format!("{arg} requires a port in 1..=65535"))
                    })?;
                if arg == "--nfs-port" {
                    nfs_port = Some(port);
                } else {
                    mount_port = Some(port);
                }
            }
            "--resvport" => reserved_port = true,
            option if option.starts_with('-') => {
                return Err(Error::Protocol(format!("unknown option {option}\n{USAGE}")));
            }
            _ => positionals.push(arg),
        }
    }
    let [version, server, remote_path] = positionals.as_slice() else {
        return Err(Error::Protocol(USAGE.into()));
    };
    if !matches!(version.as_str(), "v2" | "v3" | "v4") {
        return Err(Error::Protocol(format!("expected v2, v3 or v4\n{USAGE}")));
    }
    if version == "v4" && mount_port.is_some() {
        return Err(Error::Protocol(
            "--mount-port is only used with v2 or v3".into(),
        ));
    }
    if !remote_path.starts_with('/') {
        return Err(Error::InvalidPath(remote_path.clone()));
    }

    let (server, remote_path) = if version == "v4" && server.contains(":/") {
        let target = nfs::v3::RemoteTarget::parse(server)?;
        // This prefix is part of the NFSv4 namespace; no MOUNT call is needed.
        // Join with NFS separators, since a local Path::join would discard
        // the prefix when given an absolute remote path.
        let path = format!(
            "{}/{}",
            target.export.trim_end_matches('/'),
            remote_path.trim_start_matches('/')
        );
        (target.host, path)
    } else {
        (server.clone(), remote_path.clone())
    };

    // NFS paths use '/' on every platform. Do not interpret the full remote
    // path as a local path or create its parent directories on this machine.
    let name = remote_path.rsplit('/').next().unwrap_or_default();
    let local_path = Path::new(name);
    let mut components = local_path.components();
    if remote_path.split('/').any(|part| part == "..")
        || !matches!(components.next(), Some(Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(Error::InvalidPath(remote_path.clone()));
    }

    let timeout = Some(Duration::from_secs(timeout_secs));
    let auth = nfs::AuthSys::current();
    eprintln!("Connecting to NFS{version} {server} (socket timeout: {timeout_secs}s)...");
    eprintln!(
        "AUTH_SYS identity: uid={} gid={} groups={:?} machine={:?}",
        auth.uid, auth.gid, auth.gids, auth.machine_name
    );
    let (download, cleanup) = match version.as_str() {
        "v2" => {
            let options = nfs::v2::Options {
                mount_port,
                nfs_port,
                timeout,
                reserved_port,
                auth: nfs::Auth::sys(auth),
                ..Default::default()
            };
            let mut client = nfs::v2::blocking::Client::connect_with_options(&server, options)?;
            let download = save_file(local_path, |file| client.read_to_writer(&remote_path, file));
            (download, client.unmount())
        }
        "v3" => {
            let mut builder = nfs::v3::blocking::ClientBuilder::from_target(&server)?
                .auth_sys(auth)
                .timeout(timeout)
                .reserved_port(reserved_port);
            if let Some(port) = mount_port {
                builder = builder.mount_port(port);
            }
            if let Some(port) = nfs_port {
                builder = builder.nfs_port(port);
            }
            let mut client = builder.connect()?;
            eprintln!(
                "Connected. Downloading {remote_path} to ./{}...",
                local_path.display()
            );
            let download = save_file(local_path, |file| client.read_to_writer(&remote_path, file));
            (download, client.unmount())
        }
        "v4" => {
            // Discover capabilities on the filesystem containing the requested
            // file. The server's pseudo-root need not share its export policy
            // or filesystem limits.
            let parent = remote_path
                .rsplit_once('/')
                .map(|(parent, _)| parent)
                .filter(|parent| !parent.is_empty())
                .unwrap_or("/");
            eprintln!("NFSv4 filesystem discovery path: {parent}");
            let mut builder = nfs::v4::blocking::Client::builder(&server)
                .auth_sys(auth)
                .initial_path(parent)
                .timeout(timeout)
                .reserved_port(reserved_port)
                .on_connection(|local, peer| {
                    let port_kind = if local.port() < 1024 {
                        "reserved"
                    } else {
                        "unprivileged"
                    };
                    eprintln!(
                        "NFSv4 TCP connection: {local} -> {peer} (local source port is {port_kind})"
                    );
                });
            if let Some(port) = nfs_port {
                builder = builder.port(port);
            }
            let mut client = builder.connect()?;
            eprintln!(
                "Connected. Downloading {remote_path} to ./{}...",
                local_path.display()
            );
            let download = save_file(local_path, |file| client.read_to_writer(&remote_path, file));
            (download, client.shutdown())
        }
        _ => unreachable!(),
    };

    if let Ok(bytes) = &download {
        println!(
            "Downloaded {bytes} bytes from {server} ({remote_path}) to ./{}",
            local_path.display()
        );
    }
    finish(download, cleanup, "close download connection")?;
    Ok(())
}

fn save_file(path: &Path, read: impl FnOnce(&mut File) -> Result<u64>) -> Result<u64> {
    // create_new also refuses to follow an existing symbolic link.
    let mut file = File::create_new(path)?;
    let result = read(&mut file).and_then(|bytes| {
        file.sync_all()?;
        Ok(bytes)
    });
    drop(file);

    // Only remove a file that this invocation successfully created. Completed
    // files remain available even if closing the NFS connection later fails.
    if result.is_err() {
        finish(
            result,
            std::fs::remove_file(path).map_err(Error::from),
            "remove partial download",
        )
    } else {
        result
    }
}

fn finish<T>(result: Result<T>, cleanup: Result<()>, context: &'static str) -> Result<T> {
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(primary), Err(cleanup)) => Err(Error::Cleanup {
            context,
            primary: Box::new(primary),
            cleanup: Box::new(cleanup),
        }),
    }
}
