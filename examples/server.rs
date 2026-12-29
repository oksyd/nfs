//! Serve Linux directories through NFSv3 and NFSv4.0/4.1/4.2.

#[cfg(target_os = "linux")]
use nfs::server::{Export, LocalFileSystem, Server, quota::LinuxQuota};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("server: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run() -> nfs::Result<()> {
    Err(nfs::Error::Protocol(
        "the local-directory server example currently requires Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
fn run() -> nfs::Result<()> {
    let mut exports_file = None;
    let mut watch = false;
    let mut legacy = false;
    let mut udp = false;
    let mut quota = false;
    let mut audit = false;
    let mut metrics = None;
    let mut rate = 0;
    let mut all_squash = false;
    let mut anonuid = None;
    let mut anongid = None;
    let mut allow_device_nodes = false;
    let mut directory = None;
    let mut address = "127.0.0.1:12049".to_owned();
    let mut export = None;
    let mut read_only = false;
    let mut root_squash = true;
    let mut reserved = false;
    let mut state_directory: Option<std::path::PathBuf> = None;
    let mut rpcbind = None;
    let mut nsm_name = None;
    let mut pnfs = None;
    let mut delegations = false;
    let mut pnfs_control = None;
    let mut pnfs_data_servers = Vec::new();
    let mut pnfs_data_id = None;
    let mut pnfs_stripe_unit = 65_536u32;
    let mut pnfs_flex_mirrors = 1usize;
    let mut pnfs_clock_skew = std::time::Duration::from_secs(1);
    let mut pnfs_tuning = false;
    let mut copy_names = Vec::new();
    let mut copy_peers = Vec::new();
    let mut copy_allow_auth_sys = false;
    let mut gss_service = None;
    let mut keytab = None;
    let mut principal = None;
    let mut uid = None;
    let mut gid = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: cargo run --features server --example server -- [OPTIONS] (DIRECTORY | --exports FILE)

--exports FILE       Load local directories and host policies from an exports file
--watch-exports      Reload changed exports once per second, retaining the last valid configuration
--nfsv2              Enable legacy NFSv2 and MOUNT v1 with volatile handles
--udp                Also serve NFSv2 (if enabled), NFSv3 and ancillary RPC services over UDP
--rquota             Enable read-only user/group quota queries (Linux 5.14+)
--requests-per-second N  RPC limit per source IP, 0 for unlimited
--audit              Write NFS operation records to stderr
--metrics-file PATH  Atomically update a Prometheus textfile once per second
--all-squash         Map every caller to the anonymous account
--anonuid UID        Anonymous user ID (default 65534)
--anongid GID        Anonymous group ID (default 65534)
--allow-device-nodes  Permit unsquashed root to create block and character devices
--bind ADDRESS       TCP address (default: 127.0.0.1:12049)
--export PATH        NFS export path (default: /export)
--rpcbind ADDRESS    Discovery listener (normally 0.0.0.0:111)
--nsm-name NAME      Server name used by clients for NSM reboot notifications
--state-dir PATH     Durable handles and recovery (Linux native handles required)
--pnfs-address ADDR  Enable co-located pNFS using this reachable DS address
--pnfs-control PATH  Shared private control directory for distributed pNFS
--pnfs-data-server HEX32@IP:PORT  MDS: add a data server (repeatable)
--pnfs-data-id HEX32  DS: serve this configured data server identity
--pnfs-stripe-unit N  MDS: stripe bytes (default: 65536)
--pnfs-flex-mirrors N  MDS: equal groups of data servers on shared storage (default: 1)
--pnfs-clock-skew-ms N  Maximum clock skew between nodes (default: 1000)
--copy-name NAME     Advertise this COPY source name (repeatable)
--copy-peer NAME@IP:PORT  Trusted COPY partner (repeatable)
--copy-allow-auth-sys  Allow COPY peers using the daemon UID/GID on trusted networks
--delegations        Enable caching if coherent file access goes through this server
--gss-service NAME   Require Kerberos for nfs@hostname (--features server,kerberos)
--keytab PATH        Service keytab
--principal NAME    Exact allowed Kerberos principal
--uid UID --gid GID  Local identity for that principal
--read-only          Reject filesystem mutations
--no-root-squash     Honor client UID/GID 0 (default: map to 65534)
--resvport           Require clients to use a source port below 1024

Use --export, --state-dir, squash options and --allow-device-nodes only with DIRECTORY.
Use --rquota with static directories. Store configuration, keys and metrics outside all exports.
Serves NFSv3 and NFSv4.0/4.1/4.2 over TCP. For v3 set both NFS and MOUNT ports.
AUTH_SYS assumes trusted clients. Stop the process with Ctrl+C."
                );
                return Ok(());
            }
            "--bind"
            | "--exports"
            | "--metrics-file"
            | "--requests-per-second"
            | "--anonuid"
            | "--anongid"
            | "--export"
            | "--state-dir"
            | "--rpcbind"
            | "--pnfs-address"
            | "--pnfs-control"
            | "--pnfs-data-server"
            | "--pnfs-data-id"
            | "--pnfs-stripe-unit"
            | "--pnfs-flex-mirrors"
            | "--pnfs-clock-skew-ms"
            | "--copy-name"
            | "--copy-peer"
            | "--gss-service"
            | "--keytab"
            | "--principal"
            | "--uid"
            | "--gid"
            | "--nsm-name" => {
                let value = args
                    .next()
                    .ok_or_else(|| nfs::Error::Protocol(format!("{arg} requires a value")))?;
                match arg.as_str() {
                    "--pnfs-control" => pnfs_control = Some(std::path::PathBuf::from(value)),
                    "--pnfs-data-id" => pnfs_data_id = Some(data_server_id(&value)?),
                    "--pnfs-data-server" => {
                        let (id, address) = value.split_once('@').ok_or_else(|| {
                            nfs::Error::Protocol("--pnfs-data-server expects HEX32@IP:PORT".into())
                        })?;
                        pnfs_data_servers.push(nfs::server::distributed::DataServer {
                            id: data_server_id(id)?,
                            address: address.parse().map_err(|e| {
                                nfs::Error::Protocol(format!("invalid data-server address: {e}"))
                            })?,
                        });
                    }
                    "--pnfs-flex-mirrors" => {
                        pnfs_tuning = true;
                        pnfs_flex_mirrors = value.parse().map_err(|e| {
                            nfs::Error::Protocol(format!("invalid Flex Files mirror count: {e}"))
                        })?;
                    }
                    "--pnfs-stripe-unit" => {
                        pnfs_tuning = true;
                        pnfs_stripe_unit = value.parse().map_err(|e| {
                            nfs::Error::Protocol(format!("invalid stripe unit: {e}"))
                        })?
                    }
                    "--pnfs-clock-skew-ms" => {
                        pnfs_tuning = true;
                        pnfs_clock_skew =
                            std::time::Duration::from_millis(value.parse().map_err(|e| {
                                nfs::Error::Protocol(format!("invalid maximum clock skew: {e}"))
                            })?);
                    }
                    "--copy-name" => copy_names.push(nfs::v4::NetLoc::Name(value)),
                    "--copy-peer" => {
                        let (name, address) = value.split_once('@').ok_or_else(|| {
                            nfs::Error::Protocol("--copy-peer expects NAME@IP:PORT".into())
                        })?;
                        if name.is_empty() {
                            return Err(nfs::Error::Protocol("copy peer name is empty".into()));
                        }
                        let address = address.parse().map_err(|e| {
                            nfs::Error::Protocol(format!("invalid copy peer address: {e}"))
                        })?;
                        let identity = nfs::AuthSys::current();
                        let uid = identity.uid;
                        copy_peers.push(nfs::server::CopyPeer::new(
                            nfs::v4::NetLoc::Name(name.into()),
                            address,
                            nfs::Auth::Sys(identity),
                            uid,
                        ));
                    }
                    "--bind" => address = value,
                    "--nsm-name" => nsm_name = Some(value),
                    "--export" => export = Some(value),
                    "--exports" => exports_file = Some(PathBuf::from(value)),
                    "--metrics-file" => metrics = Some(PathBuf::from(value)),
                    "--requests-per-second" | "--anonuid" | "--anongid" => {
                        let n = value
                            .parse::<u32>()
                            .map_err(|e| nfs::Error::Protocol(format!("invalid {arg}: {e}")))?;
                        match arg.as_str() {
                            "--requests-per-second" => rate = n,
                            "--anonuid" => anonuid = Some(n),
                            _ => anongid = Some(n),
                        }
                    }
                    "--state-dir" => state_directory = Some(value.into()),
                    "--rpcbind" => {
                        rpcbind = Some(value.parse().map_err(|e| {
                            nfs::Error::Protocol(format!("invalid rpcbind address: {e}"))
                        })?)
                    }
                    "--pnfs-address" => {
                        pnfs = Some(value.parse().map_err(|e| {
                            nfs::Error::Protocol(format!("invalid pNFS address: {e}"))
                        })?)
                    }
                    "--gss-service" => gss_service = Some(value),
                    "--keytab" => keytab = Some(std::path::PathBuf::from(value)),
                    "--principal" => principal = Some(value),
                    "--uid" => {
                        uid = Some(
                            value
                                .parse::<u32>()
                                .map_err(|e| nfs::Error::Protocol(format!("invalid uid: {e}")))?,
                        )
                    }
                    "--gid" => {
                        gid = Some(
                            value
                                .parse::<u32>()
                                .map_err(|e| nfs::Error::Protocol(format!("invalid gid: {e}")))?,
                        )
                    }
                    _ => unreachable!(),
                }
            }
            "--delegations" => delegations = true,
            "--watch-exports" => watch = true,
            "--nfsv2" => legacy = true,
            "--udp" => udp = true,
            "--rquota" => quota = true,
            "--audit" => audit = true,
            "--all-squash" => all_squash = true,
            "--allow-device-nodes" => allow_device_nodes = true,
            "--copy-allow-auth-sys" => copy_allow_auth_sys = true,
            "--read-only" => read_only = true,
            "--no-root-squash" => root_squash = false,
            "--resvport" => reserved = true,
            option if option.starts_with('-') => {
                return Err(nfs::Error::Protocol(format!("unknown option {option}")));
            }
            path => {
                if directory.replace(path.to_owned()).is_some() {
                    return Err(nfs::Error::Protocol("expected one export directory".into()));
                }
            }
        }
    }
    if watch && (exports_file.is_none() || quota) {
        return Err(nfs::Error::Protocol(
            "--watch-exports requires --exports and cannot reload static --rquota mappings".into(),
        ));
    }
    let metrics = metrics.map(MetricsFile::new).transpose()?;
    let files = ControlFiles::new(exports_file.as_deref(), keytab.as_deref(), metrics.as_ref())?;
    let mut last_text = String::new();
    let mut quotas = LinuxQuota::default();
    let (mut builder, description) = if let Some(path) = &exports_file {
        if directory.is_some()
            || export.is_some()
            || state_directory.is_some()
            || !root_squash
            || all_squash
            || anonuid.is_some()
            || anongid.is_some()
            || allow_device_nodes
        {
            return Err(nfs::Error::Protocol(
                "use --exports instead of DIRECTORY, --export, --state-dir, --allow-device-nodes and command-line identity mapping options".into()
            ));
        }
        last_text = read_config(path)?;
        let entries = Export::parse(&last_text)?;
        for entry in &entries {
            let local = entry
                .local_path()
                .ok_or_else(|| nfs::Error::Protocol("expected a local export".into()))?;
            files.validate_export(local)?;
            if quota {
                quotas.add_export(entry.path(), local)?;
            }
        }
        let description = format!("{} exports from {path:?}", entries.len());
        (Server::from_exports(entries)?, description)
    } else {
        let directory = directory
            .ok_or_else(|| nfs::Error::Protocol("expected DIRECTORY or --exports FILE".into()))?;
        let export = export.unwrap_or_else(|| "/export".to_owned());
        let local = std::fs::canonicalize(&directory)?;
        files.validate_export(&local)?;
        if quota {
            quotas.add_export(&export, &local)?;
        }
        let fs = open_backend(&directory, state_directory.as_deref())?
            .allow_device_nodes(allow_device_nodes);
        let builder = Server::builder(fs)
            .export_path(&export)
            .root_squash(root_squash)
            .all_squash(all_squash)
            .anonymous_ids(anonuid.unwrap_or(65534), anongid.unwrap_or(65534));
        (
            builder,
            format!(
                "{directory:?} as {export} (root-squash={root_squash}, all-squash={all_squash})"
            ),
        )
    };
    builder = builder
        .read_only(read_only)
        .nfsv2(legacy)
        .udp(udp)
        .delegations(delegations)
        .require_reserved_port(reserved)
        .requests_per_second(rate);
    if audit {
        builder = builder.audit(|event| {
            use std::io::Write;
            let _ = writeln!(std::io::stderr().lock(), "audit {event:?}");
        });
    }
    if quota {
        builder = builder.quota(quotas);
    }
    if let Some(state) = state_directory {
        files.validate_private(&state)?;
        builder = builder.state_directory(state.join("protocol"));
    }
    if let Some(name) = nsm_name {
        builder = builder.nsm_name(name);
    }
    if let Some(address) = rpcbind {
        builder = builder.rpcbind(address);
    }
    if let Some(address) = pnfs {
        builder = builder.pnfs_address(address);
    }
    if let Some(directory) = pnfs_control {
        files.validate_private(&directory)?;
        use nfs::server::distributed::Config;
        let config = if let Some(id) = pnfs_data_id {
            if !pnfs_data_servers.is_empty() {
                return Err(nfs::Error::Protocol(
                    "choose a pNFS metadata or data-server role".into(),
                ));
            }
            Config::Data {
                directory,
                id,
                max_clock_skew: pnfs_clock_skew,
            }
        } else {
            Config::Metadata {
                directory,
                servers: pnfs_data_servers,
                stripe_unit: pnfs_stripe_unit,
                max_clock_skew: pnfs_clock_skew,
            }
        };
        builder = builder
            .distributed_pnfs(config)
            .flex_mirrors(pnfs_flex_mirrors);
    } else if pnfs_data_id.is_some() || !pnfs_data_servers.is_empty() || pnfs_tuning {
        return Err(nfs::Error::Protocol(
            "distributed pNFS requires --pnfs-control".into(),
        ));
    }
    if !copy_names.is_empty() || !copy_peers.is_empty() || copy_allow_auth_sys {
        if !copy_allow_auth_sys {
            return Err(nfs::Error::Protocol(
                "example COPY peers require --copy-allow-auth-sys; configure CopyPeer with Auth::Gss in the library for Kerberos".into(),
            ));
        }
        let mut copy = nfs::server::CopyConfig::new()
            .advertise(copy_names)
            .allow_insecure_auth_sys(true);
        for peer in copy_peers {
            copy = copy.peer(peer);
        }
        builder = builder.copy_offload(copy);
    }
    if let Some(service) = gss_service {
        let principal = principal
            .ok_or_else(|| nfs::Error::Protocol("--gss-service requires --principal".into()))?;
        let uid = uid.ok_or_else(|| nfs::Error::Protocol("--gss-service requires --uid".into()))?;
        let gid = gid.ok_or_else(|| nfs::Error::Protocol("--gss-service requires --gid".into()))?;
        #[cfg(feature = "kerberos")]
        {
            let security = nfs::server::GssServerConfig::kerberos(
                service,
                keytab.as_deref(),
                move |name: &str| {
                    if name == principal {
                        Ok(nfs::server::Credentials {
                            uid,
                            gid,
                            groups: Vec::new(),
                        })
                    } else {
                        Err(nfs::Error::Protocol(
                            "Kerberos principal is not authorized".into(),
                        ))
                    }
                },
            )?;
            builder = builder.rpcsec_gss(security);
        }
        #[cfg(not(feature = "kerberos"))]
        {
            let _ = (service, keytab, principal, uid, gid);
            return Err(nfs::Error::Protocol(
                "enable the kerberos feature for --gss-service".into(),
            ));
        }
    } else if keytab.is_some() || principal.is_some() || uid.is_some() || gid.is_some() {
        return Err(nfs::Error::Protocol(
            "Kerberos identity options require --gss-service".into(),
        ));
    }
    let server = builder.bind(&address)?;
    if let Some(address) = server.rpcbind_addr() {
        eprintln!("RPC discovery listening on {address}");
    }
    let legacy = if legacy { "NFSv2 + " } else { "" };
    eprintln!(
        "Serving {description} at {} ({legacy}NFSv3 + NFSv4.0/4.1/4.2, read-only={read_only}, UDP={udp})",
        server.local_addr()
    );
    if !watch && metrics.is_none() {
        return server.wait();
    }
    let mut previous_error = None;
    let mut metrics_error = None;
    loop {
        server.active_epoch()?;
        if watch && let Some(path) = &exports_file {
            match reload(&server, path, &mut last_text, &files) {
                Ok(changed) => {
                    if changed {
                        eprintln!("Reloaded {path:?}");
                    }
                    previous_error = None;
                }
                Err(error) => {
                    let message = error.to_string();
                    if previous_error.as_ref() != Some(&message) {
                        eprintln!("Keeping active exports after reload failed: {error}");
                        previous_error = Some(message);
                    }
                }
            }
        }
        if let Some(metrics) = &metrics {
            match metrics.write(&server.prometheus()) {
                Ok(()) => metrics_error = None,
                Err(error) => {
                    let message = error.to_string();
                    if metrics_error.as_ref() != Some(&message) {
                        eprintln!("Failed to publish metrics: {error}");
                        metrics_error = Some(message);
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[cfg(target_os = "linux")]
fn read_config(path: &Path) -> nfs::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(nfs::Error::Protocol(
            "expected a regular exports file".into(),
        ));
    }
    let mut text = String::new();
    file.take(1024 * 1024 + 1).read_to_string(&mut text)?;
    Ok(text)
}

#[cfg(target_os = "linux")]
fn reload(
    server: &Server,
    path: &Path,
    previous: &mut String,
    files: &ControlFiles,
) -> nfs::Result<bool> {
    let text = read_config(path)?;
    if text == *previous {
        return Ok(false);
    }
    server.reload_exports_checked(&text, |export| {
        let root = export
            .local_path()
            .ok_or_else(|| nfs::Error::Protocol("expected a local export".into()))?;
        files.validate_export(root)
    })?;
    *previous = text;
    Ok(true)
}

#[cfg(target_os = "linux")]
struct ControlFiles(Vec<PathBuf>);

#[cfg(target_os = "linux")]
impl ControlFiles {
    fn new(
        exports: Option<&Path>,
        keytab: Option<&Path>,
        metrics: Option<&MetricsFile>,
    ) -> nfs::Result<Self> {
        let mut paths = Vec::new();
        for file in [exports, keytab].into_iter().flatten() {
            paths.push(file.canonicalize()?);
        }
        if let Some(output) = metrics {
            if paths.contains(&output.path) {
                return Err(nfs::Error::Protocol(
                    "metrics would replace the exports file or keytab".into(),
                ));
            }
            paths.push(output.path.clone());
        }
        Ok(Self(paths))
    }

    fn validate_export(&self, directory: &Path) -> nfs::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let root = directory.metadata()?;
        for file in &self.0 {
            for ancestor in file.ancestors().skip(1) {
                let metadata = ancestor.metadata()?;
                if (metadata.dev(), metadata.ino()) == (root.dev(), root.ino()) {
                    return Err(nfs::Error::Protocol(
                        "exports file, keytab and metrics must stay outside exported directories"
                            .into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_private(&self, state: &Path) -> nfs::Result<()> {
        if !self.0.is_empty() {
            let state = match state.canonicalize() {
                Ok(existing) => existing,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            if self.0.iter().any(|file| file.starts_with(&state)) {
                return Err(nfs::Error::Protocol(
                    "keep exports, keytab and metrics outside private state".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
struct MetricsFile {
    path: PathBuf,
    directory: std::fs::File,
}

#[cfg(target_os = "linux")]
impl MetricsFile {
    fn new(path: PathBuf) -> nfs::Result<Self> {
        let absolute = std::path::absolute(path)?;
        let name = absolute
            .file_name()
            .ok_or_else(|| nfs::Error::Protocol("expected a metrics filename".into()))?;
        let parent = absolute
            .parent()
            .expect("filename has parent")
            .canonicalize()?;
        let path = parent.join(name);
        match path.symlink_metadata() {
            Ok(meta) if !meta.is_file() => {
                return Err(nfs::Error::Protocol(
                    "metrics target must be a regular file".into(),
                ));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        Ok(Self {
            path,
            directory: std::fs::File::open(parent)?,
        })
    }

    fn write(&self, text: &str) -> std::io::Result<()> {
        use std::io::{Error, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        // Pin the original directory across configuration reloads. A rename
        // is atomic even when the collector reads the previous file.
        let directory = PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
        let target = directory.join(self.path.file_name().expect("validated filename"));
        let suffix = getrandom::u64().map_err(Error::other)?;
        let temp = directory.join(format!(".nfs-metrics-{suffix:016x}.tmp"));
        let mut file = std::fs::File::options()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .open(&temp)?;
        let result = file
            .write_all(text.as_bytes())
            .and_then(|()| std::fs::rename(&temp, &target));
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        result
    }
}

#[cfg(target_os = "linux")]
fn open_backend(directory: &str, state_directory: Option<&Path>) -> nfs::Result<LocalFileSystem> {
    if let Some(state) = state_directory {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state)?;
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(state)?;
        // SAFETY: geteuid has no preconditions.
        if !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(nfs::Error::Protocol(
                "state directory must be private (0700), owned by the daemon, and not a symlink"
                    .into(),
            ));
        }
        LocalFileSystem::with_persistent_handles(directory, state.join("handles"))
    } else {
        LocalFileSystem::new(directory)
    }
}

#[cfg(target_os = "linux")]
fn data_server_id(value: &str) -> nfs::Result<[u8; 16]> {
    if value.len() != 32 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(nfs::Error::Protocol(
            "data server ID must contain 32 hexadecimal digits".into(),
        ));
    }
    let mut result = [0; 16];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|e| nfs::Error::Protocol(format!("invalid data server ID: {e}")))?;
    }
    Ok(result)
}
