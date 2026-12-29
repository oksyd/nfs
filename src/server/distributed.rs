//! pNFS across independent servers sharing coherent storage.
//!
//! The private control directory is the trusted control plane. It must be
//! outside the export, owned by the daemon (0700), and shared by all nodes.
//! The storage must preserve native file handles and provide cluster-wide
//! flock, atomic rename, and durable fsync. Nodes must keep their clocks
//! within the configured maximum skew. All stripes use the same backing inode.
//! To provide alternate paths, use [`ServerBuilder::flex_mirrors`](super::ServerBuilder::flex_mirrors)
//! on the metadata server. Upgrade all data servers before enabling multiple
//! mirrors. Each node must understand the grant's per-mirror stripe width.
//!
//! Configure one Linux metadata server and a matching [`Config::data`] on each
//! data server. With [`super::Server::from_exports`], configure the same
//! table of paths, backing roots and policies on each node. Each grant is
//! bound to the selected root. The data server checks its local export rules
//! as well as the metadata server's authorization. Pass each role to
//! [`ServerBuilder::distributed_pnfs`](super::ServerBuilder::distributed_pnfs).
//!
//! ```
//! use nfs::server::distributed::{Config, DataServer};
//!
//! let control = "/srv/nfs-state/layouts";
//! let id = [1; 16];
//! let node = DataServer { id, address: "192.0.2.10:2049".parse()? };
//! let metadata = Config::metadata(control, vec![node]);
//! let data = Config::data(control, id);
//! # Ok::<(), std::net::AddrParseError>(())
//! ```
use super::{FileSystem, FsResult, OpenedFile};
use crate::v3::NfsStatus;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// A distinct data-server instance and its client-reachable address.
#[derive(Clone, Debug)]
pub struct DataServer {
    /// Unique identity shared with the corresponding [`Config::Data`] node.
    pub id: [u8; 16],
    /// Address advertised to clients. Supply a distinct IP and port pair
    /// with a concrete IP address and nonzero port.
    pub address: SocketAddr,
}
/// Explicit shared-storage control-plane configuration.
#[derive(Clone, Debug)]
pub enum Config {
    /// Issues layouts and publishes grants for the configured data servers.
    Metadata {
        /// Shared private directory holding layout grants and leadership state.
        directory: PathBuf,
        /// One to sixteen distinct servers in stripe order.
        servers: Vec<DataServer>,
        /// Bytes per stripe, a power of two from 64 bytes through 1 MiB.
        stripe_unit: u32,
        /// Maximum clock difference between nodes, at most ten seconds.
        max_clock_skew: Duration,
    },
    /// Serves I/O authorized by grants from the metadata server.
    Data {
        /// The same shared private directory used by the metadata server.
        directory: PathBuf,
        /// Identity matching one [`DataServer::id`] in the metadata configuration.
        id: [u8; 16],
        /// Maximum clock difference between nodes, at most ten seconds.
        max_clock_skew: Duration,
    },
}
impl Config {
    /// Configures 64 KiB stripes and a one-second clock skew allowance.
    /// The server validates the topology when binding its listener.
    pub fn metadata(directory: impl Into<PathBuf>, servers: Vec<DataServer>) -> Self {
        Self::Metadata {
            directory: directory.into(),
            servers,
            stripe_unit: 64 * 1024,
            max_clock_skew: Duration::from_secs(1),
        }
    }
    /// Configures a data server with a one-second clock skew allowance.
    pub fn data(directory: impl Into<PathBuf>, id: [u8; 16]) -> Self {
        Self::Data {
            directory: directory.into(),
            id,
            max_clock_skew: Duration::from_secs(1),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub owner: Vec<u8>,
    pub verifier: [u8; 8],
    pub uid: u32,
    pub principal: Option<String>,
    pub service: Option<crate::rpcsec_gss::GssService>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Authority {
    pub state: [u8; 12],
    pub access: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Extent {
    pub offset: u64,
    pub length: u64,
    pub access: u32,
}
#[derive(Clone, Debug)]
pub(crate) struct Grant {
    pub token: [u8; 16],
    pub revision: u64,
    pub identity: Identity,
    pub expires: u64,
    pub authorities: Vec<Authority>,
    pub extents: Vec<Extent>,
    pub handle: Vec<u8>,
    pub access: u32,
    pub stripe_unit: u32,
    pub mirrors: usize,
    pub servers: Vec<[u8; 16]>,
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{Runtime, Transaction};
#[cfg(not(target_os = "linux"))]
pub(crate) use unsupported::{Runtime, Transaction};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::xdr::{Decoder, Encoder};
    use std::collections::{HashMap, HashSet};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    const MAX_GRANTS: usize = 4096;
    const MAX_RECORD: usize = 64 * 1024;
    // The second format binds the authenticated user and service level,
    // even when the server maps several principals to one local UID.
    const MAGIC: &[u8; 8] = b"NFSPNDS2";
    const MIRRORED_GRANT: &[u8; 8] = b"NFSPNDS3";
    use crate::rpcsec_gss::GssService;
    use crate::server::security::MAX_PRINCIPAL;
    const LEADER: &[u8; 8] = b"NFSPNMD1";
    pub(crate) struct Transaction {
        _file: File,
    }
    struct Cached {
        revision: u64,
        node: u64,
        file: Arc<dyn OpenedFile>,
    }
    struct Store {
        directory: PathBuf,
        filesystem: Arc<dyn FileSystem>,
        root: Vec<u8>,
        id: [u8; 16],
        skew: u64,
        cache: Mutex<HashMap<[u8; 16], Cached>>,
        stopped: AtomicBool,
        next: AtomicU64,
    }
    pub(crate) struct Runtime {
        config: Config,
        store: Arc<Store>,
        epoch: [u8; 16],
        leader: Mutex<Option<File>>,
        worker: Option<JoinHandle<()>>,
    }
    fn failure(error: io::Error) -> NfsStatus {
        match error.kind() {
            io::ErrorKind::WouldBlock => NfsStatus::Jukebox,
            io::ErrorKind::PermissionDenied => NfsStatus::Access,
            io::ErrorKind::NotFound => NfsStatus::Stale,
            _ => NfsStatus::Io,
        }
    }
    pub(crate) fn now() -> FsResult<u64> {
        u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| NfsStatus::Io)?
                .as_millis(),
        )
        .map_err(|_| NfsStatus::Io)
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|v| format!("{v:02x}")).collect()
    }
    fn random() -> io::Result<[u8; 16]> {
        let mut value = [0; 16];
        getrandom::fill(&mut value).map_err(io::Error::other)?;
        Ok(value)
    }
    fn lock(file: &File, operation: i32) -> io::Result<()> {
        // flock is tied to this open file description, not the process. The
        // filesystem must implement these locks across all participating nodes.
        if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn private_file(path: &Path, create: bool) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.mode() & 0o077 != 0
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.nlink() != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "control files must be private regular files owned by the daemon",
            ));
        }
        Ok(file)
    }
    fn read(path: &Path) -> io::Result<Vec<u8>> {
        let mut result = Vec::new();
        private_file(path, false)?
            .take(MAX_RECORD as u64 + 1)
            .read_to_end(&mut result)?;
        if result.len() > MAX_RECORD {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(result)
    }
    fn replace(directory: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > MAX_RECORD {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let temporary = directory.join(format!("tmp-{}", hex(&random()?)));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, directory.join(name))?;
            File::open(directory)?.sync_all()
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(temporary);
        }
        result
    }
    fn grant_name(token: &[u8; 16]) -> String {
        format!("grant-{}", hex(token))
    }
    fn ack_name(id: &[u8; 16], token: &[u8; 16]) -> String {
        format!("ack-{}-{}", hex(id), hex(token))
    }
    fn epoch(store: &Store) -> FsResult<[u8; 16]> {
        let bytes = read(&store.directory.join("epoch")).map_err(failure)?;
        let mut d = Decoder::new(&bytes);
        if d.read_fixed_opaque(8).map_err(|_| NfsStatus::Io)? != LEADER {
            return Err(NfsStatus::Io);
        }
        let result = d
            .read_fixed_opaque(16)
            .map_err(|_| NfsStatus::Io)?
            .try_into()
            .map_err(|_| NfsStatus::Io)?;
        if d.read_opaque(1024).map_err(|_| NfsStatus::Io)? != store.root {
            return Err(NfsStatus::Xdev);
        }
        d.finish().map_err(|_| NfsStatus::Io)?;
        Ok(result)
    }
    fn encode(grant: &Grant, epoch: &[u8; 16], root: &[u8]) -> FsResult<Vec<u8>> {
        if !(1..=16).contains(&grant.servers.len())
            || grant.mirrors == 0
            || !grant.servers.len().is_multiple_of(grant.mirrors)
        {
            return Err(NfsStatus::Inval);
        }
        if grant.authorities.len() > 1024
            || grant.extents.len() > 256
            || grant.identity.owner.len() > 1024
        {
            return Err(NfsStatus::Jukebox);
        }
        let mut e = Encoder::new();
        e.write_fixed_opaque(if grant.mirrors > 1 {
            MIRRORED_GRANT
        } else {
            MAGIC
        });
        e.write_fixed_opaque(epoch);
        e.write_opaque(root, 1024).map_err(|_| NfsStatus::Io)?;
        e.write_fixed_opaque(&grant.token);
        e.write_u64(grant.revision);
        e.write_opaque(&grant.identity.owner, 1024)
            .map_err(|_| NfsStatus::Io)?;
        e.write_fixed_opaque(&grant.identity.verifier);
        e.write_u32(grant.identity.uid);
        match (&grant.identity.principal, grant.identity.service) {
            (None, None) => e.write_u32(0),
            (Some(name), Some(service)) if !name.is_empty() => {
                e.write_u32(service as u32);
                e.write_string(name, MAX_PRINCIPAL)
                    .map_err(|_| NfsStatus::Inval)?;
            }
            _ => return Err(NfsStatus::Inval),
        }
        e.write_u64(grant.expires);
        e.write_u32(grant.access);
        e.write_u32(grant.stripe_unit);
        if grant.mirrors > 1 {
            e.write_u32(grant.mirrors as u32);
        }
        e.write_u32(grant.servers.len() as u32);
        for id in &grant.servers {
            e.write_fixed_opaque(id);
        }
        e.write_opaque(&grant.handle, 4096)
            .map_err(|_| NfsStatus::Io)?;
        e.write_u32(grant.authorities.len() as u32);
        for auth in &grant.authorities {
            e.write_fixed_opaque(&auth.state);
            e.write_u32(auth.access);
        }
        e.write_u32(grant.extents.len() as u32);
        for extent in &grant.extents {
            e.write_u64(extent.offset);
            e.write_u64(extent.length);
            e.write_u32(extent.access);
        }
        Ok(e.into_bytes())
    }
    fn decode(store: &Store, bytes: &[u8], expected: &[u8; 16]) -> FsResult<Grant> {
        let parse = || -> crate::xdr::Result<Grant> {
            let mut d = Decoder::new(bytes);
            let magic = d.read_fixed_opaque(8)?;
            if (magic != MAGIC && magic != MIRRORED_GRANT)
                || d.read_fixed_opaque(16)? != expected
                || d.read_opaque(1024)? != store.root
            {
                return Err(crate::xdr::Error::InvalidDiscriminant {
                    type_name: "pNFS control record",
                    value: -1,
                });
            }
            let token = d.read_fixed_opaque(16)?.try_into().unwrap();
            let revision = d.read_u64()?;
            let owner = d.read_opaque_vec(1024)?;
            let verifier = d.read_fixed_opaque(8)?.try_into().unwrap();
            let uid = d.read_u32()?;
            let service = match d.read_u32()? {
                0 => None,
                1 => Some(GssService::None),
                2 => Some(GssService::Integrity),
                3 => Some(GssService::Privacy),
                value => {
                    return Err(crate::xdr::Error::InvalidDiscriminant {
                        type_name: "pNFS protection level",
                        value: value as i32,
                    });
                }
            };
            let principal = service.map(|_| d.read_string(MAX_PRINCIPAL)).transpose()?;
            if principal.as_deref() == Some("") {
                return Err(crate::xdr::Error::InvalidDiscriminant {
                    type_name: "pNFS identity",
                    value: -1,
                });
            }
            let identity = Identity {
                owner,
                verifier,
                uid,
                service,
                principal,
            };
            let expires = d.read_u64()?;
            let access = d.read_u32()?;
            let stripe_unit = d.read_u32()?;
            let mirrors = if magic == MIRRORED_GRANT {
                d.read_u32()?
            } else {
                1
            };
            let count = d.read_u32()?;
            if count == 0 || count > 16 || stripe_unit == 0 {
                return Err(crate::xdr::Error::LengthLimitExceeded {
                    len: count as usize,
                    max: 16,
                });
            }
            let mut servers = Vec::new();
            if mirrors == 0 || !count.is_multiple_of(mirrors) {
                return Err(crate::xdr::Error::InvalidDiscriminant {
                    type_name: "pNFS mirror count",
                    value: mirrors as i32,
                });
            }
            for _ in 0..count {
                servers.push(d.read_fixed_opaque(16)?.try_into().unwrap());
            }
            let handle = d.read_opaque_vec(4096)?;
            let count = d.read_u32()?;
            if count > 1024 {
                return Err(crate::xdr::Error::LengthLimitExceeded {
                    len: count as usize,
                    max: 1024,
                });
            }
            let mut authorities = Vec::new();
            for _ in 0..count {
                authorities.push(Authority {
                    state: d.read_fixed_opaque(12)?.try_into().unwrap(),
                    access: d.read_u32()?,
                });
            }
            let count = d.read_u32()?;
            if count > 256 {
                return Err(crate::xdr::Error::LengthLimitExceeded {
                    len: count as usize,
                    max: 256,
                });
            }
            let mut extents = Vec::new();
            for _ in 0..count {
                extents.push(Extent {
                    offset: d.read_u64()?,
                    length: d.read_u64()?,
                    access: d.read_u32()?,
                });
            }
            d.finish()?;
            Ok(Grant {
                token,
                revision,
                identity,
                expires,
                access,
                handle,
                authorities,
                extents,
                stripe_unit,
                mirrors: mirrors as usize,
                servers,
            })
        };
        parse().map_err(|_| NfsStatus::Stale)
    }
    impl Runtime {
        pub(crate) fn new(filesystem: Arc<dyn FileSystem>, config: Config) -> crate::Result<Self> {
            let (directory, skew) = match &config {
                Config::Metadata {
                    directory,
                    max_clock_skew,
                    ..
                }
                | Config::Data {
                    directory,
                    max_clock_skew,
                    ..
                } => (directory.clone(), *max_clock_skew),
            };
            if skew > Duration::from_secs(10) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pNFS maximum clock skew must not exceed ten seconds",
                )
                .into());
            }
            if let Config::Metadata {
                servers,
                stripe_unit,
                ..
            } = &config
            {
                let mut ids = HashSet::new();
                let mut addresses = HashSet::new();
                if servers.is_empty()
                    || servers.len() > 16
                    || *stripe_unit < 64
                    || *stripe_unit > 1024 * 1024
                    || !stripe_unit.is_power_of_two()
                    || servers.iter().any(|server| {
                        !ids.insert(server.id)
                            || !addresses.insert(server.address)
                            || server.address.port() == 0
                            || server.address.ip().is_unspecified()
                    })
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid static pNFS topology",
                    )
                    .into());
                }
            }
            match std::fs::create_dir(&directory) {
                Ok(()) => {
                    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            let meta = std::fs::symlink_metadata(&directory)?;
            if !meta.is_dir()
                || meta.mode() & 0o077 != 0
                || meta.uid() != unsafe { libc::geteuid() }
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "pNFS control directory must be private and daemon-owned",
                )
                .into());
            }
            filesystem
                .validate_shared_control_directory(&directory)
                .map_err(|e| {
                    crate::Error::Protocol(format!("unsafe pNFS control directory: {e:?}"))
                })?;
            let root = filesystem.shared_storage_identity().map_err(|e| {
                crate::Error::Protocol(format!("shared native file handles unavailable: {e:?}"))
            })?;
            let id = match &config {
                Config::Data { id, .. } => *id,
                _ => [0; 16],
            };
            let store = Arc::new(Store {
                directory,
                filesystem,
                root,
                id,
                skew: skew.as_millis() as u64,
                cache: Mutex::new(HashMap::new()),
                stopped: AtomicBool::new(false),
                next: AtomicU64::new(1),
            });
            private_file(&store.directory.join("gate"), true)?;
            private_file(&store.directory.join("leader"), true)?;
            let mut runtime = Self {
                config,
                store: store.clone(),
                epoch: [0; 16],
                leader: Mutex::new(None),
                worker: None,
            };
            if runtime.is_metadata() {
                let gate = private_file(&store.directory.join("gate"), false)?;
                lock(&gate, libc::LOCK_EX)?;
                let leader = private_file(&store.directory.join("leader"), false)?;
                lock(&leader, libc::LOCK_EX)?;
                // No previous-epoch capabilities survive a leader switch.
                for entry in std::fs::read_dir(&store.directory)? {
                    let entry = entry?;
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if (name.starts_with("grant-") && name.len() == 38)
                        || (name.starts_with("ack-") && name.len() == 69)
                        || (name.starts_with("tmp-") && name.len() == 36)
                    {
                        std::fs::remove_file(entry.path())?;
                    }
                }
                runtime.epoch = random()?;
                let mut e = Encoder::new();
                e.write_fixed_opaque(LEADER);
                e.write_fixed_opaque(&runtime.epoch);
                e.write_opaque(&store.root, 1024)?;
                replace(&store.directory, "epoch", e.as_slice())?;
                *runtime
                    .leader
                    .lock()
                    .map_err(|_| io::Error::other("leader lock poisoned"))? = Some(leader);
            } else {
                runtime.worker = Some(
                    std::thread::Builder::new()
                        .name("nfs-ds-prefetch".into())
                        .spawn(move || {
                            while !store.stopped.load(Ordering::Acquire) {
                                prefetch(&store);
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        })?,
                );
            }
            Ok(runtime)
        }
        pub(crate) fn is_data(&self) -> bool {
            matches!(self.config, Config::Data { .. })
        }
        pub(crate) fn is_metadata(&self) -> bool {
            !self.is_data()
        }
        pub(crate) fn stripe_unit(&self) -> u32 {
            match &self.config {
                Config::Metadata { stripe_unit, .. } => *stripe_unit,
                _ => 64 * 1024,
            }
        }
        pub(crate) fn server_ids(&self) -> Vec<[u8; 16]> {
            match &self.config {
                Config::Metadata { servers, .. } => servers.iter().map(|s| s.id).collect(),
                _ => Vec::new(),
            }
        }
        pub(crate) fn addresses(&self) -> Vec<SocketAddr> {
            match &self.config {
                Config::Metadata { servers, .. } => servers.iter().map(|s| s.address).collect(),
                _ => Vec::new(),
            }
        }
        pub(crate) fn transaction(&self) -> FsResult<Option<Transaction>> {
            if self.is_data() {
                return Ok(None);
            }
            if self.leader.lock().map_err(|_| NfsStatus::Io)?.is_none() {
                return Err(NfsStatus::Jukebox);
            }
            let file = private_file(&self.store.directory.join("gate"), false).map_err(failure)?;
            lock(&file, libc::LOCK_EX).map_err(failure)?;
            Ok(Some(Transaction { _file: file }))
        }
        pub(crate) fn fail_closed(&self) {
            if let Ok(mut leader) = self.leader.lock() {
                leader.take();
            }
        }
        pub(crate) fn issue(&self, grant: &Grant) -> FsResult<()> {
            let result = (|| {
                replace(
                    &self.store.directory,
                    &grant_name(&grant.token),
                    &encode(grant, &self.epoch, &self.store.root)?,
                )
                .map_err(failure)
            })();
            // Includes failures after rename but before the directory fsync.
            // A caller must never continue using an ambiguously published grant.
            if result.is_err() {
                self.fail_closed();
            }
            result
        }
        pub(crate) fn ready(&self, grant: &Grant) -> FsResult<()> {
            let Config::Metadata { servers, .. } = &self.config else {
                return Err(NfsStatus::NotSupported);
            };
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let mut all = true;
                for server in servers {
                    match read(
                        &self
                            .store
                            .directory
                            .join(ack_name(&server.id, &grant.token)),
                    ) {
                        Ok(bytes)
                            if bytes.len() == 28
                                && bytes[..16] == self.epoch
                                && u64::from_be_bytes(bytes[16..24].try_into().unwrap())
                                    == grant.revision =>
                        {
                            let status = NfsStatus::from_u32(u32::from_be_bytes(
                                bytes[24..].try_into().unwrap(),
                            ));
                            if status != NfsStatus::Ok {
                                return Err(status);
                            }
                        }
                        _ => all = false,
                    }
                }
                if all {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(NfsStatus::Jukebox);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        pub(crate) fn revoke(&self, token: &[u8; 16]) -> FsResult<()> {
            let result = (|| {
                match std::fs::remove_file(self.store.directory.join(grant_name(token))) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(failure(e)),
                }
                if let Config::Metadata { servers, .. } = &self.config {
                    for server in servers {
                        let _ = std::fs::remove_file(
                            self.store.directory.join(ack_name(&server.id, token)),
                        );
                    }
                }
                File::open(&self.store.directory)
                    .and_then(|f| f.sync_all())
                    .map_err(failure)
            })();
            if result.is_err() {
                self.fail_closed();
            }
            result
        }

        pub(crate) fn token() -> FsResult<[u8; 16]> {
            random().map_err(failure)
        }
        pub(crate) fn wire_handle(token: &[u8; 16]) -> Vec<u8> {
            [MAGIC.as_slice(), token].concat()
        }
        pub(crate) fn resolve(
            &self,
            handle: &[u8],
            identity: &Identity,
        ) -> FsResult<(u64, Vec<u8>)> {
            if handle.len() != 24 || &handle[..8] != MAGIC {
                return Err(NfsStatus::BadHandle);
            }
            let token: [u8; 16] = handle[8..].try_into().unwrap();
            let (_gate, grant) = self.authorize(&token, identity, None, 0, 0, 0)?;
            let cache = self.store.cache.lock().map_err(|_| NfsStatus::Io)?;
            let cached = cache
                .get(&token)
                .filter(|v| v.revision == grant.revision)
                .ok_or(NfsStatus::Jukebox)?;
            Ok((cached.node, grant.handle))
        }
        fn authorize(
            &self,
            token: &[u8; 16],
            identity: &Identity,
            state: Option<[u8; 12]>,
            offset: u64,
            count: u64,
            access: u32,
        ) -> FsResult<(Transaction, Grant)> {
            let file = private_file(&self.store.directory.join("gate"), false).map_err(failure)?;
            lock(&file, libc::LOCK_SH).map_err(failure)?;
            let leader =
                private_file(&self.store.directory.join("leader"), false).map_err(failure)?;
            match lock(&leader, libc::LOCK_EX) {
                Ok(()) => return Err(NfsStatus::Stale),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(failure(e)),
            }
            let epoch = epoch(&self.store)?;
            let grant = decode(
                &self.store,
                &read(&self.store.directory.join(grant_name(token))).map_err(failure)?,
                &epoch,
            )?;
            if &grant.identity != identity || grant.token != *token {
                return Err(NfsStatus::Access);
            }
            if now()?.saturating_add(self.store.skew) >= grant.expires {
                return Err(NfsStatus::Jukebox);
            }
            if let Some(state) = state
                && !grant
                    .authorities
                    .iter()
                    .any(|auth| auth.state == state && auth.access & access == access)
            {
                return Err(NfsStatus::BadHandle);
            }
            let index = grant
                .servers
                .iter()
                .position(|id| *id == self.store.id)
                .ok_or(NfsStatus::Access)? as u64;
            let end = offset.checked_add(count).ok_or(NfsStatus::Inval)?;
            if access != 0 && count != 0 {
                let first = offset / u64::from(grant.stripe_unit);
                let last = (end - 1) / u64::from(grant.stripe_unit);
                let width = (grant.servers.len() / grant.mirrors) as u64;
                if first % width != index % width || (width > 1 && first != last) {
                    return Err(NfsStatus::Nxio);
                }
            }
            if access != 0
                && !grant.extents.iter().any(|extent| {
                    extent.access & access == access
                        && offset >= extent.offset
                        && (extent.length == u64::MAX
                            || extent
                                .offset
                                .checked_add(extent.length)
                                .is_some_and(|limit| end <= limit))
                })
            {
                return Err(NfsStatus::Access);
            }
            Ok((Transaction { _file: file }, grant))
        }
        pub(crate) fn io<T>(
            &self,
            node: u64,
            identity: &Identity,
            state: Option<[u8; 12]>,
            range: (u64, u64),
            access: u32,
            operation: impl FnOnce(&dyn OpenedFile) -> FsResult<T>,
        ) -> FsResult<T> {
            let (offset, count) = range;
            let (token, cached_revision, file) = {
                let cache = self.store.cache.lock().map_err(|_| NfsStatus::Io)?;
                let (token, cached) = cache
                    .iter()
                    .find(|(_, cached)| cached.node == node)
                    .ok_or(NfsStatus::Stale)?;
                (*token, cached.revision, cached.file.clone())
            };
            let (_gate, grant) = self.authorize(&token, identity, state, offset, count, access)?;
            if cached_revision != grant.revision {
                return Err(NfsStatus::Jukebox);
            }
            operation(file.as_ref())
        }
        pub(crate) fn now() -> FsResult<u64> {
            now()
        }
    }
    impl Drop for Runtime {
        fn drop(&mut self) {
            self.store.stopped.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
    fn prefetch(store: &Store) {
        let Ok(epoch) = epoch(store) else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(&store.directory) else {
            return;
        };
        let mut live = HashSet::new();
        for entry in entries.filter_map(Result::ok).take(MAX_GRANTS * 18 + 16) {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !name.starts_with("grant-") || name.len() != 38 {
                continue;
            }
            let Ok(bytes) = read(&entry.path()) else {
                continue;
            };
            let Ok(grant) = decode(store, &bytes, &epoch) else {
                continue;
            };
            if grant_name(&grant.token) != name || !grant.servers.contains(&store.id) {
                continue;
            }
            if live.len() >= MAX_GRANTS {
                break;
            }
            live.insert(grant.token);
            let known = store.cache.lock().ok().is_some_and(|cache| {
                cache
                    .get(&grant.token)
                    .is_some_and(|v| v.revision == grant.revision)
            });
            if known {
                let path = store.directory.join(ack_name(&store.id, &grant.token));
                if !path.exists() {
                    let bytes = [
                        epoch.as_slice(),
                        &grant.revision.to_be_bytes(),
                        &NfsStatus::Ok.as_u32().to_be_bytes(),
                    ]
                    .concat();
                    let _ = replace(&store.directory, &ack_name(&store.id, &grant.token), &bytes);
                }
                continue;
            }
            let result = store.filesystem.open_shared_handle(
                &grant.handle,
                grant.access & 1 != 0,
                grant.access & 2 != 0,
            );
            let status = match result {
                Ok(file) => match store.cache.lock() {
                    Ok(mut cache) => {
                        let node = cache
                            .get(&grant.token)
                            .map_or_else(|| store.next.fetch_add(1, Ordering::Relaxed), |v| v.node);
                        cache.insert(
                            grant.token,
                            Cached {
                                revision: grant.revision,
                                node,
                                file,
                            },
                        );
                        NfsStatus::Ok
                    }
                    Err(_) => NfsStatus::Io,
                },
                Err(status) => status,
            };
            let bytes = [
                epoch.as_slice(),
                &grant.revision.to_be_bytes(),
                &status.as_u32().to_be_bytes(),
            ]
            .concat();
            let _ = replace(&store.directory, &ack_name(&store.id, &grant.token), &bytes);
        }
        if let Ok(mut cache) = store.cache.lock() {
            cache.retain(|token, _| live.contains(token));
        }
    }
    #[cfg(all(test, feature = "blocking"))]
    mod tests {
        include!("distributed_tests.rs");
    }
}

#[cfg(not(target_os = "linux"))]
mod unsupported {
    use super::*;
    pub(crate) struct Runtime;
    pub(crate) struct Transaction;
    impl Runtime {
        pub(crate) fn new(_: Arc<dyn FileSystem>, _: Config) -> crate::Result<Self> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "distributed pNFS requires Linux native file handles",
            )
            .into())
        }
        pub(crate) fn is_data(&self) -> bool {
            false
        }
        pub(crate) fn is_metadata(&self) -> bool {
            false
        }
        pub(crate) fn stripe_unit(&self) -> u32 {
            65536
        }
        pub(crate) fn addresses(&self) -> Vec<SocketAddr> {
            Vec::new()
        }
        pub(crate) fn server_ids(&self) -> Vec<[u8; 16]> {
            Vec::new()
        }
        pub(crate) fn transaction(&self) -> FsResult<Option<Transaction>> {
            Err(NfsStatus::NotSupported)
        }
        pub(crate) fn fail_closed(&self) {}
        pub(crate) fn issue(&self, _: &Grant) -> FsResult<()> {
            Err(NfsStatus::NotSupported)
        }
        pub(crate) fn ready(&self, _: &Grant) -> FsResult<()> {
            Err(NfsStatus::NotSupported)
        }
        pub(crate) fn revoke(&self, _: &[u8; 16]) -> FsResult<()> {
            Err(NfsStatus::NotSupported)
        }
        pub(crate) fn token() -> FsResult<[u8; 16]> {
            Err(NfsStatus::NotSupported)
        }
        pub(crate) fn wire_handle(_: &[u8; 16]) -> Vec<u8> {
            Vec::new()
        }
        pub(crate) fn resolve(&self, _: &[u8], _: &Identity) -> FsResult<(u64, Vec<u8>)> {
            Err(NfsStatus::NotSupported)
        }
        pub(crate) fn now() -> FsResult<u64> {
            Err(NfsStatus::NotSupported)
        }
        pub(crate) fn io<T>(
            &self,
            _: u64,
            _: &Identity,
            _: Option<[u8; 12]>,
            _: (u64, u64),
            _: u32,
            _: impl FnOnce(&dyn OpenedFile) -> FsResult<T>,
        ) -> FsResult<T> {
            Err(NfsStatus::NotSupported)
        }
    }
}
