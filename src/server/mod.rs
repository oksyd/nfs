//! Embeddable NFSv3 and NFSv4.0/4.1/4.2 servers over TCP, with optional NFSv3 UDP.
//!
//! [`ServerBuilder::nfsv2`] adds NFSv2 and MOUNT v1 for legacy clients.
//! NFS, MOUNT v3, NLM and NSM share one listener. An optional read-only
//! rpcbind listener provides discovery for system clients. Persistent handles,
//! recovery, Kerberos, delegation caching and pNFS can be configured explicitly.
//! Each TCP connection gets a worker thread, up to the limit set by
//! [`ServerBuilder::max_connections`]. The server can run independently of
//! either client feature or a Tokio runtime.
//!
//! Start with [`Server::builder`] for a single [`FileSystem`]. For several
//! exports, use [`Server::from_exports`] and [`Server::reload_exports`].
//! Use [`Server::statistics`] to inspect a running server.
//!
//! AUTH_SYS trusts identities supplied by the client. Restrict access to
//! trusted clients. Root squashing is enabled by default. For Kerberos
//! authentication, configure [`ServerBuilder::rpcsec_gss`]. On TCP, a client
//! can request `SP4_MACH_CRED` with integrity or privacy. Session management
//! then requires the same authenticated principal and GSS mechanism, and
//! additional transports must bind before their first `SEQUENCE`.
//!
//! Enable `ssv` for the NFSv4.1 Secret State Verifier mechanism. The server
//! negotiates SHA-256 with AES-256-CBC, up to eight secret versions, and one
//! new RPCSEC_GSS handle per request. SET_SSV requires RPCSEC_GSS privacy.
//! SSV handles authorize session management only. Secrets remain in memory
//! and are discarded with the client ID. Restart recovery records store the
//! protection policy and original authenticated identity.
//!
//! # Export a directory on Linux
//!
//! ```no_run
//! # #[cfg(target_os = "linux")]
//! # {
//! use nfs::server::{LocalFileSystem, Server};
//! let fs = LocalFileSystem::new("/srv/shared")?;
//! let server = Server::builder(fs)
//!     .export_path("/export")
//!     .read_only(true)
//!     .bind("127.0.0.1:12049")?;
//! println!("NFS listening on {}", server.local_addr());
//! server.wait()?;
//! # }
//! # Ok::<(), nfs::Error>(())
//! ```
//!
//! # Named attributes on Linux
//!
//! Enable `LocalFileSystem::with_named_attributes` for an isolated NFSv4
//! OPENATTR store. Clients use `write_named_attr` and `read_named_attr`.
//! RFC 8276 extended attributes use separate `set_xattr` and `get_xattr` APIs.
//!
//! # Recovery and shared storage
//!
//! Use persistent file handles and a private [state directory](ServerBuilder::state_directory)
//! outside the export to recover client state after a restart. See [`failover`]
//! for active and standby servers and [`distributed`] for pNFS data servers.

mod backend;
mod callback;
pub mod distributed;
mod exports;
pub use exports::{ClientRule, Export, ExportPolicy};
pub mod failover;
mod idmap;
pub use idmap::IdMap;
pub mod layout;
mod management;
pub use management::{AuditEvent, ConnectionInfo, MountInfo, Statistics};
mod locks;
mod nlm;
mod portmap;
pub mod quota;
#[cfg(feature = "rdma")]
mod rdma;
mod replay;
mod rpc;
pub mod security;
mod state;
#[cfg(feature = "tls")]
mod tls;
mod udp;
mod v2;
mod v3;
mod v4;

#[cfg(target_os = "linux")]
pub use backend::LocalFileSystem;
pub use backend::{
    AclAttributes, AclCapabilities, CreateKind, CreateMode, Credentials, DirectoryEntry,
    FileSystem, FsResult, NamedAttrKind, NfsAcl, NodeId, OpenedFile,
};
pub use security::GssServerConfig;
pub use v4::offload::{CopyConfig, CopyPeer};

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{Error, Result};
use rpc::RpcError;

const MAX_RECORD_SIZE: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
struct ServerOptions {
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::ServerConfig>,
    id_map: Option<Arc<IdMap>>,
    layout: Option<Arc<dyn layout::Provider>>,
    flex_mirrors: usize,
    export_path: String,
    read_only: bool,
    max_io_size: u32,
    require_reserved_port: bool,
    root_squash: bool,
    nfsv2: bool,
    udp: bool,
    datagram: bool,
    rdma: bool,
    all_squash: bool,
    anonymous: (u32, u32),
    rate: u32,
    allowed_clients: Vec<IpAddr>,
    max_connections: usize,
    request_timeout: Duration,
    delegations: bool,
}

/// Configures listeners, access restrictions and resource limits before
/// [`bind`](Self::bind) starts the server.
///
/// [`Server::builder`] exports one filesystem at `/export` with writes
/// enabled, root squashing enabled and no source port requirement.
/// [`Server::from_exports`] uses [`ClientRule`] values for each export.
/// [`ExportPolicy::default`] requires reserved ports and denies writes.
pub struct ServerBuilder {
    exports: Option<Vec<Export>>,
    quota: Option<Arc<quota::Service>>,
    audit: Option<management::Audit>,
    failover: Option<Arc<failover::Lease>>,
    fs: Arc<dyn FileSystem>,
    options: ServerOptions,
    state_directory: Option<PathBuf>,
    security: Option<GssServerConfig>,
    nsm_name: Option<String>,
    pnfs: bool,
    pnfs_address: Option<SocketAddr>,
    rpcbind_address: Option<SocketAddr>,
    copy: CopyConfig,
    distributed: Option<distributed::Config>,
}

impl ServerBuilder {
    /// Requires RPC-with-TLS on every TCP connection, including discovery
    /// listeners. Cleartext RPC, UDP, GSS and callback-dependent features
    /// are excluded. NLM supports synchronous nonmonitored locks only.
    #[cfg(feature = "tls")]
    pub fn tls(mut self, config: crate::tls::ServerConfig) -> Self {
        self.options.tls = Some(config);
        self
    }

    /// Registers a read-only RQUOTA v1/v2 provider on the NFS port.
    pub fn quota(mut self, provider: impl quota::QuotaProvider) -> Self {
        self.quota = Some(Arc::new(quota::Service::new(provider, None)));
        self
    }

    /// Enables RQUOTA queries and administrative updates on writable exports.
    ///
    /// Updates require the exact GSS principal, integrity or privacy protection,
    /// and UID zero after squashing. Configure [`Self::rpcsec_gss`] with a
    /// corresponding principal mapper. AUTH_SYS never authorizes updates.
    /// A Linux provider changes quotas for the entire backing filesystem.
    /// Calling [`Self::quota`] instead keeps this service read-only.
    pub fn writable_quota(
        mut self,
        provider: impl quota::QuotaProvider,
        principal: impl Into<String>,
    ) -> Self {
        self.quota = Some(Arc::new(quota::Service::new(
            provider,
            Some(principal.into()),
        )));
        self
    }

    /// Maps every AUTH_SYS or GSS identity to the anonymous account and
    /// clears supplementary groups. Disabled by default.
    pub fn all_squash(mut self, enabled: bool) -> Self {
        self.options.all_squash = enabled;
        self
    }

    /// Sets the anonymous UID and GID. Both default to 65534. The value
    /// `u32::MAX` is reserved and rejected when binding.
    pub fn anonymous_ids(mut self, uid: u32, gid: u32) -> Self {
        self.options.anonymous = (uid, gid);
        self
    }

    /// Enables separate pNFS metadata/data servers sharing a trusted control
    /// directory and the same backing filesystem. See [`distributed::Config`].
    pub fn distributed_pnfs(mut self, config: distributed::Config) -> Self {
        self.distributed = Some(config);
        self
    }

    /// Splits the metadata server's data servers into equally wide Flex Files
    /// mirrors. The default is one mirror. For example, two mirrors of four
    /// servers use servers 0 and 1 for the first and 2 and 3 for the second.
    /// Each mirror spans the same coherent storage. Reads may use either
    /// path and a write to one mirror suffices. This adds path redundancy
    /// without creating independent storage replicas.
    ///
    /// The count must evenly divide the server count. Ordinary NFS file
    /// layouts continue to stripe across all data servers.
    pub fn flex_mirrors(mut self, count: usize) -> Self {
        self.options.flex_mirrors = count;
        self
    }

    /// Configures bounded local background copies and trusted remote COPY peers.
    pub fn copy_offload(mut self, config: CopyConfig) -> Self {
        self.copy = config;
        self
    }

    /// Adds a read-only rpcbind listener, normally on TCP port 111, so system
    /// clients can discover NFS, MOUNT, NLM and NSM ports automatically.
    pub fn rpcbind(mut self, address: SocketAddr) -> Self {
        self.rpcbind_address = Some(address);
        self
    }

    /// Enables delegation caching. All access requiring cache coherence must
    /// go through this server; local readers and writers are not coordinated.
    pub fn delegations(mut self, enabled: bool) -> Self {
        self.options.delegations = enabled;
        self
    }

    /// Enables file layouts with this server also acting as the data server.
    pub fn pnfs(mut self, enabled: bool) -> Self {
        self.pnfs = enabled;
        self
    }

    /// Advertises a client-reachable data-server address and enables pNFS.
    pub fn pnfs_address(mut self, address: SocketAddr) -> Self {
        self.pnfs = true;
        self.pnfs_address = Some(address);
        self
    }
    /// Sets the name sent in NSM reboot notifications (the name clients mount).
    pub fn nsm_name(mut self, name: impl Into<String>) -> Self {
        self.nsm_name = Some(name.into());
        self
    }
    /// Stores client recovery records in a private Linux directory outside
    /// all exports. Use persistent file handles for each backend. Keep the
    /// per-backend registries separate from this directory and from each other.
    /// For [`Server::from_exports`], the first start records a sorted manifest
    /// of all export roots. A later bind rejects any changed paths or roots.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # #[cfg(target_os = "linux")]
    /// # {
    /// use nfs::server::{LocalFileSystem, Server};
    ///
    /// let fs = LocalFileSystem::with_persistent_handles("/srv/data", "/var/lib/nfs-demo/handles")?;
    /// let server = Server::builder(fs)
    ///     .state_directory("/var/lib/nfs-demo/protocol")
    ///     .bind("127.0.0.1:12049")?;
    /// server.wait()?;
    /// # }
    /// # Ok::<(), nfs::Error>(())
    /// ```
    pub fn state_directory(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_directory = Some(path.into());
        self
    }

    /// Enables RPCSEC_GSS authentication and message protection.
    pub fn rpcsec_gss(mut self, config: GssServerConfig) -> Self {
        self.security = Some(config);
        self
    }
    /// Selects the absolute export path in MOUNT and the NFSv4 namespace.
    pub fn export_path(mut self, path: impl Into<String>) -> Self {
        self.options.export_path = path.into();
        self
    }

    /// Rejects filesystem mutations. Defaults to false.
    pub fn read_only(mut self, enabled: bool) -> Self {
        self.options.read_only = enabled;
        self
    }

    /// Maps UID and GID 0 to the configured [anonymous IDs](Self::anonymous_ids)
    /// before backend permission checks. Enabled by default.
    pub fn root_squash(mut self, enabled: bool) -> Self {
        self.options.root_squash = enabled;
        self
    }

    /// Rejects non-NULL NFS, MOUNT, quota and NLM calls from source ports >= 1024. Defaults to false.
    pub fn require_reserved_port(mut self, enabled: bool) -> Self {
        self.options.require_reserved_port = enabled;
        self
    }

    /// Restricts connections to these IP addresses. An empty list allows all
    /// addresses that can reach the bound socket.
    pub fn allowed_clients(mut self, clients: impl IntoIterator<Item = IpAddr>) -> Self {
        self.options.allowed_clients = clients.into_iter().collect();
        self
    }

    /// Sets maximum concurrent TCP workers, in 1..=1024. Defaults to 32.
    /// While all workers are busy, pending connections wait in the operating
    /// system's bounded listen queue.
    pub fn max_connections(mut self, limit: usize) -> Self {
        self.options.max_connections = limit;
        self
    }

    /// Sets the deadline for receiving a complete request or sending a reply.
    /// Idle connections also expire after this duration. Defaults to 60 seconds.
    /// Must be positive and at most one day.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.options.request_timeout = timeout;
        self
    }

    /// Sets the advertised read/write transfer limit (`4096..=1048576` bytes).
    /// Defaults to 1 MiB. [`Self::udp`] imposes an additional datagram limit.
    pub fn max_io_size(mut self, size: u32) -> Self {
        self.options.max_io_size = size;
        self
    }

    /// Installs a [storage layout provider](layout) for this export.
    ///
    /// This enables metadata-server operations for the selected layout.
    /// Use a trusted provider that owns storage fencing for the exported
    /// filesystem. Requires a single export without file layouts or
    /// distributed roles. Configuration is validated by [Self::bind].
    pub fn pnfs_layout(mut self, provider: impl layout::Provider) -> Self {
        self.options.layout = Some(Arc::new(provider));
        self
    }

    /// Binds the listener and starts the server. Port zero allocates a free port.
    /// Keep the returned [`Server`] alive for the duration of service.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid export paths, incompatible options, or
    /// out-of-range limits. Propagates failures to bind a configured socket,
    /// open recovery state, initialize shared storage or start the listener.
    pub fn bind(self, address: impl ToSocketAddrs) -> Result<Server> {
        self.copy.validate()?;
        #[cfg(feature = "tls")]
        if self.options.tls.is_some()
            && (self.options.udp
                || self.security.is_some()
                || self.options.delegations
                || self.pnfs
                || self.options.layout.is_some()
                || self.distributed.is_some()
                || self.copy.has_peers())
        {
            return Err(Error::Protocol(
                "RPC-with-TLS excludes UDP, RPCSEC_GSS, callbacks and inter-server COPY".into(),
            ));
        }
        let security = self
            .security
            .map(security::SecurityState::new)
            .map(Arc::new);
        let mut exports = self
            .exports
            .map(|exports| exports::Registry::new(exports, security.as_deref()))
            .transpose()?;
        if exports.is_some()
            && (self.options.all_squash
                || !self.options.root_squash
                || self.options.anonymous != (65534, 65534))
        {
            return Err(Error::Protocol(
                "configure identity mapping in each export rule".into(),
            ));
        }
        if self.options.anonymous.0 == u32::MAX || self.options.anonymous.1 == u32::MAX {
            return Err(Error::Protocol("invalid anonymous UID/GID".into()));
        }
        if let Some(provider) = &self.options.layout
            && (self.distributed.is_some()
                || self.pnfs
                || exports.is_some()
                || !matches!(
                    provider.layout_type(),
                    crate::v4::LayoutType::BlockVolume
                        | crate::v4::LayoutType::Scsi
                        | crate::v4::LayoutType::Osd2Objects
                )
                || !(512..=1024 * 1024).contains(&provider.block_size())
                || !provider.block_size().is_power_of_two())
        {
            return Err(Error::Protocol(
                "invalid pNFS storage layout or conflicting export options".into(),
            ));
        }
        if self.distributed.is_some() && self.pnfs {
            return Err(Error::Protocol(
                "choose either co-located or distributed pNFS".into(),
            ));
        }
        let mirrors = self.options.flex_mirrors;
        if mirrors != 1
            && !matches!(&self.distributed, Some(distributed::Config::Metadata { servers, .. })
                if mirrors > 1 && !servers.is_empty() && servers.len().is_multiple_of(mirrors))
        {
            return Err(Error::Protocol(
                "Flex Files mirrors must evenly divide the metadata server's data servers".into(),
            ));
        }
        let path = &self.options.export_path;
        if !path.starts_with('/')
            || path == "/"
            || path.len() > 1024
            || path
                .split('/')
                .skip(1)
                .any(|s| s.is_empty() || s == "." || s == ".." || s.len() > 255 || s.contains('\0'))
        {
            return Err(Error::InvalidPath(path.clone()));
        }
        if !(1..=1024).contains(&self.options.max_connections)
            || !(4096..=1024 * 1024).contains(&self.options.max_io_size)
            || self.options.request_timeout.is_zero()
            || self.options.request_timeout > Duration::from_secs(86_400)
        {
            return Err(Error::Protocol("invalid NFS server resource limits".into()));
        }
        let listener = TcpListener::bind(address)?;
        let address = listener.local_addr()?;
        let pnfs_address = if self.pnfs {
            Some(self.pnfs_address.unwrap_or(address))
        } else {
            None
        };
        if pnfs_address.is_some_and(|address| address.ip().is_unspecified() || address.port() == 0)
        {
            return Err(Error::Protocol(
                "pNFS requires a client-reachable advertised address".into(),
            ));
        }
        listener.set_nonblocking(true)?;
        let mut listeners = vec![listener];
        let rpcbind_address = if let Some(address) = self.rpcbind_address {
            let listener = TcpListener::bind(address)?;
            let address = listener.local_addr()?;
            listener.set_nonblocking(true)?;
            listeners.push(listener);
            Some(address)
        } else {
            None
        };
        static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let verifier = (epoch ^ GENERATION.fetch_add(1, Ordering::Relaxed)).to_be_bytes();
        let recovery =
            failover::recovery_directory(self.state_directory.clone(), self.failover.as_deref())?;
        if let Some(directory) = &recovery {
            exports::Registry::configure_recovery(
                exports.as_mut(),
                directory,
                self.state_directory.as_deref(),
            )?;
        }
        let exports = exports.map(Arc::new);
        let v4 = v4::State::restore(verifier, recovery.as_deref())?;
        let nsm_name = self.nsm_name.unwrap_or_else(|| address.ip().to_string());
        if nsm_name.is_empty() || nsm_name.len() > 1024 || nsm_name.contains('\0') {
            return Err(Error::Protocol("invalid NSM server name".into()));
        }
        let nlm = nlm::State::new(verifier, recovery.as_deref(), nsm_name)?;
        let distributed = self
            .distributed
            .map(|config| {
                let fs = exports
                    .as_ref()
                    .map_or_else(|| self.fs.clone(), |r| r.shared_storage(address));
                distributed::Runtime::new(fs, config)
            })
            .transpose()?
            .map(Arc::new);
        let datagrams = udp::bind(self.options.udp, address, rpcbind_address)?;
        let fs = exports.as_ref().map_or(self.fs, |r| r.unscoped(address));
        let shared = Arc::new(Shared {
            exports,
            view: None,
            management: Arc::new(management::Management::new(self.audit)),
            replay: Default::default(),
            failover: self.failover,
            quota: self.quota,
            fs,
            options: self.options,
            verifier,
            handles: Mutex::new(Handles::default()).into(),
            v4: Mutex::new(v4).into(),
            recovery,
            security,
            locks: Mutex::new(locks::Manager::default()).into(),
            nlm: Mutex::new(nlm).into(),
            callbacks: Arc::new(callback::Registry::default()),
            pnfs_address,
            address,
            rpcbind_address,
            copy: self.copy,
            distributed,
        });
        let control = Arc::new(Control {
            stopped: AtomicBool::new(false),
            sockets: Mutex::new(HashMap::new()),
        });
        shared.callbacks.set_control(&control);
        let listener_control = control.clone();
        let server_shared = shared.clone();
        let thread = std::thread::Builder::new()
            .name("nfs-server".into())
            .spawn(move || accept_connections(listeners, shared, listener_control, datagrams))?;
        Ok(Server {
            shared: server_shared,
            address,
            rpcbind_address,
            control,
            thread: Some(thread),
        })
    }
}

/// Running NFS listener. Dropping it closes connections and joins its workers.
pub struct Server {
    shared: Arc<Shared>,
    address: SocketAddr,
    rpcbind_address: Option<SocketAddr>,
    control: Arc<Control>,
    thread: Option<JoinHandle<Result<()>>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// Builds a server exporting `filesystem` at `/export`.
    pub fn builder(filesystem: impl FileSystem) -> ServerBuilder {
        Self::with_shared_filesystem(Arc::new(filesystem))
    }

    /// Builds a server around an existing shared backend.
    pub fn with_shared_filesystem(filesystem: Arc<dyn FileSystem>) -> ServerBuilder {
        ServerBuilder {
            fs: filesystem,
            exports: None,
            quota: None,
            audit: None,
            failover: None,
            state_directory: None,
            security: None,
            nsm_name: None,
            pnfs: false,
            pnfs_address: None,
            rpcbind_address: None,
            copy: CopyConfig::default(),
            distributed: None,
            options: ServerOptions {
                #[cfg(feature = "tls")]
                tls: None,
                id_map: None,
                layout: None,
                flex_mirrors: 1,
                export_path: "/export".into(),
                read_only: false,
                max_io_size: 1024 * 1024,
                require_reserved_port: false,
                root_squash: true,
                all_squash: false,
                anonymous: (65534, 65534),
                nfsv2: false,
                udp: false,
                datagram: false,
                rdma: false,
                rate: 0,
                allowed_clients: Vec::new(),
                max_connections: 32,
                request_timeout: Duration::from_secs(60),
                delegations: false,
            },
        }
    }

    /// Actual bound socket address, including the port allocated for port zero.
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// The optional discovery listener's actual bound address.
    pub fn rpcbind_addr(&self) -> Option<SocketAddr> {
        self.rpcbind_address
    }

    /// Closes the listener and client sockets, then waits for all workers.
    /// A custom backend must ensure its own operations eventually return.
    ///
    /// # Errors
    ///
    /// Returns the listener's error or [`Error::Protocol`] if it panicked.
    pub fn shutdown(mut self) -> Result<()> {
        self.control.stop();
        self.join()
    }

    /// Waits until the listener stops or fails. Suitable for a standalone server.
    ///
    /// # Errors
    ///
    /// Returns the listener's error or [`Error::Protocol`] if it panicked.
    pub fn wait(mut self) -> Result<()> {
        self.join()
    }

    fn join(&mut self) -> Result<()> {
        match self.thread.take() {
            Some(thread) => thread
                .join()
                .map_err(|_| Error::Protocol("NFS listener panicked".into()))?,
            None => Ok(()),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.control.stop();
        let _ = self.join();
    }
}

#[derive(Clone)]
struct Shared {
    exports: Option<Arc<exports::Registry>>,
    view: Option<Arc<exports::View>>,
    management: Arc<management::Management>,
    replay: Arc<replay::Cache>,
    quota: Option<Arc<quota::Service>>,
    copy: CopyConfig,
    distributed: Option<Arc<distributed::Runtime>>,
    fs: Arc<dyn FileSystem>,
    options: ServerOptions,
    verifier: [u8; 8],
    handles: Arc<Mutex<Handles>>,
    v4: Arc<Mutex<v4::State>>,
    recovery: Option<Arc<state::Directory>>,
    security: Option<Arc<security::SecurityState>>,
    locks: Arc<Mutex<locks::Manager>>,
    nlm: Arc<Mutex<nlm::State>>,
    callbacks: Arc<callback::Registry>,
    pnfs_address: Option<SocketAddr>,
    address: SocketAddr,
    rpcbind_address: Option<SocketAddr>,
    failover: Option<Arc<failover::Lease>>,
}

#[derive(Default)]
struct Handles {
    by_node: HashMap<NodeId, [u8; 16]>,
    by_token: HashMap<[u8; 16], NodeId>,
}

impl Shared {
    fn handle(&self, id: NodeId) -> FsResult<Vec<u8>> {
        use crate::v3::NfsStatus;
        if let Some(handle) = self.fs.persistent_handle(id)? {
            if handle.is_empty() || handle.len() > 64 {
                return Err(NfsStatus::BadHandle);
            }
            return Ok(handle);
        }
        self.volatile_handle(id)
    }
    fn volatile_handle(&self, id: NodeId) -> FsResult<Vec<u8>> {
        use crate::v3::NfsStatus;
        let mut handles = self.handles.lock().map_err(|_| NfsStatus::ServerFault)?;
        let token = if let Some(token) = handles.by_node.get(&id) {
            *token
        } else {
            if handles.by_node.len() >= 65_536 {
                // Only discard objects that the backend explicitly declares
                // gone. Never recycle a token for a different live object.
                let credential = Credentials {
                    uid: 0,
                    gid: 0,
                    groups: Vec::new(),
                };
                let stale: Vec<_> = handles
                    .by_node
                    .iter()
                    .filter_map(|(&node, &token)| {
                        matches!(
                            self.fs.getattr(node, &credential),
                            Err(NfsStatus::Stale | NfsStatus::NoEnt)
                        )
                        .then_some((node, token))
                    })
                    .collect();
                for (node, token) in stale {
                    handles.by_node.remove(&node);
                    handles.by_token.remove(&token);
                }
            }
            if handles.by_node.len() >= 65_536 {
                return Err(NfsStatus::NoSpc);
            }
            let token = loop {
                let mut token = [0; 16];
                getrandom::fill(&mut token).map_err(|_| NfsStatus::ServerFault)?;
                if !handles.by_token.contains_key(&token) {
                    break token;
                }
            };
            handles.by_node.insert(id, token);
            handles.by_token.insert(token, id);
            token
        };
        Ok([self.verifier.as_slice(), token.as_slice()].concat())
    }

    fn node(&self, handle: &[u8]) -> FsResult<NodeId> {
        if let Some(node) = self.fs.resolve_persistent_handle(handle)? {
            return Ok(node);
        }
        self.volatile_node(handle)
    }
    fn volatile_node(&self, handle: &[u8]) -> FsResult<NodeId> {
        if handle.len() != 24 {
            return Err(crate::v3::NfsStatus::BadHandle);
        }
        if handle[..8] != self.verifier {
            return Err(crate::v3::NfsStatus::Stale);
        }
        let token: [u8; 16] = handle[8..].try_into().expect("validated handle size");
        self.handles
            .lock()
            .map_err(|_| crate::v3::NfsStatus::ServerFault)?
            .by_token
            .get(&token)
            .copied()
            .ok_or(if self.view.is_some() {
                // A retired export drops its volatile tokens at publication.
                crate::v3::NfsStatus::Stale
            } else {
                crate::v3::NfsStatus::BadHandle
            })
            .and_then(|id| self.check_node(id))
    }
}

struct Control {
    stopped: AtomicBool,
    sockets: Mutex<HashMap<u64, TcpStream>>,
}

impl Control {
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(sockets) = self.sockets.lock() {
            for socket in sockets.values() {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
    }
}

struct RegisteredConnection {
    control: Arc<Control>,
    id: u64,
}

impl Drop for RegisteredConnection {
    fn drop(&mut self) {
        if let Ok(mut sockets) = self.control.sockets.lock() {
            sockets.remove(&self.id);
        }
    }
}

struct BackchannelCleanup<'a> {
    shared: &'a Shared,
    peer: SocketAddr,
}

impl Drop for BackchannelCleanup<'_> {
    fn drop(&mut self) {
        v4::disconnect_peer(self.shared, self.peer);
    }
}

fn accept_connections(
    listeners: Vec<TcpListener>,
    shared: Arc<Shared>,
    control: Arc<Control>,
    datagrams: Vec<udp::Listener>,
) -> Result<()> {
    let udp_workers = udp::Workers::start(datagrams, &shared, &control)?;
    let monitor_shared = shared.clone();
    let monitor_control = control.clone();
    let monitor = std::thread::Builder::new()
        .name("nfs-monitor".into())
        .spawn(move || {
            while !monitor_control.stopped.load(Ordering::Acquire) {
                nlm::tick(&monitor_shared);
                v4::offload_tick(&monitor_shared);
                v4::pnfs_tick(&monitor_shared);
                std::thread::sleep(Duration::from_millis(100));
            }
        })?;
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut next_id = 0u64;
    let mut cursor = 0usize;
    let result = (|| -> Result<()> {
        while !control.stopped.load(Ordering::Acquire) {
            shared.check_failover()?;
            let mut i = 0;
            while i < workers.len() {
                if workers[i].is_finished() {
                    let _ = workers.swap_remove(i).join();
                } else {
                    i += 1;
                }
            }
            // Apply backpressure before accept. Closing a freshly accepted
            // socket with an unread request resets the peer and makes an
            // otherwise ordinary reconnect look like an uncertain mutation.
            if workers.len() >= shared.options.max_connections {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }
            let mut accepted = None;
            for offset in 0..listeners.len() {
                let index = (cursor + offset) % listeners.len();
                match listeners[index].accept() {
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    result => {
                        cursor = (index + 1) % listeners.len();
                        accepted = Some(result);
                        break;
                    }
                }
            }
            let Some(accepted) = accepted else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            match accepted {
                Ok((stream, peer)) => {
                    if !shared.options.allowed_clients.is_empty()
                        && !shared.options.allowed_clients.contains(&peer.ip())
                    {
                        continue;
                    }
                    if stream.set_nodelay(true).is_err() {
                        continue;
                    }
                    let Ok(registered_socket) = stream.try_clone() else {
                        continue;
                    };
                    let id = next_id;
                    next_id = next_id.wrapping_add(1);
                    control
                        .sockets
                        .lock()
                        .map_err(|_| Error::Protocol("server socket registry poisoned".into()))?
                        .insert(id, registered_socket);
                    let connection = RegisteredConnection {
                        control: control.clone(),
                        id,
                    };
                    let connection_shared = shared.clone();
                    let worker = std::thread::Builder::new()
                        .name("nfs-connection".into())
                        .spawn(move || {
                            let connection = connection;
                            let _ = serve_connection(
                                stream,
                                peer,
                                &connection_shared,
                                &connection.control,
                            );
                        });
                    match worker {
                        Ok(worker) => workers.push(worker),
                        Err(_) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    })();
    control.stop();
    drop(udp_workers);
    for worker in workers {
        let _ = worker.join();
    }
    let _ = monitor.join();
    v4::offload_shutdown(&shared);
    shared.callbacks.shutdown();
    result
}

fn remaining_time(deadline: Instant, control: &Control) -> io::Result<Duration> {
    if control.stopped.load(Ordering::Acquire) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(remaining.min(Duration::from_millis(200)))
}

fn read_exact_until(
    stream: &mut TcpStream,
    mut output: &mut [u8],
    deadline: Instant,
    control: &Control,
) -> io::Result<()> {
    while !output.is_empty() {
        stream.set_read_timeout(Some(remaining_time(deadline, control)?))?;
        match stream.read(output) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => output = &mut output[count..],
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(err) => return Err(err),
        }
    }
    remaining_time(deadline, control)?;
    Ok(())
}

fn serve_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    shared: &Shared,
    control: &Arc<Control>,
) -> Result<()> {
    let local = stream.local_addr()?;
    let discovery_only = shared.rpcbind_address.is_some_and(|address| {
        address.port() == local.port()
            && (address.ip().is_unspecified() || address.ip() == local.ip())
    });
    #[cfg(feature = "tls")]
    if let Some(config) = &shared.options.tls {
        return tls::serve(stream, peer, local, discovery_only, shared, control, config);
    }
    // A client can reuse its source port when connecting to the discovery
    // listener. Such a connection must not replace its NFS backchannel.
    let registration = if discovery_only {
        None
    } else {
        Some(shared.callbacks.register(
            peer,
            stream.try_clone()?,
            shared.options.request_timeout,
            control.clone(),
        )?)
    };
    // Drop before the registration: the peer stays reserved until old session
    // bindings are cleared, so source-port reuse cannot inherit callbacks.
    // Only a complete NFSv4 call can bind this connection. Partial records and
    // older protocols must be able to disconnect while v4 state is syncing.
    let mut backchannel_cleanup = None;
    let connection = match &registration {
        Some(registration) => registration.connection.clone(),
        None => callback::Connection::new(
            stream.try_clone()?,
            shared.options.request_timeout,
            control.clone(),
        )?,
    };
    loop {
        // Dedicated backchannels may legitimately have no incoming requests
        // while another connection renews their session. Keep those idle
        // sockets, but start the strict record deadline at the first byte.
        let mut idle_deadline = Instant::now() + shared.options.request_timeout;
        loop {
            match remaining_time(idle_deadline, control) {
                Ok(timeout) => stream.set_read_timeout(Some(timeout))?,
                Err(error)
                    if error.kind() == io::ErrorKind::TimedOut
                        && backchannel_cleanup.is_some()
                        && v4::has_backchannel(shared, peer) =>
                {
                    idle_deadline = Instant::now() + shared.options.request_timeout;
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
            match stream.peek(&mut [0; 1]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                Ok(_) => break,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let deadline = Instant::now() + shared.options.request_timeout;
        let mut record = Vec::new();
        for fragments in 0..128 {
            let mut marker = [0; 4];
            read_exact_until(&mut stream, &mut marker, deadline, control)?;
            let marker = u32::from_be_bytes(marker);
            let size = (marker & 0x7fff_ffff) as usize;
            if (size == 0 && (marker >> 31 == 0 || record.is_empty()))
                || size > MAX_RECORD_SIZE.saturating_sub(record.len())
            {
                return Err(Error::Protocol(
                    "invalid or oversized RPC record fragment".into(),
                ));
            }
            let start = record.len();
            record.resize(start + size, 0);
            read_exact_until(&mut stream, &mut record[start..], deadline, control)?;
            if marker >> 31 != 0 {
                break;
            }
            if fragments == 127 {
                return Err(Error::Protocol("too many RPC fragments".into()));
            }
        }
        if record.len() >= 8 && record[4..8] == 1u32.to_be_bytes() {
            connection.deliver(record);
            continue;
        }
        if !shared.admit(peer.ip(), control) {
            return Ok(());
        }
        shared.check_failover()?;
        if backchannel_cleanup.is_none()
            && registration.is_some()
            && record.len() >= 20
            && record[12..16] == 100003u32.to_be_bytes()
            && record[16..20] == 4u32.to_be_bytes()
        {
            backchannel_cleanup = Some(BackchannelCleanup { shared, peer });
        }
        let (reply, duplicate) = shared
            .replay
            .call(shared, peer, local, discovery_only, &record);
        shared.account(peer, &record, &reply, duplicate, false);
        if !reply.is_empty() {
            connection.write(&reply)?;
        }
    }
}

fn write_all_until(
    stream: &mut TcpStream,
    mut input: &[u8],
    deadline: Instant,
    control: &Control,
) -> io::Result<()> {
    while !input.is_empty() {
        stream.set_write_timeout(Some(remaining_time(deadline, control)?))?;
        match stream.write(input) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => input = &input[count..],
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(err) => return Err(err),
        }
    }
    remaining_time(deadline, control)?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod connection_tests {
    use super::*;

    #[test]
    fn partial_and_v3_connections_release_worker_while_v4_state_is_locked() {
        let server = Server::builder(LocalFileSystem::new(std::env::temp_dir()).unwrap())
            .max_connections(1)
            .bind("127.0.0.1:0")
            .unwrap();
        let held = server.shared.v4.lock().unwrap();
        let mut partial = TcpStream::connect(server.local_addr()).unwrap();
        partial.write_all(&[0x80, 0, 0, 64, 0, 1, 2]).unwrap();
        drop(partial);

        let timeout = Duration::from_secs(2);
        let null = [0x8000_0028u32, 1, 0, 2, 100003, 3, 0, 0, 0, 0, 0]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        for _ in 0..2 {
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            stream.write_all(&null).unwrap();
            let mut reply = [0; 28];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(reply[4..8], 1u32.to_be_bytes());
            assert_eq!(reply[24..28], [0; 4]);
        }
        drop(held);
        server.shutdown().unwrap();
    }
}
