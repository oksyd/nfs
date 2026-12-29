//! Blocking NFSv3 client.
//!
//! The client connects to the MOUNT service, resolves the export root, then
//! performs NFSv3 operations over TCP (default) or UDP. Paths are relative to
//! the export root.
//!
//! ```no_run
//! let mut client = nfs::v3::blocking::Client::connect("127.0.0.1:/export")?;
//! client.write("/object.txt", b"payload")?;
//! assert_eq!(client.read("/object.txt")?, b"payload");
//! client.unmount()?;
//! # Ok::<(), nfs::Error>(())
//! ```

use std::cmp;
use std::io::{Read, Write};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::retry::RetryPolicy;
use crate::rpc::{Auth, AuthSys, max_record_size_for_payloads};
use crate::v3::client::{
    advance_offset, append_dir_entries, clamp_dir_size, clamp_io_size, cleanup_error,
    dir_page_from_batch, ensure_distinct_copy_handles, join_path, next_dir_cursor, normalize_path,
    temporary_sibling_path, validate_host, validate_max_dir_entries, validate_port,
    validate_remote_target, validate_transfer_size,
};
use crate::v3::mount::{Export, MOUNT_PROGRAM, MOUNT_VERSION, MountClient, MountEntry};
use crate::v3::portmap;
use crate::v3::proto::{
    AccessResult, CommitResult, CreateHow, CreateResult, FileAttr, FileHandle, FileType, FsInfo,
    FsStat, MAX_DIR_ENTRIES, MknodData, NFS_PORT, NFS_PROGRAM, NFS_VERSION, Nfs3Client, NfsStatus,
    NfsTime, PathConf, SetAttr, SpecData, StableHow,
};

pub use crate::v3::client::{DirEntry, DirPage, DirPageCursor, RemoteTarget};

const DEFAULT_IO_SIZE: u32 = 128 * 1024;
const DEFAULT_DIR_SIZE: u32 = 128 * 1024;

/// Lists exports advertised by an NFSv3 server's MOUNT service.
///
/// This queries `MOUNTPROC3_EXPORT` using the default 30 second socket timeout and
/// discovers the MOUNT service port through portmapper.
///
/// # Errors
///
/// Returns an error for an invalid host, failed port discovery or a failed MOUNT
/// RPC.
pub fn list_exports(host: &str) -> Result<Vec<Export>> {
    list_exports_with_timeout(host, Some(Duration::from_secs(30)))
}

/// Lists exports advertised by an NFSv3 server's MOUNT service.
///
/// `None` disables socket timeouts. The MOUNT service port is discovered through
/// portmapper.
///
/// # Errors
///
/// Returns an error for an invalid host, failed port discovery or a failed MOUNT
/// RPC.
pub fn list_exports_with_timeout(host: &str, timeout: Option<Duration>) -> Result<Vec<Export>> {
    list_exports_with_optional_mount_port(host, None, timeout)
}

/// Lists exports using an explicit MOUNT service port.
///
/// # Errors
///
/// Returns an error for an invalid host, a zero port or a failed MOUNT RPC.
pub fn list_exports_with_mount_port(
    host: &str,
    mount_port: u16,
    timeout: Option<Duration>,
) -> Result<Vec<Export>> {
    let mut mount = connect_mount_client(host, Some(mount_port), timeout)?;
    mount.exports()
}

/// Lists current MOUNT records advertised by an NFSv3 server.
///
/// This queries `MOUNTPROC3_DUMP` using the default 30 second socket timeout.
///
/// # Errors
///
/// Returns an error for an invalid host, failed port discovery or a failed MOUNT
/// RPC.
pub fn list_mounts(host: &str) -> Result<Vec<MountEntry>> {
    list_mounts_with_timeout(host, Some(Duration::from_secs(30)))
}

/// Lists current MOUNT records advertised by an NFSv3 server.
///
/// `None` disables socket timeouts. The MOUNT service port is discovered through
/// portmapper.
///
/// # Errors
///
/// Returns an error for an invalid host, failed port discovery or a failed MOUNT
/// RPC.
pub fn list_mounts_with_timeout(host: &str, timeout: Option<Duration>) -> Result<Vec<MountEntry>> {
    list_mounts_with_optional_mount_port(host, None, timeout)
}

/// Lists current MOUNT records using an explicit MOUNT service port.
///
/// # Errors
///
/// Returns an error for an invalid host, a zero port or a failed MOUNT RPC.
pub fn list_mounts_with_mount_port(
    host: &str,
    mount_port: u16,
    timeout: Option<Duration>,
) -> Result<Vec<MountEntry>> {
    let mut mount = connect_mount_client(host, Some(mount_port), timeout)?;
    mount.dump()
}

/// Sends `MOUNTPROC3_UMNT` for a `host:/export` target.
///
/// This updates the server's MOUNT records. Use [`Client::unmount`] to release a
/// client's tracked locks and close its connections.
///
/// # Errors
///
/// Returns an error for an invalid target, failed port discovery or a failed MOUNT
/// RPC.
pub fn unmount(target: &str) -> Result<()> {
    unmount_with_timeout(target, Some(Duration::from_secs(30)))
}

/// Sends `MOUNTPROC3_UMNT` for a `host:/export` target.
///
/// `None` disables socket timeouts. The MOUNT service port is discovered through
/// portmapper.
///
/// This updates the server's MOUNT records. Use [`Client::unmount`] to release a
/// client's tracked locks and close its connections.
///
/// # Errors
///
/// Returns an error for an invalid target, failed port discovery or a failed MOUNT
/// RPC.
pub fn unmount_with_timeout(target: &str, timeout: Option<Duration>) -> Result<()> {
    unmount_with_optional_mount_port(target, None, timeout)
}

/// Sends `MOUNTPROC3_UMNT` using an explicit MOUNT service port.
///
/// This updates the server's MOUNT records. Use [`Client::unmount`] to release a
/// client's tracked locks and close its connections.
///
/// # Errors
///
/// Returns an error for an invalid target, a zero port or a failed MOUNT RPC.
pub fn unmount_with_mount_port(
    target: &str,
    mount_port: u16,
    timeout: Option<Duration>,
) -> Result<()> {
    unmount_with_optional_mount_port(target, Some(mount_port), timeout)
}

/// Sends `MOUNTPROC3_UMNTALL` to a server's MOUNT service.
///
/// This updates the server's MOUNT records. Use [`Client::unmount`] to release a
/// client's tracked locks and close its connections.
///
/// # Errors
///
/// Returns an error for an invalid host, failed port discovery or a failed MOUNT
/// RPC.
pub fn unmount_all(host: &str) -> Result<()> {
    unmount_all_with_timeout(host, Some(Duration::from_secs(30)))
}

/// Sends `MOUNTPROC3_UMNTALL` to a server's MOUNT service.
///
/// `None` disables socket timeouts. The MOUNT service port is discovered through
/// portmapper.
///
/// This updates the server's MOUNT records. Use [`Client::unmount`] to release a
/// client's tracked locks and close its connections.
///
/// # Errors
///
/// Returns an error for an invalid host, failed port discovery or a failed MOUNT
/// RPC.
pub fn unmount_all_with_timeout(host: &str, timeout: Option<Duration>) -> Result<()> {
    unmount_all_with_optional_mount_port(host, None, timeout)
}

/// Sends `MOUNTPROC3_UMNTALL` using an explicit MOUNT service port.
///
/// This updates the server's MOUNT records. Use [`Client::unmount`] to release a
/// client's tracked locks and close its connections.
///
/// # Errors
///
/// Returns an error for an invalid host, a zero port or a failed MOUNT RPC.
pub fn unmount_all_with_mount_port(
    host: &str,
    mount_port: u16,
    timeout: Option<Duration>,
) -> Result<()> {
    unmount_all_with_optional_mount_port(host, Some(mount_port), timeout)
}

fn list_exports_with_optional_mount_port(
    host: &str,
    mount_port: Option<u16>,
    timeout: Option<Duration>,
) -> Result<Vec<Export>> {
    let mut mount = connect_mount_client(host, mount_port, timeout)?;
    mount.exports()
}

fn list_mounts_with_optional_mount_port(
    host: &str,
    mount_port: Option<u16>,
    timeout: Option<Duration>,
) -> Result<Vec<MountEntry>> {
    let mut mount = connect_mount_client(host, mount_port, timeout)?;
    mount.dump()
}

fn unmount_with_optional_mount_port(
    target: &str,
    mount_port: Option<u16>,
    timeout: Option<Duration>,
) -> Result<()> {
    let target = RemoteTarget::parse(target)?;
    let mut mount = connect_mount_client(&target.host, mount_port, timeout)?;
    mount.unmount(&target.export)
}

fn unmount_all_with_optional_mount_port(
    host: &str,
    mount_port: Option<u16>,
    timeout: Option<Duration>,
) -> Result<()> {
    let mut mount = connect_mount_client(host, mount_port, timeout)?;
    mount.unmount_all()
}

fn connect_mount_client(
    host: &str,
    mount_port: Option<u16>,
    timeout: Option<Duration>,
) -> Result<MountClient> {
    validate_host(host)?;
    let mount_port = match mount_port {
        Some(port) => {
            validate_port("mount_port", port)?;
            port
        }
        None => portmap::get_tcp_port_with_timeout(host, MOUNT_PROGRAM, MOUNT_VERSION, timeout)?,
    };
    let mount = MountClient::connect_with_timeout((host, mount_port), AuthSys::current(), timeout)?;
    mount.set_timeout(timeout)?;
    Ok(mount)
}

/// Builder for a blocking NFSv3 [`Client`].
///
/// The defaults include AUTH_SYS credentials from the current process, a
/// 30 second timeout, TCP port discovery through portmapper, 128 KiB transfer
/// limits, and the default [`RetryPolicy`].
#[derive(Debug, Clone)]
pub struct ClientBuilder {
    #[cfg(feature = "rdma")]
    rdma: Option<std::sync::Arc<dyn crate::rdma::Connector>>,
    rpcbind_port: u16,
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::ClientConfig>,
    target: RemoteTarget,
    auth: AuthSys,
    transport: super::Transport,
    reserved_port: bool,
    rpc_auth: Option<Auth>,
    nlm_port: Option<u16>,
    acl_port: Option<u16>,
    timeout: Option<Duration>,
    mount_port: Option<u16>,
    nfs_port: Option<u16>,
    read_size_limit: u32,
    write_size_limit: u32,
    dir_size_limit: u32,
    max_dir_entries: usize,
    retry_policy: RetryPolicy,
}

impl ClientBuilder {
    /// Uses RPC-over-RDMA for NFS file operations and TCP for MOUNT, NLM, NFSACL
    /// and discovery. Sets the NFS port to 20049. Call `nfs_port` afterwards
    /// to override it. The same connector is used on reconnect.
    #[cfg(feature = "rdma")]
    pub fn rdma(mut self, connector: impl crate::rdma::Connector) -> Self {
        self.rdma = Some(std::sync::Arc::new(connector));
        self.nfs_port = Some(crate::rdma::NFS_PORT);
        self
    }
    fn connect_nfs(&self, port: u16) -> Result<Nfs3Client> {
        let auth = self
            .rpc_auth
            .clone()
            .unwrap_or_else(|| Auth::sys(self.auth.clone()));
        #[cfg(feature = "rdma")]
        if let Some(connector) = &self.rdma {
            let connection =
                connector.connect(&self.target.host, port, self.timeout, self.reserved_port)?;
            return Ok(Nfs3Client::from_rdma(connection.into_client(
                auth,
                self.timeout,
                self.reserved_port,
            )?));
        }
        Nfs3Client::connect_transport_with_reserved_port(
            (self.target.host.as_str(), port),
            auth,
            self.timeout,
            self.transport,
            self.reserved_port,
        )
    }

    /// Selects the TCP or UDP port for portmapper queries. Defaults to 111.
    /// Setting all service ports explicitly skips discovery.
    pub fn rpcbind_port(mut self, port: u16) -> Self {
        self.rpcbind_port = port;
        self
    }

    fn discover(&self, program: u32, version: u32) -> Result<u16> {
        validate_port("rpcbind_port", self.rpcbind_port)?;
        let rpc = super::blocking_rpc::RpcClient::connect_transport_with_reserved_port(
            (self.target.host.as_str(), self.rpcbind_port),
            Auth::none(),
            self.timeout,
            self.transport,
            self.reserved_port,
        )?;
        #[cfg(feature = "tls")]
        let rpc = rpc.secure(
            self.tls.as_ref(),
            portmap::PMAP_PROGRAM,
            portmap::PMAP_VERSION,
        )?;
        let mut client = portmap::PortmapperClient { rpc };
        let port = client.get_port(portmap::Mapping {
            program,
            version,
            protocol: self.transport.protocol(),
            port: 0,
        })?;
        if port == 0 {
            return Err(Error::PortUnavailable { program, version });
        }
        Ok(port)
    }

    /// Requires RPC-with-TLS for port discovery, MOUNT, NFS and NLM.
    /// Provide explicit service ports to skip discovery. Incompatible with
    /// UDP and RPCSEC_GSS.
    #[cfg(feature = "tls")]
    pub fn tls(mut self, config: crate::tls::ClientConfig) -> Self {
        self.tls = Some(config);
        self
    }
    /// Creates a builder from a host and export path.
    ///
    /// The export must be an absolute path as seen by the server's MOUNT service, for
    /// example `/export`.
    pub fn new(host: impl Into<String>, export: impl Into<String>) -> Self {
        Self {
            target: RemoteTarget {
                host: host.into(),
                export: export.into(),
            },
            auth: AuthSys::current(),
            #[cfg(feature = "rdma")]
            rdma: None,
            transport: super::Transport::Tcp,
            reserved_port: false,
            #[cfg(feature = "tls")]
            tls: None,
            rpc_auth: None,
            nlm_port: None,
            acl_port: None,
            timeout: Some(Duration::from_secs(30)),
            rpcbind_port: portmap::PMAP_PORT,
            mount_port: None,
            nfs_port: None,
            read_size_limit: DEFAULT_IO_SIZE,
            write_size_limit: DEFAULT_IO_SIZE,
            dir_size_limit: DEFAULT_DIR_SIZE,
            max_dir_entries: MAX_DIR_ENTRIES,
            retry_policy: RetryPolicy::default(),
        }
    }

    /// Creates a builder from `host:/export` target syntax.
    ///
    /// IPv6 hosts may be written as `[::1]:/export`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidTarget`] for a missing host or separator,
    /// malformed bracketed address or nonabsolute export path.
    pub fn from_target(target: &str) -> Result<Self> {
        Ok(Self {
            target: RemoteTarget::parse(target)?,
            auth: AuthSys::current(),
            #[cfg(feature = "rdma")]
            rdma: None,
            transport: super::Transport::Tcp,
            reserved_port: false,
            #[cfg(feature = "tls")]
            tls: None,
            rpc_auth: None,
            nlm_port: None,
            acl_port: None,
            timeout: Some(Duration::from_secs(30)),
            rpcbind_port: portmap::PMAP_PORT,
            mount_port: None,
            nfs_port: None,
            read_size_limit: DEFAULT_IO_SIZE,
            write_size_limit: DEFAULT_IO_SIZE,
            dir_size_limit: DEFAULT_DIR_SIZE,
            max_dir_entries: MAX_DIR_ENTRIES,
            retry_policy: RetryPolicy::default(),
        })
    }

    /// Selects AUTH_SYS credentials and clears any previously configured RPCSEC_GSS
    /// authentication. The default is [`crate::AuthSys::current`].
    pub fn auth_sys(mut self, auth: AuthSys) -> Self {
        self.auth = auth;
        self.rpc_auth = None;
        self
    }

    /// Selects TCP (default) or UDP for MOUNT, NFS, and port discovery. UDP transfer
    /// sizes are limited to 60 KiB.
    pub fn transport(mut self, transport: super::Transport) -> Self {
        self.transport = transport;
        self
    }

    /// Requires a reserved source port (below 1024) for every outgoing connection.
    ///
    /// This is disabled by default. Enable it for servers requiring privileged source
    /// ports, such as `secure` exports. Binding may require root or an
    /// operating-system capability. Failures never fall back to a high port. The
    /// setting also applies to port discovery, NLM, and reconnects.
    pub fn reserved_port(mut self, enabled: bool) -> Self {
        self.reserved_port = enabled;
        self
    }

    /// Uses RPCSEC_GSS for NFS requests. MOUNT and NLM use AUTH_SYS.
    pub fn gss_auth(mut self, config: crate::rpcsec_gss::GssConfig) -> Self {
        self.rpc_auth = Some(Auth::Gss(config));
        self
    }

    /// Sets the NFSACL v3 port. Without this setting, ACL requests use
    /// the explicitly configured NFS port or query rpcbind for program 100227.
    /// With RDMA file I/O the default is always TCP discovery.
    pub fn acl_port(mut self, port: u16) -> Self {
        self.acl_port = Some(port);
        self
    }

    /// Sets the NLMv4 service port, bypassing portmapper discovery.
    pub fn nlm_port(mut self, port: u16) -> Self {
        self.nlm_port = Some(port);
        self
    }

    /// Sets the socket timeout for connecting, reading and writing. The default is 30
    /// seconds. Pass `None` to disable it. Name resolution and operations involving
    /// several RPCs may take longer.
    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the MOUNT service port explicitly.
    ///
    /// When omitted, the portmapper is queried.
    pub fn mount_port(mut self, port: u16) -> Self {
        self.mount_port = Some(port);
        self
    }

    /// Sets the NFS service port explicitly.
    ///
    /// When omitted, the portmapper is queried.
    pub fn nfs_port(mut self, port: u16) -> Self {
        self.nfs_port = Some(port);
        self
    }

    /// Sets the per-request read and write limits in bytes. The default is 128 KiB.
    /// Connecting requires a value from 1 byte to 64 MiB. Negotiated limits can reduce
    /// the actual size.
    pub fn io_size(mut self, size: u32) -> Self {
        self.read_size_limit = size;
        self.write_size_limit = size;
        self
    }

    /// Sets the maximum number of bytes per READ. The default is 128 KiB. Connecting
    /// requires a value from 1 byte to 64 MiB. Negotiated limits can reduce the actual
    /// size.
    pub fn read_size(mut self, size: u32) -> Self {
        self.read_size_limit = size;
        self
    }

    /// Sets the maximum number of bytes per WRITE. The default is 128 KiB. Connecting
    /// requires a value from 1 byte to 64 MiB. Negotiated limits can reduce the actual
    /// size.
    pub fn write_size(mut self, size: u32) -> Self {
        self.write_size_limit = size;
        self
    }

    /// Sets the response size requested for directory reads in bytes. The default is
    /// 128 KiB. Connecting requires a value from 1 byte to 64 MiB. Negotiated limits
    /// can reduce the actual size.
    pub fn dir_size(mut self, size: u32) -> Self {
        self.dir_size_limit = size;
        self
    }

    /// Limits the number of directory entries a call may collect (default 1,000,000).
    /// Connecting requires a positive limit. Exceeding it returns an error. Use
    /// [`Client::read_dir_page`] for large directories.
    pub fn max_dir_entries(mut self, max_dir_entries: usize) -> Self {
        self.max_dir_entries = max_dir_entries;
        self
    }

    /// Controls backoff for NFSv3 `JUKEBOX` responses. A timeout after a mutation can
    /// leave its outcome unknown. Inspect the file before retrying.
    pub fn retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Resolves the service ports, mounts the export and negotiates transfer limits.
    /// Specify both [`Self::mount_port`] and [`Self::nfs_port`] to skip portmapper
    /// discovery for file I/O.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid settings, failed service discovery, a rejected
    /// mount or an unreachable NFS service.
    pub fn connect(self) -> Result<Client> {
        Client::connect_with_builder(self)
    }
}

/// Blocking, path-oriented NFSv3 client.
///
/// The client resolves its export through MOUNT and supports file
/// operations such as whole-file reads, offset reads, atomic writes, copy,
/// directory pagination, metadata updates, and recursive removal.
///
/// Paths start at the export root. For `host:/export`, use `/report.pdf`
/// to access the server's `/export/report.pdf`. Parent components (`..`)
/// are invalid. A leading slash is optional.
///
/// # Recovery
///
/// After a transport failure use [`Self::reconnect`]. Check remote state
/// before retrying requests for which [`crate::Error::is_outcome_unknown`]
/// returns true. Release tracked NLM locks before disconnecting or call
/// [`Self::unmount`] to release them and notify the MOUNT service.
#[derive(Debug)]
pub struct Client {
    builder: ClientBuilder,
    target: RemoteTarget,
    auth: AuthSys,
    mount_port: u16,
    root: FileHandle,
    nfs: Nfs3Client,
    nlm: Option<super::nlm::NlmClient>,
    fsinfo: Option<FsInfo>,
    read_size: u32,
    write_size: u32,
    dir_size: u32,
    max_dir_entries: usize,
}

impl Client {
    /// Connects to a `host:/export` target over TCP with the default MOUNT and NFS
    /// service discovery. See [`Self::builder`] for custom ports or transport.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid settings, failed service discovery, a rejected
    /// mount or an unreachable NFS service.
    pub fn connect(target: &str) -> Result<Self> {
        ClientBuilder::from_target(target)?.connect()
    }

    /// Creates a builder from host and export components.
    pub fn builder(host: impl Into<String>, export: impl Into<String>) -> ClientBuilder {
        ClientBuilder::new(host, export)
    }

    /// Returns filesystem information discovered at connect time, if available.
    pub fn fsinfo(&self) -> Option<&FsInfo> {
        self.fsinfo.as_ref()
    }

    /// Alias for [`Client::fsinfo`].
    pub fn root_fsinfo(&self) -> Option<&FsInfo> {
        self.fsinfo()
    }

    /// Reopens the export with the original configuration and reconnects any existing
    /// NLM client. Unmonitored locks are not automatically reclaimed after a server
    /// reboot.
    ///
    /// # Errors
    ///
    /// Returns an error if the new mount, NFS connection or NLM connection cannot be
    /// established.
    pub fn reconnect(&mut self) -> Result<()> {
        let mut replacement = Self::connect_with_builder(self.builder.clone())?;
        if let Some(nlm) = self.nlm.as_mut() {
            let port = match self.builder.nlm_port {
                Some(port) => port,
                None => self
                    .builder
                    .discover(super::nlm::NLM_PROGRAM, super::nlm::NLM_VERSION)?,
            };
            nlm.reconnect(
                (self.target.host.as_str(), port),
                self.auth.clone(),
                self.builder.timeout,
                self.builder.transport,
            )?;
        }
        replacement.nlm = self.nlm.take();
        *self = replacement;
        Ok(())
    }

    /// Acquires an unmonitored, advisory NLMv4 lock without waiting for contention to
    /// clear. Use `exclusive = false` for a shared lock. A zero length covers all
    /// bytes from `offset` through EOF. Pass the token to [`Self::unlock`] when done.
    ///
    /// # Errors
    ///
    /// Returns a denial for a conflicting lock or an error if lookup or NLM fails.
    /// After an uncertain result, [`Self::unlock_all`] can release a possible grant.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(client: &mut nfs::v3::blocking::Client) -> nfs::Result<()> {
    /// let token = client.lock("/log", true, 0, 0)?;
    /// let metadata = client.metadata("/log");
    /// client.unlock(&token)?;
    /// let attrs = metadata?;
    /// println!("{attrs:?}");
    /// # Ok(())
    /// # }
    /// ```
    pub fn lock(
        &mut self,
        path: &str,
        exclusive: bool,
        offset: u64,
        length: u64,
    ) -> Result<super::NlmLockToken> {
        let handle = self.resolve(path)?;
        self.nlm_client()?.lock(handle, exclusive, offset, length)
    }

    /// Checks for a conflicting NLM byte-range lock without acquiring one. Returns
    /// `Some` with the current conflicting holder or `None` when the test succeeds.
    /// The result does not reserve the range.
    ///
    /// # Errors
    ///
    /// Reports path resolution and lock service failures. A conflict is a successful
    /// query.
    pub fn test_lock(
        &mut self,
        path: &str,
        exclusive: bool,
        offset: u64,
        length: u64,
    ) -> Result<Option<super::NlmHolder>> {
        let handle = self.resolve(path)?;
        self.nlm_client()?
            .test_range(handle, exclusive, offset, length)
    }

    /// Releases a lock. The borrowed token remains available if the RPC fails.
    ///
    /// # Errors
    ///
    /// Returns an error if the NLM service cannot confirm release. Keep the token to
    /// retry after reconnecting.
    pub fn unlock(&mut self, token: &super::NlmLockToken) -> Result<()> {
        self.nlm_client()?.unlock(token)
    }

    /// Releases all acquired or possibly acquired locks tracked by this client.
    ///
    /// # Errors
    ///
    /// Returns an error if NLM cannot confirm all releases. Retry cleanup after
    /// restoring connectivity.
    pub fn unlock_all(&mut self) -> Result<()> {
        if let Some(nlm) = self.nlm.as_mut() {
            nlm.unlock_all()?;
        }
        Ok(())
    }

    /// Opens the NLMv4 client for explicit requests and server-restart reclaim.
    ///
    /// # Errors
    ///
    /// Returns an error if the NLM port cannot be resolved or its RPC connection
    /// fails.
    pub fn nlm_client(&mut self) -> Result<&mut super::nlm::NlmClient> {
        if self.nlm.is_none() {
            let port = match self.builder.nlm_port {
                Some(port) => {
                    validate_port("nlm_port", port)?;
                    port
                }
                None => self
                    .builder
                    .discover(super::nlm::NLM_PROGRAM, super::nlm::NLM_VERSION)?,
            };
            let nlm = super::nlm::NlmClient::connect_with_reserved_port(
                (self.target.host.as_str(), port),
                self.auth.clone(),
                self.builder.timeout,
                self.builder.transport,
                self.builder.reserved_port,
            )?;
            #[cfg(feature = "tls")]
            let nlm = nlm.secure(self.builder.tls.clone())?;
            self.nlm = Some(nlm);
        }
        Ok(self.nlm.as_mut().expect("NLM connection initialized"))
    }

    /// Reads filesystem capability information for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub fn path_fsinfo(&mut self, path: &str) -> Result<FsInfo> {
        let handle = self.resolve(path)?;
        self.nfs.fsinfo(&handle)
    }

    /// Reads filesystem capacity information for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub fn fsstat(&mut self, path: &str) -> Result<FsStat> {
        let handle = self.resolve(path)?;
        self.nfs.fsstat(&handle)
    }

    /// Reads path configuration limits for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub fn pathconf(&mut self, path: &str) -> Result<PathConf> {
        let handle = self.resolve(path)?;
        self.nfs.pathconf(&handle)
    }

    /// Resolves a path and returns its NFSv3 file handle.
    ///
    /// # Errors
    ///
    /// Returns an error if a path component cannot be resolved or its handle cannot be
    /// retrieved.
    pub fn file_handle(&mut self, path: &str) -> Result<FileHandle> {
        self.resolve(path)
    }

    /// Resolves `path` and returns the file handle for its parent directory.
    ///
    /// # Errors
    ///
    /// Returns an error if a path component cannot be resolved or its handle cannot be
    /// retrieved.
    pub fn parent_file_handle(&mut self, path: &str) -> Result<FileHandle> {
        let (handle, _) = self.resolve_parent(path)?;
        Ok(handle)
    }

    /// Reads NFSv3 attributes for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub fn getattr(&mut self, path: &str) -> Result<FileAttr> {
        let handle = self.resolve(path)?;
        self.nfs.getattr(&handle)
    }

    /// Alias for [`Client::getattr`].
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub fn metadata(&mut self, path: &str) -> Result<FileAttr> {
        self.getattr(path)
    }

    /// Reads NFSv3 attributes for the parent directory of `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub fn parent_getattr(&mut self, path: &str) -> Result<FileAttr> {
        let handle = self.parent_file_handle(path)?;
        self.nfs.getattr(&handle)
    }

    /// Alias for [`Client::parent_getattr`].
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub fn parent_metadata(&mut self, path: &str) -> Result<FileAttr> {
        self.parent_getattr(path)
    }

    /// Returns the remote file type for a path.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing path or an unsuccessful attribute query.
    pub fn file_type(&mut self, path: &str) -> Result<FileType> {
        Ok(self.metadata(path)?.file_type)
    }

    /// Returns true when the path is a regular file.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing path or an unsuccessful attribute query.
    pub fn is_file(&mut self, path: &str) -> Result<bool> {
        Ok(self.file_type(path)?.is_file())
    }

    /// Returns true when the path is a directory.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing path or an unsuccessful attribute query.
    pub fn is_dir(&mut self, path: &str) -> Result<bool> {
        Ok(self.file_type(path)?.is_dir())
    }

    /// Returns true when the path is a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing path or an unsuccessful attribute query.
    pub fn is_symlink(&mut self, path: &str) -> Result<bool> {
        Ok(self.file_type(path)?.is_symlink())
    }

    /// Checks server-granted access bits for a path. Combine `ACCESS3_*` flags with
    /// bitwise OR. Compare the granted `access` mask to the requested bits.
    ///
    /// # Errors
    ///
    /// Returns an error if resolution or the ACCESS operation fails. A successful
    /// reply may grant only part of the request.
    pub fn access(&mut self, path: &str, access: u32) -> Result<AccessResult> {
        let handle = self.resolve(path)?;
        self.nfs.access(&handle, access)
    }

    /// Reads the POSIX access and directory default ACLs using NFSACL v3.
    /// See [crate::v3::acl] for permission bits and discovery.
    ///
    /// # Errors
    ///
    /// Fails when the optional service is unavailable, the path is
    /// inaccessible, or the returned ACL cannot be represented.
    pub fn get_posix_acl(&mut self, path: &str) -> Result<crate::v3::PosixAcls> {
        self.posix_acl_call(path, None)?
            .ok_or_else(|| Error::Protocol("GETACL reply missing ACLs".into()))
    }

    /// Replaces the POSIX access ACL and the default ACL of a directory.
    /// A missing default ACL clears inheritance. For a regular file the
    /// default must be absent. This operation requires owner privileges.
    ///
    /// # Errors
    ///
    /// Rejects invalid permissions, IDs and masks, unavailable NFSACL
    /// services and unauthorized or unsupported changes.
    pub fn set_posix_acl(&mut self, path: &str, acl: &crate::v3::PosixAcls) -> Result<()> {
        self.posix_acl_call(path, Some(acl)).map(|_| ())
    }

    fn posix_acl_call(
        &mut self,
        path: &str,
        update: Option<&crate::v3::PosixAcls>,
    ) -> Result<Option<crate::v3::PosixAcls>> {
        use crate::v3::acl::{NFS_ACL_PROGRAM as PROGRAM, NFS_ACL_VERSION as VERSION, wire::Call};
        let handle = self.resolve(path)?;
        let attr = self.nfs.getattr(&handle)?;
        let call = Call {
            handle: &handle,
            attr: &attr,
            update,
        };
        call.validate()?;
        let b = &self.builder;
        // NFSACL stays on TCP when file I/O uses the separate RDMA endpoint.
        let pinned = b.nfs_port;
        #[cfg(feature = "rdma")]
        let pinned = pinned.filter(|_| b.rdma.is_none());
        let port = match b.acl_port.or(pinned) {
            Some(port) => {
                validate_port("acl_port", port)?;
                port
            }
            None => b.discover(PROGRAM, VERSION)?,
        };
        let mut rpc = super::blocking_rpc::RpcClient::connect_transport_with_reserved_port(
            (self.target.host.as_str(), port),
            b.rpc_auth
                .clone()
                .unwrap_or_else(|| Auth::sys(self.auth.clone())),
            b.timeout,
            b.transport,
            b.reserved_port,
        )?;
        #[cfg(feature = "tls")]
        {
            rpc = rpc.secure(b.tls.as_ref(), PROGRAM, VERSION)?;
        }
        rpc.set_timeout(b.timeout)?;
        let mut retry = 0;
        let result = loop {
            match rpc.call(PROGRAM, VERSION, call.procedure(), &call) {
                Ok(payload) if super::proto::payload_has_status(&payload, NfsStatus::Jukebox) => {
                    if let Some(delay) = b.retry_policy.delay_for_retry(retry) {
                        retry += 1;
                        std::thread::sleep(delay);
                        continue;
                    }
                    break call.reply(&payload);
                }
                other => break other.and_then(|payload| call.reply(&payload)),
            }
        };
        let cleanup = rpc.destroy_gss_context();
        match result {
            Ok(value) => cleanup.map(|_| value),
            Err(err) => Err(cleanup_error(err, "NFSACL context cleanup", cleanup)),
        }
    }

    /// Resolves a path and returns success if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing component, a denied lookup or an invalid path.
    pub fn lookup(&mut self, path: &str) -> Result<()> {
        self.resolve(path).map(|_| ())
    }

    /// Returns whether a path exists.
    ///
    /// # Errors
    ///
    /// Only a missing entry maps to `Ok(false)`. Permission, protocol and transport
    /// failures are returned to the caller.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(client: &mut nfs::v3::blocking::Client) -> nfs::Result<()> {
    /// if client.exists("/report.pdf")? {
    ///     let attrs = client.metadata("/report.pdf")?;
    ///     println!("{attrs:?}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn exists(&mut self, path: &str) -> Result<bool> {
        match self.resolve(path) {
            Ok(_) => Ok(true),
            Err(Error::Nfs {
                status: NfsStatus::NoEnt,
                ..
            }) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Reads an entire file into memory. For large values use
    /// [`Self::read_to_writer`].
    ///
    /// # Errors
    ///
    /// Returns an error if the object cannot be accessed or a read fails before EOF.
    pub fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let handle = self.resolve(path)?;
        self.read_handle_to_end(&handle)
    }

    /// Streams an entire file into a local writer. Returns the byte count. The caller
    /// is responsible for flushing the writer.
    ///
    /// # Errors
    ///
    /// Propagates remote read and local writer failures. The writer may already
    /// contain a prefix of the data.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(client: &mut nfs::v3::blocking::Client) -> nfs::Result<()> {
    /// let mut file = std::fs::File::create_new("report.pdf")?;
    /// let copied = client.read_to_writer("/report.pdf", &mut file)?;
    /// println!("Downloaded {copied} bytes");
    /// # Ok(())
    /// # }
    /// ```
    pub fn read_to_writer<W: Write + ?Sized>(&mut self, path: &str, writer: &mut W) -> Result<u64> {
        let handle = self.resolve(path)?;
        self.read_handle_to_writer(&handle, writer)
    }

    /// Streams up to `count` bytes from `offset` in the file. EOF can shorten the
    /// transfer. Returns the byte count. The caller is responsible for flushing the
    /// writer.
    ///
    /// # Errors
    ///
    /// Propagates remote read and local writer failures. The writer may already
    /// contain a prefix of the data.
    pub fn read_range_to_writer<W: Write + ?Sized>(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
        writer: &mut W,
    ) -> Result<u64> {
        let handle = self.resolve(path)?;
        self.read_handle_range_to_writer(&handle, offset, count, writer)
    }

    /// Reads up to `count` bytes starting at `offset` in the file. Reaching EOF can
    /// produce a shorter vector, including an empty one.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup or a read fails, or advancing the offset overflows.
    pub fn read_range(&mut self, path: &str, offset: u64, count: u64) -> Result<Vec<u8>> {
        let handle = self.resolve(path)?;
        self.read_handle_range(&handle, offset, count)
    }

    /// Reads up to `count` bytes starting at `offset` in the file. Reaching EOF can
    /// produce a shorter vector, including an empty one.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup or a read fails, or advancing the offset overflows.
    pub fn read_at(&mut self, path: &str, offset: u64, count: u32) -> Result<Vec<u8>> {
        let handle = self.resolve(path)?;
        self.read_handle_at(&handle, offset, count)
    }

    /// Reads exactly `count` bytes at `offset`, failing if EOF is reached first.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Protocol`] for a short read at EOF. Also propagates
    /// lookup and read errors.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(client: &mut nfs::v3::blocking::Client) -> nfs::Result<()> {
    /// let signature = client.read_exact_at("/report.pdf", 0, 5)?;
    /// assert_eq!(signature, b"%PDF-");
    /// # Ok(())
    /// # }
    /// ```
    pub fn read_exact_at(&mut self, path: &str, offset: u64, count: u32) -> Result<Vec<u8>> {
        let data = self.read_at(path, offset, count)?;
        if data.len() != count as usize {
            return Err(Error::Protocol(format!(
                "READ returned {} bytes before EOF; expected {count}",
                data.len()
            )));
        }
        Ok(data)
    }

    /// Reads the target of a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the entry is not a symbolic link.
    pub fn read_link(&mut self, path: &str) -> Result<String> {
        let handle = self.resolve(path)?;
        self.nfs.readlink(&handle)
    }

    /// Replaces or creates a file with `data` using file-sync stability. The
    /// destination is truncated before the first write. Use [`Self::write_atomic`] to
    /// publish a replacement by rename.
    ///
    /// # Errors
    ///
    /// Propagates remote I/O failures. A failure may leave an empty or partially
    /// written destination.
    pub fn write(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_with_stability(path, data, StableHow::FileSync)
    }

    /// Replaces or creates a file with an explicit NFS write stability level. The
    /// destination is truncated before the first write. Use [`Self::write_atomic`] to
    /// publish a replacement by rename. With `StableHow::Unstable`, call
    /// [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Propagates remote I/O failures. A failure may leave an empty or partially
    /// written destination.
    pub fn write_with_stability(
        &mut self,
        path: &str,
        data: &[u8],
        stable: StableHow,
    ) -> Result<()> {
        let handle = match self.resolve(path) {
            Ok(handle) => handle,
            Err(Error::Nfs {
                status: NfsStatus::NoEnt,
                ..
            }) => self.create_handle_with_how(
                path,
                CreateHow::Unchecked(SetAttr {
                    mode: Some(0o644),
                    ..SetAttr::default()
                }),
            )?,
            Err(err) => return Err(err),
        };

        self.nfs.setattr(&handle, &SetAttr::size(0))?;
        self.write_handle_all(&handle, 0, data, stable)
    }

    /// Replaces or creates a file by streaming from a local reader. The destination is
    /// truncated before the first write. Use [`Self::write_atomic_from_reader`] to
    /// publish a replacement by rename. Returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Propagates reader and remote I/O failures. A failure may leave an empty or
    /// partially written destination.
    pub fn write_from_reader<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
        self.write_from_reader_with_stability(path, reader, StableHow::FileSync)
    }

    /// Replaces or creates a file from a reader with an explicit write stability
    /// level. The destination is truncated before the first write. Use
    /// [`Self::write_atomic_from_reader`] to publish a replacement by rename. Returns
    /// the number of bytes written. With `StableHow::Unstable`, call [`Self::commit`]
    /// when durable storage is required.
    ///
    /// # Errors
    ///
    /// Propagates reader and remote I/O failures. A failure may leave an empty or
    /// partially written destination.
    pub fn write_from_reader_with_stability<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
        stable: StableHow,
    ) -> Result<u64> {
        let handle = match self.resolve(path) {
            Ok(handle) => handle,
            Err(Error::Nfs {
                status: NfsStatus::NoEnt,
                ..
            }) => self.create_handle_with_how(
                path,
                CreateHow::Unchecked(SetAttr {
                    mode: Some(0o644),
                    ..SetAttr::default()
                }),
            )?,
            Err(err) => return Err(err),
        };

        self.nfs.setattr(&handle, &SetAttr::size(0))?;
        self.write_handle_from_reader(&handle, reader, stable)
    }

    /// Writes a file through a temporary sibling and renames it into place. The rename
    /// replaces the directory entry. Existing handles still identify the original
    /// object.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(client: &mut nfs::v3::blocking::Client) -> nfs::Result<()> {
    /// client.write_atomic("/config.txt", b"enabled=true")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_atomic_with_mode_and_stability(path, data, 0o644, StableHow::FileSync)
    }

    /// Atomic write with an explicit mode for the temporary file. The rename replaces
    /// the directory entry. Existing handles still identify the original object.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn write_atomic_with_mode(&mut self, path: &str, data: &[u8], mode: u32) -> Result<()> {
        self.write_atomic_with_mode_and_stability(path, data, mode, StableHow::FileSync)
    }

    /// Atomic write with an explicit NFS write stability level. The rename replaces
    /// the directory entry. Existing handles still identify the original object. With
    /// `StableHow::Unstable`, call [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn write_atomic_with_stability(
        &mut self,
        path: &str,
        data: &[u8],
        stable: StableHow,
    ) -> Result<()> {
        self.write_atomic_with_mode_and_stability(path, data, 0o644, stable)
    }

    /// Atomic write with explicit mode and write stability. The rename replaces the
    /// directory entry. Existing handles still identify the original object. With
    /// `StableHow::Unstable`, call [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn write_atomic_with_mode_and_stability(
        &mut self,
        path: &str,
        data: &[u8],
        mode: u32,
        stable: StableHow,
    ) -> Result<()> {
        let temp = temporary_sibling_path(path)?;
        let mut created = false;
        let result = (|| {
            let handle = self.create_guarded_handle(&temp, mode, &mut created)?;
            self.write_handle_all(&handle, 0, data, stable)?;
            self.rename(&temp, path)
        })();
        self.finish_with_temp_cleanup(
            result,
            created,
            &temp,
            "cleanup REMOVE after failed atomic write",
        )
    }

    /// Atomic write by streaming from a local reader. The rename replaces the
    /// directory entry. Existing handles still identify the original object. Returns
    /// the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn write_atomic_from_reader<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
        self.write_atomic_from_reader_with_mode_and_stability(
            path,
            reader,
            0o644,
            StableHow::FileSync,
        )
    }

    /// Atomic reader-based write with an explicit mode for the temporary file. The
    /// rename replaces the directory entry. Existing handles still identify the
    /// original object. Returns the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn write_atomic_from_reader_with_mode<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
        mode: u32,
    ) -> Result<u64> {
        self.write_atomic_from_reader_with_mode_and_stability(
            path,
            reader,
            mode,
            StableHow::FileSync,
        )
    }

    /// Atomic reader-based write with an explicit NFS write stability level. The
    /// rename replaces the directory entry. Existing handles still identify the
    /// original object. Returns the number of bytes transferred. With
    /// `StableHow::Unstable`, call [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn write_atomic_from_reader_with_stability<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
        stable: StableHow,
    ) -> Result<u64> {
        self.write_atomic_from_reader_with_mode_and_stability(path, reader, 0o644, stable)
    }

    /// Atomic reader-based write with explicit mode and write stability. The rename
    /// replaces the directory entry. Existing handles still identify the original
    /// object. Returns the number of bytes transferred. With `StableHow::Unstable`,
    /// call [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn write_atomic_from_reader_with_mode_and_stability<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
        mode: u32,
        stable: StableHow,
    ) -> Result<u64> {
        let temp = temporary_sibling_path(path)?;
        let mut created = false;
        let result = (|| {
            let handle = self.create_guarded_handle(&temp, mode, &mut created)?;
            let written = self.write_handle_from_reader(&handle, reader, stable)?;
            self.rename(&temp, path)?;
            Ok(written)
        })();
        self.finish_with_temp_cleanup(
            result,
            created,
            &temp,
            "cleanup REMOVE after failed atomic reader write",
        )
    }

    /// Appends bytes to an existing file and returns bytes written. The size check and
    /// write are separate. Concurrent writers can overwrite each other. Coordinate
    /// writers with [`Self::append_locked`].
    ///
    /// # Errors
    ///
    /// Returns an error for a missing destination, failed size query or transfer
    /// failure. A partial append can remain visible.
    pub fn append(&mut self, path: &str, data: &[u8]) -> Result<u64> {
        self.append_with_stability(path, data, StableHow::FileSync)
    }

    /// Appends while holding an exclusive NLM lock covering the whole file.
    /// Cooperating writers must use the same locking convention. Contention returns
    /// `Error::Nlm { status: NlmStatus::Denied }` without writing. Returns the
    /// appended byte count.
    ///
    /// # Errors
    ///
    /// Reports lock, transfer and unlock failures. An unlock error may follow a
    /// successful append. Check the file before retrying.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(client: &mut nfs::v3::blocking::Client) -> nfs::Result<()> {
    /// client.append_locked("/events.log", b"started\n")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn append_locked(&mut self, path: &str, data: &[u8]) -> Result<u64> {
        let handle = self.resolve(path)?;
        let token = self.nlm_client()?.lock(handle.clone(), true, 0, 0)?;
        let result = (|| {
            let attr = self.nfs.getattr(&handle)?;
            self.write_handle_all(&handle, attr.size, data, StableHow::FileSync)?;
            Ok(data.len() as u64)
        })();
        let cleanup = self.unlock(&token);
        match result {
            Ok(written) => {
                cleanup?;
                Ok(written)
            }
            Err(error) => Err(cleanup_error(error, "unlock after append", cleanup)),
        }
    }

    /// Streams an append under an exclusive whole-file NLM lock. Returns the appended
    /// byte count.
    ///
    /// # Errors
    ///
    /// Reports lock, transfer and unlock failures. An unlock error may follow a
    /// successful append. Check the file before retrying.
    pub fn append_from_reader_locked<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
        let handle = self.resolve(path)?;
        let token = self.nlm_client()?.lock(handle.clone(), true, 0, 0)?;
        let result = (|| {
            let attr = self.nfs.getattr(&handle)?;
            self.write_handle_from_reader_at(&handle, attr.size, reader, StableHow::FileSync)
        })();
        let cleanup = self.unlock(&token);
        match result {
            Ok(written) => {
                cleanup?;
                Ok(written)
            }
            Err(error) => Err(cleanup_error(error, "unlock after reader append", cleanup)),
        }
    }

    /// Appends bytes with an explicit NFS write stability level. The size check and
    /// write are separate. Concurrent writers can overwrite each other. Coordinate
    /// writers with [`Self::append_locked`]. With `StableHow::Unstable`, call
    /// [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing destination, failed size query or transfer
    /// failure. A partial append can remain visible.
    pub fn append_with_stability(
        &mut self,
        path: &str,
        data: &[u8],
        stable: StableHow,
    ) -> Result<u64> {
        let handle = self.resolve(path)?;
        let attr = self.nfs.getattr(&handle)?;
        self.write_handle_all(&handle, attr.size, data, stable)?;
        let mut written = 0;
        advance_offset(&mut written, data.len(), "APPEND")?;
        Ok(written)
    }

    /// Appends bytes from a local reader and returns bytes written. The size check and
    /// write are separate. Concurrent writers can overwrite each other. Coordinate
    /// writers with [`Self::append_locked`].
    ///
    /// # Errors
    ///
    /// Returns an error for a missing destination, failed size query or transfer
    /// failure. A partial append can remain visible.
    pub fn append_from_reader<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
        self.append_from_reader_with_stability(path, reader, StableHow::FileSync)
    }

    /// Appends from a reader with an explicit NFS write stability level. The size
    /// check and write are separate. Concurrent writers can overwrite each other.
    /// Coordinate writers with [`Self::append_locked`]. With `StableHow::Unstable`,
    /// call [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing destination, failed size query or transfer
    /// failure. A partial append can remain visible.
    pub fn append_from_reader_with_stability<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
        stable: StableHow,
    ) -> Result<u64> {
        let handle = self.resolve(path)?;
        let attr = self.nfs.getattr(&handle)?;
        self.write_handle_from_reader_at(&handle, attr.size, reader, stable)
    }

    /// Truncates or extends a file to `size` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination does not exist or its size cannot be
    /// changed.
    pub fn truncate(&mut self, path: &str, size: u64) -> Result<()> {
        let handle = self.resolve(path)?;
        self.nfs.setattr(&handle, &SetAttr::size(size))?;
        Ok(())
    }

    /// Applies NFSv3 attributes to a path.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub fn setattr(&mut self, path: &str, attr: &SetAttr) -> Result<()> {
        let handle = self.resolve(path)?;
        self.nfs.setattr(&handle, attr)?;
        Ok(())
    }

    /// Sets POSIX mode bits.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub fn set_mode(&mut self, path: &str, mode: u32) -> Result<()> {
        self.setattr(path, &SetAttr::mode(mode))
    }

    /// Sets numeric uid.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub fn set_uid(&mut self, path: &str, uid: u32) -> Result<()> {
        self.setattr(path, &SetAttr::uid(uid))
    }

    /// Sets numeric gid.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub fn set_gid(&mut self, path: &str, gid: u32) -> Result<()> {
        self.setattr(path, &SetAttr::gid(gid))
    }

    /// Sets numeric uid and gid.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub fn set_ownership(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        self.setattr(path, &SetAttr::ownership(uid, gid))
    }

    /// Sets access and modification times. Omitted times are left unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub fn set_times(
        &mut self,
        path: &str,
        atime: Option<NfsTime>,
        mtime: Option<NfsTime>,
    ) -> Result<()> {
        self.setattr(path, &SetAttr::times(atime, mtime))
    }

    /// Updates access and modification times to the server time. The path must already
    /// exist.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub fn touch(&mut self, path: &str) -> Result<()> {
        self.setattr(path, &SetAttr::touch())
    }

    /// Writes bytes at `offset` using file-sync stability. The destination must exist.
    /// Data outside the written range is preserved.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination cannot be opened or a write fails. Earlier
    /// chunks may already be visible.
    pub fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        self.write_at_with_stability(path, offset, data, StableHow::FileSync)
    }

    /// Writes bytes at `offset` with an explicit NFS write stability level. The
    /// destination must exist. Data outside the written range is preserved. With
    /// `StableHow::Unstable`, call [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination cannot be opened or a write fails. Earlier
    /// chunks may already be visible.
    pub fn write_at_with_stability(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        stable: StableHow,
    ) -> Result<()> {
        let handle = self.resolve(path)?;
        self.write_handle_all(&handle, offset, data, stable)
    }

    /// Copies a file, replacing or creating the destination. Streams data through this
    /// client and returns the byte count. The destination is truncated before copying.
    ///
    /// # Errors
    ///
    /// Rejects identical source and destination paths. A read or write error can leave
    /// a partial destination.
    pub fn copy(&mut self, from: &str, to: &str) -> Result<u64> {
        self.copy_with_stability(from, to, StableHow::FileSync)
    }

    /// Copies a file with an explicit NFS write stability level. Streams data through
    /// this client and returns the byte count. The destination is truncated before
    /// copying. With `StableHow::Unstable`, call [`Self::commit`] when durable storage
    /// is required.
    ///
    /// # Errors
    ///
    /// Rejects identical source and destination paths. A read or write error can leave
    /// a partial destination.
    pub fn copy_with_stability(&mut self, from: &str, to: &str, stable: StableHow) -> Result<u64> {
        if normalize_path(from)? == normalize_path(to)? {
            return Err(Error::Protocol(
                "copy source and destination must differ".to_owned(),
            ));
        }
        let source = self.resolve(from)?;
        let source_attr = self.nfs.getattr(&source)?;
        let target = match self.resolve(to) {
            Ok(handle) => handle,
            Err(Error::Nfs {
                status: NfsStatus::NoEnt,
                ..
            }) => self.create_handle_with_how(
                to,
                CreateHow::Unchecked(SetAttr {
                    mode: Some(source_attr.mode & 0o7777),
                    ..SetAttr::default()
                }),
            )?,
            Err(err) => return Err(err),
        };
        ensure_distinct_copy_handles(&source, &target)?;

        self.nfs.setattr(&target, &SetAttr::size(0))?;
        self.copy_handles(&source, &target, stable)
    }

    /// Copies through a temporary sibling and renames it into place. The rename
    /// replaces the directory entry. Existing handles still identify the original
    /// object. Returns the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn copy_atomic(&mut self, from: &str, to: &str) -> Result<u64> {
        self.copy_atomic_with_stability(from, to, StableHow::FileSync)
    }

    /// Atomic copy with an explicit NFS write stability level. The rename replaces the
    /// directory entry. Existing handles still identify the original object. Returns
    /// the number of bytes transferred. With `StableHow::Unstable`, call
    /// [`Self::commit`] when durable storage is required.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. If the rename
    /// reply is lost, check the destination before retrying.
    pub fn copy_atomic_with_stability(
        &mut self,
        from: &str,
        to: &str,
        stable: StableHow,
    ) -> Result<u64> {
        if normalize_path(from)? == normalize_path(to)? {
            return Err(Error::Protocol(
                "copy source and destination must differ".to_owned(),
            ));
        }
        let source = self.resolve(from)?;
        let source_attr = self.nfs.getattr(&source)?;
        let temp = temporary_sibling_path(to)?;
        let mut created = false;

        let result = (|| {
            let target =
                self.create_guarded_handle(&temp, source_attr.mode & 0o7777, &mut created)?;
            let copied = self.copy_handles(&source, &target, stable)?;
            self.rename(&temp, to)?;
            Ok(copied)
        })();

        self.finish_with_temp_cleanup(
            result,
            created,
            &temp,
            "cleanup REMOVE after failed atomic copy",
        )
    }

    /// Commits previously unstable writes for a byte range. A zero `count` covers the
    /// remainder of the file. Compare the returned verifier to the WRITE verifier to
    /// detect a server restart.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server cannot commit the requested
    /// range.
    pub fn commit(&mut self, path: &str, offset: u64, count: u32) -> Result<CommitResult> {
        let handle = self.resolve(path)?;
        self.nfs.commit(&handle, offset, count)
    }

    /// Creates a new file using guarded create semantics.
    ///
    /// # Errors
    ///
    /// Returns an error if the name already exists or creation fails. Use
    /// [`crate::Error::is_already_exists`] to distinguish a collision.
    pub fn create(&mut self, path: &str, mode: u32) -> Result<()> {
        self.create_new(path, mode)
    }

    /// Creates a new file and fails if it already exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the name already exists or creation fails. Use
    /// [`crate::Error::is_already_exists`] to distinguish a collision.
    pub fn create_new(&mut self, path: &str, mode: u32) -> Result<()> {
        self.create_handle_new(path, mode).map(|_| ())
    }

    /// Sends an unchecked CREATE with the requested mode. An existing regular file can
    /// be accepted without truncation. Use [`Self::create_new`] to reject collisions.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent cannot be resolved or the server rejects
    /// creation or the requested mode.
    pub fn create_unchecked(&mut self, path: &str, mode: u32) -> Result<()> {
        self.create_handle_with_how(
            path,
            CreateHow::Unchecked(SetAttr {
                mode: Some(mode),
                ..SetAttr::default()
            }),
        )
        .map(|_| ())
    }

    fn create_handle_new(&mut self, path: &str, mode: u32) -> Result<FileHandle> {
        let mut created = false;
        self.create_guarded_handle(path, mode, &mut created)
    }

    fn create_handle_with_how(&mut self, path: &str, how: CreateHow) -> Result<FileHandle> {
        let (parent, name) = self.resolve_parent(path)?;
        let result = self.nfs.create(&parent, &name, &how)?;
        self.handle_from_create_result(&parent, &name, result)
    }

    fn create_guarded_handle(
        &mut self,
        path: &str,
        mode: u32,
        created: &mut bool,
    ) -> Result<FileHandle> {
        let (parent, name) = self.resolve_parent(path)?;
        let result = self
            .nfs
            .create(&parent, &name, &CreateHow::Guarded(SetAttr::mode(mode)))?;
        *created = true;
        self.handle_from_create_result(&parent, &name, result)
    }

    fn handle_from_create_result(
        &mut self,
        parent: &FileHandle,
        name: &str,
        result: CreateResult,
    ) -> Result<FileHandle> {
        match result.object {
            Some(handle) => Ok(handle),
            None => Ok(self.nfs.lookup(parent, name)?.object),
        }
    }

    fn finish_with_temp_cleanup<T>(
        &mut self,
        result: Result<T>,
        created: bool,
        temp: &str,
        cleanup_context: &'static str,
    ) -> Result<T> {
        match result {
            Ok(value) => Ok(value),
            Err(err) if created => Err(cleanup_error(err, cleanup_context, self.remove(temp))),
            Err(err) => Err(err),
        }
    }

    /// Creates a directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the new name exists, the parent cannot be resolved or the
    /// server rejects the request.
    pub fn mkdir(&mut self, path: &str, mode: u32) -> Result<()> {
        let (parent, name) = self.resolve_parent(path)?;
        self.nfs.mkdir(&parent, &name, &SetAttr::mode(mode))?;
        Ok(())
    }

    /// Creates a directory and missing parents, like `mkdir -p`.
    ///
    /// # Errors
    ///
    /// Returns an error if a component is not a directory or creation fails.
    /// Directories already created remain in place.
    pub fn create_dir_all(&mut self, path: &str, mode: u32) -> Result<()> {
        let components = normalize_path(path)?;
        let mut current = self.root.clone();
        let mut current_path = String::from("/");

        for component in components {
            current_path = join_path(&current_path, component);
            match self.nfs.lookup(&current, component) {
                Ok(lookup) => {
                    self.ensure_directory(&current_path, &lookup.object, lookup.object_attributes)?;
                    current = lookup.object;
                }
                Err(Error::Nfs {
                    status: NfsStatus::NoEnt,
                    ..
                }) => match self.nfs.mkdir(&current, component, &SetAttr::mode(mode)) {
                    Ok(created) => {
                        current = match created.object {
                            Some(handle) => handle,
                            None => self.nfs.lookup(&current, component)?.object,
                        };
                    }
                    Err(Error::Nfs {
                        status: NfsStatus::Exist,
                        ..
                    }) => {
                        let lookup = self.nfs.lookup(&current, component)?;
                        self.ensure_directory(
                            &current_path,
                            &lookup.object,
                            lookup.object_attributes,
                        )?;
                        current = lookup.object;
                    }
                    Err(err) => return Err(err),
                },
                Err(err) => return Err(err),
            }
        }

        Ok(())
    }

    /// Creates a symbolic link at `path` pointing to `target`.
    ///
    /// # Errors
    ///
    /// Returns an error if the new name exists, the parent cannot be resolved or the
    /// server rejects the request.
    pub fn symlink(&mut self, path: &str, target: &str) -> Result<()> {
        let (parent, name) = self.resolve_parent(path)?;
        self.nfs
            .symlink(&parent, &name, target, &SetAttr::default())?;
        Ok(())
    }

    /// Creates a FIFO special file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name exists or the server disallows this type of
    /// special file.
    pub fn create_fifo(&mut self, path: &str, mode: u32) -> Result<()> {
        self.mknod(
            path,
            MknodData::Fifo {
                attributes: SetAttr::mode(mode),
            },
        )
    }

    /// Creates a socket special file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name exists or the server disallows this type of
    /// special file.
    pub fn create_socket(&mut self, path: &str, mode: u32) -> Result<()> {
        self.mknod(
            path,
            MknodData::Socket {
                attributes: SetAttr::mode(mode),
            },
        )
    }

    /// Creates a block device special file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name exists or the server disallows this type of
    /// special file.
    pub fn create_block_device(
        &mut self,
        path: &str,
        major: u32,
        minor: u32,
        mode: u32,
    ) -> Result<()> {
        self.mknod(
            path,
            MknodData::BlockDevice {
                attributes: SetAttr::mode(mode),
                spec: SpecData {
                    specdata1: major,
                    specdata2: minor,
                },
            },
        )
    }

    /// Creates a character device special file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name exists or the server disallows this type of
    /// special file.
    pub fn create_character_device(
        &mut self,
        path: &str,
        major: u32,
        minor: u32,
        mode: u32,
    ) -> Result<()> {
        self.mknod(
            path,
            MknodData::CharacterDevice {
                attributes: SetAttr::mode(mode),
                spec: SpecData {
                    specdata1: major,
                    specdata2: minor,
                },
            },
        )
    }

    fn mknod(&mut self, path: &str, what: MknodData) -> Result<()> {
        let (parent, name) = self.resolve_parent(path)?;
        self.nfs.mknod(&parent, &name, &what)?;
        Ok(())
    }

    /// Creates `link` as another name for `existing` on the same filesystem.
    ///
    /// # Errors
    ///
    /// Returns an error if the new name exists, the parent cannot be resolved or the
    /// server rejects the request.
    pub fn hard_link(&mut self, existing: &str, link: &str) -> Result<()> {
        let file = self.resolve(existing)?;
        let (link_dir, link_name) = self.resolve_parent(link)?;
        self.nfs.link(&file, &link_dir, &link_name)?;
        Ok(())
    }

    /// Removes a non-directory entry.
    ///
    /// # Errors
    ///
    /// Reports lookup and mutation errors.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        let (parent, name) = self.resolve_parent(path)?;
        self.nfs.remove(&parent, &name)?;
        Ok(())
    }

    /// Removes a non-directory entry if it exists. Returns `false` for a missing entry
    /// and `true` on success.
    ///
    /// # Errors
    ///
    /// Propagates errors other than a missing entry, including permission failures.
    pub fn remove_if_exists(&mut self, path: &str) -> Result<bool> {
        match self.remove(path) {
            Ok(()) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// Reports lookup and mutation errors.
    pub fn rmdir(&mut self, path: &str) -> Result<()> {
        let (parent, name) = self.resolve_parent(path)?;
        self.nfs.rmdir(&parent, &name)?;
        Ok(())
    }

    /// Removes an empty directory if it exists. Returns `false` for a missing entry
    /// and `true` on success.
    ///
    /// # Errors
    ///
    /// Propagates errors other than a missing entry, including permission failures.
    pub fn rmdir_if_exists(&mut self, path: &str) -> Result<bool> {
        match self.rmdir(path) {
            Ok(()) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Recursively removes a file tree.
    ///
    /// The export root itself cannot be removed through this method.
    ///
    /// # Errors
    ///
    /// Rejects the root path. Traversal, permissions or concurrent modifications can
    /// interrupt removal and leave part of the tree in place.
    pub fn remove_all(&mut self, path: &str) -> Result<()> {
        if normalize_path(path)?.is_empty() {
            return Err(Error::InvalidPath(path.to_owned()));
        }

        enum RemoveTask {
            Visit(String, Option<FileType>),
            RemoveDir(String),
        }

        let file_type = self.metadata(path)?.file_type;
        let mut stack = vec![RemoveTask::Visit(path.to_owned(), Some(file_type))];
        while let Some(task) = stack.pop() {
            match task {
                RemoveTask::Visit(path, file_type) => {
                    let file_type = match file_type {
                        Some(file_type) => file_type,
                        None => self.metadata(&path)?.file_type,
                    };
                    if file_type == FileType::Directory {
                        stack.push(RemoveTask::RemoveDir(path.clone()));
                        let entries = self.read_dir(&path)?;
                        for entry in entries.into_iter().rev() {
                            if entry.name == "." || entry.name == ".." {
                                continue;
                            }
                            let child = join_path(&path, &entry.name);
                            let child_type = entry.attributes.map(|attr| attr.file_type);
                            stack.push(RemoveTask::Visit(child, child_type));
                        }
                    } else {
                        self.remove(&path)?;
                    }
                }
                RemoveTask::RemoveDir(path) => self.rmdir(&path)?,
            }
        }

        Ok(())
    }

    /// Recursively removes a file tree if it exists. Returns `false` for a missing
    /// entry and `true` on success.
    ///
    /// # Errors
    ///
    /// Rejects the root path. Traversal, permissions or concurrent modifications can
    /// interrupt removal and leave part of the tree in place.
    pub fn remove_all_if_exists(&mut self, path: &str) -> Result<bool> {
        match self.remove_all(path) {
            Ok(()) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Renames or moves a path. A successful rename can replace an existing
    /// destination.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid names, a missing source or a rename rejected by
    /// the server.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let (from_parent, from_name) = self.resolve_parent(from)?;
        let (to_parent, to_name) = self.resolve_parent(to)?;
        self.nfs
            .rename(&from_parent, &from_name, &to_parent, &to_name)?;
        Ok(())
    }

    /// Reads all entries in a directory, subject to the client's entry limit. The
    /// entry limit applies to the complete result.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub fn read_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        self.read_dir_with_limit(path, self.max_dir_entries)
    }

    /// Reads all entries in a directory with a per-call entry limit. The entry limit
    /// applies to the complete result. The smaller of `max_entries` and the configured
    /// limit applies. The requested limit must be positive.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub fn read_dir_limited(&mut self, path: &str, max_entries: usize) -> Result<Vec<DirEntry>> {
        validate_max_dir_entries(max_entries)?;
        self.read_dir_with_limit(path, max_entries.min(self.max_dir_entries))
    }

    /// Reads one page of directory entries. Start with `None`, then pass
    /// [`DirPage::next_cursor`] back unchanged until it is `None`.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid cursor, a nonadvancing reply or a page exceeding
    /// the entry limit.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(client: &mut nfs::v3::blocking::Client) -> nfs::Result<()> {
    /// let mut cursor = None;
    /// loop {
    ///     let page = client.read_dir_page("/reports", cursor)?;
    ///     for entry in page.entries {
    ///         println!("{}", entry.name);
    ///     }
    ///     let Some(next) = page.next_cursor else { break };
    ///     cursor = Some(next);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn read_dir_page(&mut self, path: &str, cursor: Option<DirPageCursor>) -> Result<DirPage> {
        self.read_dir_page_limited(path, cursor, self.max_dir_entries)
    }

    /// Reads one page of directory entries with a per-page entry limit. Start with
    /// `None`, then pass [`DirPage::next_cursor`] back unchanged until it is `None`.
    /// The smaller of `max_entries` and the configured limit applies. The requested
    /// limit must be positive.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid cursor, a nonadvancing reply or a page exceeding
    /// the entry limit.
    pub fn read_dir_page_limited(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
        max_entries: usize,
    ) -> Result<DirPage> {
        validate_max_dir_entries(max_entries)?;
        let max_entries = max_entries.min(self.max_dir_entries);
        let dir = self.resolve(path)?;
        let cursor = cursor.unwrap_or_default();
        let batch = match self.nfs.readdirplus(
            &dir,
            cursor.cookie,
            cursor.cookieverf,
            self.dir_size,
            self.dir_size,
        ) {
            Ok(batch) => batch,
            Err(Error::Nfs {
                status: NfsStatus::NotSupported,
                ..
            }) => self
                .nfs
                .readdir(&dir, cursor.cookie, cursor.cookieverf, self.dir_size)?,
            Err(err) => return Err(err),
        };
        dir_page_from_batch(&batch, cursor.cookie, max_entries)
    }

    fn read_dir_with_limit(&mut self, path: &str, max_entries: usize) -> Result<Vec<DirEntry>> {
        let dir = self.resolve(path)?;
        let mut entries = Vec::new();
        let mut cookie = 0;
        let mut cookieverf = [0; 8];

        loop {
            let batch =
                match self
                    .nfs
                    .readdirplus(&dir, cookie, cookieverf, self.dir_size, self.dir_size)
                {
                    Ok(batch) => batch,
                    Err(Error::Nfs {
                        status: NfsStatus::NotSupported,
                        ..
                    }) => self.nfs.readdir(&dir, cookie, cookieverf, self.dir_size)?,
                    Err(err) => return Err(err),
                };

            append_dir_entries(&mut entries, &batch, max_entries)?;
            match next_dir_cursor(&batch, cookie)? {
                Some(next) => {
                    cookie = next.cookie;
                    cookieverf = next.cookieverf;
                }
                None => break,
            }
        }

        Ok(entries)
    }

    /// Releases tracked locks, closes the NFS connection and sends `UMNT` for this
    /// export. Dropping the client alone does not perform this sequence.
    ///
    /// # Errors
    ///
    /// Returns an error if lock release, connection shutdown or the MOUNT request
    /// fails. A failed step prevents later steps.
    pub fn unmount(mut self) -> Result<()> {
        self.unlock_all()?;
        self.nfs.shutdown()?;
        let mut mount = MountClient::connect_transport_with_reserved_port(
            (self.target.host.as_str(), self.mount_port),
            Auth::sys(self.auth.clone()),
            self.builder.timeout,
            self.builder.transport,
            self.builder.reserved_port,
        )?;
        #[cfg(feature = "tls")]
        {
            mount.rpc =
                mount
                    .rpc
                    .secure(self.builder.tls.as_ref(), MOUNT_PROGRAM, MOUNT_VERSION)?;
        }
        mount.set_timeout(self.builder.timeout)?;
        mount.unmount(&self.target.export)
    }

    fn connect_with_builder(builder: ClientBuilder) -> Result<Self> {
        #[cfg(feature = "rdma")]
        if builder.rdma.is_some() {
            if builder.transport != super::Transport::Tcp {
                return Err(Error::Protocol(
                    "RDMA requires TCP ancillary services".into(),
                ));
            }
            #[cfg(feature = "tls")]
            if builder.tls.is_some() {
                return Err(Error::Protocol("RPC-with-TLS requires TCP".into()));
            }
        }
        #[cfg(feature = "tls")]
        if builder.tls.is_some()
            && (builder.transport != super::Transport::Tcp || builder.rpc_auth.is_some())
        {
            return Err(Error::Protocol(
                "RPC-with-TLS requires TCP and AUTH_SYS".into(),
            ));
        }
        validate_remote_target(&builder.target)?;
        let read_size_limit = builder.transport.transfer_limit(validate_transfer_size(
            "read_size",
            builder.read_size_limit,
        )?);
        let write_size_limit = builder.transport.transfer_limit(validate_transfer_size(
            "write_size",
            builder.write_size_limit,
        )?);
        let dir_size_limit = builder
            .transport
            .transfer_limit(validate_transfer_size("dir_size", builder.dir_size_limit)?);
        validate_max_dir_entries(builder.max_dir_entries)?;

        let stored_builder = builder.clone();
        let mount_port = match builder.mount_port {
            Some(port) => {
                validate_port("mount_port", port)?;
                port
            }
            None => builder.discover(MOUNT_PROGRAM, MOUNT_VERSION)?,
        };

        let mut mount = MountClient::connect_transport_with_reserved_port(
            (builder.target.host.as_str(), mount_port),
            Auth::sys(builder.auth.clone()),
            builder.timeout,
            builder.transport,
            builder.reserved_port,
        )?;
        #[cfg(feature = "tls")]
        {
            mount.rpc = mount
                .rpc
                .secure(builder.tls.as_ref(), MOUNT_PROGRAM, MOUNT_VERSION)?;
        }
        mount.set_timeout(builder.timeout)?;
        let mount_info = mount.mount(&builder.target.export)?;
        let cleanup_mount_context = "cleanup UMOUNT after failed NFSv3 connect";

        let nfs_port = match builder.nfs_port {
            Some(port) => {
                if let Err(err) = validate_port("nfs_port", port) {
                    return Err(cleanup_error(
                        err,
                        cleanup_mount_context,
                        mount.unmount(&builder.target.export),
                    ));
                }
                port
            }
            None => builder
                .discover(NFS_PROGRAM, NFS_VERSION)
                .unwrap_or(NFS_PORT),
        };

        let mut nfs = match builder.connect_nfs(nfs_port) {
            Ok(nfs) => nfs,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    cleanup_mount_context,
                    mount.unmount(&builder.target.export),
                ));
            }
        };
        #[cfg(feature = "tls")]
        {
            nfs.rpc = match nfs
                .rpc
                .secure(builder.tls.as_ref(), NFS_PROGRAM, NFS_VERSION)
            {
                Ok(rpc) => rpc,
                Err(err) => {
                    return Err(cleanup_error(
                        err,
                        cleanup_mount_context,
                        mount.unmount(&builder.target.export),
                    ));
                }
            };
        }
        if let Err(err) = nfs.set_timeout(builder.timeout) {
            return Err(cleanup_error(
                err,
                cleanup_mount_context,
                mount.unmount(&builder.target.export),
            ));
        }
        nfs.set_retry_policy(builder.retry_policy);

        let fsinfo = match nfs.fsinfo(&mount_info.file_handle) {
            Ok(fsinfo) => fsinfo,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    cleanup_mount_context,
                    mount.unmount(&builder.target.export),
                ));
            }
        };
        let read_size = clamp_io_size(fsinfo.read_preferred, fsinfo.read_max, read_size_limit);
        let write_size = clamp_io_size(fsinfo.write_preferred, fsinfo.write_max, write_size_limit);
        let dir_size = clamp_dir_size(fsinfo.dir_preferred, dir_size_limit);
        if let Err(err) = nfs.set_max_record_size(max_record_size_for_payloads(&[
            read_size, write_size, dir_size,
        ])) {
            return Err(cleanup_error(
                err,
                cleanup_mount_context,
                mount.unmount(&builder.target.export),
            ));
        }

        Ok(Self {
            builder: stored_builder,
            target: builder.target,
            auth: builder.auth,
            mount_port,
            root: mount_info.file_handle,
            nfs,
            nlm: None,
            fsinfo: Some(fsinfo),
            read_size,
            write_size,
            dir_size,
            max_dir_entries: builder.max_dir_entries,
        })
    }

    fn resolve(&mut self, path: &str) -> Result<FileHandle> {
        let components = normalize_path(path)?;
        let mut current = self.root.clone();
        for component in components {
            current = self.nfs.lookup(&current, component)?.object;
        }
        Ok(current)
    }

    fn resolve_parent(&mut self, path: &str) -> Result<(FileHandle, String)> {
        let mut components = normalize_path(path)?;
        let name = components
            .pop()
            .ok_or_else(|| Error::InvalidPath(path.to_owned()))?
            .to_owned();
        let mut current = self.root.clone();
        for component in components {
            current = self.nfs.lookup(&current, component)?.object;
        }
        Ok((current, name))
    }

    fn ensure_directory(
        &mut self,
        path: &str,
        handle: &FileHandle,
        attr: Option<FileAttr>,
    ) -> Result<()> {
        let attr = match attr {
            Some(attr) => attr,
            None => self.nfs.getattr(handle)?,
        };
        if attr.file_type == FileType::Directory {
            Ok(())
        } else {
            Err(Error::Protocol(format!(
                "{path:?} exists but is not a directory"
            )))
        }
    }

    fn read_handle_to_end(&mut self, handle: &FileHandle) -> Result<Vec<u8>> {
        let mut offset = 0;
        let mut out = Vec::new();
        loop {
            let chunk = self.nfs.read(handle, offset, self.read_size)?;
            if chunk.data.len() > self.read_size as usize {
                return Err(Error::Protocol(format!(
                    "READ returned {} bytes for a {} byte request",
                    chunk.data.len(),
                    self.read_size
                )));
            }
            if chunk.data.is_empty() {
                if chunk.eof {
                    return Ok(out);
                }
                return Err(Error::Protocol(
                    "READ returned no data before EOF".to_owned(),
                ));
            }
            advance_offset(&mut offset, chunk.data.len(), "READ")?;
            out.extend_from_slice(&chunk.data);
            if chunk.eof {
                return Ok(out);
            }
        }
    }

    fn read_handle_to_writer<W: Write + ?Sized>(
        &mut self,
        handle: &FileHandle,
        writer: &mut W,
    ) -> Result<u64> {
        let mut offset = 0;
        let mut total = 0;
        loop {
            let chunk = self.nfs.read(handle, offset, self.read_size)?;
            if chunk.data.len() > self.read_size as usize {
                return Err(Error::Protocol(format!(
                    "READ returned {} bytes for a {} byte request",
                    chunk.data.len(),
                    self.read_size
                )));
            }
            if chunk.data.is_empty() {
                if chunk.eof {
                    return Ok(total);
                }
                return Err(Error::Protocol(
                    "READ returned no data before EOF".to_owned(),
                ));
            }
            writer.write_all(&chunk.data)?;
            advance_offset(&mut offset, chunk.data.len(), "READ")?;
            advance_offset(&mut total, chunk.data.len(), "READ total")?;
            if chunk.eof {
                return Ok(total);
            }
        }
    }

    fn read_handle_at(&mut self, handle: &FileHandle, offset: u64, count: u32) -> Result<Vec<u8>> {
        self.read_handle_range(handle, offset, u64::from(count))
    }

    fn read_handle_range(
        &mut self,
        handle: &FileHandle,
        offset: u64,
        count: u64,
    ) -> Result<Vec<u8>> {
        let capacity = usize::try_from(count).unwrap_or(usize::MAX);
        let mut out = Vec::with_capacity(capacity.min(self.read_size as usize));
        self.read_handle_range_to_writer(handle, offset, count, &mut out)?;
        Ok(out)
    }

    fn read_handle_range_to_writer<W: Write + ?Sized>(
        &mut self,
        handle: &FileHandle,
        mut offset: u64,
        mut remaining: u64,
        writer: &mut W,
    ) -> Result<u64> {
        let mut total = 0;
        while remaining > 0 {
            let request = cmp::min(u64::from(self.read_size), remaining) as u32;
            let chunk = self.nfs.read(handle, offset, request)?;
            if chunk.data.len() > request as usize {
                return Err(Error::Protocol(format!(
                    "READ returned {} bytes for a {request} byte request",
                    chunk.data.len()
                )));
            }
            if chunk.data.is_empty() {
                if chunk.eof {
                    return Ok(total);
                }
                return Err(Error::Protocol(
                    "READ returned no data before EOF".to_owned(),
                ));
            }
            writer.write_all(&chunk.data)?;
            advance_offset(&mut offset, chunk.data.len(), "READ")?;
            advance_offset(&mut total, chunk.data.len(), "READ total")?;
            remaining -= chunk.data.len() as u64;
            if chunk.eof {
                return Ok(total);
            }
        }
        Ok(total)
    }

    fn write_handle_all(
        &mut self,
        handle: &FileHandle,
        mut offset: u64,
        mut data: &[u8],
        stable: StableHow,
    ) -> Result<()> {
        while !data.is_empty() {
            let chunk_offset = offset;
            let chunk_len = cmp::min(data.len(), self.write_size as usize);
            let result = self
                .nfs
                .write(handle, chunk_offset, stable, &data[..chunk_len])?;
            let written = result.count;
            if written == 0 {
                return Err(Error::Protocol("WRITE accepted zero bytes".to_owned()));
            }
            let written = written as usize;
            if written > chunk_len {
                return Err(Error::Protocol(format!(
                    "WRITE reported {written} bytes for a {chunk_len} byte request"
                )));
            }
            if !result.committed.satisfies(stable) {
                let commit = self.nfs.commit(handle, chunk_offset, result.count)?;
                if commit.verifier != result.verifier {
                    return Err(Error::Protocol(
                        "COMMIT verifier changed after unstable WRITE".to_owned(),
                    ));
                }
            }
            advance_offset(&mut offset, written, "WRITE")?;
            data = &data[written..];
        }
        Ok(())
    }

    fn write_handle_from_reader<R: Read + ?Sized>(
        &mut self,
        handle: &FileHandle,
        reader: &mut R,
        stable: StableHow,
    ) -> Result<u64> {
        self.write_handle_from_reader_at(handle, 0, reader, stable)
    }

    fn write_handle_from_reader_at<R: Read + ?Sized>(
        &mut self,
        handle: &FileHandle,
        mut offset: u64,
        reader: &mut R,
        stable: StableHow,
    ) -> Result<u64> {
        let mut written = 0;
        let mut buffer = vec![0; self.write_size as usize];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                return Ok(written);
            }
            self.write_handle_all(handle, offset, &buffer[..read], stable)?;
            advance_offset(&mut offset, read, "WRITE reader")?;
            advance_offset(&mut written, read, "WRITE reader total")?;
        }
    }

    fn copy_handles(
        &mut self,
        source: &FileHandle,
        target: &FileHandle,
        stable: StableHow,
    ) -> Result<u64> {
        let mut offset = 0;
        loop {
            let chunk = self.nfs.read(source, offset, self.read_size)?;
            if chunk.data.len() > self.read_size as usize {
                return Err(Error::Protocol(format!(
                    "READ returned {} bytes for a {} byte request",
                    chunk.data.len(),
                    self.read_size
                )));
            }
            if chunk.data.is_empty() {
                if chunk.eof {
                    return Ok(offset);
                }
                return Err(Error::Protocol(
                    "READ returned no data before EOF".to_owned(),
                ));
            }
            self.write_handle_all(target, offset, &chunk.data, stable)?;
            advance_offset(&mut offset, chunk.data.len(), "COPY")?;
            if chunk.eof {
                return Ok(offset);
            }
        }
    }
}
