//! Tokio NFSv4 client.
//!
//! This module mirrors the blocking NFSv4 client with `async fn` methods and
//! Tokio I/O traits. Paths are absolute paths in the server's v4
//! pseudo-filesystem.
//!
//! ```no_run
//! # async fn run() -> nfs::Result<()> {
//! let mut client = nfs::v4::tokio::Client::connect("127.0.0.1").await?;
//! client.write("/export/object.txt", b"payload").await?;
//! let bytes = client.read("/export/object.txt").await?;
//! assert_eq!(bytes, b"payload");
//! client.shutdown().await?;
//! # Ok(())
//! # }
//! ```

use std::time::Duration;

use ::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Error, Result};
use crate::retry::RetryPolicy;
use crate::rpc::{Auth, AuthSys, max_record_size_for_payloads};
use crate::tokio_rpc::RpcClient;
use crate::v4::client::{
    ConnectionObserver, CopyOffloadOptions, LockRegistry, LockState, SpaceOp, advance_offset,
    app_data_block_len, attrs_require_open_state, cleanup_error, device_list_page_from_result,
    dir_page_from_entries, ensure_distinct_copy_handles, ensure_last_status,
    ensure_reclaim_complete, finish_with_close, io_advice_bitmap, io_advice_share_access,
    join_path, layout_iomode_share_access, lock_share_access, named_attr_ops, next_dir_cursor,
    open_cleanup_error, operations_can_replay_after_session_recovery, parent_path_ops,
    path_components, path_ops, public_path_ops, response_access, response_allows_delayed_retry,
    response_allows_delayed_retry_without_sequence, response_bind_conn_to_session, response_commit,
    response_consumed_owner_seqid, response_copy, response_copy_notify, response_create_session,
    response_exchange_id, response_get_device_info, response_get_device_list,
    response_get_dir_delegation, response_getattr, response_getfh, response_io_advise,
    response_layout_commit, response_layout_get, response_layout_return, response_lock,
    response_lock_test, response_lock_unlock, response_offload_status, response_open,
    response_openattr_readdir, response_operation_has_delayed_status,
    response_operation_requires_session_recovery, response_read, response_read_plus,
    response_readdir, response_readlink, response_release_lock_owner,
    response_requires_session_recovery, response_secinfo, response_seek, response_test_stateids,
    response_verify, response_want_delegation, response_write, response_write_same,
    sequence_succeeded, session_max_operations, session_payload_limit, session_recovery_error,
    split_parent, temporary_named_attr_name, temporary_sibling_path,
    validate_compound_response_shape, validate_max_device_ids, validate_named_attr_name,
    validate_open_result, validate_session_channel_attrs,
    validate_session_compound_operation_count, validate_stateid_batch_len, verifier_from_time,
};
use crate::v4::proto::*;
use crate::v4::{AclAttributes, NfsAcl};
use crate::v4::{
    clamp_io_size, default_lock_owner, default_open_owner, default_owner_id,
    negotiated_minor_versions, require_minor_version, validate_host, validate_lock_owner,
    validate_max_dir_entries, validate_minor_version, validate_open_owner, validate_owner_id,
    validate_port, validate_transfer_size,
};
use crate::xdr::{Decode, Decoder};

const DEFAULT_IO_SIZE: u32 = 128 * 1024;
const DEFAULT_DIR_SIZE: u32 = 128 * 1024;

pub use crate::v4::client::{
    ByteRangeLock, DeviceListCursor, DeviceListPage, DirEntry, DirPage, DirPageCursor,
};

/// Builder for a Tokio NFSv4 [`Client`].
///
/// Configure authentication and [`Self::initial_path`] before awaiting
/// [`Self::connect`].
#[derive(Debug, Clone)]
pub struct ClientBuilder {
    #[cfg(feature = "tokio-tls")]
    tls: Option<crate::tls::ClientConfig>,
    host: String,
    initial_path: String,
    auth: AuthSys,
    gss_auth: Option<crate::rpcsec_gss::GssConfig>,
    direct_gss: Option<super::callback::DirectGss>,
    machine_credentials: bool,
    #[cfg(feature = "ssv")]
    request_ssv: bool,
    #[cfg(feature = "ssv")]
    ssv: Option<crate::rpcsec_gss::ssv::Initiator>,
    timeout: Option<Duration>,
    port: u16,
    reserved_port: bool,
    connection_observer: Option<ConnectionObserver>,
    owner_id: Vec<u8>,
    open_owner: Vec<u8>,
    client_owner_verifier: Verifier,
    read_size: u32,
    write_size: u32,
    dir_size: u32,
    max_dir_entries: usize,
    max_minor_version: u32,
    exchange_flags: u32,
    retry_policy: RetryPolicy,
    automatic_lease_renewal: bool,
    callback: Option<(CallbackClient, u32)>,
    managed_delegations: bool,
    session_slots: u32,
}

impl ClientBuilder {
    /// Requires RPC-with-TLS on the initial connection, reconnects, lease
    /// renewals and extra read slots. Incompatible with RPCSEC_GSS and
    /// callback-dependent operations (including managed delegations and pNFS).
    #[cfg(feature = "tokio-tls")]
    pub fn tls(mut self, config: crate::tls::ClientConfig) -> Self {
        self.tls = Some(config);
        self
    }
    /// Creates a builder for an NFSv4 server host.
    pub fn new(host: impl Into<String>) -> Self {
        let host = host.into();
        Self {
            owner_id: default_owner_id(&host),
            open_owner: default_open_owner(&host),
            client_owner_verifier: verifier_from_time(),
            host,
            initial_path: "/".to_owned(),
            auth: AuthSys::current(),
            #[cfg(feature = "tokio-tls")]
            tls: None,
            gss_auth: None,
            direct_gss: None,
            machine_credentials: false,
            #[cfg(feature = "ssv")]
            request_ssv: false,
            #[cfg(feature = "ssv")]
            ssv: None,
            timeout: Some(Duration::from_secs(30)),
            port: NFS4_PORT,
            reserved_port: false,
            connection_observer: None,
            read_size: DEFAULT_IO_SIZE,
            write_size: DEFAULT_IO_SIZE,
            dir_size: DEFAULT_DIR_SIZE,
            max_dir_entries: NFS4_MAX_DIR_ENTRIES,
            max_minor_version: NFS4_MINOR_VERSION_LATEST,
            exchange_flags: EXCHGID4_FLAG_USE_NON_PNFS,
            retry_policy: RetryPolicy::default(),
            automatic_lease_renewal: false,
            callback: None,
            managed_delegations: false,
            session_slots: 1,
        }
    }

    /// Selects AUTH_SYS credentials and clears any previously configured RPCSEC_GSS
    /// authentication. The default is [`crate::AuthSys::current`].
    pub fn auth_sys(mut self, auth: AuthSys) -> Self {
        self.auth = auth;
        self.gss_auth = None;
        self
    }

    /// Uses RPCSEC_GSS authentication and the configured integrity/privacy service.
    pub fn gss_auth(mut self, config: crate::rpcsec_gss::GssConfig) -> Self {
        self.gss_auth = Some(config);
        self
    }

    /// Requires NFSv4.1+ `SP4_MACH_CRED` state protection when enabled.
    ///
    /// Supply a stable machine principal through [`Self::gss_auth`] with
    /// RPCSEC_GSS integrity or privacy. This client uses it for all calls,
    /// including session creation, additional connections and recovery.
    /// Connection fails if the server omits any requested session protection
    /// or only supports NFSv4.0. Disabled by default.
    pub fn machine_credentials(mut self, enabled: bool) -> Self {
        self.machine_credentials = enabled;
        self
    }

    /// Sets the acceptor and expected server identity for managed NFSv4.0
    /// RPCSEC_GSS callbacks. The protection level must match [`Self::gss_auth`].
    /// NFSv4.1 and v4.2 automatically use the forechannel GSS context and
    /// independent callback sequence numbers.
    pub fn callback_gss(mut self, config: super::callback::DirectGss) -> Self {
        self.direct_gss = Some(config);
        self
    }

    /// Requests `SP4_SSV` on NFSv4.1+ using RPCSEC_GSS privacy as bootstrap.
    ///
    /// The client negotiates SHA-256 and AES-256-CBC and installs a random
    /// verifier before using SSV for session management. File I/O continues
    /// using the original RPCSEC_GSS identity. Disabled by default. Combining
    /// this option with machine credentials or callback workers is rejected.
    #[cfg(feature = "ssv")]
    pub fn secret_state_verifier(mut self, enabled: bool) -> Self {
        self.request_ssv = enabled;
        self
    }

    fn rpc_auth(&self) -> Auth {
        self.gss_auth
            .clone()
            .map(Auth::Gss)
            .unwrap_or_else(|| Auth::sys(self.auth.clone()))
    }

    /// Sets the socket timeout for connecting, reading and writing. The default is 30
    /// seconds. Pass `None` to disable it. Name resolution and operations involving
    /// several RPCs may take longer.
    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the remote TCP port. Defaults to 2049. Port zero is rejected on connect.
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Uses a reserved local source port (below 1024) for every server connection.
    ///
    /// Disabled by default. Enable this for exports requiring privileged source ports,
    /// such as AUTH_SYS exports configured with `secure`. Binding these ports may
    /// require root or `CAP_NET_BIND_SERVICE` on the client machine. The setting also
    /// applies to recovery, lease renewal, delegation control, and pNFS data
    /// connections. A bind failure is returned without falling back to an unprivileged
    /// port.
    pub fn reserved_port(mut self, enabled: bool) -> Self {
        self.reserved_port = enabled;
        self
    }

    /// Observes the local and peer socket addresses before NFS initialization.
    ///
    /// Called synchronously for session connections, including minor-version fallback,
    /// recovery, and lease renewal. It runs even if the subsequent NFS handshake or
    /// filesystem discovery fails. Addresses describe the local socket. Forwarding or
    /// NAT may change what the server sees. The callback runs on the connecting task
    /// and must not block the async runtime.
    pub fn on_connection(
        mut self,
        observer: impl Fn(std::net::SocketAddr, std::net::SocketAddr) + Send + Sync + 'static,
    ) -> Self {
        self.connection_observer = Some(ConnectionObserver::new(observer));
        self
    }

    /// Selects the path used to discover filesystem capabilities and lease time.
    ///
    /// Defaults to `/`. Select a path inside the intended export when access to the
    /// server's pseudo-root attributes is restricted. The path must be absolute and is
    /// also used after reconnecting. File paths remain relative to the server's
    /// NFSv4 root.
    pub fn initial_path(mut self, path: impl Into<String>) -> Self {
        self.initial_path = path.into();
        self
    }

    /// Sets the client owner identifier (up to 1024 bytes) used by NFSv4.0
    /// `SETCLIENTID` or NFSv4.1+ `EXCHANGE_ID`.
    pub fn owner_id(mut self, owner_id: impl Into<Vec<u8>>) -> Self {
        self.owner_id = owner_id.into();
        self
    }

    /// Sets the open owner id used for `OPEN` sequencing.
    pub fn open_owner(mut self, open_owner: impl Into<Vec<u8>>) -> Self {
        self.open_owner = open_owner.into();
        self
    }

    /// Sets the client owner verifier for this client incarnation used by NFSv4.0
    /// `SETCLIENTID` or NFSv4.1+ `EXCHANGE_ID`.
    pub fn client_owner_verifier(mut self, verifier: Verifier) -> Self {
        self.client_owner_verifier = verifier;
        self
    }

    /// Sets the per-request read and write limits in bytes. The default is 128 KiB.
    /// Connecting requires a value from 1 byte to 64 MiB. Negotiated limits can reduce
    /// the actual size.
    pub fn io_size(mut self, size: u32) -> Self {
        self.read_size = size;
        self.write_size = size;
        self
    }

    /// Sets the maximum number of bytes per READ. The default is 128 KiB. Connecting
    /// requires a value from 1 byte to 64 MiB. Negotiated limits can reduce the actual
    /// size.
    pub fn read_size(mut self, size: u32) -> Self {
        self.read_size = size;
        self
    }

    /// Sets the maximum number of bytes per WRITE. The default is 128 KiB. Connecting
    /// requires a value from 1 byte to 64 MiB. Negotiated limits can reduce the actual
    /// size.
    pub fn write_size(mut self, size: u32) -> Self {
        self.write_size = size;
        self
    }

    /// Sets the response size requested for directory reads in bytes. The default is
    /// 128 KiB. Connecting requires a value from 1 byte to 64 MiB. Negotiated limits
    /// can reduce the actual size.
    pub fn dir_size(mut self, size: u32) -> Self {
        self.dir_size = size;
        self
    }

    /// Limits the number of directory entries a call may collect (default 1,000,000).
    /// Connecting requires a positive limit. Exceeding it returns an error. Use
    /// [`Client::read_dir_page`] for large directories.
    pub fn max_dir_entries(mut self, max_dir_entries: usize) -> Self {
        self.max_dir_entries = max_dir_entries;
        self
    }

    /// Sets the highest NFSv4 minor version the client may negotiate.
    ///
    /// The client supports NFSv4.0, NFSv4.1, and NFSv4.2. By default it tries newer
    /// minor versions first and falls back when the server rejects them.
    pub fn max_minor_version(mut self, minor_version: u32) -> Self {
        self.max_minor_version = minor_version;
        self
    }

    /// Advertises support for pNFS metadata servers during client registration.
    /// Regular file operations keep using the metadata server. Use
    /// [`Client::read_pnfs_range`] or [`Client::write_pnfs_at`] to request direct
    /// data-server I/O.
    pub fn pnfs(mut self, enabled: bool) -> Self {
        self.exchange_flags = EXCHGID4_FLAG_USE_NON_PNFS
            | if enabled {
                EXCHGID4_FLAG_USE_PNFS_MDS
            } else {
                0
            };
        self
    }

    /// Renews the lease while the foreground client is idle. Disabled by default.
    ///
    /// Renewal uses a separate connection every third of the advertised lease. NFSv4.0
    /// uses `RENEW`. NFSv4.1 and 4.2 require a second session for the same client ID
    /// and use `SEQUENCE`.
    ///
    /// A failed heartbeat triggers recovery on the next foreground operation. Locks
    /// can still be lost after the server's grace period. Call [`Client::shutdown`] to
    /// stop renewal.
    pub fn automatic_lease_renewal(mut self, enabled: bool) -> Self {
        self.automatic_lease_renewal = enabled;
        self
    }

    /// Enables read-delegation callbacks, automatic returns, and lease renewal.
    ///
    /// Uses a separate callback connection and control connection. Data remains
    /// uncached. Write delegations are returned immediately. Cannot be combined with a
    /// caller-supplied callback endpoint.
    pub fn managed_delegations(mut self, enabled: bool) -> Self {
        self.managed_delegations = enabled;
        self
    }

    /// Enables managed `CB_OFFLOAD` delivery for asynchronous NFSv4.2 copies.
    ///
    /// This sets the same option as [`Self::managed_delegations`]. The last call to
    /// either setter controls both. Keep the client alive until the copy completes or
    /// is cancelled.
    pub fn managed_offloads(mut self, enabled: bool) -> Self {
        self.managed_delegations = enabled;
        self
    }

    /// Advertises an NFSv4.0 callback service started by the caller.
    ///
    /// The callback endpoint must remain available while delegations are held.
    pub fn callback(mut self, callback: CallbackClient, callback_ident: u32) -> Self {
        self.callback = Some((callback, callback_ident));
        self
    }

    /// Controls backoff for transient statuses such as `DELAY` and `GRACE` and for
    /// recovery attempts. After reconnecting, the client only replays operations that
    /// are safe without the old session's reply cache.
    pub fn retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Negotiates the NFSv4 minor version, registers the client and discovers
    /// filesystem limits. Versions 4.1 and 4.2 also establish a session.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid settings, failed negotiation, authentication or
    /// transport errors, or inaccessible filesystem attributes at the discovery path.
    /// Requested callbacks and lease renewal must also initialize successfully.
    pub async fn connect(self) -> Result<Client> {
        Client::connect_with_builder(self).await
    }
}

/// Tokio, path-oriented NFSv4 client.
///
/// Use [`Self::read_to_writer`] to stream a file to a Tokio writer.
/// Await [`Self::shutdown`] when finished to release client state.
///
/// Paths start at the server's NFSv4 root. A leading slash is optional.
/// Parent components (`..`) are invalid. A named attribute is a single
/// component in an object's attribute directory. The server must support
/// `OPENATTR` for named attribute operations.
///
/// # Recovery
///
/// NFSv4.0 uses a client ID and owner sequence numbers. NFSv4.1 and 4.2
/// use sessions. The client retries safe, stateless operations once after
/// recovery. If [`crate::Error::is_outcome_unknown`] returns true, inspect
/// remote state before repeating a mutation. Verify held locks after a
/// disruption and pass lost tokens to [`Self::unlock`].
///
/// # Cancellation
///
/// Dropping a future cannot undo a request already sent to the server.
/// A cancelled transfer can leave partial output or a temporary file.
/// Interrupting a foreground RPC can require recovery on the next call.
/// Let cleanup operations finish before stopping the Tokio runtime.
#[derive(Debug)]
pub struct Client {
    rpc: RpcClient,
    locks: LockRegistry,
    offloads: std::collections::HashMap<[u8; 12], CopyTask>,
    delegations: Option<super::delegation::Runtime>,
    recovery_pending: bool,
    lease_renewal: Option<super::lease::TokioLease>,
    builder: ClientBuilder,
    client_id: u64,
    session_id: SessionId,
    sequence_id: u32,
    read_slots: super::slots::Slots,
    state_protection: StateProtection,
    open_seqid: u32,
    v40_owners: crate::v4::client::V40Owners,
    open_owner: Vec<u8>,
    minor_version: u32,
    max_operations: usize,
    max_request_size: u32,
    max_response_size: u32,
    root_fsinfo: Option<FsInfo>,
    read_size: u32,
    write_size: u32,
    dir_size: u32,
    max_dir_entries: usize,
    retry_policy: RetryPolicy,
}

impl Client {
    /// Connects to a host on TCP port 2049 and discovers filesystem limits at `/`. Use
    /// [`Self::builder`] to select a different discovery path. Pass a host name or IP
    /// address without an export suffix.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid settings, failed negotiation, authentication or
    /// transport errors, or inaccessible filesystem attributes at the discovery path.
    pub async fn connect(host: impl Into<String>) -> Result<Self> {
        ClientBuilder::new(host).connect().await
    }

    /// Creates a builder for the given server host.
    pub fn builder(host: impl Into<String>) -> ClientBuilder {
        ClientBuilder::new(host)
    }

    /// Returns the server-assigned client identifier.
    pub fn client_id(&self) -> u64 {
        self.client_id
    }

    /// Returns the session identifier, or `None` for NFSv4.0.
    pub fn session_id(&self) -> Option<SessionId> {
        (self.minor_version != 0).then_some(self.session_id)
    }

    /// Returns the verified state protection policy, or [`StateProtection::None`]
    /// for NFSv4.0 and sessions without explicit protection.
    pub fn state_protection(&self) -> &StateProtection {
        &self.state_protection
    }

    /// Returns the negotiated NFSv4 minor version.
    pub fn minor_version(&self) -> u32 {
        self.minor_version
    }

    /// Resolves a path and returns success if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing component, a denied lookup or an invalid path.
    pub async fn lookup(&mut self, path: &str) -> Result<()> {
        self.compound(path_ops(path, Vec::new())?).await.map(|_| ())
    }

    /// Resolves a path relative to the NFSv4 public filehandle.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing component, a denied lookup or an invalid path.
    pub async fn lookup_public(&mut self, path: &str) -> Result<()> {
        self.compound(public_path_ops(path, Vec::new())?)
            .await
            .map(|_| ())
    }

    /// Returns whether a path exists relative to the NFSv4 public filehandle.
    ///
    /// # Errors
    ///
    /// Only a missing entry maps to `Ok(false)`. Permission, protocol and transport
    /// failures are returned to the caller.
    pub async fn public_exists(&mut self, path: &str) -> Result<bool> {
        match self.lookup_public(path).await {
            Ok(_) => Ok(true),
            Err(Error::NfsV4 {
                status: Status::NoEnt,
                ..
            }) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Resolves a path and returns its NFSv4 file handle.
    ///
    /// # Errors
    ///
    /// Returns an error if a path component cannot be resolved or its handle cannot be
    /// retrieved.
    pub async fn file_handle(&mut self, path: &str) -> Result<FileHandle> {
        let response = self
            .compound(path_ops(path, vec![Operation::GetFh])?)
            .await?;
        response_getfh(&response)
    }

    /// Resolves a path relative to the public filehandle and returns its file handle.
    ///
    /// # Errors
    ///
    /// Returns an error if a path component cannot be resolved or its handle cannot be
    /// retrieved.
    pub async fn public_file_handle(&mut self, path: &str) -> Result<FileHandle> {
        let response = self
            .compound(public_path_ops(path, vec![Operation::GetFh])?)
            .await?;
        response_getfh(&response)
    }

    /// Resolves `path` and returns the file handle for its parent directory.
    ///
    /// # Errors
    ///
    /// Returns an error if a path component cannot be resolved or its handle cannot be
    /// retrieved.
    pub async fn parent_file_handle(&mut self, path: &str) -> Result<FileHandle> {
        let response = self
            .compound(parent_path_ops(path, vec![Operation::GetFh])?)
            .await?;
        response_getfh(&response)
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
    /// # async fn example(client: &mut nfs::v4::tokio::Client) -> nfs::Result<()> {
    /// if client.exists("/export/report.pdf").await? {
    ///     let attrs = client.metadata("/export/report.pdf").await?;
    ///     println!("{attrs:?}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn exists(&mut self, path: &str) -> Result<bool> {
        match self.lookup(path).await {
            Ok(_) => Ok(true),
            Err(Error::NfsV4 {
                status: Status::NoEnt,
                ..
            }) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Reads basic attributes for a path relative to the NFSv4 public filehandle.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn public_getattr(&mut self, path: &str) -> Result<BasicAttributes> {
        self.public_supported_attr_values(path, FATTR4_BASIC_ATTRS)
            .await?
            .parse_basic()
    }

    /// Returns the attribute bitmap supported for a public-filehandle path.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn public_supported_attrs(&mut self, path: &str) -> Result<Bitmap> {
        let attrs = Bitmap::from_known_attrs(&[FATTR4_SUPPORTED_ATTRS]);
        let response = self
            .compound(public_path_ops(path, vec![Operation::GetAttr(attrs)])?)
            .await?;
        response_getattr(&response)?.parse_supported_attrs()
    }

    /// Reads raw NFSv4 attributes for a public-filehandle path. An empty request
    /// returns an empty attribute set without issuing GETATTR.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn public_getattr_values(
        &mut self,
        path: &str,
        attr_request: Bitmap,
    ) -> Result<Fattr> {
        if attr_request.is_empty() {
            return Ok(Fattr {
                attrmask: attr_request,
                attr_vals: Vec::new(),
            });
        }
        let response = self
            .compound(public_path_ops(
                path,
                vec![Operation::GetAttr(attr_request)],
            )?)
            .await?;
        response_getattr(&response)
    }

    /// Reads public-filehandle attributes after filtering the request by server
    /// support.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn public_supported_attr_values(
        &mut self,
        path: &str,
        attrs: &[u32],
    ) -> Result<Fattr> {
        let supported = self.public_supported_attrs(path).await?;
        let attrs = Bitmap::from_supported_attrs(&supported, attrs)?;
        self.public_getattr_values(path, attrs).await
    }

    /// Reads all entries in a public-filehandle directory, subject to the client's
    /// entry limit. The entry limit applies to the complete result.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub async fn public_read_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        self.public_read_dir_with_limit(path, self.max_dir_entries)
            .await
    }

    /// Reads all entries in a public-filehandle directory with a per-call entry limit.
    /// The entry limit applies to the complete result. The smaller of `max_entries`
    /// and the configured limit applies. The requested limit must be positive.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub async fn public_read_dir_limited(
        &mut self,
        path: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        validate_max_dir_entries(max_entries)?;
        self.public_read_dir_with_limit(path, max_entries.min(self.max_dir_entries))
            .await
    }

    /// Reads one page of public-filehandle directory entries. Start with `None`, then
    /// pass [`DirPage::next_cursor`] back unchanged until it is `None`.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid cursor, a nonadvancing reply or a page exceeding
    /// the entry limit.
    pub async fn public_read_dir_page(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
    ) -> Result<DirPage> {
        self.public_read_dir_page_limited(path, cursor, self.max_dir_entries)
            .await
    }

    /// Reads one page of public-filehandle directory entries with a per-page entry
    /// limit. Start with `None`, then pass [`DirPage::next_cursor`] back unchanged
    /// until it is `None`. The smaller of `max_entries` and the configured limit
    /// applies. The requested limit must be positive.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid cursor, a nonadvancing reply or a page exceeding
    /// the entry limit.
    pub async fn public_read_dir_page_limited(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
        max_entries: usize,
    ) -> Result<DirPage> {
        validate_max_dir_entries(max_entries)?;
        let max_entries = max_entries.min(self.max_dir_entries);
        let attr_request = self
            .public_supported_attr_request(path, FATTR4_BASIC_ATTRS)
            .await?;
        let cursor = cursor.unwrap_or_default();
        let response = self
            .compound(public_path_ops(
                path,
                vec![Operation::ReadDir {
                    cookie: cursor.cookie,
                    cookieverf: cursor.cookieverf,
                    dircount: (self.dir_size / 2).max(1),
                    maxcount: self.dir_size,
                    attr_request,
                }],
            )?)
            .await?;
        let (cookieverf, entries, eof) = response_readdir(&response)?;
        dir_page_from_entries(cookieverf, entries, eof, cursor.cookie, max_entries)
    }

    /// Reads filesystem capacity attributes for a public-filehandle path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn public_fsstat(&mut self, path: &str) -> Result<FsStat> {
        self.public_supported_attr_values(path, FATTR4_FSSTAT_ATTRS)
            .await?
            .parse_fsstat()
    }

    /// Reads filesystem capability attributes for a public-filehandle path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn public_fsinfo(&mut self, path: &str) -> Result<FsInfo> {
        self.public_supported_attr_values(path, FATTR4_FSINFO_ATTRS)
            .await?
            .parse_fsinfo()
    }

    /// Reads path configuration limits for a public-filehandle path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn public_pathconf(&mut self, path: &str) -> Result<PathConf> {
        self.public_supported_attr_values(path, FATTR4_PATHCONF_ATTRS)
            .await?
            .parse_pathconf()
    }

    /// Checks server-granted access bits for a public-filehandle path. Combine
    /// `ACCESS4_*` flags with bitwise OR. Compare the granted `access` mask to the
    /// requested bits.
    ///
    /// # Errors
    ///
    /// Returns an error if resolution or the ACCESS operation fails. A successful
    /// reply may grant only part of the request.
    pub async fn public_access(&mut self, path: &str, access: u32) -> Result<AccessResult> {
        let response = self
            .compound(public_path_ops(path, vec![Operation::Access(access)])?)
            .await?;
        response_access(&response)
    }

    /// Reads basic attributes for the parent filehandle of `path` using `LOOKUPP`.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn parent_getattr(&mut self, path: &str) -> Result<BasicAttributes> {
        self.parent_supported_attr_values(path, FATTR4_BASIC_ATTRS)
            .await?
            .parse_basic()
    }

    /// Returns the attribute bitmap supported by the parent filehandle of `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn parent_supported_attrs(&mut self, path: &str) -> Result<Bitmap> {
        let attrs = Bitmap::from_known_attrs(&[FATTR4_SUPPORTED_ATTRS]);
        let response = self
            .compound(parent_path_ops(path, vec![Operation::GetAttr(attrs)])?)
            .await?;
        response_getattr(&response)?.parse_supported_attrs()
    }

    /// Reads raw attributes for the parent filehandle of `path`. An empty request
    /// returns an empty attribute set without issuing GETATTR.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn parent_getattr_values(
        &mut self,
        path: &str,
        attr_request: Bitmap,
    ) -> Result<Fattr> {
        if attr_request.is_empty() {
            return Ok(Fattr {
                attrmask: attr_request,
                attr_vals: Vec::new(),
            });
        }
        let response = self
            .compound(parent_path_ops(
                path,
                vec![Operation::GetAttr(attr_request)],
            )?)
            .await?;
        response_getattr(&response)
    }

    /// Reads parent filehandle attributes after filtering the request by server
    /// support.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn parent_supported_attr_values(
        &mut self,
        path: &str,
        attrs: &[u32],
    ) -> Result<Fattr> {
        let supported = self.parent_supported_attrs(path).await?;
        let attrs = Bitmap::from_supported_attrs(&supported, attrs)?;
        self.parent_getattr_values(path, attrs).await
    }

    /// Reads all entries in the parent directory of `path`, subject to the client's
    /// entry limit. The entry limit applies to the complete result.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub async fn parent_read_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        self.parent_read_dir_with_limit(path, self.max_dir_entries)
            .await
    }

    /// Reads all entries in the parent directory of `path` with a per-call entry
    /// limit. The entry limit applies to the complete result. The smaller of
    /// `max_entries` and the configured limit applies. The requested limit must be
    /// positive.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub async fn parent_read_dir_limited(
        &mut self,
        path: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        validate_max_dir_entries(max_entries)?;
        self.parent_read_dir_with_limit(path, max_entries.min(self.max_dir_entries))
            .await
    }

    /// Reads one page of entries from the parent directory of `path`. Start with
    /// `None`, then pass [`DirPage::next_cursor`] back unchanged until it is `None`.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid cursor, a nonadvancing reply or a page exceeding
    /// the entry limit.
    pub async fn parent_read_dir_page(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
    ) -> Result<DirPage> {
        self.parent_read_dir_page_limited(path, cursor, self.max_dir_entries)
            .await
    }

    /// Reads one page of entries from the parent directory of `path` with a per-page
    /// entry limit. Start with `None`, then pass [`DirPage::next_cursor`] back
    /// unchanged until it is `None`. The smaller of `max_entries` and the configured
    /// limit applies. The requested limit must be positive.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid cursor, a nonadvancing reply or a page exceeding
    /// the entry limit.
    pub async fn parent_read_dir_page_limited(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
        max_entries: usize,
    ) -> Result<DirPage> {
        validate_max_dir_entries(max_entries)?;
        let max_entries = max_entries.min(self.max_dir_entries);
        let attr_request = self
            .parent_supported_attr_request(path, FATTR4_BASIC_ATTRS)
            .await?;
        let cursor = cursor.unwrap_or_default();
        let response = self
            .compound(parent_path_ops(
                path,
                vec![Operation::ReadDir {
                    cookie: cursor.cookie,
                    cookieverf: cursor.cookieverf,
                    dircount: (self.dir_size / 2).max(1),
                    maxcount: self.dir_size,
                    attr_request,
                }],
            )?)
            .await?;
        let (cookieverf, entries, eof) = response_readdir(&response)?;
        dir_page_from_entries(cookieverf, entries, eof, cursor.cookie, max_entries)
    }

    /// Reads filesystem capacity attributes for the parent filehandle of `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn parent_fsstat(&mut self, path: &str) -> Result<FsStat> {
        self.parent_supported_attr_values(path, FATTR4_FSSTAT_ATTRS)
            .await?
            .parse_fsstat()
    }

    /// Reads filesystem capability attributes for the parent filehandle of `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn parent_fsinfo(&mut self, path: &str) -> Result<FsInfo> {
        self.parent_supported_attr_values(path, FATTR4_FSINFO_ATTRS)
            .await?
            .parse_fsinfo()
    }

    /// Reads path configuration limits for the parent filehandle of `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn parent_pathconf(&mut self, path: &str) -> Result<PathConf> {
        self.parent_supported_attr_values(path, FATTR4_PATHCONF_ATTRS)
            .await?
            .parse_pathconf()
    }

    /// Checks server-granted access bits for the parent filehandle of `path`. Combine
    /// `ACCESS4_*` flags with bitwise OR. Compare the granted `access` mask to the
    /// requested bits.
    ///
    /// # Errors
    ///
    /// Returns an error if resolution or the ACCESS operation fails. A successful
    /// reply may grant only part of the request.
    pub async fn parent_access(&mut self, path: &str, access: u32) -> Result<AccessResult> {
        let response = self
            .compound(parent_path_ops(path, vec![Operation::Access(access)])?)
            .await?;
        response_access(&response)
    }

    /// Reads basic attributes for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn getattr(&mut self, path: &str) -> Result<BasicAttributes> {
        self.get_supported_attr_values(path, FATTR4_BASIC_ATTRS)
            .await?
            .parse_basic()
    }

    /// Alias for [`Client::getattr`].
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn metadata(&mut self, path: &str) -> Result<BasicAttributes> {
        self.getattr(path).await
    }

    /// Returns the remote file type for a path.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing path or an unsuccessful attribute query.
    pub async fn file_type(&mut self, path: &str) -> Result<FileType> {
        self.metadata(path).await?.required_file_type()
    }

    /// Returns true when the path is a regular file.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing path or an unsuccessful attribute query.
    pub async fn is_file(&mut self, path: &str) -> Result<bool> {
        Ok(self.file_type(path).await?.is_file())
    }

    /// Returns true when the path is a directory.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing path or an unsuccessful attribute query.
    pub async fn is_dir(&mut self, path: &str) -> Result<bool> {
        Ok(self.file_type(path).await?.is_dir())
    }

    /// Returns true when the path is a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing path or an unsuccessful attribute query.
    pub async fn is_symlink(&mut self, path: &str) -> Result<bool> {
        Ok(self.file_type(path).await?.is_symlink())
    }

    /// Returns the attribute bitmap supported by the server for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn supported_attrs(&mut self, path: &str) -> Result<Bitmap> {
        let attrs = Bitmap::from_known_attrs(&[FATTR4_SUPPORTED_ATTRS]);
        let response = self
            .compound(path_ops(path, vec![Operation::GetAttr(attrs)])?)
            .await?;
        response_getattr(&response)?.parse_supported_attrs()
    }

    /// Reads raw NFSv4 attributes selected by `attr_request`. An empty request returns
    /// an empty attribute set without issuing GETATTR.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn getattr_values(&mut self, path: &str, attr_request: Bitmap) -> Result<Fattr> {
        if attr_request.is_empty() {
            return Ok(Fattr {
                attrmask: attr_request,
                attr_vals: Vec::new(),
            });
        }
        let response = self
            .compound(path_ops(path, vec![Operation::GetAttr(attr_request)])?)
            .await?;
        response_getattr(&response)
    }

    /// Reads raw NFSv4 attributes after filtering the request by server support.
    ///
    /// # Errors
    ///
    /// Returns an error if path resolution, attribute retrieval or decoding fails.
    pub async fn supported_attr_values(&mut self, path: &str, attrs: &[u32]) -> Result<Fattr> {
        self.get_supported_attr_values(path, attrs).await
    }

    /// Checks RFC 8276 support for this filesystem. Returns false for older
    /// NFS versions and when the server omits the capability attribute.
    ///
    /// # Errors
    ///
    /// Returns errors from path resolution or attribute retrieval and decoding.
    pub async fn xattr_support(&mut self, path: &str) -> Result<bool> {
        if self.minor_version < NFS4_MINOR_VERSION_V42 {
            return Ok(false);
        }
        let attrs = self
            .supported_attr_values(path, &[FATTR4_XATTR_SUPPORT])
            .await?;
        if !attrs.attrmask.contains(FATTR4_XATTR_SUPPORT) {
            return Ok(false);
        }
        let mut decoder = Decoder::new(&attrs.attr_vals);
        let value = decoder.read_bool()?;
        decoder.finish()?;
        Ok(value)
    }

    /// Reads a complete NFSv4.2 user extended attribute. Use the unprefixed
    /// key, for example `"digest"` for Linux `user.digest`.
    ///
    /// # Errors
    ///
    /// Reports [`Status::NoXattr`] for a missing key. Also fails on invalid keys,
    /// unsupported servers, path errors or denied read access.
    pub async fn get_xattr(&mut self, path: &str, key: impl AsRef<[u8]>) -> Result<Vec<u8>> {
        require_minor_version("GETXATTR", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let op = Operation::GetXattr(crate::v4::client::xattr_key(key.as_ref())?);
        let mut response = self.compound(path_ops(path, vec![op])?).await?;
        response.ensure_ok()?;
        match response.results.pop() {
            Some(OperationResult::GetXattr {
                value: Some(bytes), ..
            }) => Ok(bytes),
            _ => Err(Error::Protocol("missing GETXATTR value".into())),
        }
    }

    /// Creates or replaces one NFSv4.2 user extended attribute with a binary value.
    /// Supply the key without the Linux `user.` prefix. Empty values are valid.
    ///
    /// # Errors
    ///
    /// Fails on invalid keys, oversized values, unsupported servers or denied writes.
    pub async fn set_xattr(
        &mut self,
        path: &str,
        key: impl AsRef<[u8]>,
        value: &[u8],
    ) -> Result<XattrChange> {
        self.set_xattr_with_option(path, key, value, SetXattrOption::Either)
            .await
    }

    /// Sets an NFSv4.2 user extended attribute with an atomic existence check.
    ///
    /// # Errors
    ///
    /// In addition to [`Self::set_xattr`] errors, reports [`Status::Exist`] on
    /// a create conflict or [`Status::NoXattr`] when replacing an absent key.
    pub async fn set_xattr_with_option(
        &mut self,
        path: &str,
        key: impl AsRef<[u8]>,
        value: &[u8],
        option: SetXattrOption,
    ) -> Result<XattrChange> {
        require_minor_version("SETXATTR", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        if value.len() > session_payload_limit(self.max_request_size) as usize {
            return Err(Error::LengthOutOfRange { len: value.len() });
        }
        let op = Operation::SetXattr {
            key: crate::v4::client::xattr_key(key.as_ref())?,
            value: value.to_vec(),
            option,
        };
        crate::v4::client::xattr_change(self.compound(path_ops(path, vec![op])?).await?)
    }

    /// Removes one NFSv4.2 user extended attribute by its unprefixed key.
    ///
    /// # Errors
    ///
    /// Reports [`Status::NoXattr`] if the key is absent. Also fails on invalid
    /// keys, unsupported servers, path errors or denied write access.
    pub async fn remove_xattr(&mut self, path: &str, key: impl AsRef<[u8]>) -> Result<XattrChange> {
        require_minor_version("REMOVEXATTR", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let op = Operation::RemoveXattr(crate::v4::client::xattr_key(key.as_ref())?);
        crate::v4::client::xattr_change(self.compound(path_ops(path, vec![op])?).await?)
    }

    /// Lists one page of NFSv4.2 user extended attribute keys. Start with
    /// cookie zero, then pass the returned cookie until [`XattrPage::eof`].
    /// `max_count` bounds the encoded page in bytes, including XDR overhead.
    ///
    /// # Errors
    ///
    /// Fails on an unsupported server, denied access, an invalid page or a
    /// byte budget too small to fit the next key.
    pub async fn list_xattrs_page(
        &mut self,
        path: &str,
        cookie: u64,
        max_count: u32,
    ) -> Result<XattrPage> {
        require_minor_version("LISTXATTRS", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let max_count = max_count.min(session_payload_limit(self.max_response_size));
        let op = Operation::ListXattrs { cookie, max_count };
        let response = self.compound(path_ops(path, vec![op])?).await?;
        crate::v4::client::xattr_page(response, cookie, max_count)
    }

    /// Lists all NFSv4.2 user extended attribute keys without namespace prefixes.
    /// Use [`Self::list_xattrs_page`] for incremental traversal.
    ///
    /// # Errors
    ///
    /// Fails on page errors, repeated cookies or exceeding the client's
    /// `max_dir_entries` bound.
    pub async fn list_xattrs(&mut self, path: &str) -> Result<Vec<Vec<u8>>> {
        let mut names = Vec::new();
        let mut cookies = std::collections::HashSet::new();
        let mut cookie = 0;
        loop {
            let page = self.list_xattrs_page(path, cookie, 64 * 1024).await?;
            if page.names.len() > self.max_dir_entries.saturating_sub(names.len()) {
                return Err(Error::Protocol(
                    "LISTXATTRS exceeded max_dir_entries".into(),
                ));
            }
            names.extend(page.names);
            if page.eof {
                return Ok(names);
            }
            if !cookies.insert(page.cookie) {
                return Err(Error::Protocol("LISTXATTRS repeated a cookie".into()));
            }
            cookie = page.cookie;
        }
    }

    /// Reads filesystem capacity attributes for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn fsstat(&mut self, path: &str) -> Result<FsStat> {
        self.get_supported_attr_values(path, FATTR4_FSSTAT_ATTRS)
            .await?
            .parse_fsstat()
    }

    /// Reads filesystem capability attributes for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn fsinfo(&mut self, path: &str) -> Result<FsInfo> {
        self.get_supported_attr_values(path, FATTR4_FSINFO_ATTRS)
            .await?
            .parse_fsinfo()
    }

    /// Reads path configuration limits for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be resolved or the filesystem query fails.
    pub async fn pathconf(&mut self, path: &str) -> Result<PathConf> {
        self.get_supported_attr_values(path, FATTR4_PATHCONF_ATTRS)
            .await?
            .parse_pathconf()
    }

    /// Returns filesystem information discovered at connect time, if available.
    ///
    /// This describes the builder's `initial_path`, which defaults to `/`.
    pub fn root_fsinfo(&self) -> Option<&FsInfo> {
        self.root_fsinfo.as_ref()
    }

    /// Rebuilds the connection using the negotiated minor version and tries to
    /// preserve or reclaim tracked byte-range locks. Recovery never replaces a lost
    /// lock with a fresh grant.
    ///
    /// # Errors
    ///
    /// Returns an error on connection or recovery failure. If
    /// [`crate::Error::is_lost_state`] is true, inspect each
    /// [`ByteRangeLock::is_lost`] flag and pass lost tokens to [`Self::unlock`] before
    /// resuming file operations.
    pub async fn reconnect(&mut self) -> Result<()> {
        self.recover_session().await
    }

    /// Updates callback program and security parameters for the backchannel.
    ///
    /// # Errors
    ///
    /// Requires a session. Returns an error if the server rejects the channel settings
    /// or the session is no longer valid.
    pub async fn backchannel_ctl(
        &mut self,
        callback_program: u32,
        callback_sec_parms: Vec<CallbackSecParms>,
    ) -> Result<()> {
        let response = self
            .compound(vec![Operation::BackchannelCtl(BackchannelCtlArgs {
                callback_program,
                callback_sec_parms,
            })])
            .await?;
        self.ensure_status(response, "BACKCHANNEL_CTL")
    }

    /// Binds the current connection to the session for the requested direction.
    ///
    /// # Errors
    ///
    /// Requires a session. Returns an error if the server rejects the channel settings
    /// or the session is no longer valid.
    pub async fn bind_conn_to_session(
        &mut self,
        direction: ChannelDirFromClient,
    ) -> Result<BindConnToSessionResult> {
        self.bind_conn_to_session_with_options(direction, false)
            .await
    }

    /// Binds the current connection to the session with explicit RDMA mode.
    ///
    /// # Errors
    ///
    /// Requires a session. Returns an error if the server rejects the channel settings
    /// or the session is no longer valid.
    pub async fn bind_conn_to_session_with_options(
        &mut self,
        direction: ChannelDirFromClient,
        use_conn_in_rdma_mode: bool,
    ) -> Result<BindConnToSessionResult> {
        let response = self
            .raw_compound(
                "bind-conn-to-session",
                self.minor_version,
                vec![Operation::BindConnToSession(BindConnToSessionArgs {
                    session_id: self.session_id,
                    direction,
                    use_conn_in_rdma_mode,
                })],
            )
            .await?;
        response_bind_conn_to_session(&response)
    }

    /// Sends a caller-supplied contribution and request digest for `SET_SSV`.
    ///
    /// Prefer `rotate_ssv` with the `ssv` feature. The caller-supplied digest must
    /// authenticate the current slot-zero SEQUENCE. The client verifies both
    /// digests and only then commits the new secret.
    ///
    /// # Errors
    ///
    /// Fails locally without negotiated SSV protection or on invalid input.
    /// Any ambiguous transport failure requires session recovery.
    pub async fn set_ssv(&mut self, ssv: Vec<u8>, digest: Vec<u8>) -> Result<SetSsvResult> {
        #[cfg(not(feature = "ssv"))]
        {
            let _ = (ssv, digest);
            Err(Error::Protocol("SET_SSV requires the ssv feature".into()))
        }
        #[cfg(feature = "ssv")]
        {
            let state = self
                .builder
                .ssv
                .as_ref()
                .ok_or_else(|| Error::Protocol("SET_SSV requires negotiated SP4_SSV".into()))?;
            let pending =
                state.contribution(self.session_id, self.sequence_id, ssv, Some(&digest))?;
            self.apply_ssv(pending).await
        }
    }

    /// Refreshes the session's SSV with 32 fresh random bytes over RPCSEC_GSS
    /// privacy. Old keys are retained only for the negotiated version window.
    ///
    /// # Errors
    ///
    /// Fails unless SSV was negotiated or if authentication or storage fails.
    #[cfg(feature = "ssv")]
    pub async fn rotate_ssv(&mut self) -> Result<()> {
        let state = self
            .builder
            .ssv
            .as_ref()
            .ok_or_else(|| Error::Protocol("SET_SSV requires negotiated SP4_SSV".into()))?;
        let pending = state.prepare(self.session_id, self.sequence_id)?;
        self.apply_ssv(pending).await?;
        Ok(())
    }

    #[cfg(feature = "ssv")]
    async fn apply_ssv(
        &mut self,
        (update, ops): (crate::rpcsec_gss::ssv::Update, Vec<Operation>),
    ) -> Result<SetSsvResult> {
        if self.recovery_pending {
            return Err(Error::RpcConnectionInvalid);
        }
        self.recovery_pending = true;
        let reply =
            raw_compound_with_rpc(&mut self.rpc, "set-ssv", self.minor_version, ops).await?;
        update.verify(&reply, self.session_id, self.sequence_id)?;
        self.read_slots.observe(&reply);
        self.sequence_id = self.sequence_id.wrapping_add(1);
        self.recovery_pending = false;
        super::client::response_set_ssv(&reply)
    }

    // Recovery includes connection, lease, and lock setup. Keep that infrequent
    // state machine out of every normal operation's inline future; otherwise
    // debug builds of callers with many awaits can exhaust a 2 MiB thread stack.
    fn recover_session(
        &mut self,
    ) -> std::pin::Pin<Box<impl std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            // Keep this set across awaits: cancellation must not expose the old session.
            self.recovery_pending = true;
            let _ = self.stop_lease_renewal().await;
            let _ = self.stop_managed_delegations().await;
            let mut retry = 0;
            let mut rebuilt = loop {
                match Self::connect_session_minor(self.builder.clone(), self.minor_version, false)
                    .await
                {
                    Ok(client) => break client,
                    Err(err) if err.is_transport_failure() => {
                        let Some(delay) = self.retry_policy.delay_for_retry(retry) else {
                            return Err(err);
                        };
                        retry += 1;
                        ::tokio::time::sleep(delay).await;
                    }
                    Err(err) => return Err(err),
                }
            };
            rebuilt.locks = self.locks.clone();
            let same_client = rebuilt.client_id == self.client_id;
            if same_client {
                rebuilt.open_seqid = self.open_seqid;
                rebuilt.v40_owners = self.v40_owners.clone();
                rebuilt.open_owner = self.open_owner.clone();
            }
            let mut states = self.locks.snapshot();
            for (index, state) in states.iter_mut().enumerate() {
                if state.lost.is_some() {
                    continue;
                }
                let recovered = if state.client_id == rebuilt.client_id {
                    rebuilt
                        .check_recovered_lock(state)
                        .await
                        .map(|()| state.clone())
                } else {
                    rebuilt.reclaim_lock(state).await
                };
                match recovered {
                    Ok(new_state) => *state = new_state,
                    Err(Error::NfsV4 { status, .. })
                        if status.indicates_lost_state()
                            || matches!(
                                status,
                                Status::Stale
                                    | Status::FhExpired
                                    | Status::BadHandle
                                    | Status::NoEnt
                            ) =>
                    {
                        state.lost = Some(status);
                    }
                    Err(err) => return Err(err),
                }
                // Preserve progress if a later reclaim or RECLAIM_COMPLETE is interrupted.
                rebuilt.locks.restore(index, state.clone());
            }
            if rebuilt.minor_version != 0 {
                // RFC 8881 section 8.4.2.1: reclaim OPEN and LOCK before completing recovery.
                let response = rebuilt
                    .recovery_compound(vec![Operation::ReclaimComplete { one_fs: false }])
                    .await?;
                ensure_reclaim_complete(&response)?;
            }
            if self.root_fsinfo.is_some() {
                rebuilt.refresh_recovered_fsinfo().await?;
            }
            rebuilt.start_lease_renewal().await?;
            let old = std::mem::replace(self, rebuilt);
            let _ = old.shutdown().await;
            self.locks.ensure_valid()
        })
    }

    async fn refresh_recovered_fsinfo(&mut self) -> Result<()> {
        let response = self
            .recovery_compound(path_ops(
                &self.builder.initial_path,
                vec![Operation::GetAttr(Bitmap::from_known_attrs(&[
                    FATTR4_SUPPORTED_ATTRS,
                ]))],
            )?)
            .await?;
        response.ensure_ok()?;
        let supported = response_getattr(&response)?.parse_supported_attrs()?;
        let attrmask = Bitmap::from_supported_attrs(&supported, FATTR4_FSINFO_ATTRS)?;
        let attrs = if attrmask.is_empty() {
            Fattr {
                attrmask,
                attr_vals: Vec::new(),
            }
        } else {
            let response = self
                .recovery_compound(path_ops(
                    &self.builder.initial_path,
                    vec![Operation::GetAttr(attrmask)],
                )?)
                .await?;
            response.ensure_ok()?;
            response_getattr(&response)?
        };
        let fsinfo = attrs.parse_fsinfo()?;
        self.apply_fsinfo_limits(&fsinfo)?;
        self.root_fsinfo = Some(fsinfo);
        Ok(())
    }

    async fn check_revoked_locks(&mut self) -> Result<()> {
        for (index, mut lock) in self.locks.snapshot().into_iter().enumerate() {
            if lock.lost.is_some() {
                continue;
            }
            let ids = vec![lock.open_stateid, lock.lock_stateid];
            let response = self
                .recovery_compound(vec![Operation::TestStateIds(ids.clone())])
                .await?;
            response.ensure_ok()?;
            let statuses = response_test_stateids(&response, ids.len())?;
            for (id, status) in ids.into_iter().zip(statuses) {
                if !status.is_ok() {
                    lock.lost = Some(status);
                    self.locks.restore(index, lock.clone());
                    // Acknowledge revoked state so SEQUENCE need not keep reporting it.
                    let _ = self
                        .recovery_compound(vec![Operation::FreeStateId(id)])
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn check_recovered_lock(&mut self, lock: &LockState) -> Result<()> {
        if self.minor_version == 0 {
            return self
                .recovery_compound(vec![Operation::Renew(self.client_id)])
                .await?
                .ensure_ok();
        }
        let response = self
            .recovery_compound(vec![Operation::TestStateIds(vec![
                lock.open_stateid,
                lock.lock_stateid,
            ])])
            .await?;
        response.ensure_ok()?;
        let statuses = response_test_stateids(&response, 2)?;
        for status in statuses {
            if !status.is_ok() {
                return Err(Error::nfsv4("TEST_STATEID", status));
            }
        }
        Ok(())
    }

    async fn reclaim_lock(&mut self, lock: &LockState) -> Result<LockState> {
        let response = self
            .recovery_compound(vec![
                Operation::PutFh(lock.handle.clone()),
                Operation::Open(OpenArgs {
                    seqid: self.current_open_seqid(),
                    share_access: lock_share_access(lock.lock_type)
                        | OPEN4_SHARE_ACCESS_WANT_NO_DELEG,
                    share_deny: OPEN4_SHARE_DENY_NONE,
                    owner: OpenOwner {
                        client_id: self.client_id,
                        owner: lock.open_owner.clone(),
                    },
                    openhow: OpenHow::NoCreate,
                    claim: OpenClaim::Previous(OpenDelegationType::None),
                }),
            ])
            .await?;
        if response_consumed_owner_seqid(&response, OpCode::Open) {
            self.advance_open_seqid();
        }
        response.ensure_ok()?;
        let open = response_open(&response)?;
        let open_stateid =
            if self.minor_version == 0 && open.result_flags & OPEN4_RESULT_CONFIRM != 0 {
                self.confirm_open(&lock.handle, open.stateid).await?
            } else {
                open.stateid
            };
        if let Some(stateid) = validate_open_result(&open, self.minor_version)? {
            self.recovery_compound(vec![
                Operation::PutFh(lock.handle.clone()),
                Operation::DelegReturn(stateid),
            ])
            .await?
            .ensure_ok()?;
        }
        let response = self
            .recovery_compound(vec![
                Operation::PutFh(lock.handle.clone()),
                Operation::Lock(LockArgs {
                    lock_type: lock.lock_type,
                    reclaim: true,
                    offset: lock.offset,
                    length: lock.length,
                    locker: Locker::New {
                        open_seqid: self.current_open_seqid(),
                        open_stateid,
                        lock_seqid: 1,
                        lock_owner: LockOwner {
                            client_id: self.client_id,
                            owner: lock.owner.clone(),
                        },
                    },
                }),
            ])
            .await?;
        if response_consumed_owner_seqid(&response, OpCode::Lock) {
            self.advance_open_seqid();
        }
        match response.ensure_ok().and_then(|()| response_lock(&response)) {
            Ok(lock_stateid) => Ok(LockState {
                client_id: self.client_id,
                open_stateid,
                lock_stateid,
                lock_seqid: 2,
                ..lock.clone()
            }),
            Err(err) => {
                let _ = self
                    .recovery_compound(vec![
                        Operation::PutFh(lock.handle.clone()),
                        Operation::Close {
                            seqid: self.current_open_seqid(),
                            stateid: open_stateid,
                        },
                    ])
                    .await;
                self.advance_open_seqid();
                Err(err)
            }
        }
    }

    // Recovery RPCs never recursively create another session.
    async fn recovery_compound(&mut self, operations: Vec<Operation>) -> Result<CompoundResponse> {
        validate_session_compound_operation_count(operations.len(), self.max_operations)?;
        let mut retry = 0;
        loop {
            let mut compound = Vec::new();
            if self.minor_version != 0 {
                compound.push(Operation::Sequence(SequenceArgs {
                    session_id: self.session_id,
                    sequence_id: self.sequence_id,
                    slot_id: 0,
                    highest_slot_id: 0,
                    cache_this: false,
                }));
            }
            compound.extend(operations.iter().cloned());
            let response = self
                .raw_compound("nfs-rs-recovery", self.minor_version, compound)
                .await?;
            if sequence_succeeded(&response) {
                self.read_slots.observe(&response);
                self.sequence_id = self.sequence_id.wrapping_add(1);
            }
            if (if self.minor_version == 0 {
                response_allows_delayed_retry_without_sequence(&operations, &response)
            } else {
                response_allows_delayed_retry(&operations, &response)
            }) && let Some(delay) = self.retry_policy.delay_for_retry(retry)
            {
                retry += 1;
                ::tokio::time::sleep(delay).await;
                continue;
            }
            return Ok(response);
        }
    }

    /// Checks server-granted access bits for a path. Combine `ACCESS4_*` flags with
    /// bitwise OR. Compare the granted `access` mask to the requested bits.
    ///
    /// # Errors
    ///
    /// Returns an error if resolution or the ACCESS operation fails. A successful
    /// reply may grant only part of the request.
    pub async fn access(&mut self, path: &str, access: u32) -> Result<AccessResult> {
        let response = self
            .compound(path_ops(path, vec![Operation::Access(access)])?)
            .await?;
        response_access(&response)
    }

    /// Returns security flavors accepted for `path` by querying its parent directory.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server does not support the security
    /// query for this object.
    pub async fn secinfo(&mut self, path: &str) -> Result<Vec<SecInfo>> {
        let (parent, name) = split_parent(path)?;
        let mut ops = vec![Operation::PutRootFh];
        for component in parent {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::SecInfo(name));
        let response = self.compound(ops).await?;
        response_secinfo(&response, OpCode::SecInfo)
    }

    /// Returns security flavors for the current or parent filehandle selected by
    /// `style`.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server does not support the security
    /// query for this object.
    pub async fn secinfo_no_name(
        &mut self,
        path: &str,
        style: SecInfoStyle,
    ) -> Result<Vec<SecInfo>> {
        let response = self
            .compound(path_ops(path, vec![Operation::SecInfoNoName(style)])?)
            .await?;
        response_secinfo(&response, OpCode::SecInfoNoName)
    }

    /// Returns security flavors accepted for `path` using `SECINFO_NO_NAME`.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server does not support the security
    /// query for this object.
    pub async fn secinfo_current(&mut self, path: &str) -> Result<Vec<SecInfo>> {
        self.secinfo_no_name(path, SecInfoStyle::CurrentFileHandle)
            .await
    }

    /// Returns security flavors accepted for the parent of `path` using
    /// `SECINFO_NO_NAME`.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server does not support the security
    /// query for this object.
    pub async fn secinfo_parent(&mut self, path: &str) -> Result<Vec<SecInfo>> {
        self.secinfo_no_name(path, SecInfoStyle::Parent).await
    }

    /// Verifies that the server attributes for `path` match `attrs`.
    ///
    /// Returns `Ok(true)` when the server returns `NFS4_OK`, `Ok(false)` when it
    /// returns `NFS4ERR_NOT_SAME`, and an error for other statuses.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup or attribute comparison fails for a reason other
    /// than the tested condition.
    pub async fn verify_attrs(&mut self, path: &str, attrs: &Fattr) -> Result<bool> {
        let response = self
            .compound(path_ops(path, vec![Operation::Verify(attrs.clone())])?)
            .await?;
        response_verify(&response, OpCode::Verify, Status::NotSame)
    }

    /// Verifies that the server attributes for `path` do not match `attrs`.
    ///
    /// Returns `Ok(true)` when the server returns `NFS4_OK`, `Ok(false)` when it
    /// returns `NFS4ERR_SAME`, and an error for other statuses.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup or attribute comparison fails for a reason other
    /// than the tested condition.
    pub async fn nverify_attrs(&mut self, path: &str, attrs: &Fattr) -> Result<bool> {
        let response = self
            .compound(path_ops(path, vec![Operation::NVerify(attrs.clone())])?)
            .await?;
        response_verify(&response, OpCode::NVerify, Status::Same)
    }

    /// Requests a read or write delegation for a path using the current filehandle
    /// claim.
    ///
    /// # Errors
    ///
    /// Reports an unsupported operation, invalid delegation state or a failed RPC.
    pub async fn want_delegation(&mut self, path: &str, want: u32) -> Result<OpenDelegation> {
        self.want_delegation_with_claim(path, want, DelegationClaim::FileHandle)
            .await
    }

    /// Requests a delegation for a path using an explicit delegation claim.
    ///
    /// # Errors
    ///
    /// Reports an unsupported operation, invalid delegation state or a failed RPC.
    pub async fn want_delegation_with_claim(
        &mut self,
        path: &str,
        want: u32,
        claim: DelegationClaim,
    ) -> Result<OpenDelegation> {
        require_minor_version(
            "WANT_DELEGATION",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let response = self
            .compound(path_ops(
                path,
                vec![Operation::WantDelegation(WantDelegationArgs {
                    want,
                    claim,
                })],
            )?)
            .await?;
        response_want_delegation(&response)
    }

    /// Requests a directory delegation with explicit protocol arguments.
    ///
    /// # Errors
    ///
    /// Reports an unsupported operation, invalid delegation state or a failed RPC.
    pub async fn get_dir_delegation(
        &mut self,
        path: &str,
        args: GetDirDelegationArgs,
    ) -> Result<GetDirDelegationResult> {
        require_minor_version(
            "GET_DIR_DELEGATION",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let response = self
            .compound(path_ops(path, vec![Operation::GetDirDelegation(args)])?)
            .await?;
        response_get_dir_delegation(&response)
    }

    /// Relinquishes the delegation identified by `stateid` for this file.
    ///
    /// # Errors
    ///
    /// Reports an unsupported operation, invalid delegation state or a failed RPC.
    pub async fn return_delegation(&mut self, path: &str, stateid: StateId) -> Result<()> {
        let response = self
            .compound(path_ops(path, vec![Operation::DelegReturn(stateid)])?)
            .await?;
        self.ensure_status(response, "DELEGRETURN")
    }

    /// Purges delegations for this client id.
    ///
    /// # Errors
    ///
    /// Reports an unsupported operation, invalid delegation state or a failed RPC.
    pub async fn purge_delegations(&mut self) -> Result<()> {
        let response = self
            .compound(vec![Operation::DelegPurge(self.client_id)])
            .await?;
        self.ensure_status(response, "DELEGPURGE")
    }

    /// Tests whether a byte-range lock would conflict with an existing lock.
    ///
    /// Returns `Ok(None)` when the server would grant the lock, or the conflicting
    /// lock details when the server returns `NFS4ERR_DENIED`.
    ///
    /// # Errors
    ///
    /// Reports path resolution and lock service failures. A conflict is a successful
    /// query.
    pub async fn test_lock(
        &mut self,
        path: &str,
        lock_type: LockType,
        offset: u64,
        length: u64,
    ) -> Result<Option<LockDenied>> {
        let owner = self.open_owner.clone();
        self.test_lock_with_owner(path, lock_type, offset, length, owner)
            .await
    }

    /// Tests a byte-range lock using an explicit lock owner id. Returns `Some` with
    /// the current conflicting holder or `None` when the test succeeds. The result
    /// does not reserve the range.
    ///
    /// # Errors
    ///
    /// Reports path resolution and lock service failures. A conflict is a successful
    /// query.
    pub async fn test_lock_with_owner(
        &mut self,
        path: &str,
        lock_type: LockType,
        offset: u64,
        length: u64,
        owner: impl Into<Vec<u8>>,
    ) -> Result<Option<LockDenied>> {
        let owner = owner.into();
        validate_lock_owner(&owner)?;
        let response = self
            .compound_status(path_ops(
                path,
                vec![Operation::LockTest(LockTestArgs {
                    lock_type,
                    offset,
                    length,
                    owner: LockOwner {
                        client_id: self.client_id,
                        owner,
                    },
                })],
            )?)
            .await?;
        response_lock_test(&response)
    }

    /// Acquires an NFSv4 byte-range lock using a generated lock owner.
    ///
    /// Use `u64::MAX` for a range extending to EOF. Keep the token and pass it to
    /// [`Self::unlock`] even after recovery reports a lost lock. Dropping the token
    /// does not unlock the file.
    ///
    /// # Errors
    ///
    /// Returns an error if OPEN fails, the server denies the lock or the client cannot
    /// establish valid lock state.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(client: &mut nfs::v4::tokio::Client) -> nfs::Result<()> {
    /// let token = client.lock("/export/log", nfs::v4::LockType::Write, 0, u64::MAX).await?;
    /// let metadata = client.metadata("/export/log").await;
    /// client.unlock(token).await?;
    /// let attrs = metadata?;
    /// println!("{attrs:?}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn lock(
        &mut self,
        path: &str,
        lock_type: LockType,
        offset: u64,
        length: u64,
    ) -> Result<ByteRangeLock> {
        let owner = default_lock_owner(&self.builder.host);
        self.lock_with_owner(path, lock_type, offset, length, owner)
            .await
    }

    /// Acquires a shared read byte-range lock.
    ///
    /// Use `u64::MAX` for a range extending to EOF. Keep the token and pass it to
    /// [`Self::unlock`] even after recovery reports a lost lock. Dropping the token
    /// does not unlock the file.
    ///
    /// # Errors
    ///
    /// Returns an error if OPEN fails, the server denies the lock or the client cannot
    /// establish valid lock state.
    pub async fn read_lock(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<ByteRangeLock> {
        self.lock(path, LockType::Read, offset, length).await
    }

    /// Acquires an exclusive write byte-range lock.
    ///
    /// Use `u64::MAX` for a range extending to EOF. Keep the token and pass it to
    /// [`Self::unlock`] even after recovery reports a lost lock. Dropping the token
    /// does not unlock the file.
    ///
    /// # Errors
    ///
    /// Returns an error if OPEN fails, the server denies the lock or the client cannot
    /// establish valid lock state.
    pub async fn write_lock(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<ByteRangeLock> {
        self.lock(path, LockType::Write, offset, length).await
    }

    /// Acquires an NFSv4 byte-range lock using an explicit lock owner id.
    ///
    /// Use `u64::MAX` for a range extending to EOF. Keep the token and pass it to
    /// [`Self::unlock`] even after recovery reports a lost lock. Dropping the token
    /// does not unlock the file.
    ///
    /// # Errors
    ///
    /// Returns an error if OPEN fails, the server denies the lock or the client cannot
    /// establish valid lock state.
    pub async fn lock_with_owner(
        &mut self,
        path: &str,
        lock_type: LockType,
        offset: u64,
        length: u64,
        owner: impl Into<Vec<u8>>,
    ) -> Result<ByteRangeLock> {
        let owner = owner.into();
        validate_lock_owner(&owner)?;
        let open_owner = default_open_owner(&self.builder.host);
        let opened = self
            .open_with_owner(
                path,
                lock_share_access(lock_type),
                OpenHow::NoCreate,
                open_owner.clone(),
            )
            .await?;
        let result = self
            .lock_opened(&opened, lock_type, offset, length, owner.clone())
            .await;
        match result {
            Ok((lock_stateid, lock_seqid)) => Ok(self.locks.register(LockState {
                client_id: self.client_id,
                handle: opened.handle,
                open_stateid: opened.stateid,
                lock_stateid,
                lock_seqid,
                lock_type,
                offset,
                length,
                owner,
                open_owner,
                lost: None,
            })),
            Err(err) => Err(cleanup_error(
                err,
                "cleanup CLOSE after failed LOCK",
                self.close(opened).await,
            )),
        }
    }

    /// Consumes the token, stops tracking the lock for recovery, and releases its lock
    /// and OPEN state.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::LockLost`] when acknowledging a lost lock. An invalid
    /// token or a failed release or CLOSE also returns an error.
    pub async fn unlock(&mut self, lock: ByteRangeLock) -> Result<()> {
        let state = self.locks.get(&lock)?;
        // Releasing a lock relinquishes our claim to it even if the reply is lost.
        // A recovery triggered by LOCKU must never reclaim this released range.
        self.locks.remove(&lock);
        if let Some(status) = state.lost {
            if state.client_id == self.client_id {
                let _ = self
                    .recovery_compound(vec![
                        Operation::PutFh(state.handle),
                        Operation::Close {
                            seqid: self.current_open_seqid(),
                            stateid: state.open_stateid,
                        },
                    ])
                    .await;
                self.advance_open_seqid();
            }
            return Err(Error::LockLost { status });
        }
        let opened = OpenedFile {
            handle: state.handle.clone(),
            stateid: state.open_stateid,
        };
        let result = match self.unlock_opened(&state).await {
            Ok(_) if self.minor_version == 0 => {
                self.release_lock_owner(state.owner).await.map(|_| ())
            }
            Ok(stateid) => self.free_stateid(stateid).await,
            Err(err) => Err(err),
        };
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Releases server-side state associated with a stateid.
    ///
    /// # Errors
    ///
    /// Returns an error if the server rejects the identifier or the operation is
    /// unavailable for the negotiated minor version.
    pub async fn free_stateid(&mut self, stateid: StateId) -> Result<()> {
        let response = self.compound(vec![Operation::FreeStateId(stateid)]).await?;
        self.ensure_status(response, "FREE_STATEID")
    }

    /// Tests a single NFSv4 stateid and returns its server-reported status. Per-state
    /// errors appear in the returned status.
    ///
    /// # Errors
    ///
    /// Returns an error if the TEST_STATEID request fails or the response has an
    /// unexpected number of statuses.
    pub async fn test_stateid(&mut self, stateid: StateId) -> Result<Status> {
        let mut statuses = self.test_stateids(&[stateid]).await?;
        statuses
            .pop()
            .ok_or_else(|| Error::Protocol("TEST_STATEID returned no status".into()))
    }

    /// Tests NFSv4 stateids and returns one status per requested stateid. Per-state
    /// errors appear in the returned status.
    ///
    /// # Errors
    ///
    /// Returns an error if the TEST_STATEID request fails or the response has an
    /// unexpected number of statuses.
    pub async fn test_stateids(&mut self, stateids: &[StateId]) -> Result<Vec<Status>> {
        if stateids.is_empty() {
            return Ok(Vec::new());
        }
        validate_stateid_batch_len(stateids.len())?;
        let response = self
            .compound(vec![Operation::TestStateIds(stateids.to_vec())])
            .await?;
        response_test_stateids(&response, stateids.len())
    }

    /// Releases an NFSv4.0 lock owner when the server no longer tracks locks for it.
    ///
    /// NFSv4.1 and later prohibit RELEASE_LOCKOWNER. Use `free_stateid` instead.
    ///
    /// Returns `Ok(false)` when the server reports `NFS4ERR_LOCKS_HELD`.
    ///
    /// # Errors
    ///
    /// Returns an error if the server rejects the identifier or the operation is
    /// unavailable for the negotiated minor version.
    pub async fn release_lock_owner(&mut self, owner: impl Into<Vec<u8>>) -> Result<bool> {
        if self.minor_version != 0 {
            return Err(Error::nfsv4("RELEASE_LOCKOWNER", Status::NotSupported));
        }
        let owner = owner.into();
        validate_lock_owner(&owner)?;
        let response = self
            .compound_status(vec![Operation::ReleaseLockOwner(LockOwner {
                client_id: self.client_id,
                owner,
            })])
            .await?;
        response_release_lock_owner(&response)
    }

    /// Sends NFSv4.2 I/O advice for a byte range.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn io_advise(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
        hints: &[IoAdviceType],
    ) -> Result<IoAdviseResult> {
        require_minor_version("IO_ADVISE", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let opened = self
            .open(path, io_advice_share_access(hints), OpenHow::NoCreate)
            .await?;
        let result = self.io_advise_opened(&opened, offset, count, hints).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Reads an entire file into memory. For large values use
    /// [`Self::read_to_writer`].
    ///
    /// # Errors
    ///
    /// Returns an error if the object cannot be accessed or a read fails before EOF.
    pub async fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let result = self.read_opened_to_end(&opened).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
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
    /// # async fn example(client: &mut nfs::v4::tokio::Client) -> nfs::Result<()> {
    /// let mut out = tokio::io::sink();
    /// let bytes = client.read_to_writer("/export/report.pdf", &mut out).await?;
    /// println!("Read {bytes} bytes");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn read_to_writer<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        path: &str,
        writer: &mut W,
    ) -> Result<u64> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let result = self.read_opened_to_writer(&opened, writer).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Streams up to `count` bytes from `offset` in the file. EOF can shorten the
    /// transfer. Returns the byte count. The caller is responsible for flushing the
    /// writer.
    ///
    /// # Errors
    ///
    /// Propagates remote read and local writer failures. The writer may already
    /// contain a prefix of the data.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(client: &mut nfs::v4::tokio::Client) -> nfs::Result<()> {
    /// let mut prefix = Vec::new();
    /// let copied = client.read_range_to_writer("/export/report.pdf", 0, 512, &mut prefix).await?;
    /// assert_eq!(copied as usize, prefix.len());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn read_range_to_writer<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
        writer: &mut W,
    ) -> Result<u64> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let result = self
            .read_opened_range_to_writer(&opened, offset, count, writer)
            .await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Reads up to `count` bytes starting at `offset` in the file. Reaching EOF can
    /// produce a shorter vector, including an empty one.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup or a read fails, or advancing the offset overflows.
    pub async fn read_range(&mut self, path: &str, offset: u64, count: u64) -> Result<Vec<u8>> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let result = self.read_opened_range_vec(&opened, offset, count).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Reads up to `count` bytes starting at `offset` in the file. Reaching EOF can
    /// produce a shorter vector, including an empty one.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup or a read fails, or advancing the offset overflows.
    pub async fn read_at(&mut self, path: &str, offset: u64, count: u32) -> Result<Vec<u8>> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let result = self.read_opened_range(&opened, offset, count).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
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
    /// # async fn example(client: &mut nfs::v4::tokio::Client) -> nfs::Result<()> {
    /// let signature = client.read_exact_at("/export/report.pdf", 0, 5).await?;
    /// assert_eq!(signature, b"%PDF-");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn read_exact_at(&mut self, path: &str, offset: u64, count: u32) -> Result<Vec<u8>> {
        let data = self.read_at(path, offset, count).await?;
        if data.len() != count as usize {
            return Err(Error::Protocol(format!(
                "NFSv4 READ returned {} bytes before EOF; expected {count}",
                data.len()
            )));
        }
        Ok(data)
    }

    /// Executes an NFSv4.2 `READ_PLUS` for a byte range. The response can describe
    /// sparse holes alongside data.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn read_plus(
        &mut self,
        path: &str,
        offset: u64,
        count: u32,
    ) -> Result<ReadPlusResult> {
        require_minor_version("READ_PLUS", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let result = self.read_plus_opened(&opened, offset, count).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Executes an NFSv4.2 SEEK operation.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn seek(&mut self, path: &str, offset: u64, what: SeekContent) -> Result<SeekResult> {
        require_minor_version("SEEK", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let result = self.seek_opened(&opened, offset, what).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Finds the next data offset at or after `offset`. Returns `None` when the server
    /// reports EOF.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn seek_data(&mut self, path: &str, offset: u64) -> Result<Option<u64>> {
        self.seek(path, offset, SeekContent::Data)
            .await
            .map(SeekResult::found_offset)
    }

    /// Finds the next hole offset at or after `offset`. Returns `None` when the server
    /// reports EOF.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn seek_hole(&mut self, path: &str, offset: u64) -> Result<Option<u64>> {
        self.seek(path, offset, SeekContent::Hole)
            .await
            .map(SeekResult::found_offset)
    }

    /// Reads the target of a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the entry is not a symbolic link.
    pub async fn read_link(&mut self, path: &str) -> Result<String> {
        let response = self
            .compound(path_ops(path, vec![Operation::ReadLink])?)
            .await?;
        response_readlink(&response)
    }

    async fn read_opened_to_end(&mut self, opened: &OpenedFile) -> Result<Vec<u8>> {
        let mut offset = 0;
        let mut out = Vec::new();
        loop {
            let (eof, data) = self.read_opened_at(opened, offset, self.read_size).await?;
            if data.is_empty() {
                return Ok(out);
            }
            advance_offset(&mut offset, data.len(), "NFSv4 READ")?;
            out.extend_from_slice(&data);
            if eof {
                return Ok(out);
            }
        }
    }

    async fn read_opened_to_writer<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        opened: &OpenedFile,
        writer: &mut W,
    ) -> Result<u64> {
        let mut offset = 0;
        let mut total = 0;
        loop {
            let (eof, data) = self.read_opened_at(opened, offset, self.read_size).await?;
            if data.is_empty() {
                return Ok(total);
            }
            writer.write_all(&data).await?;
            advance_offset(&mut offset, data.len(), "NFSv4 READ")?;
            advance_offset(&mut total, data.len(), "NFSv4 READ total")?;
            if eof {
                return Ok(total);
            }
        }
    }

    async fn read_opened_range(
        &mut self,
        opened: &OpenedFile,
        offset: u64,
        count: u32,
    ) -> Result<Vec<u8>> {
        self.read_opened_range_vec(opened, offset, u64::from(count))
            .await
    }

    async fn read_opened_range_vec(
        &mut self,
        opened: &OpenedFile,
        offset: u64,
        count: u64,
    ) -> Result<Vec<u8>> {
        let capacity = usize::try_from(count).unwrap_or(usize::MAX);
        let mut out = Vec::with_capacity(capacity.min(self.read_size as usize));
        self.read_opened_range_to_writer(opened, offset, count, &mut out)
            .await?;
        Ok(out)
    }

    async fn read_opened_range_to_writer<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        opened: &OpenedFile,
        mut offset: u64,
        mut remaining: u64,
        writer: &mut W,
    ) -> Result<u64> {
        let mut total = 0;
        while remaining > 0 {
            let request = u64::from(self.read_size).min(remaining) as u32;
            let (eof, data) = self.read_opened_at(opened, offset, request).await?;
            if data.is_empty() {
                return Ok(total);
            }
            writer.write_all(&data).await?;
            advance_offset(&mut offset, data.len(), "NFSv4 READ")?;
            advance_offset(&mut total, data.len(), "NFSv4 READ total")?;
            remaining -= data.len() as u64;
            if eof {
                return Ok(total);
            }
        }
        Ok(total)
    }

    /// Replaces or creates a file with `data`. The destination is truncated before the
    /// first write. Use [`Self::write_atomic`] to publish a replacement by rename.
    ///
    /// # Errors
    ///
    /// Propagates remote I/O failures. A failure or cancellation may leave an empty or
    /// partially written destination.
    pub async fn write(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_with_mode(path, data, 0o644).await
    }

    /// Replaces or creates a file with an explicit mode when created. The destination
    /// is truncated before the first write. Use [`Self::write_atomic`] to publish a
    /// replacement by rename.
    ///
    /// # Errors
    ///
    /// Propagates remote I/O failures. A failure or cancellation may leave an empty or
    /// partially written destination.
    pub async fn write_with_mode(&mut self, path: &str, data: &[u8], mode: u32) -> Result<()> {
        let opened = self
            .open(
                path,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Unchecked(Fattr::mode(mode)),
            )
            .await?;
        let result = match self.set_opened_size(&opened, 0).await {
            Ok(()) => self.write_opened_at(&opened, 0, data).await,
            Err(err) => Err(err),
        };
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Replaces or creates a file by streaming from a local reader. The destination is
    /// truncated before the first write. Use [`Self::write_atomic_from_reader`] to
    /// publish a replacement by rename. Returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Propagates reader and remote I/O failures. A failure or cancellation may leave
    /// an empty or partially written destination.
    pub async fn write_from_reader<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
        self.write_from_reader_with_mode(path, reader, 0o644).await
    }

    /// Replaces or creates a file from a reader with an explicit mode when created.
    /// The destination is truncated before the first write. Use
    /// [`Self::write_atomic_from_reader`] to publish a replacement by rename. Returns
    /// the number of bytes written.
    ///
    /// # Errors
    ///
    /// Propagates reader and remote I/O failures. A failure or cancellation may leave
    /// an empty or partially written destination.
    pub async fn write_from_reader_with_mode<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
        mode: u32,
    ) -> Result<u64> {
        let opened = self
            .open(
                path,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Unchecked(Fattr::mode(mode)),
            )
            .await?;
        let result = match self.set_opened_size(&opened, 0).await {
            Ok(()) => self.write_opened_from_reader(&opened, reader).await,
            Err(err) => Err(err),
        };
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Writes a file through a temporary sibling and renames it into place. The rename
    /// replaces the directory entry. Existing handles still identify the original
    /// object.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(client: &mut nfs::v4::tokio::Client) -> nfs::Result<()> {
    /// client.write_atomic("/export/config.txt", b"enabled=true").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_atomic_with_mode(path, data, 0o644).await
    }

    /// Atomic write with an explicit mode for the temporary file. The rename replaces
    /// the directory entry. Existing handles still identify the original object.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn write_atomic_with_mode(
        &mut self,
        path: &str,
        data: &[u8],
        mode: u32,
    ) -> Result<()> {
        let temp = temporary_sibling_path(path)?;
        let mut created = false;

        let result = match self
            .open_temp(
                &temp,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Guarded(Fattr::mode(mode)),
            )
            .await
        {
            Ok(opened) => {
                created = true;
                let write_result = self.write_opened_at(&opened, 0, data).await;
                let close_result = self.close(opened).await;
                match finish_with_close(write_result, close_result) {
                    Ok(()) => self.rename(&temp, path).await,
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };

        self.finish_with_temp_cleanup(
            result,
            created,
            &temp,
            "cleanup REMOVE after failed atomic write",
        )
        .await
    }

    /// Atomic write by streaming from a local reader. The rename replaces the
    /// directory entry. Existing handles still identify the original object. Returns
    /// the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn write_atomic_from_reader<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
        self.write_atomic_from_reader_with_mode(path, reader, 0o644)
            .await
    }

    /// Atomic reader-based write with an explicit mode for the temporary file. The
    /// rename replaces the directory entry. Existing handles still identify the
    /// original object. Returns the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn write_atomic_from_reader_with_mode<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
        mode: u32,
    ) -> Result<u64> {
        let temp = temporary_sibling_path(path)?;
        let mut created = false;

        let result = match self
            .open_temp(
                &temp,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Guarded(Fattr::mode(mode)),
            )
            .await
        {
            Ok(opened) => {
                created = true;
                let write_result = self.write_opened_from_reader(&opened, reader).await;
                let close_result = self.close(opened).await;
                match finish_with_close(write_result, close_result) {
                    Ok(written) => match self.rename(&temp, path).await {
                        Ok(()) => Ok(written),
                        Err(err) => Err(err),
                    },
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };

        self.finish_with_temp_cleanup(
            result,
            created,
            &temp,
            "cleanup REMOVE after failed atomic reader write",
        )
        .await
    }

    /// Appends bytes to an existing file and returns bytes written. The size check and
    /// write are separate. Concurrent writers can overwrite each other. Coordinate
    /// writers with [`Self::append_locked`].
    ///
    /// # Errors
    ///
    /// Returns an error for a missing destination, failed size query or transfer
    /// failure. A partial append can remain visible.
    pub async fn append(&mut self, path: &str, data: &[u8]) -> Result<u64> {
        let offset = self.metadata(path).await?.size.ok_or_else(|| {
            Error::Protocol("NFSv4 size attribute is required for append".to_owned())
        })?;
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await?;
        let result = match self.write_opened_at(&opened, offset, data).await {
            Ok(()) => {
                let mut written = 0;
                advance_offset(&mut written, data.len(), "NFSv4 APPEND").map(|()| written)
            }
            Err(err) => Err(err),
        };
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Appends bytes from a local reader and returns bytes written. The size check and
    /// write are separate. Concurrent writers can overwrite each other. Coordinate
    /// writers with [`Self::append_locked`].
    ///
    /// # Errors
    ///
    /// Returns an error for a missing destination, failed size query or transfer
    /// failure. A partial append can remain visible.
    pub async fn append_from_reader<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
        let offset = self.metadata(path).await?.size.ok_or_else(|| {
            Error::Protocol("NFSv4 size attribute is required for append".to_owned())
        })?;
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await?;
        let result = self
            .write_opened_from_reader_at(&opened, offset, reader)
            .await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Truncates or extends a file to `size` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination does not exist or its size cannot be
    /// changed.
    pub async fn truncate(&mut self, path: &str, size: u64) -> Result<()> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await?;
        let result = self.set_opened_size(&opened, size).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Allocates storage for a byte range when supported by the server.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn allocate(&mut self, path: &str, offset: u64, length: u64) -> Result<()> {
        self.update_allocation(path, offset, length, SpaceOp::Allocate)
            .await
    }

    /// Deallocates storage for a byte range when supported by the server. The server
    /// may reclaim storage for this region. Reads of a punched hole return zeros.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn deallocate(&mut self, path: &str, offset: u64, length: u64) -> Result<()> {
        self.update_allocation(path, offset, length, SpaceOp::Deallocate)
            .await
    }

    /// Executes an NFSv4.2 `WRITE_SAME` operation.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn write_same(&mut self, path: &str, block: AppDataBlock) -> Result<WriteResponse> {
        self.write_same_with_stability(path, block, StableHow::FileSync)
            .await
    }

    /// Executes an NFSv4.2 `WRITE_SAME` operation with explicit stability.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn write_same_with_stability(
        &mut self,
        path: &str,
        block: AppDataBlock,
        stable: StableHow,
    ) -> Result<WriteResponse> {
        require_minor_version("WRITE_SAME", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await?;
        let result = self.write_same_opened(&opened, block, stable).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Reads the ordered legacy ACL, including both access and audit entries.
    ///
    /// # Errors
    ///
    /// Fails on a denied request, missing ACL or malformed response.
    pub async fn get_acl(&mut self, path: &str) -> Result<Vec<NfsAce>> {
        self.getattr_values(path, Bitmap::from_known_attrs(&[FATTR4_ACL]))
            .await?
            .parse_acl()
    }

    /// Replaces the entire legacy ACL. This also affects the audit entries
    /// on servers supporting split ACLs. Use `set_dacl` to preserve them.
    ///
    /// # Errors
    ///
    /// Fails on invalid entries, unsupported ACLs or a denied update.
    pub async fn set_acl(&mut self, path: &str, entries: &[NfsAce]) -> Result<()> {
        self.apply_attrs(path, Fattr::from_acl(entries)?).await
    }

    /// Reads both discretionary and system ACLs in one NFSv4.1+ request.
    /// Use `get_dacl` alone if the server does not expose audit entries.
    ///
    /// # Errors
    ///
    /// Fails if either ACL is missing, access is denied, the reply is
    /// malformed or NFSv4.0 was negotiated.
    pub async fn get_acl_attributes(&mut self, path: &str) -> Result<AclAttributes> {
        require_minor_version("DACL and SACL", self.minor_version, 1)?;
        let ids = &[FATTR4_DACL, FATTR4_SACL];
        self.getattr_values(path, Bitmap::from_known_attrs(ids))
            .await?
            .parse_acl_parts(ids)
    }

    /// Replaces the selected ACL components in one NFSv4.1+ SETATTR.
    /// Omitted components are left alone. An empty update sends no RPC.
    ///
    /// # Errors
    ///
    /// Fails on invalid ACLs, a denied update or missing protocol support.
    pub async fn set_acl_attributes(&mut self, path: &str, attrs: &AclAttributes) -> Result<()> {
        if attrs.dacl.is_none() && attrs.sacl.is_none() {
            return Ok(());
        }
        require_minor_version("DACL and SACL", self.minor_version, 1)?;
        self.apply_attrs(path, Fattr::from_acl_attributes(attrs)?)
            .await
    }

    /// Reads the discretionary ACL, including its inheritance flags.
    ///
    /// # Errors
    ///
    /// Fails on NFSv4.0, denied access, an omitted ACL or a malformed reply.
    pub async fn get_dacl(&mut self, path: &str) -> Result<NfsAcl> {
        require_minor_version("DACL", self.minor_version, 1)?;
        self.getattr_values(path, Bitmap::from_known_attrs(&[FATTR4_DACL]))
            .await?
            .parse_acl_component(FATTR4_DACL)
    }

    /// Replaces the discretionary ACL while preserving the system ACL.
    ///
    /// # Errors
    ///
    /// Fails on NFSv4.0, invalid entries, unsupported ACLs or a denied update.
    pub async fn set_dacl(&mut self, path: &str, acl: &NfsAcl) -> Result<()> {
        require_minor_version("DACL", self.minor_version, 1)?;
        self.apply_attrs(path, super::acl::encode_components(Some(acl), None)?)
            .await
    }

    /// Reads the system ACL, including its inheritance flags.
    ///
    /// # Errors
    ///
    /// Fails on NFSv4.0, denied access, an omitted ACL or a malformed reply.
    pub async fn get_sacl(&mut self, path: &str) -> Result<NfsAcl> {
        require_minor_version("SACL", self.minor_version, 1)?;
        self.getattr_values(path, Bitmap::from_known_attrs(&[FATTR4_SACL]))
            .await?
            .parse_acl_component(FATTR4_SACL)
    }

    /// Replaces the system ACL while preserving the discretionary ACL.
    ///
    /// # Errors
    ///
    /// Fails on NFSv4.0, invalid entries, unsupported ACLs or a denied update.
    pub async fn set_sacl(&mut self, path: &str, acl: &NfsAcl) -> Result<()> {
        require_minor_version("SACL", self.minor_version, 1)?;
        self.apply_attrs(path, super::acl::encode_components(None, Some(acl))?)
            .await
    }

    /// Applies NFSv4 attributes to a path.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change. The server may already have applied some attributes.
    pub async fn setattr(&mut self, path: &str, attrs: &SetAttrs) -> Result<()> {
        self.apply_attrs(path, Fattr::from_set_attrs(attrs)?).await
    }

    async fn apply_attrs(&mut self, path: &str, attrs: Fattr) -> Result<()> {
        if attrs.attrmask.is_empty() {
            return Ok(());
        }
        if attrs_require_open_state(&attrs) {
            let opened = self
                .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
                .await?;
            let result = self.set_opened_attrs(&opened, attrs).await;
            let close_result = self.close(opened).await;
            return finish_with_close(result, close_result);
        }
        let response = self
            .compound(path_ops(
                path,
                vec![Operation::SetAttr {
                    stateid: StateId::anonymous(),
                    attrs,
                }],
            )?)
            .await?;
        self.ensure_status(response, "SETATTR")
    }

    /// Sets POSIX mode bits when the server supports the mode attribute.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_mode(&mut self, path: &str, mode: u32) -> Result<()> {
        self.setattr(path, &SetAttrs::mode(mode)).await
    }

    /// Sets the owner string.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_owner(&mut self, path: &str, owner: impl Into<String>) -> Result<()> {
        self.setattr(path, &SetAttrs::owner(owner)).await
    }

    /// Sets the owner group string.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_owner_group(
        &mut self,
        path: &str,
        owner_group: impl Into<String>,
    ) -> Result<()> {
        self.setattr(path, &SetAttrs::owner_group(owner_group))
            .await
    }

    /// Sets owner and owner group strings.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_ownership(
        &mut self,
        path: &str,
        owner: impl Into<String>,
        owner_group: impl Into<String>,
    ) -> Result<()> {
        self.setattr(path, &SetAttrs::ownership(owner, owner_group))
            .await
    }

    /// Sets access and modification times. Omitted times are left unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_times(
        &mut self,
        path: &str,
        access_time: Option<NfsTime>,
        modify_time: Option<NfsTime>,
    ) -> Result<()> {
        self.setattr(path, &SetAttrs::times(access_time, modify_time))
            .await
    }

    /// Updates access and modification times to the server time. The path must already
    /// exist.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn touch(&mut self, path: &str) -> Result<()> {
        self.setattr(path, &SetAttrs::touch()).await
    }

    /// Writes bytes at `offset`. The destination must exist. Data outside the written
    /// range is preserved.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination cannot be opened or a write fails. Earlier
    /// chunks may already be visible.
    pub async fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await?;
        let result = self.write_opened_at(&opened, offset, data).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Copies a file, replacing or creating the destination. Streams data through this
    /// client and returns the byte count. The destination is truncated before copying.
    ///
    /// # Errors
    ///
    /// Rejects identical source and destination paths. A read or write error can leave
    /// a partial destination.
    pub async fn copy(&mut self, from: &str, to: &str) -> Result<u64> {
        if path_components(from)? == path_components(to)? {
            return Err(Error::Protocol(
                "copy source and destination must differ".to_owned(),
            ));
        }
        let mode = self.metadata(from).await?.mode.unwrap_or(0o644) & 0o7777;
        let source = self
            .open(from, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let target = match self
            .open(
                to,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Unchecked(Fattr::mode(mode)),
            )
            .await
        {
            Ok(target) => target,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "cleanup CLOSE source after failed target OPEN",
                    self.close(source).await,
                ));
            }
        };

        if let Err(error) = ensure_distinct_copy_handles(&source.handle, &target.handle) {
            let target_close = self.close(target).await;
            let source_close = self.close(source).await;
            return Err(cleanup_error(
                error,
                "cleanup CLOSE after rejected same-file copy",
                target_close.and(source_close),
            ));
        }

        let result = match self.set_opened_size(&target, 0).await {
            Ok(()) => self.copy_opened(&source, &target).await,
            Err(err) => Err(err),
        };
        let target_close = self.close(target).await;
        let source_close = self.close(source).await;
        let close_result = target_close.and(source_close);
        match result {
            Ok(copied) => {
                close_result?;
                Ok(copied)
            }
            Err(err) => Err(cleanup_error(
                err,
                "cleanup CLOSE after failed COPY",
                close_result,
            )),
        }
    }

    /// Copies through a temporary sibling and renames it into place. The rename
    /// replaces the directory entry. Existing handles still identify the original
    /// object. Returns the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn copy_atomic(&mut self, from: &str, to: &str) -> Result<u64> {
        if path_components(from)? == path_components(to)? {
            return Err(Error::Protocol(
                "copy source and destination must differ".to_owned(),
            ));
        }
        let mode = self.metadata(from).await?.mode.unwrap_or(0o644) & 0o7777;
        let temp = temporary_sibling_path(to)?;
        let source = self
            .open(from, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let target = match self
            .open_temp(
                &temp,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Guarded(Fattr::mode(mode)),
            )
            .await
        {
            Ok(target) => target,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "cleanup CLOSE source after failed atomic target OPEN",
                    self.close(source).await,
                ));
            }
        };

        let copy_result = self.copy_opened(&source, &target).await;
        let target_close = self.close(target).await;
        let source_close = self.close(source).await;
        let close_result = target_close.and(source_close);
        let result = match copy_result {
            Ok(copied) => {
                close_result?;
                match self.rename(&temp, to).await {
                    Ok(()) => Ok(copied),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(cleanup_error(
                err,
                "cleanup CLOSE after failed atomic COPY",
                close_result,
            )),
        };

        self.finish_with_temp_cleanup(
            result,
            true,
            &temp,
            "cleanup REMOVE after failed atomic copy",
        )
        .await
    }

    /// Starts an NFSv4.2 server-side `COPY` for a byte range.
    ///
    /// The destination file must already exist. When the returned [`CopyResult`]
    /// contains a write response with a callback id, the server accepted an
    /// asynchronous offload. Use [`Client::offload_status`] or
    /// [`Client::offload_cancel`] with that stateid.
    ///
    /// On NFSv4.2, a zero count succeeds without submitting a copy. This differs from
    /// [`Self::copy_from`], where zero requests the rest of the source.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2 and distinct source and destination files. Opening either file
    /// or starting the transfer may fail.
    pub async fn copy_range_offload(
        &mut self,
        from: &str,
        to: &str,
        src_offset: u64,
        dst_offset: u64,
        count: u64,
    ) -> Result<CopyResult> {
        self.copy_range_offload_with_options(
            from,
            to,
            src_offset,
            dst_offset,
            count,
            false,
            true,
            Vec::new(),
        )
        .await
    }

    /// Starts an NFSv4.2 server-side `COPY` with explicit COPY options.
    ///
    /// `source_servers` must be empty for this path-based same-server API. For
    /// inter-server copy, use [`Client::copy_notify`] and [`Client::copy_from`].
    /// Asynchronous requests require `managed_offloads(true)`. Retained OPENs are
    /// released by `offload_status`, `offload_cancel`, or shutdown.
    ///
    /// On NFSv4.2, a zero count succeeds without submitting a copy. This differs from
    /// [`Self::copy_from`], where zero requests the rest of the source.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2 and distinct source and destination files. Opening either file
    /// or starting the transfer may fail.
    #[allow(clippy::too_many_arguments)]
    pub async fn copy_range_offload_with_options(
        &mut self,
        from: &str,
        to: &str,
        src_offset: u64,
        dst_offset: u64,
        count: u64,
        consecutive: bool,
        synchronous: bool,
        source_servers: Vec<NetLoc>,
    ) -> Result<CopyResult> {
        require_minor_version("COPY", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        if count == 0 {
            return Ok(CopyResult {
                response: None,
                requirements: None,
            });
        }
        if source_servers.len() > NFS4_MAX_NETLOCATIONS {
            return Err(Error::Protocol(format!(
                "NFSv4 COPY source server count {} exceeds maximum {NFS4_MAX_NETLOCATIONS}",
                source_servers.len()
            )));
        }

        if !source_servers.is_empty() {
            return Err(Error::Protocol(
                "use copy_from with the remote filehandle and COPY_NOTIFY authorization".into(),
            ));
        }
        if !synchronous && self.delegations.is_none() {
            return Err(Error::Protocol(
                "asynchronous COPY requires managed_offloads(true)".into(),
            ));
        }
        self.reserve_copy_task()?;
        let source = self
            .open_with_owner(
                from,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                default_open_owner(&self.builder.host),
            )
            .await?;
        let target = match self
            .open_with_owner(
                to,
                OPEN4_SHARE_ACCESS_WRITE,
                OpenHow::NoCreate,
                default_open_owner(&self.builder.host),
            )
            .await
        {
            Ok(target) => target,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "cleanup CLOSE source after failed offload target OPEN",
                    self.close(source).await,
                ));
            }
        };

        if let Err(error) = ensure_distinct_copy_handles(&source.handle, &target.handle) {
            let target_close = self.close(target).await;
            let source_close = self.close(source).await;
            return Err(cleanup_error(
                error,
                "cleanup CLOSE after rejected same-file offload copy",
                target_close.and(source_close),
            ));
        }

        let preparing = if let Some(runtime) = &self.delegations {
            match runtime.prepare_offload(&target.handle) {
                Ok(preparing) => Some(preparing),
                Err(error) => {
                    return Err(cleanup_error(
                        error,
                        "close COPY files",
                        self.close_copy_opens(vec![source, target]).await,
                    ));
                }
            }
        } else {
            None
        };
        let result = self
            .copy_opened_range_offload(
                &source,
                &target,
                CopyOffloadOptions {
                    src_offset,
                    dst_offset,
                    count,
                    consecutive,
                    synchronous,
                    source_servers,
                },
            )
            .await;
        let result = self.finish_copy_start(result, vec![source, target]).await;
        drop(preparing);
        result
    }

    /// Authorizes the configured destination to read this source file. The source OPEN
    /// remains held until `offload_cancel` or client shutdown. Enable
    /// `automatic_lease_renewal(true)` for long copies while this source client would
    /// otherwise be idle.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the source server refuses authorization
    /// or cannot retain the required state.
    pub async fn copy_notify(
        &mut self,
        source: &str,
        destination_server: NetLoc,
    ) -> Result<CopyNotifyResult> {
        require_minor_version("COPY_NOTIFY", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let handle = self.file_handle(source).await?;
        let existing = self
            .offloads
            .iter()
            .find(|(_, task)| {
                task.handle == handle && task.notification.as_ref() == Some(&destination_server)
            })
            .and_then(|(key, task)| task.opens.first().map(|opened| (*key, opened.clone())));
        if let Some((previous, opened)) = existing {
            let renewed = self.copy_notify_opened(&opened, destination_server).await?;
            let mut task = self
                .offloads
                .remove(&previous)
                .expect("owned authorization");
            task.stateid = renewed.stateid;
            self.offloads.insert(renewed.stateid.other, task);
            return Ok(renewed);
        }
        self.reserve_copy_task()?;
        let opened = self
            .open_with_owner(
                source,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                default_open_owner(&self.builder.host),
            )
            .await?;
        match self
            .copy_notify_opened(&opened, destination_server.clone())
            .await
        {
            Ok(notify) => {
                self.offloads.insert(
                    notify.stateid.other,
                    CopyTask {
                        handle: opened.handle.clone(),
                        stateid: notify.stateid,
                        opens: vec![opened],
                        complete: None,
                        notification: Some(destination_server),
                    },
                );
                Ok(notify)
            }
            Err(error) => Err(cleanup_error(
                error,
                "close rejected COPY_NOTIFY source",
                self.close(opened).await,
            )),
        }
    }

    /// Authorizes a source using an existing OPEN/LOCK stateid owned by this client.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the source server refuses authorization
    /// or cannot retain the required state.
    pub async fn copy_notify_with_stateid(
        &mut self,
        source: &str,
        stateid: StateId,
        destination_server: NetLoc,
    ) -> Result<CopyNotifyResult> {
        require_minor_version("COPY_NOTIFY", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        self.reserve_copy_task()?;
        let response = self
            .compound(path_ops(
                source,
                vec![
                    Operation::GetFh,
                    Operation::CopyNotify(CopyNotifyArgs {
                        src_stateid: stateid,
                        destination_server: destination_server.clone(),
                    }),
                ],
            )?)
            .await?;
        let handle = response_getfh(&response)?;
        let notify = response_copy_notify(&response)?;
        self.offloads
            .entry(notify.stateid.other)
            .or_insert(CopyTask {
                handle,
                stateid: notify.stateid,
                opens: Vec::new(),
                complete: None,
                notification: Some(destination_server),
            });
        Ok(notify)
    }

    /// Copies from a source-server filehandle authorized by COPY_NOTIFY. Enable
    /// `managed_offloads(true)` on this destination client. A server requiring
    /// asynchronous execution is retried with that requirement relaxed. `count == 0`
    /// means through source EOF. The destination must already exist.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2, managed callbacks and a notification containing source
    /// locations. Authorization or transfer setup can fail on either server.
    #[allow(clippy::too_many_arguments)]
    pub async fn copy_from(
        &mut self,
        source: &FileHandle,
        notification: &CopyNotifyResult,
        destination: &str,
        source_offset: u64,
        destination_offset: u64,
        count: u64,
    ) -> Result<CopyResult> {
        require_minor_version("COPY", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        self.reserve_copy_task()?;
        if notification.source_servers.is_empty()
            || notification.source_servers.len() > NFS4_MAX_NETLOCATIONS
        {
            return Err(Error::Protocol(
                "COPY_NOTIFY must supply bounded source locations".into(),
            ));
        }
        if self.delegations.is_none() {
            return Err(Error::Protocol(
                "interserver COPY requires managed_offloads(true)".into(),
            ));
        }
        let target = self
            .open_with_owner(
                destination,
                OPEN4_SHARE_ACCESS_WRITE,
                OpenHow::NoCreate,
                default_open_owner(&self.builder.host),
            )
            .await?;
        let preparing = match self
            .delegations
            .as_ref()
            .unwrap()
            .prepare_offload(&target.handle)
        {
            Ok(preparing) => preparing,
            Err(error) => {
                return Err(cleanup_error(
                    error,
                    "close COPY target",
                    self.close(target).await,
                ));
            }
        };
        let remote = OpenedFile {
            handle: source.clone(),
            stateid: notification.stateid,
        };
        let mut result = self
            .copy_opened_range_offload(
                &remote,
                &target,
                CopyOffloadOptions {
                    src_offset: source_offset,
                    dst_offset: destination_offset,
                    count,
                    consecutive: true,
                    synchronous: true,
                    source_servers: notification.source_servers.clone(),
                },
            )
            .await;
        if matches!(
            &result,
            Err(Error::NfsV4 {
                status: Status::OffloadNoReqs,
                ..
            })
        ) {
            result = self
                .copy_opened_range_offload(
                    &remote,
                    &target,
                    CopyOffloadOptions {
                        src_offset: source_offset,
                        dst_offset: destination_offset,
                        count,
                        consecutive: true,
                        synchronous: false,
                        source_servers: notification.source_servers.clone(),
                    },
                )
                .await;
        }
        let result = self.finish_copy_start(result, vec![target]).await;
        drop(preparing);
        result
    }

    /// Returns a CB_OFFLOAD completion verified through the authenticated control
    /// connection, without making a foreground RPC. Call `offload_status` or
    /// `offload_cancel` to release the held OPEN files.
    pub fn offload_completion(&self, stateid: StateId) -> Option<OffloadStatusResult> {
        let task = self
            .offloads
            .get(&stateid.other)
            .filter(|task| task.stateid == stateid)?;
        self.delegations
            .as_ref()?
            .offload_result(&task.handle, stateid)
    }

    /// Polls a task started by this client, including completions already delivered by
    /// CB_OFFLOAD. The correct destination filehandle is included. A terminal status
    /// releases matching retained OPENs. Inspect the completion status to determine
    /// whether the copy succeeded.
    ///
    /// # Errors
    ///
    /// An unknown state ID returns an error. Use [`Self::offload_status_for`] with an
    /// explicit filehandle for an untracked task. Server and cleanup errors are
    /// propagated.
    pub async fn offload_status(&mut self, stateid: StateId) -> Result<OffloadStatusResult> {
        let task = self
            .offloads
            .get(&stateid.other)
            .filter(|t| t.stateid == stateid)
            .ok_or_else(|| {
                Error::Protocol(
                    "unknown COPY stateid; use offload_status_for with its filehandle".into(),
                )
            })?;
        if let Some(result) = task.complete {
            return Ok(result);
        }
        let handle = task.handle.clone();
        self.offload_status_for(&handle, stateid).await
    }

    /// Polls an explicit FH/stateid pair, for callers using raw COPY compounds. A
    /// terminal status releases matching retained OPENs. Inspect the completion status
    /// to determine whether the copy succeeded.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Reports a rejected filehandle or state ID and failures
    /// closing retained files.
    pub async fn offload_status_for(
        &mut self,
        handle: &FileHandle,
        stateid: StateId,
    ) -> Result<OffloadStatusResult> {
        require_minor_version("OFFLOAD_STATUS", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let cached = self
            .delegations
            .as_ref()
            .and_then(|r| r.offload_result(handle, stateid));
        let result = if let Some(result) = cached {
            result
        } else {
            let response = self
                .compound(vec![
                    Operation::PutFh(handle.clone()),
                    Operation::OffloadStatus(stateid),
                ])
                .await;
            match response {
                Ok(response) => response_offload_status(&response)?,
                Err(error) => match self
                    .delegations
                    .as_ref()
                    .and_then(|r| r.offload_result(handle, stateid))
                {
                    Some(result) => result,
                    None => return Err(error),
                },
            }
        };
        if result.complete.is_some() {
            let opens = if let Some(task) = self.offloads.get_mut(&stateid.other)
                && task.stateid == stateid
                && task.handle == *handle
            {
                task.complete = Some(result);
                std::mem::take(&mut task.opens)
            } else {
                Vec::new()
            };
            self.close_copy_opens(opens).await?;
        }
        Ok(result)
    }

    /// Stops a copy or revokes COPY_NOTIFY authorization and releases retained OPENs.
    /// Already copied data may remain in the destination.
    ///
    /// # Errors
    ///
    /// An unknown state ID returns an error. Use [`Self::offload_cancel_for`] with an
    /// explicit filehandle for an untracked task. Server and cleanup errors are
    /// propagated.
    pub async fn offload_cancel(&mut self, stateid: StateId) -> Result<()> {
        let handle = self
            .offloads
            .get(&stateid.other)
            .filter(|t| t.stateid == stateid)
            .map(|t| t.handle.clone())
            .ok_or_else(|| {
                Error::Protocol(
                    "unknown COPY stateid; use offload_cancel_for with its filehandle".into(),
                )
            })?;
        self.offload_cancel_for(&handle, stateid).await
    }

    /// Cancels an explicit source or destination FH/stateid pair. Already copied data
    /// may remain in the destination.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Reports a rejected filehandle or state ID and failures
    /// closing retained files.
    pub async fn offload_cancel_for(
        &mut self,
        handle: &FileHandle,
        stateid: StateId,
    ) -> Result<()> {
        require_minor_version("OFFLOAD_CANCEL", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        let response = self
            .compound(vec![
                Operation::PutFh(handle.clone()),
                Operation::OffloadCancel(stateid),
            ])
            .await;
        if let Err(error) = response {
            let already_acknowledged = matches!(
                &error,
                Error::NfsV4 {
                    status: Status::BadStateId,
                    ..
                }
            ) && (self
                .delegations
                .as_ref()
                .and_then(|r| r.offload_result(handle, stateid))
                .is_some()
                || self.offloads.get(&stateid.other).is_some_and(|task| {
                    task.stateid == stateid && task.handle == *handle && task.notification.is_some()
                }));
            if !already_acknowledged {
                return Err(error);
            }
        }
        let opens = if self
            .offloads
            .get(&stateid.other)
            .is_some_and(|t| t.stateid == stateid && t.handle == *handle)
        {
            self.offloads.remove(&stateid.other).unwrap().opens
        } else {
            Vec::new()
        };
        if let Some(runtime) = &self.delegations {
            runtime.finish_offload(stateid);
        }
        self.close_copy_opens(opens).await
    }

    fn reserve_copy_task(&mut self) -> Result<()> {
        if self.offloads.len() >= 256 {
            let completed = self
                .offloads
                .iter()
                .find(|(_, t)| t.complete.is_some())
                .map(|(key, _)| *key);
            if let Some(key) = completed {
                if let Some(task) = self.offloads.remove(&key)
                    && let Some(runtime) = &self.delegations
                {
                    runtime.finish_offload(task.stateid);
                }
            } else {
                return Err(Error::Protocol("too many pending client copy tasks".into()));
            }
        }
        Ok(())
    }

    async fn finish_copy_start(
        &mut self,
        result: Result<CopyResult>,
        opens: Vec<OpenedFile>,
    ) -> Result<CopyResult> {
        if let Ok(copy) = &result
            && let Some(id) = copy.response.as_ref().and_then(|r| r.callback_id)
        {
            let target = opens.last().expect("COPY has a target");
            if let Some(runtime) = &self.delegations
                && let Err(error) = runtime.register_offload(&target.handle, id)
            {
                let handle = target.handle.clone();
                let canceled = self.offload_cancel_for(&handle, id).await;
                let closed = self.close_copy_opens(opens).await;
                return Err(cleanup_error(
                    cleanup_error(error, "cancel unregistered COPY", canceled),
                    "close unregistered COPY files",
                    closed,
                ));
            }
            self.offloads.insert(
                id.other,
                CopyTask {
                    handle: target.handle.clone(),
                    stateid: id,
                    opens,
                    complete: None,
                    notification: None,
                },
            );
            return result;
        }
        let closed = self.close_copy_opens(opens).await;
        match result {
            Ok(result) => {
                closed?;
                Ok(result)
            }
            Err(error) => Err(cleanup_error(error, "close COPY files", closed)),
        }
    }
    async fn close_copy_opens(&mut self, opens: Vec<OpenedFile>) -> Result<()> {
        let mut result = Ok(());
        for file in opens {
            result =
                super::lease::finish_cleanup(result, "close COPY file", self.close(file).await);
        }
        result
    }
    async fn stop_offloads(&mut self) -> Result<()> {
        let ids: Vec<_> = self.offloads.values().map(|task| task.stateid).collect();
        let mut result = Ok(());
        for id in ids {
            result = super::lease::finish_cleanup(
                result,
                "cancel COPY task",
                self.offload_cancel(id).await,
            );
        }
        result
    }

    /// Reads pNFS device information for a device id.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.1 or later. The server can reject an unknown device, layout type
    /// or insufficient response limit.
    pub async fn get_device_info(
        &mut self,
        device_id: DeviceId,
        layout_type: LayoutType,
    ) -> Result<GetDeviceInfoResult> {
        self.get_device_info_with_notify(
            device_id,
            layout_type,
            session_payload_limit(self.max_response_size).max(1),
            Bitmap::empty(),
        )
        .await
    }

    /// Reads pNFS device information with an explicit response limit and notification
    /// bitmap.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.1 or later. The server can reject an unknown device, layout type
    /// or insufficient response limit.
    pub async fn get_device_info_with_notify(
        &mut self,
        device_id: DeviceId,
        layout_type: LayoutType,
        max_count: u32,
        notify_types: Bitmap,
    ) -> Result<GetDeviceInfoResult> {
        require_minor_version(
            "GETDEVICEINFO",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        if max_count == 0 {
            return Err(Error::Protocol(
                "GETDEVICEINFO max_count must be greater than zero".to_owned(),
            ));
        }
        let response = self
            .compound(vec![Operation::GetDeviceInfo(GetDeviceInfoArgs {
                device_id,
                layout_type,
                max_count,
                notify_types,
            })])
            .await?;
        response_get_device_info(&response)
    }

    /// Lists all pNFS device ids for a layout type, subject to the client's entry
    /// limit. The builder's discovery path selects the filesystem.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.1 or later. Returns an error on invalid pagination, an exceeded
    /// limit or a failed device query.
    pub async fn list_devices(&mut self, layout_type: LayoutType) -> Result<Vec<DeviceId>> {
        self.list_devices_limited(layout_type, self.max_dir_entries)
            .await
    }

    /// Lists pNFS device ids for a layout type with a per-call device id limit. The
    /// builder's discovery path selects the filesystem.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.1 or later. Returns an error on invalid pagination, an exceeded
    /// limit or a failed device query.
    pub async fn list_devices_limited(
        &mut self,
        layout_type: LayoutType,
        max_device_ids: usize,
    ) -> Result<Vec<DeviceId>> {
        validate_max_device_ids(max_device_ids)?;
        let mut cursor = None;
        let mut device_ids = Vec::new();
        loop {
            let remaining = max_device_ids.saturating_sub(device_ids.len());
            if remaining == 0 {
                return Err(Error::Protocol(format!(
                    "NFSv4 GETDEVICELIST exceeded configured limit of {max_device_ids} device ids"
                )));
            }
            let page = self
                .list_device_page_limited(layout_type, cursor, remaining)
                .await?;
            device_ids.extend(page.device_ids);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => return Ok(device_ids),
            }
        }
    }

    /// Reads one page of pNFS device ids for a layout type. The builder's discovery
    /// path selects the filesystem. Start with `None` and continue with the returned
    /// cursor.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.1 or later. Returns an error on invalid pagination, an exceeded
    /// limit or a failed device query.
    pub async fn list_device_page(
        &mut self,
        layout_type: LayoutType,
        cursor: Option<DeviceListCursor>,
    ) -> Result<DeviceListPage> {
        self.list_device_page_limited(layout_type, cursor, self.max_dir_entries)
            .await
    }

    /// Reads one page of pNFS device ids for a layout type with a per-page limit. The
    /// builder's discovery path selects the filesystem. Start with `None` and continue
    /// with the returned cursor.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.1 or later. Returns an error on invalid pagination, an exceeded
    /// limit or a failed device query.
    pub async fn list_device_page_limited(
        &mut self,
        layout_type: LayoutType,
        cursor: Option<DeviceListCursor>,
        max_device_ids: usize,
    ) -> Result<DeviceListPage> {
        let max_devices = validate_max_device_ids(max_device_ids)?;
        require_minor_version(
            "GETDEVICELIST",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let cursor = cursor.unwrap_or_default();
        let operations = path_ops(
            &self.builder.initial_path,
            vec![Operation::GetDeviceList(GetDeviceListArgs {
                layout_type,
                max_devices,
                cookie: cursor.cookie,
                cookieverf: cursor.cookieverf,
            })],
        )?;
        let response = self.compound(operations).await?;
        let result = response_get_device_list(&response)?;
        device_list_page_from_result(result, cursor.cookie, max_device_ids)
    }

    /// Gets pNFS layout segments for a file byte range. Request at least `min_length`
    /// bytes within the specified range. Return granted segments with
    /// [`Self::layout_return_file`] after use.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    pub async fn layout_get(
        &mut self,
        path: &str,
        layout_type: LayoutType,
        iomode: LayoutIomode,
        offset: u64,
        length: u64,
        min_length: u64,
    ) -> Result<LayoutGetResult> {
        self.layout_get_with_options(
            path,
            layout_type,
            iomode,
            offset,
            length,
            min_length,
            session_payload_limit(self.max_response_size).max(1),
            false,
        )
        .await
    }

    /// Gets pNFS layout segments with an explicit response limit and availability
    /// signal flag. Request at least `min_length` bytes within the specified range.
    /// Return granted segments with [`Self::layout_return_file`] after use.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    #[allow(clippy::too_many_arguments)]
    pub async fn layout_get_with_options(
        &mut self,
        path: &str,
        layout_type: LayoutType,
        iomode: LayoutIomode,
        offset: u64,
        length: u64,
        min_length: u64,
        max_count: u32,
        signal_layout_avail: bool,
    ) -> Result<LayoutGetResult> {
        require_minor_version(
            "LAYOUTGET",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        if max_count == 0 {
            return Err(Error::Protocol(
                "LAYOUTGET max_count must be greater than zero".to_owned(),
            ));
        }
        let opened = self
            .open(path, layout_iomode_share_access(iomode), OpenHow::NoCreate)
            .await?;
        let result = self
            .layout_get_opened(
                &opened,
                layout_type,
                iomode,
                offset,
                length,
                min_length,
                max_count,
                signal_layout_avail,
            )
            .await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Commits layout metadata for a file byte range. Commit data on the data servers
    /// separately when the layout requires it.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    pub async fn layout_commit(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
        stateid: StateId,
        layout_update: LayoutUpdate,
    ) -> Result<LayoutCommitResult> {
        self.layout_commit_with_options(
            path,
            offset,
            length,
            stateid,
            None,
            None,
            layout_update,
            false,
        )
        .await
    }

    /// Commits layout metadata with optional last-write and modify-time fields. Commit
    /// data on the data servers separately when the layout requires it.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    #[allow(clippy::too_many_arguments)]
    pub async fn layout_commit_with_options(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
        stateid: StateId,
        last_write_offset: Option<u64>,
        time_modify: Option<NfsTime>,
        layout_update: LayoutUpdate,
        reclaim: bool,
    ) -> Result<LayoutCommitResult> {
        require_minor_version(
            "LAYOUTCOMMIT",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let response = self
            .compound(path_ops(
                path,
                vec![Operation::LayoutCommit(LayoutCommitArgs {
                    offset,
                    length,
                    reclaim,
                    stateid,
                    last_write_offset,
                    time_modify,
                    layout_update,
                })],
            )?)
            .await?;
        response_layout_commit(&response)
    }

    /// Reports pNFS data-server I/O errors for a layout range.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    pub async fn layout_error(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
        stateid: StateId,
        errors: Vec<DeviceError>,
    ) -> Result<()> {
        require_minor_version(
            "LAYOUTERROR",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let response = self
            .compound(path_ops(
                path,
                vec![Operation::LayoutError(LayoutErrorArgs {
                    offset,
                    length,
                    stateid,
                    errors,
                })],
            )?)
            .await?;
        self.ensure_status(response, "LAYOUTERROR")
    }

    /// Reports pNFS I/O statistics for a layout range.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    #[allow(clippy::too_many_arguments)]
    pub async fn layout_stats(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
        stateid: StateId,
        read: IoInfo,
        write: IoInfo,
        device_id: DeviceId,
        layout_update: LayoutUpdate,
    ) -> Result<()> {
        require_minor_version(
            "LAYOUTSTATS",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let response = self
            .compound(path_ops(
                path,
                vec![Operation::LayoutStats(LayoutStatsArgs {
                    offset,
                    length,
                    stateid,
                    read,
                    write,
                    device_id,
                    layout_update,
                })],
            )?)
            .await?;
        self.ensure_status(response, "LAYOUTSTATS")
    }

    /// Returns a file-specific pNFS layout.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    #[allow(clippy::too_many_arguments)]
    pub async fn layout_return_file(
        &mut self,
        path: &str,
        layout_type: LayoutType,
        iomode: LayoutIomode,
        offset: u64,
        length: u64,
        stateid: StateId,
        body: Vec<u8>,
    ) -> Result<LayoutReturnResult> {
        require_minor_version(
            "LAYOUTRETURN",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let response = self
            .compound(path_ops(
                path,
                vec![Operation::LayoutReturn(LayoutReturnArgs {
                    reclaim: false,
                    layout_type,
                    iomode,
                    layout_return: LayoutReturn::File(LayoutReturnFile {
                        offset,
                        length,
                        stateid,
                        body,
                    }),
                })],
            )?)
            .await?;
        response_layout_return(&response)
    }

    /// Returns all layouts for the filesystem containing `path`.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    pub async fn layout_return_fsid(
        &mut self,
        path: &str,
        layout_type: LayoutType,
        iomode: LayoutIomode,
    ) -> Result<LayoutReturnResult> {
        require_minor_version(
            "LAYOUTRETURN",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let response = self
            .compound(path_ops(
                path,
                vec![Operation::LayoutReturn(LayoutReturnArgs {
                    reclaim: false,
                    layout_type,
                    iomode,
                    layout_return: LayoutReturn::Fsid,
                })],
            )?)
            .await?;
        response_layout_return(&response)
    }

    /// Returns all layouts held by this client for a layout type.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported pNFS operations, incompatible layouts or
    /// rejected layout state.
    pub async fn layout_return_all(
        &mut self,
        layout_type: LayoutType,
        iomode: LayoutIomode,
    ) -> Result<LayoutReturnResult> {
        require_minor_version(
            "LAYOUTRETURN",
            self.minor_version,
            NFS4_MINOR_VERSION_SESSION_MIN,
        )?;
        let response = self
            .compound(vec![Operation::LayoutReturn(LayoutReturnArgs {
                reclaim: false,
                layout_type,
                iomode,
                layout_return: LayoutReturn::All,
            })])
            .await?;
        response_layout_return(&response)
    }

    /// Clones a byte range into an existing destination file with NFSv4.2 `CLONE`. On
    /// NFSv4.2 a zero count performs no I/O.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.2. Returns an error if the operation is unsupported or the
    /// server rejects the range.
    pub async fn clone_range(
        &mut self,
        from: &str,
        to: &str,
        src_offset: u64,
        dst_offset: u64,
        count: u64,
    ) -> Result<()> {
        require_minor_version("CLONE", self.minor_version, NFS4_MINOR_VERSION_V42)?;
        if count == 0 {
            return Ok(());
        }

        let source = self
            .open(from, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let target = match self
            .open(to, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await
        {
            Ok(target) => target,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "cleanup CLOSE source after failed clone target OPEN",
                    self.close(source).await,
                ));
            }
        };

        let result = self
            .clone_opened_range(&source, &target, src_offset, dst_offset, count)
            .await;
        let target_close = self.close(target).await;
        let source_close = self.close(source).await;
        let close_result = target_close.and(source_close);
        match result {
            Ok(()) => {
                close_result?;
                Ok(())
            }
            Err(err) => Err(cleanup_error(
                err,
                "cleanup CLOSE after failed CLONE",
                close_result,
            )),
        }
    }

    /// Commits previously unstable writes for a byte range. A zero `count` covers the
    /// remainder of the file. Compare the returned verifier to the WRITE verifier to
    /// detect a server restart.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server cannot commit the requested
    /// range.
    pub async fn commit(&mut self, path: &str, offset: u64, count: u32) -> Result<CommitResult> {
        let response = self
            .compound(path_ops(path, vec![Operation::Commit { offset, count }])?)
            .await?;
        response_commit(&response)
    }

    /// Creates a new file using default mode `0o644`.
    ///
    /// # Errors
    ///
    /// Returns an error if the name already exists or creation fails. Use
    /// [`crate::Error::is_already_exists`] to distinguish a collision.
    pub async fn create(&mut self, path: &str) -> Result<()> {
        self.create_new(path).await
    }

    /// Creates a new file and fails if it already exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the name already exists or creation fails. Use
    /// [`crate::Error::is_already_exists`] to distinguish a collision.
    pub async fn create_new(&mut self, path: &str) -> Result<()> {
        self.create_new_with_mode(path, 0o644).await
    }

    /// Creates a file with the requested mode using guarded creation. Equivalent to
    /// [`Self::create_new_with_mode`].
    ///
    /// # Errors
    ///
    /// Returns an error if the name already exists or creation fails. Use
    /// [`crate::Error::is_already_exists`] to distinguish a collision.
    pub async fn create_with_mode(&mut self, path: &str, mode: u32) -> Result<()> {
        self.create_new_with_mode(path, mode).await
    }

    /// Creates a new file with an explicit mode and fails if it already exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the name already exists or creation fails. Use
    /// [`crate::Error::is_already_exists`] to distinguish a collision.
    pub async fn create_new_with_mode(&mut self, path: &str, mode: u32) -> Result<()> {
        let opened = self
            .open(
                path,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Guarded(Fattr::mode(mode)),
            )
            .await?;
        self.close(opened).await
    }

    async fn finish_with_temp_cleanup<T>(
        &mut self,
        result: Result<T>,
        created: bool,
        temp: &str,
        cleanup_context: &'static str,
    ) -> Result<T> {
        match result {
            Ok(value) => Ok(value),
            Err(err) if created => {
                Err(cleanup_error(err, cleanup_context, self.remove(temp).await))
            }
            Err(err) => Err(err),
        }
    }

    async fn finish_with_named_attr_cleanup<T>(
        &mut self,
        result: Result<T>,
        created: bool,
        path: &str,
        temp_name: &str,
        cleanup_context: &'static str,
    ) -> Result<T> {
        match result {
            Ok(value) => Ok(value),
            Err(err) if created => Err(cleanup_error(
                err,
                cleanup_context,
                self.remove_named_attr(path, temp_name).await,
            )),
            Err(err) => Err(err),
        }
    }

    /// Creates a directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the new name exists, the parent cannot be resolved or the
    /// server rejects the request.
    pub async fn mkdir(&mut self, path: &str, mode: u32) -> Result<()> {
        let (parent_components, name) = split_parent(path)?;
        let mut ops = vec![Operation::PutRootFh];
        for component in parent_components {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::Create(CreateArgs {
            kind: CreateKind::Directory,
            name,
            attrs: Fattr::mode(mode),
        }));

        let response = self.compound(ops).await?;
        self.ensure_status_for(&response, "CREATE")
    }

    /// Creates a directory and missing parents, like `mkdir -p`.
    ///
    /// # Errors
    ///
    /// Returns an error if a component is not a directory or creation fails.
    /// Directories already created remain in place.
    pub async fn create_dir_all(&mut self, path: &str, mode: u32) -> Result<()> {
        let components = path_components(path)?;
        let mut current = String::from("/");
        for component in components {
            current = join_path(&current, component);
            match self.metadata(&current).await {
                Ok(attrs) => {
                    self.ensure_directory_type(&current, attrs.file_type)
                        .await?
                }
                Err(Error::NfsV4 {
                    status: Status::NoEnt,
                    ..
                }) => match self.mkdir(&current, mode).await {
                    Ok(_) => {}
                    Err(Error::NfsV4 {
                        status: Status::Exist,
                        ..
                    }) => {
                        let attrs = self.metadata(&current).await?;
                        self.ensure_directory_type(&current, attrs.file_type)
                            .await?;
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
    pub async fn symlink(&mut self, path: &str, target: &str) -> Result<()> {
        let (parent_components, name) = split_parent(path)?;
        let mut ops = vec![Operation::PutRootFh];
        for component in parent_components {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::Create(CreateArgs {
            kind: CreateKind::Symlink(target.to_owned()),
            name,
            attrs: Fattr::empty(),
        }));

        let response = self.compound(ops).await?;
        self.ensure_status_for(&response, "CREATE")
    }

    /// Creates a FIFO special file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name exists or the server disallows this type of
    /// special file.
    pub async fn create_fifo(&mut self, path: &str, mode: u32) -> Result<()> {
        self.create_special(path, CreateKind::Fifo, mode).await
    }

    /// Creates a socket special file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name exists or the server disallows this type of
    /// special file.
    pub async fn create_socket(&mut self, path: &str, mode: u32) -> Result<()> {
        self.create_special(path, CreateKind::Socket, mode).await
    }

    /// Creates a block device special file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name exists or the server disallows this type of
    /// special file.
    pub async fn create_block_device(
        &mut self,
        path: &str,
        major: u32,
        minor: u32,
        mode: u32,
    ) -> Result<()> {
        self.create_special(path, CreateKind::BlockDevice { major, minor }, mode)
            .await
    }

    /// Creates a character device special file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name exists or the server disallows this type of
    /// special file.
    pub async fn create_character_device(
        &mut self,
        path: &str,
        major: u32,
        minor: u32,
        mode: u32,
    ) -> Result<()> {
        self.create_special(path, CreateKind::CharacterDevice { major, minor }, mode)
            .await
    }

    async fn create_special(&mut self, path: &str, kind: CreateKind, mode: u32) -> Result<()> {
        let (parent_components, name) = split_parent(path)?;
        let mut ops = vec![Operation::PutRootFh];
        for component in parent_components {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::Create(CreateArgs {
            kind,
            name,
            attrs: Fattr::mode(mode),
        }));

        let response = self.compound(ops).await?;
        self.ensure_status_for(&response, "CREATE")
    }

    /// Creates `link` as another name for `existing` on the same filesystem.
    ///
    /// # Errors
    ///
    /// Returns an error if the new name exists, the parent cannot be resolved or the
    /// server rejects the request.
    pub async fn hard_link(&mut self, existing: &str, link: &str) -> Result<()> {
        let existing_components = path_components(existing)?;
        let (link_parent, link_name) = split_parent(link)?;
        let mut ops = vec![Operation::PutRootFh];
        for component in existing_components {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::SaveFh);
        ops.push(Operation::PutRootFh);
        for component in link_parent {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::Link(link_name));

        let response = self.compound(ops).await?;
        self.ensure_status(response, "LINK")
    }

    /// Removes an entry with NFSv4 `REMOVE`. The server can remove either a file or an
    /// empty directory.
    ///
    /// # Errors
    ///
    /// Reports lookup and mutation errors.
    pub async fn remove(&mut self, path: &str) -> Result<()> {
        let (parent_components, name) = split_parent(path)?;
        let mut ops = vec![Operation::PutRootFh];
        for component in parent_components {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::Remove(name));

        let response = self.compound(ops).await?;
        self.ensure_status(response, "REMOVE")
    }

    /// Removes an entry with NFSv4 `REMOVE`. The server can remove either a file or an
    /// empty directory. Returns `false` for a missing entry and `true` on success.
    ///
    /// # Errors
    ///
    /// Propagates errors other than a missing entry, including permission failures.
    pub async fn remove_if_exists(&mut self, path: &str) -> Result<bool> {
        match self.remove(path).await {
            Ok(()) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Removes an entry with NFSv4 `REMOVE`. The server can remove either a file or an
    /// empty directory.
    ///
    /// # Errors
    ///
    /// Reports lookup and mutation errors.
    pub async fn rmdir(&mut self, path: &str) -> Result<()> {
        self.remove(path).await
    }

    /// Removes an entry with NFSv4 `REMOVE`. The server can remove either a file or an
    /// empty directory. Returns `false` for a missing entry and `true` on success.
    ///
    /// # Errors
    ///
    /// Propagates errors other than a missing entry, including permission failures.
    pub async fn rmdir_if_exists(&mut self, path: &str) -> Result<bool> {
        match self.rmdir(path).await {
            Ok(()) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Recursively removes a file tree.
    ///
    /// The NFSv4 pseudo-filesystem root itself cannot be removed through this method.
    ///
    /// # Errors
    ///
    /// Rejects the root path. Traversal, permissions or concurrent modifications can
    /// interrupt removal and leave part of the tree in place.
    pub async fn remove_all(&mut self, path: &str) -> Result<()> {
        if path_components(path)?.is_empty() {
            return Err(Error::InvalidPath(path.to_owned()));
        }

        enum RemoveTask {
            Visit(String, Option<FileType>),
            RemoveDir(String),
        }

        let file_type = self.metadata(path).await?.file_type;
        let mut stack = vec![RemoveTask::Visit(path.to_owned(), file_type)];
        while let Some(task) = stack.pop() {
            match task {
                RemoveTask::Visit(path, file_type) => {
                    if self.path_is_directory(&path, file_type).await? {
                        stack.push(RemoveTask::RemoveDir(path.clone()));
                        let entries = self.read_dir(&path).await?;
                        for entry in entries.into_iter().rev() {
                            if entry.name == "." || entry.name == ".." {
                                continue;
                            }
                            let child = join_path(&path, &entry.name);
                            let child_type = entry.basic_attributes()?.file_type;
                            stack.push(RemoveTask::Visit(child, child_type));
                        }
                    } else {
                        self.remove(&path).await?;
                    }
                }
                RemoveTask::RemoveDir(path) => self.rmdir(&path).await?,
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
    pub async fn remove_all_if_exists(&mut self, path: &str) -> Result<bool> {
        match self.remove_all(path).await {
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
    pub async fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let (from_parent, from_name) = split_parent(from)?;
        let (to_parent, to_name) = split_parent(to)?;
        let mut ops = vec![Operation::PutRootFh];
        for component in from_parent {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::SaveFh);
        ops.push(Operation::PutRootFh);
        for component in to_parent {
            ops.push(Operation::Lookup(component.to_owned()));
        }
        ops.push(Operation::Rename {
            oldname: from_name,
            newname: to_name,
        });

        let response = self.compound(ops).await?;
        self.ensure_status(response, "RENAME")
    }

    /// Reads all entries in a directory, subject to the client's entry limit. The
    /// entry limit applies to the complete result.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub async fn read_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        self.read_dir_with_limit(path, self.max_dir_entries).await
    }

    /// Reads all entries in a directory with a per-call entry limit. The entry limit
    /// applies to the complete result. The smaller of `max_entries` and the configured
    /// limit applies. The requested limit must be positive.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub async fn read_dir_limited(
        &mut self,
        path: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        validate_max_dir_entries(max_entries)?;
        self.read_dir_with_limit(path, max_entries.min(self.max_dir_entries))
            .await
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
    /// # async fn example(client: &mut nfs::v4::tokio::Client) -> nfs::Result<()> {
    /// let mut cursor = None;
    /// loop {
    ///     let page = client.read_dir_page("/export/reports", cursor).await?;
    ///     for entry in page.entries {
    ///         println!("{}", entry.name);
    ///     }
    ///     let Some(next) = page.next_cursor else { break };
    ///     cursor = Some(next);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn read_dir_page(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
    ) -> Result<DirPage> {
        self.read_dir_page_limited(path, cursor, self.max_dir_entries)
            .await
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
    pub async fn read_dir_page_limited(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
        max_entries: usize,
    ) -> Result<DirPage> {
        validate_max_dir_entries(max_entries)?;
        let max_entries = max_entries.min(self.max_dir_entries);
        let attr_request = self
            .supported_attr_request(path, FATTR4_BASIC_ATTRS)
            .await?;
        let cursor = cursor.unwrap_or_default();
        let response = self
            .compound(path_ops(
                path,
                vec![Operation::ReadDir {
                    cookie: cursor.cookie,
                    cookieverf: cursor.cookieverf,
                    dircount: (self.dir_size / 2).max(1),
                    maxcount: self.dir_size,
                    attr_request,
                }],
            )?)
            .await?;
        let (cookieverf, entries, eof) = response_readdir(&response)?;
        dir_page_from_entries(cookieverf, entries, eof, cursor.cookie, max_entries)
    }

    /// Returns whether the server reports a nonempty OPENATTR directory.
    /// The RFC 8276 extended attribute namespace is separate.
    ///
    /// # Errors
    ///
    /// Fails on lookup or authorization errors and on missing or malformed
    /// `FATTR4_NAMED_ATTR` data.
    pub async fn has_named_attributes(&mut self, path: &str) -> Result<bool> {
        let mask = Bitmap::from_known_attrs(&[FATTR4_NAMED_ATTR]);
        let attrs = self.getattr_values(path, mask).await?;
        if !attrs.attrmask.contains(FATTR4_NAMED_ATTR) {
            return Err(Error::nfsv4("GETATTR", Status::AttrNotSupp));
        }
        let mut decoder = Decoder::new(&attrs.attr_vals);
        let value = decoder.read_bool()?;
        decoder.finish()?;
        Ok(value)
    }

    /// Reads all named attributes for a path, subject to the client's entry limit. The
    /// entry limit applies to the complete result.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub async fn read_named_attrs(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        self.read_named_attrs_with_limit(path, self.max_dir_entries)
            .await
    }

    /// Reads all named attributes for a path with a per-call entry limit. The entry
    /// limit applies to the complete result. The smaller of `max_entries` and the
    /// configured limit applies. The requested limit must be positive.
    ///
    /// # Errors
    ///
    /// Returns an error on a failed listing or if the result exceeds the limit. No
    /// partial list is returned.
    pub async fn read_named_attrs_limited(
        &mut self,
        path: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        validate_max_dir_entries(max_entries)?;
        self.read_named_attrs_with_limit(path, max_entries.min(self.max_dir_entries))
            .await
    }

    /// Reads one page of named attributes for a path. Start with `None`, then pass
    /// [`DirPage::next_cursor`] back unchanged until it is `None`.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid cursor, a nonadvancing reply or a page exceeding
    /// the entry limit.
    pub async fn read_named_attr_page(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
    ) -> Result<DirPage> {
        self.read_named_attr_page_limited(path, cursor, self.max_dir_entries)
            .await
    }

    /// Reads one page of named attributes for a path with a per-page entry limit.
    /// Start with `None`, then pass [`DirPage::next_cursor`] back unchanged until it
    /// is `None`. The smaller of `max_entries` and the configured limit applies. The
    /// requested limit must be positive.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid cursor, a nonadvancing reply or a page exceeding
    /// the entry limit.
    pub async fn read_named_attr_page_limited(
        &mut self,
        path: &str,
        cursor: Option<DirPageCursor>,
        max_entries: usize,
    ) -> Result<DirPage> {
        validate_max_dir_entries(max_entries)?;
        let max_entries = max_entries.min(self.max_dir_entries);
        let attr_request = self
            .named_attr_supported_attr_request(path, FATTR4_BASIC_ATTRS)
            .await?;
        let cursor = cursor.unwrap_or_default();
        let response = self
            .compound(path_ops(
                path,
                vec![
                    Operation::OpenAttr { create_dir: false },
                    Operation::ReadDir {
                        cookie: cursor.cookie,
                        cookieverf: cursor.cookieverf,
                        dircount: (self.dir_size / 2).max(1),
                        maxcount: self.dir_size,
                        attr_request,
                    },
                ],
            )?)
            .await?;
        let (cookieverf, entries, eof) = response_openattr_readdir(&response)?;
        dir_page_from_entries(cookieverf, entries, eof, cursor.cookie, max_entries)
    }

    /// Returns whether a named attribute exists.
    ///
    /// # Errors
    ///
    /// Only a missing entry maps to `Ok(false)`. Permission, protocol and transport
    /// failures are returned to the caller.
    pub async fn named_attr_exists(&mut self, path: &str, name: &str) -> Result<bool> {
        match self.named_attr_metadata(path, name).await {
            Ok(_) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Reads basic attributes for a named attribute.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid attribute name or an unsuccessful attribute
    /// lookup.
    pub async fn named_attr_metadata(&mut self, path: &str, name: &str) -> Result<BasicAttributes> {
        self.named_attr_supported_attr_values(path, name, FATTR4_BASIC_ATTRS)
            .await?
            .parse_basic()
    }

    /// Returns the attribute bitmap supported by a named attribute.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid attribute name or an unsuccessful attribute
    /// lookup.
    pub async fn named_attr_supported_attrs(&mut self, path: &str, name: &str) -> Result<Bitmap> {
        let attrs = Bitmap::from_known_attrs(&[FATTR4_SUPPORTED_ATTRS]);
        let response = self
            .compound(named_attr_ops(path, name, vec![Operation::GetAttr(attrs)])?)
            .await?;
        response_getattr(&response)?.parse_supported_attrs()
    }

    /// Reads raw NFSv4 attributes selected by `attr_request` for a named attribute. An
    /// empty request returns an empty attribute set without issuing GETATTR.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid attribute name or an unsuccessful attribute
    /// lookup.
    pub async fn named_attr_getattr_values(
        &mut self,
        path: &str,
        name: &str,
        attr_request: Bitmap,
    ) -> Result<Fattr> {
        validate_named_attr_name(name)?;
        if attr_request.is_empty() {
            return Ok(Fattr {
                attrmask: attr_request,
                attr_vals: Vec::new(),
            });
        }
        let response = self
            .compound(named_attr_ops(
                path,
                name,
                vec![Operation::GetAttr(attr_request)],
            )?)
            .await?;
        response_getattr(&response)
    }

    /// Reads raw NFSv4 attributes for a named attribute after filtering by server
    /// support.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid attribute name or an unsuccessful attribute
    /// lookup.
    pub async fn named_attr_supported_attr_values(
        &mut self,
        path: &str,
        name: &str,
        attrs: &[u32],
    ) -> Result<Fattr> {
        let supported = self.named_attr_supported_attrs(path, name).await?;
        let attrs = Bitmap::from_supported_attrs(&supported, attrs)?;
        self.named_attr_getattr_values(path, name, attrs).await
    }

    /// Reads a named attribute value into memory. For large values use
    /// [`Self::read_named_attr_to_writer`].
    ///
    /// # Errors
    ///
    /// Returns an error if the object cannot be accessed or a read fails before EOF.
    pub async fn read_named_attr(&mut self, path: &str, name: &str) -> Result<Vec<u8>> {
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = self.read_opened_to_end(&opened).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Streams a named attribute value into a local writer. Returns the byte count.
    /// The caller is responsible for flushing the writer.
    ///
    /// # Errors
    ///
    /// Propagates remote read and local writer failures. The writer may already
    /// contain a prefix of the data.
    pub async fn read_named_attr_to_writer<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        path: &str,
        name: &str,
        writer: &mut W,
    ) -> Result<u64> {
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = self.read_opened_to_writer(&opened, writer).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Streams up to `count` bytes from `offset` in the named attribute. EOF can
    /// shorten the transfer. Returns the byte count. The caller is responsible for
    /// flushing the writer.
    ///
    /// # Errors
    ///
    /// Propagates remote read and local writer failures. The writer may already
    /// contain a prefix of the data.
    pub async fn read_named_attr_range_to_writer<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        path: &str,
        name: &str,
        offset: u64,
        count: u64,
        writer: &mut W,
    ) -> Result<u64> {
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = self
            .read_opened_range_to_writer(&opened, offset, count, writer)
            .await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Reads up to `count` bytes starting at `offset` in the named attribute. Reaching
    /// EOF can produce a shorter vector, including an empty one.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup or a read fails, or advancing the offset overflows.
    pub async fn read_named_attr_range(
        &mut self,
        path: &str,
        name: &str,
        offset: u64,
        count: u64,
    ) -> Result<Vec<u8>> {
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = self.read_opened_range_vec(&opened, offset, count).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Reads up to `count` bytes starting at `offset` in the named attribute. Reaching
    /// EOF can produce a shorter vector, including an empty one.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup or a read fails, or advancing the offset overflows.
    pub async fn read_named_attr_at(
        &mut self,
        path: &str,
        name: &str,
        offset: u64,
        count: u32,
    ) -> Result<Vec<u8>> {
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = self.read_opened_range(&opened, offset, count).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Reads exactly `count` bytes from a named attribute at `offset`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Protocol`] for a short read at EOF. Also propagates
    /// lookup and read errors.
    pub async fn read_named_attr_exact_at(
        &mut self,
        path: &str,
        name: &str,
        offset: u64,
        count: u32,
    ) -> Result<Vec<u8>> {
        let data = self.read_named_attr_at(path, name, offset, count).await?;
        if data.len() != count as usize {
            return Err(Error::Protocol(format!(
                "NFSv4 named attribute READ returned {} bytes before EOF; expected {count}",
                data.len()
            )));
        }
        Ok(data)
    }

    /// Replaces or creates a named attribute value. The destination is truncated
    /// before the first write. Use [`Self::write_named_attr_atomic`] to publish a
    /// replacement by rename.
    ///
    /// # Errors
    ///
    /// Propagates remote I/O failures. A failure or cancellation may leave an empty or
    /// partially written destination.
    pub async fn write_named_attr(&mut self, path: &str, name: &str, data: &[u8]) -> Result<()> {
        self.write_named_attr_with_mode(path, name, data, 0o644)
            .await
    }

    /// Replaces or creates a named attribute value with an explicit mode when created.
    /// The destination is truncated before the first write. Use
    /// [`Self::write_named_attr_atomic`] to publish a replacement by rename.
    ///
    /// # Errors
    ///
    /// Propagates remote I/O failures. A failure or cancellation may leave an empty or
    /// partially written destination.
    pub async fn write_named_attr_with_mode(
        &mut self,
        path: &str,
        name: &str,
        data: &[u8],
        mode: u32,
    ) -> Result<()> {
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Unchecked(Fattr::mode(mode)),
                true,
            )
            .await?;
        let result = match self.set_opened_size(&opened, 0).await {
            Ok(()) => self.write_opened_at(&opened, 0, data).await,
            Err(err) => Err(err),
        };
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Replaces or creates a named attribute by streaming from a local reader. The
    /// destination is truncated before the first write. Use
    /// [`Self::write_named_attr_atomic_from_reader`] to publish a replacement by
    /// rename. Returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Propagates reader and remote I/O failures. A failure or cancellation may leave
    /// an empty or partially written destination.
    pub async fn write_named_attr_from_reader<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        name: &str,
        reader: &mut R,
    ) -> Result<u64> {
        self.write_named_attr_from_reader_with_mode(path, name, reader, 0o644)
            .await
    }

    /// Replaces or creates a named attribute from a reader with an explicit mode. The
    /// destination is truncated before the first write. Use
    /// [`Self::write_named_attr_atomic_from_reader`] to publish a replacement by
    /// rename. Returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Propagates reader and remote I/O failures. A failure or cancellation may leave
    /// an empty or partially written destination.
    pub async fn write_named_attr_from_reader_with_mode<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        name: &str,
        reader: &mut R,
        mode: u32,
    ) -> Result<u64> {
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Unchecked(Fattr::mode(mode)),
                true,
            )
            .await?;
        let result = match self.set_opened_size(&opened, 0).await {
            Ok(()) => self.write_opened_from_reader(&opened, reader).await,
            Err(err) => Err(err),
        };
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Replaces or creates a named attribute through a temporary attribute. The rename
    /// replaces the directory entry. Existing handles still identify the original
    /// object.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn write_named_attr_atomic(
        &mut self,
        path: &str,
        name: &str,
        data: &[u8],
    ) -> Result<()> {
        self.write_named_attr_atomic_with_mode(path, name, data, 0o644)
            .await
    }

    /// Atomic named attribute write with an explicit mode for the temporary attribute.
    /// The rename replaces the directory entry. Existing handles still identify the
    /// original object.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn write_named_attr_atomic_with_mode(
        &mut self,
        path: &str,
        name: &str,
        data: &[u8],
        mode: u32,
    ) -> Result<()> {
        validate_named_attr_name(name)?;
        let temp_name = temporary_named_attr_name();
        let mut created = false;

        let result = match self
            .open_named_attr(
                path,
                &temp_name,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Guarded(Fattr::mode(mode)),
                true,
            )
            .await
        {
            Ok(opened) => {
                created = true;
                let write_result = self.write_opened_at(&opened, 0, data).await;
                let close_result = self.close(opened).await;
                match finish_with_close(write_result, close_result) {
                    Ok(()) => self.rename_named_attr(path, &temp_name, name).await,
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };

        self.finish_with_named_attr_cleanup(
            result,
            created,
            path,
            &temp_name,
            "cleanup REMOVE named attribute after failed atomic write",
        )
        .await
    }

    /// Atomically writes a named attribute by streaming from a local reader. The
    /// rename replaces the directory entry. Existing handles still identify the
    /// original object. Returns the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn write_named_attr_atomic_from_reader<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        name: &str,
        reader: &mut R,
    ) -> Result<u64> {
        self.write_named_attr_atomic_from_reader_with_mode(path, name, reader, 0o644)
            .await
    }

    /// Atomic reader-based named attribute write with an explicit temporary mode. The
    /// rename replaces the directory entry. Existing handles still identify the
    /// original object. Returns the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn write_named_attr_atomic_from_reader_with_mode<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        name: &str,
        reader: &mut R,
        mode: u32,
    ) -> Result<u64> {
        validate_named_attr_name(name)?;
        let temp_name = temporary_named_attr_name();
        let mut created = false;

        let result = match self
            .open_named_attr(
                path,
                &temp_name,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Guarded(Fattr::mode(mode)),
                true,
            )
            .await
        {
            Ok(opened) => {
                created = true;
                let write_result = self.write_opened_from_reader(&opened, reader).await;
                let close_result = self.close(opened).await;
                match finish_with_close(write_result, close_result) {
                    Ok(written) => match self.rename_named_attr(path, &temp_name, name).await {
                        Ok(()) => Ok(written),
                        Err(err) => Err(err),
                    },
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };

        self.finish_with_named_attr_cleanup(
            result,
            created,
            path,
            &temp_name,
            "cleanup REMOVE named attribute after failed atomic reader write",
        )
        .await
    }

    /// Writes bytes to an existing named attribute at `offset`. The destination must
    /// exist. Data outside the written range is preserved.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination cannot be opened or a write fails. Earlier
    /// chunks may already be visible.
    pub async fn write_named_attr_at(
        &mut self,
        path: &str,
        name: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_WRITE,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = self.write_opened_at(&opened, offset, data).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Appends bytes to an existing named attribute and returns bytes written. The
    /// size check and write are separate. Concurrent writers can overwrite each other.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing destination, failed size query or transfer
    /// failure. A partial append can remain visible.
    pub async fn append_named_attr(&mut self, path: &str, name: &str, data: &[u8]) -> Result<u64> {
        let offset = self
            .named_attr_metadata(path, name)
            .await?
            .size
            .ok_or_else(|| {
                Error::Protocol(
                    "NFSv4 named attribute size attribute is required for append".to_owned(),
                )
            })?;
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_WRITE,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = match self.write_opened_at(&opened, offset, data).await {
            Ok(()) => {
                let mut written = 0;
                advance_offset(&mut written, data.len(), "NFSv4 named attribute APPEND")
                    .map(|()| written)
            }
            Err(err) => Err(err),
        };
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Appends bytes from a local reader to an existing named attribute. The size
    /// check and write are separate. Concurrent writers can overwrite each other.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing destination, failed size query or transfer
    /// failure. A partial append can remain visible.
    pub async fn append_named_attr_from_reader<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        path: &str,
        name: &str,
        reader: &mut R,
    ) -> Result<u64> {
        let offset = self
            .named_attr_metadata(path, name)
            .await?
            .size
            .ok_or_else(|| {
                Error::Protocol(
                    "NFSv4 named attribute size attribute is required for append".to_owned(),
                )
            })?;
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_WRITE,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = self
            .write_opened_from_reader_at(&opened, offset, reader)
            .await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Copies one named attribute value, replacing or creating the destination.
    /// Streams data through this client and returns the byte count. The destination is
    /// truncated before copying.
    ///
    /// # Errors
    ///
    /// Rejects identical source and destination paths and names. A read or write error
    /// can leave a partial destination.
    pub async fn copy_named_attr(
        &mut self,
        from_path: &str,
        from_name: &str,
        to_path: &str,
        to_name: &str,
    ) -> Result<u64> {
        let mode = self
            .named_attr_metadata(from_path, from_name)
            .await?
            .mode
            .unwrap_or(0o644)
            & 0o7777;
        let source = self
            .open_named_attr(
                from_path,
                from_name,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let target = match self
            .open_named_attr(
                to_path,
                to_name,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Unchecked(Fattr::mode(mode)),
                true,
            )
            .await
        {
            Ok(target) => target,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "cleanup CLOSE source after failed named attribute target OPEN",
                    self.close(source).await,
                ));
            }
        };

        if let Err(error) = ensure_distinct_copy_handles(&source.handle, &target.handle) {
            let target_close = self.close(target).await;
            let source_close = self.close(source).await;
            return Err(cleanup_error(
                error,
                "cleanup CLOSE after rejected same named attribute copy",
                target_close.and(source_close),
            ));
        }

        let result = match self.set_opened_size(&target, 0).await {
            Ok(()) => self.copy_opened(&source, &target).await,
            Err(err) => Err(err),
        };
        let target_close = self.close(target).await;
        let source_close = self.close(source).await;
        let close_result = target_close.and(source_close);
        match result {
            Ok(copied) => {
                close_result?;
                Ok(copied)
            }
            Err(err) => Err(cleanup_error(
                err,
                "cleanup CLOSE after failed named attribute COPY",
                close_result,
            )),
        }
    }

    /// Copies one named attribute through a temporary destination attribute. The
    /// rename replaces the directory entry. Existing handles still identify the
    /// original object. Returns the number of bytes transferred.
    ///
    /// # Errors
    ///
    /// Creation, transfer or rename can fail. Cleanup is best effort. Cancelling the
    /// future can leave a temporary entry. If the rename reply is lost, check the
    /// destination before retrying.
    pub async fn copy_named_attr_atomic(
        &mut self,
        from_path: &str,
        from_name: &str,
        to_path: &str,
        to_name: &str,
    ) -> Result<u64> {
        validate_named_attr_name(to_name)?;
        let mode = self
            .named_attr_metadata(from_path, from_name)
            .await?
            .mode
            .unwrap_or(0o644)
            & 0o7777;
        let temp_name = temporary_named_attr_name();

        let source = self
            .open_named_attr(
                from_path,
                from_name,
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let target = match self
            .open_named_attr(
                to_path,
                &temp_name,
                OPEN4_SHARE_ACCESS_BOTH,
                OpenHow::Guarded(Fattr::mode(mode)),
                true,
            )
            .await
        {
            Ok(target) => target,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "cleanup CLOSE source after failed atomic named attribute target OPEN",
                    self.close(source).await,
                ));
            }
        };

        let copy_result = match ensure_distinct_copy_handles(&source.handle, &target.handle) {
            Ok(()) => self.copy_opened(&source, &target).await,
            Err(err) => Err(err),
        };
        let target_close = self.close(target).await;
        let source_close = self.close(source).await;
        let close_result = target_close.and(source_close);
        let result = match copy_result {
            Ok(copied) => {
                close_result?;
                match self.rename_named_attr(to_path, &temp_name, to_name).await {
                    Ok(()) => Ok(copied),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(cleanup_error(
                err,
                "cleanup CLOSE after failed atomic named attribute COPY",
                close_result,
            )),
        };

        self.finish_with_named_attr_cleanup(
            result,
            true,
            to_path,
            &temp_name,
            "cleanup REMOVE named attribute after failed atomic copy",
        )
        .await
    }

    /// Updates attributes for an existing named attribute.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_named_attr_attrs(
        &mut self,
        path: &str,
        name: &str,
        attrs: &SetAttrs,
    ) -> Result<()> {
        let attrs = Fattr::from_set_attrs(attrs)?;
        if attrs.attrmask.is_empty() {
            return Ok(());
        }
        let opened = self
            .open_named_attr(
                path,
                name,
                OPEN4_SHARE_ACCESS_WRITE,
                OpenHow::NoCreate,
                false,
            )
            .await?;
        let result = self.set_opened_attrs(&opened, attrs).await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    /// Sets the mode bits for an existing named attribute.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_named_attr_mode(&mut self, path: &str, name: &str, mode: u32) -> Result<()> {
        self.set_named_attr_attrs(path, name, &SetAttrs::mode(mode))
            .await
    }

    /// Sets ownership for an existing named attribute.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_named_attr_ownership(
        &mut self,
        path: &str,
        name: &str,
        owner: impl Into<String>,
        owner_group: impl Into<String>,
    ) -> Result<()> {
        self.set_named_attr_attrs(path, name, &SetAttrs::ownership(owner, owner_group))
            .await
    }

    /// Sets access and modification times for an existing named attribute. Omitted
    /// times are left unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails or the server rejects an attribute value or
    /// permission change.
    pub async fn set_named_attr_times(
        &mut self,
        path: &str,
        name: &str,
        access_time: Option<NfsTime>,
        modify_time: Option<NfsTime>,
    ) -> Result<()> {
        self.set_named_attr_attrs(path, name, &SetAttrs::times(access_time, modify_time))
            .await
    }

    /// Truncates an existing named attribute value.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination does not exist or its size cannot be
    /// changed.
    pub async fn truncate_named_attr(&mut self, path: &str, name: &str, size: u64) -> Result<()> {
        self.set_named_attr_attrs(path, name, &SetAttrs::size(size))
            .await
    }

    /// Renames a named attribute on a path. A successful rename can replace an
    /// existing destination.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid names, a missing source or a rename rejected by
    /// the server.
    pub async fn rename_named_attr(
        &mut self,
        path: &str,
        from_name: &str,
        to_name: &str,
    ) -> Result<()> {
        validate_named_attr_name(from_name)?;
        validate_named_attr_name(to_name)?;
        let response = self
            .compound(path_ops(
                path,
                vec![
                    Operation::OpenAttr { create_dir: false },
                    Operation::SaveFh,
                    Operation::Rename {
                        oldname: from_name.to_owned(),
                        newname: to_name.to_owned(),
                    },
                ],
            )?)
            .await?;
        self.ensure_status(response, "RENAME")
    }

    /// Renames a named attribute if it exists. Returns `false` for a missing entry and
    /// `true` on success.
    ///
    /// # Errors
    ///
    /// Propagates errors other than a missing entry, including permission failures.
    pub async fn rename_named_attr_if_exists(
        &mut self,
        path: &str,
        from_name: &str,
        to_name: &str,
    ) -> Result<bool> {
        match self.rename_named_attr(path, from_name, to_name).await {
            Ok(()) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Removes a named attribute from a path.
    ///
    /// # Errors
    ///
    /// Reports lookup and mutation errors.
    pub async fn remove_named_attr(&mut self, path: &str, name: &str) -> Result<()> {
        validate_named_attr_name(name)?;
        let response = self
            .compound(path_ops(
                path,
                vec![
                    Operation::OpenAttr { create_dir: false },
                    Operation::Remove(name.to_owned()),
                ],
            )?)
            .await?;
        self.ensure_status(response, "REMOVE")
    }

    /// Removes a named attribute if it exists. Returns `false` for a missing entry and
    /// `true` on success.
    ///
    /// # Errors
    ///
    /// Propagates errors other than a missing entry, including permission failures.
    pub async fn remove_named_attr_if_exists(&mut self, path: &str, name: &str) -> Result<bool> {
        match self.remove_named_attr(path, name).await {
            Ok(()) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn read_dir_with_limit(
        &mut self,
        path: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        let attr_request = self
            .supported_attr_request(path, FATTR4_BASIC_ATTRS)
            .await?;
        let mut cookie = 0;
        let mut cookieverf = [0; NFS4_VERIFIER_SIZE];
        let mut entries = Vec::new();
        loop {
            let response = self
                .compound(path_ops(
                    path,
                    vec![Operation::ReadDir {
                        cookie,
                        cookieverf,
                        dircount: (self.dir_size / 2).max(1),
                        maxcount: self.dir_size,
                        attr_request: attr_request.clone(),
                    }],
                )?)
                .await?;
            let (next_cookieverf, batch, eof) = response_readdir(&response)?;
            let next = next_dir_cursor(next_cookieverf, &batch, eof, cookie)?;
            if entries.len().saturating_add(batch.len()) > max_entries {
                return Err(Error::Protocol(format!(
                    "NFSv4 READDIR exceeded configured limit of {max_entries} entries"
                )));
            }
            entries.extend(
                batch
                    .into_iter()
                    .map(DirEntry::from_wire)
                    .collect::<Result<Vec<_>>>()?,
            );
            match next {
                Some(next) => {
                    cookie = next.cookie;
                    cookieverf = next.cookieverf;
                }
                None => return Ok(entries),
            }
        }
    }

    async fn public_read_dir_with_limit(
        &mut self,
        path: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        let attr_request = self
            .public_supported_attr_request(path, FATTR4_BASIC_ATTRS)
            .await?;
        let mut cookie = 0;
        let mut cookieverf = [0; NFS4_VERIFIER_SIZE];
        let mut entries = Vec::new();
        loop {
            let response = self
                .compound(public_path_ops(
                    path,
                    vec![Operation::ReadDir {
                        cookie,
                        cookieverf,
                        dircount: (self.dir_size / 2).max(1),
                        maxcount: self.dir_size,
                        attr_request: attr_request.clone(),
                    }],
                )?)
                .await?;
            let (next_cookieverf, batch, eof) = response_readdir(&response)?;
            let next = next_dir_cursor(next_cookieverf, &batch, eof, cookie)?;
            if entries.len().saturating_add(batch.len()) > max_entries {
                return Err(Error::Protocol(format!(
                    "NFSv4 public-filehandle READDIR exceeded configured limit of {max_entries} entries"
                )));
            }
            entries.extend(
                batch
                    .into_iter()
                    .map(DirEntry::from_wire)
                    .collect::<Result<Vec<_>>>()?,
            );
            match next {
                Some(next) => {
                    cookie = next.cookie;
                    cookieverf = next.cookieverf;
                }
                None => return Ok(entries),
            }
        }
    }

    async fn parent_read_dir_with_limit(
        &mut self,
        path: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        let attr_request = self
            .parent_supported_attr_request(path, FATTR4_BASIC_ATTRS)
            .await?;
        let mut cookie = 0;
        let mut cookieverf = [0; NFS4_VERIFIER_SIZE];
        let mut entries = Vec::new();
        loop {
            let response = self
                .compound(parent_path_ops(
                    path,
                    vec![Operation::ReadDir {
                        cookie,
                        cookieverf,
                        dircount: (self.dir_size / 2).max(1),
                        maxcount: self.dir_size,
                        attr_request: attr_request.clone(),
                    }],
                )?)
                .await?;
            let (next_cookieverf, batch, eof) = response_readdir(&response)?;
            let next = next_dir_cursor(next_cookieverf, &batch, eof, cookie)?;
            if entries.len().saturating_add(batch.len()) > max_entries {
                return Err(Error::Protocol(format!(
                    "NFSv4 parent READDIR exceeded configured limit of {max_entries} entries"
                )));
            }
            entries.extend(
                batch
                    .into_iter()
                    .map(DirEntry::from_wire)
                    .collect::<Result<Vec<_>>>()?,
            );
            match next {
                Some(next) => {
                    cookie = next.cookie;
                    cookieverf = next.cookieverf;
                }
                None => return Ok(entries),
            }
        }
    }

    async fn read_named_attrs_with_limit(
        &mut self,
        path: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntry>> {
        let attr_request = self
            .named_attr_supported_attr_request(path, FATTR4_BASIC_ATTRS)
            .await?;
        let mut cookie = 0;
        let mut cookieverf = [0; NFS4_VERIFIER_SIZE];
        let mut entries = Vec::new();
        loop {
            let response = self
                .compound(path_ops(
                    path,
                    vec![
                        Operation::OpenAttr { create_dir: false },
                        Operation::ReadDir {
                            cookie,
                            cookieverf,
                            dircount: (self.dir_size / 2).max(1),
                            maxcount: self.dir_size,
                            attr_request: attr_request.clone(),
                        },
                    ],
                )?)
                .await?;
            let (next_cookieverf, batch, eof) = response_openattr_readdir(&response)?;
            let next = next_dir_cursor(next_cookieverf, &batch, eof, cookie)?;
            if entries.len().saturating_add(batch.len()) > max_entries {
                return Err(Error::Protocol(format!(
                    "NFSv4 OPENATTR READDIR exceeded configured limit of {max_entries} entries"
                )));
            }
            entries.extend(
                batch
                    .into_iter()
                    .map(DirEntry::from_wire)
                    .collect::<Result<Vec<_>>>()?,
            );
            match next {
                Some(next) => {
                    cookie = next.cookie;
                    cookieverf = next.cookieverf;
                }
                None => return Ok(entries),
            }
        }
    }

    async fn start_managed_delegations(
        &mut self,
        setup: Option<super::delegation::Setup>,
    ) -> Result<()> {
        let Some(mut setup) = setup else {
            return Ok(());
        };
        setup.reverse = self.rpc.callback_security();
        let config = super::delegation::ControlConfig {
            address: self.rpc.peer_addr()?,
            auth: self.builder.rpc_auth(),
            reserved_port: self.builder.reserved_port,
            timeout: self
                .builder
                .timeout
                .unwrap_or(Duration::from_secs(10))
                .min(Duration::from_secs(10)),
            client_id: self.client_id,
            minor: self.minor_version,
            main_session: self.session_id,
            owner: ClientOwner {
                verifier: self.builder.client_owner_verifier,
                owner_id: self.builder.owner_id.clone(),
            },
            exchange_flags: self.builder.exchange_flags,
            machine_credentials: self.builder.machine_credentials,
        };
        self.delegations = Some(
            ::tokio::task::spawn_blocking(move || super::delegation::Runtime::start(setup, config))
                .await
                .map_err(|error| {
                    Error::Protocol(format!("delegation setup task failed: {error}"))
                })??,
        );
        Ok(())
    }

    async fn stop_managed_delegations(&mut self) -> Result<()> {
        let Some(mut runtime) = self.delegations.take() else {
            return Ok(());
        };
        ::tokio::task::spawn_blocking(move || runtime.stop())
            .await
            .map_err(|error| Error::Protocol(format!("delegation shutdown task failed: {error}")))?
    }

    /// Requests a server read delegation with callbacks managed by this client.
    ///
    /// Requires `.managed_delegations(true)`. Servers may decline the request, in
    /// which case this returns `None`. File contents remain uncached.
    ///
    /// # Errors
    ///
    /// Returns an error if managed callbacks are disabled or opening or closing the
    /// file fails.
    pub async fn request_read_delegation(
        &mut self,
        path: &str,
    ) -> Result<Option<super::delegation::ManagedDelegation>> {
        if self.delegations.is_none() {
            return Err(Error::Protocol(
                "managed delegations are not enabled".into(),
            ));
        }
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let token = self
            .delegations
            .as_ref()
            .and_then(|manager| manager.get(&opened.handle));
        self.close(opened).await?;
        Ok(token)
    }

    /// Requests an explicit write-back grant for an existing regular file.
    /// Enable `managed_delegations(true)` on the builder. If the server refuses
    /// the grant, use ordinary writes. Flush or return the token before reading
    /// or modifying the file through another method on this client.
    ///
    /// # Errors
    ///
    /// Requires NFSv4.1 or later, active callbacks, SIZE and CHANGE attributes,
    /// and server support for WANT_DELEGATION. Propagates access and RPC errors.
    pub async fn request_write_delegation(
        &mut self,
        path: &str,
    ) -> Result<Option<super::delegation::WriteDelegation>> {
        require_minor_version("WANT_DELEGATION", self.minor_version, 1)?;
        if self.delegations.is_none() {
            return Err(Error::Protocol(
                "managed delegations are not enabled".into(),
            ));
        }
        let response = self
            .compound_status(path_ops(
                path,
                vec![
                    Operation::GetFh,
                    Operation::WantDelegation(WantDelegationArgs {
                        want: OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG,
                        claim: DelegationClaim::FileHandle,
                    }),
                    Operation::GetAttr(Bitmap::from_known_attrs(&[FATTR4_CHANGE, FATTR4_SIZE])),
                ],
            )?)
            .await?;
        // GETATTR follows the grant so the cached metadata cannot predate
        // an intervening write. A failed GETATTR still needs DELEGRETURN.
        if !matches!(
            response.results.last(),
            Some(OperationResult::GetAttr { .. })
        ) {
            response.ensure_ok()?;
        }
        let handle = response_getfh(&response)?;
        let delegation = response_want_delegation(&response)?;
        let attributes = response_getattr(&response).and_then(|attr| attr.parse_basic());
        self.delegations
            .as_ref()
            .ok_or_else(|| Error::Protocol("delegation control stopped".into()))?
            .manage_write(&handle, delegation, attributes, self.write_size)
    }

    /// Returns a managed grant and waits for the server to acknowledge it.
    ///
    /// # Errors
    ///
    /// Reports a failed delegation return or an unavailable callback worker.
    pub async fn return_managed_delegation(
        &mut self,
        delegation: super::delegation::ManagedDelegation,
    ) -> Result<()> {
        ::tokio::task::spawn_blocking(move || delegation.return_now())
            .await
            .map_err(|error| Error::Protocol(format!("delegation return task failed: {error}")))?
    }

    /// Returns one third of the advertised lease time, or `None` if the server
    /// provided no positive lease duration.
    pub fn lease_renewal_interval(&self) -> Option<Duration> {
        self.root_fsinfo
            .as_ref()?
            .lease_time_seconds
            .filter(|seconds| *seconds > 0)
            .map(|seconds| Duration::from_secs(u64::from(seconds)) / 3)
    }

    async fn stop_lease_renewal(&mut self) -> Result<()> {
        if let Some(lease) = self.lease_renewal.take() {
            let (session_id, gss_cleanup) = lease.stop().await;
            if self.minor_version == 0 {
                return gss_cleanup;
            }
            let session_cleanup = self
                .raw_compound(
                    "destroy-lease-session",
                    self.minor_version,
                    vec![Operation::DestroySession(session_id)],
                )
                .await
                .and_then(|response| {
                    if matches!(response.status, Status::BadSession | Status::DeadSession) {
                        Ok(())
                    } else {
                        response.ensure_ok()
                    }
                });
            return super::lease::finish_cleanup(
                gss_cleanup,
                "destroy lease session",
                session_cleanup,
            );
        }
        Ok(())
    }

    async fn start_lease_renewal(&mut self) -> Result<()> {
        if !self.builder.automatic_lease_renewal {
            return Ok(());
        }
        let interval = self.lease_renewal_interval().ok_or_else(|| {
            Error::Protocol("server did not advertise a usable NFSv4 lease time".into())
        })?;
        let mut builder = self.builder.clone();
        builder.automatic_lease_renewal = false;
        builder.managed_delegations = false;
        builder.timeout = Some(builder.timeout.unwrap_or(interval).min(interval));
        if self.minor_version == 0 {
            let rpc = RpcClient::connect_with_reserved_port(
                (builder.host.as_str(), builder.port),
                builder.rpc_auth(),
                builder.timeout,
                builder.reserved_port,
            )
            .await?;
            #[cfg(not(feature = "tokio-tls"))]
            let mut rpc = rpc;
            #[cfg(feature = "tokio-tls")]
            let mut rpc = rpc
                .secure(builder.tls.as_ref(), NFS4_PROGRAM, NFS4_VERSION)
                .await?;
            if let Some(observer) = &builder.connection_observer {
                observer.notify(rpc.local_addr()?, rpc.peer_addr()?);
            }
            rpc.set_timeout(builder.timeout);
            let client_id = self.client_id;
            let health = std::sync::Arc::new(super::lease::LeaseHealth::default());
            let worker_health = health.clone();
            let (stop, mut stopped) = ::tokio::sync::oneshot::channel();
            let task = ::tokio::spawn(async move {
                loop {
                    ::tokio::select! {
                        biased;
                        _ = &mut stopped => break,
                        _ = ::tokio::time::sleep(interval) => {}
                    }
                    if !raw_compound_with_rpc(
                        &mut rpc,
                        "renew",
                        0,
                        vec![Operation::Renew(client_id)],
                    )
                    .await
                    .is_ok_and(|response| response.status.is_ok())
                    {
                        worker_health.fail();
                        break;
                    }
                }
                rpc.destroy_gss_context().await
            });
            self.lease_renewal = Some(super::lease::TokioLease {
                health,
                task,
                stop: Some(stop),
                session_id: [0; 16],
            });
            return Ok(());
        }
        let mut keeper = Self::connect_session(builder, false).await?;
        if keeper.client_id != self.client_id {
            let _ = keeper.shutdown().await;
            return Err(Error::nfsv4("EXCHANGE_ID", Status::StaleClientId));
        }
        let session_id = keeper.session_id;
        let health = std::sync::Arc::new(super::lease::LeaseHealth::default());
        let worker_health = health.clone();
        let (stop, mut stopped) = ::tokio::sync::oneshot::channel();
        let task = ::tokio::spawn(async move {
            loop {
                ::tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    _ = ::tokio::time::sleep(interval) => {}
                }
                let healthy = keeper
                    .recovery_compound(Vec::new())
                    .await
                    .is_ok_and(|response| {
                        response.status.is_ok()
                            && crate::v4::client::response_revoked_lock_status(&response).is_none()
                    });
                if !healthy {
                    worker_health.fail();
                    break;
                }
            }
            keeper.rpc.destroy_gss_context().await
        });
        self.lease_renewal = Some(super::lease::TokioLease {
            health,
            task,
            stop: Some(stop),
            session_id,
        });
        Ok(())
    }

    /// Renews the client lease using `RENEW` on NFSv4.0 or a `SEQUENCE`-only compound
    /// on NFSv4.1 and 4.2. For idle clients see [`Self::lease_renewal_interval`].
    ///
    /// # Errors
    ///
    /// Returns an error if the server rejects the client identity or the connection
    /// cannot be recovered.
    pub async fn renew(&mut self) -> Result<()> {
        let operations = if self.minor_version == 0 {
            vec![Operation::Renew(self.client_id)]
        } else {
            Vec::new()
        };
        self.compound(operations).await.map(|_| ())
    }

    /// Cancels tracked offloads, stops managed callbacks and lease renewal, and
    /// destroys the session on NFSv4.1 and 4.2. NFSv4.0 has no session to destroy.
    ///
    /// Release byte-range locks with [`Self::unlock`] first. Dropping the client
    /// closes connections without completing the explicit cleanup sequence.
    ///
    /// # Errors
    ///
    /// Reports failures while releasing local and remote resources.
    pub async fn shutdown(mut self) -> Result<()> {
        let outcome = self.stop_offloads().await;
        let outcome = super::lease::finish_cleanup(
            outcome,
            "stop managed callbacks",
            self.stop_managed_delegations().await,
        );
        let outcome = super::lease::finish_cleanup(
            outcome,
            "stop lease renewal",
            self.stop_lease_renewal().await,
        );
        let session_cleanup = if self.minor_version == 0 {
            Ok(())
        } else {
            self.raw_compound(
                "destroy-session",
                self.minor_version,
                vec![Operation::DestroySession(self.session_id)],
            )
            .await
            .and_then(|response| response.ensure_ok())
        };
        let outcome = super::lease::finish_cleanup(outcome, "destroy session", session_cleanup);
        super::lease::finish_cleanup(
            outcome,
            "destroy RPCSEC_GSS context",
            self.rpc.destroy_gss_context().await,
        )
    }

    /// Cancels tracked offloads, stops managed callbacks and lease renewal, and
    /// destroys the session and the client ID (NFSv4.1+).
    ///
    /// Release byte-range locks with [`Self::unlock`] first. Dropping the client
    /// closes connections without completing the explicit cleanup sequence.
    ///
    /// # Errors
    ///
    /// Reports failures while releasing local and remote resources. The operation is
    /// unavailable on NFSv4.0. The server may refuse to destroy a client ID with
    /// outstanding state.
    pub async fn destroy_client_id(mut self) -> Result<()> {
        require_minor_version("DESTROY_CLIENTID", self.minor_version, 1)?;
        let outcome = self.stop_offloads().await;
        let outcome = super::lease::finish_cleanup(
            outcome,
            "stop managed callbacks",
            self.stop_managed_delegations().await,
        );
        let outcome = super::lease::finish_cleanup(
            outcome,
            "stop lease renewal",
            self.stop_lease_renewal().await,
        );
        let state_cleanup = async {
            let session_response = self
                .raw_compound(
                    "destroy-session",
                    self.minor_version,
                    vec![Operation::DestroySession(self.session_id)],
                )
                .await?;
            session_response.ensure_ok()?;
            let client_response = self
                .raw_compound(
                    "destroy-clientid",
                    self.minor_version,
                    vec![Operation::DestroyClientId(self.client_id)],
                )
                .await?;
            client_response.ensure_ok()
        }
        .await;
        let outcome = super::lease::finish_cleanup(outcome, "destroy client ID", state_cleanup);
        super::lease::finish_cleanup(
            outcome,
            "destroy RPCSEC_GSS context",
            self.rpc.destroy_gss_context().await,
        )
    }

    async fn compound(&mut self, operations: Vec<Operation>) -> Result<CompoundResponse> {
        let response = self.compound_status(operations).await?;
        response.ensure_ok()?;
        Ok(response)
    }

    async fn compound_status(&mut self, operations: Vec<Operation>) -> Result<CompoundResponse> {
        validate_session_compound_operation_count(operations.len(), self.max_operations)?;
        let can_replay_after_session_recovery =
            operations_can_replay_after_session_recovery(&operations);
        if self
            .delegations
            .as_ref()
            .is_some_and(|manager| manager.failed())
        {
            self.recovery_pending = true;
        }
        if self
            .lease_renewal
            .as_ref()
            .is_some_and(|lease| lease.failed())
        {
            self.recovery_pending = true;
        }
        if self.recovery_pending {
            self.recover_session().await?;
            if !can_replay_after_session_recovery {
                return Err(Error::nfsv4("SEQUENCE", Status::BadSession));
            }
        }
        if !crate::v4::client::operations_release_state(&operations) {
            self.locks.ensure_valid()?;
        }
        let mut retry = 0;
        let mut recovered_session = false;
        loop {
            let mut with_sequence = Vec::with_capacity(operations.len() + 1);
            if self.minor_version != 0 {
                with_sequence.push(Operation::Sequence(SequenceArgs {
                    session_id: self.session_id,
                    sequence_id: self.sequence_id,
                    slot_id: 0,
                    highest_slot_id: 0,
                    cache_this: false,
                }));
            }
            with_sequence.extend(operations.iter().cloned());

            let response = match self
                .raw_compound("nfs-rs-v4", self.minor_version, with_sequence)
                .await
            {
                Ok(response) => response,
                Err(err) if err.is_transport_failure() && !recovered_session => {
                    self.recovery_pending = true;
                    if let Err(recovery) = self.recover_session().await {
                        return Err(cleanup_error(err, "NFSv4 session recovery", Err(recovery)));
                    }
                    recovered_session = true;
                    if can_replay_after_session_recovery {
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            if sequence_succeeded(&response) {
                self.read_slots.observe(&response);
                self.sequence_id = self.sequence_id.wrapping_add(1);
            }
            if crate::v4::client::response_revoked_lock_status(&response).is_some() {
                self.check_revoked_locks().await?;
                if !crate::v4::client::operations_release_state(&operations) {
                    self.locks.ensure_valid()?;
                }
            }
            if (response_requires_session_recovery(&response)
                || (self.minor_version == 0
                    && matches!(
                        response.status,
                        Status::StaleClientId | Status::StaleStateId | Status::Expired
                    )))
                && !recovered_session
            {
                let err = session_recovery_error(&response);
                self.recover_session().await?;
                recovered_session = true;
                if !can_replay_after_session_recovery {
                    return Err(err);
                }
                continue;
            }
            if (if self.minor_version == 0 {
                response_allows_delayed_retry_without_sequence(&operations, &response)
            } else {
                response_allows_delayed_retry(&operations, &response)
            }) && let Some(delay) = self.retry_policy.delay_for_retry(retry)
            {
                retry += 1;
                ::tokio::time::sleep(delay).await;
                continue;
            }
            return Ok(response);
        }
    }

    async fn connect_with_builder(builder: ClientBuilder) -> Result<Self> {
        let mut client = Self::connect_session(builder, true).await?;
        if let Err(err) = client.refresh_root_fsinfo().await {
            return Err(cleanup_error(
                err,
                "cleanup DESTROY_SESSION after failed NFSv4 connect",
                client.shutdown().await,
            ));
        }
        if let Err(err) = client.start_lease_renewal().await {
            return Err(cleanup_error(
                err,
                "cleanup session after lease renewal setup",
                client.shutdown().await,
            ));
        }
        Ok(client)
    }

    async fn connect_session(builder: ClientBuilder, complete_reclaim: bool) -> Result<Self> {
        validate_host(&builder.host)?;
        if !(1..=super::slots::MAX_SLOTS).contains(&builder.session_slots) {
            return Err(Error::Protocol("session_slots must be in 1..=32".into()));
        }
        if !builder.initial_path.starts_with('/') {
            return Err(Error::InvalidPath(builder.initial_path));
        }
        path_components(&builder.initial_path)?;
        validate_port("port", builder.port)?;
        validate_owner_id(&builder.owner_id)?;
        validate_open_owner(&builder.open_owner)?;
        validate_transfer_size("read_size", builder.read_size)?;
        validate_transfer_size("write_size", builder.write_size)?;
        validate_transfer_size("dir_size", builder.dir_size)?;
        validate_max_dir_entries(builder.max_dir_entries)?;
        validate_minor_version("max_minor_version", builder.max_minor_version)?;
        if builder.managed_delegations && builder.callback.is_some() {
            return Err(Error::Protocol(
                "managed delegations cannot share a caller-supplied callback endpoint".into(),
            ));
        }

        let mut last_minor_error = None;
        for minor_version in negotiated_minor_versions(builder.max_minor_version) {
            match Self::connect_session_minor(builder.clone(), minor_version, complete_reclaim)
                .await
            {
                Ok(client) => return Ok(client),
                Err(err) if is_minor_version_mismatch(&err) => {
                    last_minor_error = Some(err);
                }
                Err(err) => return Err(err),
            }
        }

        Err(last_minor_error.unwrap_or_else(|| {
            Error::Protocol("NFSv4 server did not accept a supported minor version".to_owned())
        }))
    }

    async fn connect_session_minor(
        mut builder: ClientBuilder,
        minor_version: u32,
        complete_reclaim: bool,
    ) -> Result<Self> {
        #[cfg(feature = "tokio-tls")]
        if builder.tls.is_some()
            && (builder.gss_auth.is_some()
                || builder.managed_delegations
                || builder.callback.is_some())
        {
            return Err(Error::Protocol(
                "RPC-with-TLS excludes GSS and callback channels".into(),
            ));
        }
        if builder.machine_credentials {
            super::client::validate_machine_credentials(minor_version, builder.gss_auth.as_ref())?;
        }
        #[cfg(feature = "ssv")]
        if builder.request_ssv
            && (minor_version == 0
                || builder.machine_credentials
                || builder.callback.is_some()
                || builder.managed_delegations
                || builder
                    .gss_auth
                    .as_ref()
                    .is_none_or(|a| a.service() != crate::rpcsec_gss::GssService::Privacy))
        {
            return Err(Error::Protocol(
                "SP4_SSV requires NFSv4.1+, RPCSEC_GSS privacy and a dedicated forechannel".into(),
            ));
        }
        let stored_builder = builder.clone();
        let rpc = RpcClient::connect_with_reserved_port(
            (builder.host.as_str(), builder.port),
            builder.rpc_auth(),
            builder.timeout,
            builder.reserved_port,
        )
        .await?;
        #[cfg(not(feature = "tokio-tls"))]
        let mut rpc = rpc;
        #[cfg(feature = "tokio-tls")]
        let mut rpc = rpc
            .secure(builder.tls.as_ref(), NFS4_PROGRAM, NFS4_VERSION)
            .await?;
        if let Some(observer) = &builder.connection_observer {
            observer.notify(rpc.local_addr()?, rpc.peer_addr()?);
        }
        rpc.set_timeout(builder.timeout);
        rpc.set_max_record_size(max_record_size_for_payloads(&[
            builder.read_size,
            builder.write_size,
            builder.dir_size,
        ]))?;

        let callback_setup = if builder.managed_delegations {
            let direct = if minor_version == 0
                && let Some(gss) = &builder.gss_auth
            {
                let config = builder.direct_gss.clone().ok_or_else(|| {
                    Error::Protocol(
                        "managed v4.0 GSS callbacks require callback_gss credentials".into(),
                    )
                })?;
                config.validate(gss.service())?;
                Some(config)
            } else {
                None
            };
            let setup = super::delegation::Setup::prepare(
                minor_version,
                rpc.local_addr()?,
                rpc.peer_addr()?,
                builder
                    .timeout
                    .unwrap_or(Duration::from_secs(10))
                    .min(Duration::from_secs(10)),
                direct,
            )?;
            builder.callback = Some((setup.endpoint.clone(), setup.ident));
            Some(setup)
        } else {
            None
        };

        if minor_version == 0 {
            let (callback, callback_ident) = builder.callback.clone().unwrap_or((
                CallbackClient {
                    program: 0,
                    location: NetAddr {
                        netid: "tcp".into(),
                        addr: "0.0.0.0.0.0".into(),
                    },
                },
                0,
            ));
            let response = raw_compound_with_delayed_retry(
                &mut rpc,
                "setclientid",
                0,
                vec![Operation::SetClientId(SetClientIdArgs {
                    client: ClientOwner {
                        verifier: builder.client_owner_verifier,
                        owner_id: builder.owner_id.clone(),
                    },
                    callback,
                    callback_ident,
                })],
                builder.retry_policy,
            )
            .await?;
            response.ensure_ok()?;
            let identity = crate::v4::client::response_set_client_id(&response)?;
            raw_compound_with_delayed_retry(
                &mut rpc,
                "setclientid-confirm",
                0,
                vec![Operation::SetClientIdConfirm(SetClientIdConfirmArgs {
                    client_id: identity.client_id,
                    verifier: identity.verifier,
                })],
                builder.retry_policy,
            )
            .await?
            .ensure_ok()?;
            let mut client = Self {
                rpc,
                locks: LockRegistry::default(),
                offloads: std::collections::HashMap::new(),
                delegations: None,
                recovery_pending: false,
                lease_renewal: None,
                builder: stored_builder,
                client_id: identity.client_id,
                session_id: [0; 16],
                sequence_id: 0,
                read_slots: super::slots::Slots::default(),
                state_protection: StateProtection::None,
                open_seqid: 1,
                v40_owners: crate::v4::client::V40Owners::default(),
                open_owner: builder.open_owner.clone(),
                minor_version,
                max_operations: u32::MAX as usize,
                max_request_size: u32::MAX,
                max_response_size: u32::MAX,
                root_fsinfo: None,
                read_size: builder.read_size,
                write_size: builder.write_size,
                dir_size: builder.dir_size,
                max_dir_entries: builder.max_dir_entries,
                retry_policy: builder.retry_policy,
            };
            if let Err(error) = client.start_managed_delegations(callback_setup).await {
                return Err(cleanup_error(
                    error,
                    "cleanup after callback setup",
                    client.shutdown().await,
                ));
            }
            return Ok(client);
        }

        let exchange = ExchangeIdArgs {
            client_owner: ClientOwner {
                verifier: builder.client_owner_verifier,
                owner_id: builder.owner_id.clone(),
            },
            flags: builder.exchange_flags,
        };
        let exchange = super::client::exchange_id(exchange, builder.machine_credentials);
        #[cfg(feature = "ssv")]
        let exchange = match exchange {
            Operation::ExchangeId(args) if builder.request_ssv => {
                Operation::ExchangeIdSsv(args, crate::rpcsec_gss::ssv::proposal())
            }
            other => other,
        };
        let exchange_res = raw_compound_with_delayed_retry(
            &mut rpc,
            "exchange-id",
            minor_version,
            vec![exchange],
            builder.retry_policy,
        )
        .await?;
        exchange_res.ensure_ok()?;
        #[cfg(feature = "ssv")]
        let (exchange, stored_builder) = if builder.request_ssv {
            let Some(OperationResult::ExchangeId {
                result: Some(exchange),
                ..
            }) = exchange_res.results.first()
            else {
                return Err(Error::Protocol(
                    "missing SP4_SSV EXCHANGE_ID response".into(),
                ));
            };
            let state =
                crate::rpcsec_gss::ssv::Initiator::exchange(exchange, builder.ssv.as_ref())?;
            if exchange.flags & EXCHGID4_FLAG_CONFIRMED_R != 0 {
                rpc.ssv = Some(state.session());
            }
            let mut saved = stored_builder;
            saved.ssv = Some(state);
            (exchange.clone(), saved)
        } else {
            (
                response_exchange_id(&exchange_res, builder.machine_credentials)?,
                stored_builder,
            )
        };
        #[cfg(not(feature = "ssv"))]
        let exchange = response_exchange_id(&exchange_res, builder.machine_credentials)?;
        if builder.exchange_flags == EXCHGID4_FLAG_USE_PNFS_DS
            && exchange.flags & EXCHGID4_FLAG_USE_PNFS_DS == 0
        {
            return Err(Error::Protocol(
                "pNFS endpoint did not advertise the data-server role".into(),
            ));
        }

        let create_session = CreateSessionArgs {
            client_id: exchange.client_id,
            sequence_id: exchange.sequence_id,
            flags: 0,
            fore_channel_attrs: ChannelAttrs {
                max_requests: builder.session_slots,
                ..ChannelAttrs::fore_channel_default()
            },
            back_channel_attrs: ChannelAttrs::back_channel_disabled(),
            callback_program: builder
                .callback
                .as_ref()
                .map_or(0, |(callback, _)| callback.program),
            callback_sec_parms: if builder.callback.is_some() {
                match rpc.callback_security() {
                    Some(context) => vec![context.parms()?],
                    None => vec![CallbackSecParms::AuthSys(builder.auth.clone())],
                }
            } else {
                Vec::new()
            },
        };
        let session_res = raw_compound_with_delayed_retry(
            &mut rpc,
            "create-session",
            minor_version,
            vec![Operation::CreateSession(create_session)],
            builder.retry_policy,
        )
        .await?;
        session_res.ensure_ok()?;
        let session = response_create_session(&session_res)?;
        if let Err(err) = validate_session_channel_attrs(&session.fore_channel_attrs) {
            return Err(cleanup_session_setup_error(
                &mut rpc,
                minor_version,
                session.session_id,
                err,
            )
            .await);
        }
        let max_operations = match session_max_operations(&session.fore_channel_attrs) {
            Ok(max_operations) => max_operations,
            Err(err) => {
                return Err(cleanup_session_setup_error(
                    &mut rpc,
                    minor_version,
                    session.session_id,
                    err,
                )
                .await);
            }
        };
        let max_request_size = session.fore_channel_attrs.max_request_size;
        let max_response_size = session.fore_channel_attrs.max_response_size;
        let mut sequence_id = 1;
        let mut read_slots = super::slots::Slots::new(
            builder.session_slots,
            session.fore_channel_attrs.max_requests,
        );
        #[cfg(feature = "ssv")]
        if let Some(state) = &stored_builder.ssv {
            let (update, ops) = state.prepare(session.session_id, sequence_id)?;
            let reply = raw_compound_with_rpc(&mut rpc, "set-ssv", minor_version, ops).await?;
            update.verify(&reply, session.session_id, sequence_id)?;
            read_slots.observe(&reply);
            sequence_id = sequence_id.wrapping_add(1);
            rpc.ssv = Some(state.session());
        }
        if complete_reclaim {
            let reclaim_res = match reclaim_complete_with_delayed_retry(
                &mut rpc,
                minor_version,
                session.session_id,
                &mut sequence_id,
                max_operations,
                builder.retry_policy,
            )
            .await
            {
                Ok(response) => response,
                Err(err) => {
                    return Err(cleanup_session_setup_error(
                        &mut rpc,
                        minor_version,
                        session.session_id,
                        err,
                    )
                    .await);
                }
            };
            read_slots.observe(&reclaim_res);
            if let Err(err) = ensure_reclaim_complete(&reclaim_res) {
                return Err(cleanup_session_setup_error(
                    &mut rpc,
                    minor_version,
                    session.session_id,
                    err,
                )
                .await);
            }
        }

        let mut client = Self {
            rpc,
            locks: LockRegistry::default(),
            offloads: std::collections::HashMap::new(),
            delegations: None,
            recovery_pending: false,
            lease_renewal: None,
            builder: stored_builder,
            client_id: exchange.client_id,
            session_id: session.session_id,
            sequence_id,
            state_protection: exchange.state_protection,
            read_slots,
            open_seqid: 1,
            v40_owners: crate::v4::client::V40Owners::default(),
            open_owner: builder.open_owner.clone(),
            minor_version,
            max_operations,
            max_request_size,
            max_response_size,
            root_fsinfo: None,
            read_size: builder.read_size,
            write_size: builder.write_size,
            dir_size: builder.dir_size,
            max_dir_entries: builder.max_dir_entries,
            retry_policy: builder.retry_policy,
        };

        if let Err(error) = client.start_managed_delegations(callback_setup).await {
            return Err(cleanup_error(
                error,
                "cleanup after callback setup",
                client.shutdown().await,
            ));
        }
        Ok(client)
    }

    async fn refresh_root_fsinfo(&mut self) -> Result<()> {
        let path = self.builder.initial_path.clone();
        let fsinfo = self.fsinfo(&path).await?;
        self.apply_fsinfo_limits(&fsinfo)?;
        self.root_fsinfo = Some(fsinfo);
        Ok(())
    }

    fn apply_fsinfo_limits(&mut self, fsinfo: &FsInfo) -> Result<()> {
        let read_limit = self
            .builder
            .read_size
            .min(session_payload_limit(self.max_response_size));
        let write_limit = self
            .builder
            .write_size
            .min(session_payload_limit(self.max_request_size));
        let dir_limit = self
            .builder
            .dir_size
            .min(session_payload_limit(self.max_response_size));

        self.read_size = clamp_io_size(fsinfo.max_read, read_limit);
        self.write_size = clamp_io_size(fsinfo.max_write, write_limit);
        self.dir_size = dir_limit;
        self.rpc
            .set_max_record_size(max_record_size_for_payloads(&[
                self.read_size,
                self.write_size,
                self.dir_size,
            ]))?;
        Ok(())
    }

    async fn raw_compound(
        &mut self,
        tag: impl Into<String>,
        minor_version: u32,
        operations: Vec<Operation>,
    ) -> Result<CompoundResponse> {
        let mut operations = operations;
        if minor_version == 0 {
            self.v40_owners.prepare(&mut operations)?;
        }
        let response =
            raw_compound_with_rpc(&mut self.rpc, tag, minor_version, operations.clone()).await?;
        if minor_version == 0 {
            self.v40_owners.record(&operations, &response);
        }
        Ok(response)
    }
}

#[derive(Debug)]
struct CopyTask {
    handle: FileHandle,
    stateid: StateId,
    opens: Vec<OpenedFile>,
    complete: Option<OffloadStatusResult>,
    notification: Option<NetLoc>,
}

#[derive(Debug, Clone)]
struct OpenedFile {
    handle: FileHandle,
    stateid: StateId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenFailureCleanup {
    KeepPath,
    RemovePath,
}

impl Client {
    async fn open(
        &mut self,
        path: &str,
        share_access: u32,
        openhow: OpenHow,
    ) -> Result<OpenedFile> {
        self.open_with_failure_cleanup(path, share_access, openhow, OpenFailureCleanup::KeepPath)
            .await
    }

    async fn open_with_owner(
        &mut self,
        path: &str,
        share_access: u32,
        openhow: OpenHow,
        owner: Vec<u8>,
    ) -> Result<OpenedFile> {
        self.open_with_owner_failure_cleanup(
            path,
            share_access,
            openhow,
            OpenFailureCleanup::KeepPath,
            owner,
        )
        .await
    }

    async fn open_temp(
        &mut self,
        path: &str,
        share_access: u32,
        openhow: OpenHow,
    ) -> Result<OpenedFile> {
        self.open_with_failure_cleanup(path, share_access, openhow, OpenFailureCleanup::RemovePath)
            .await
    }

    async fn open_with_failure_cleanup(
        &mut self,
        path: &str,
        share_access: u32,
        openhow: OpenHow,
        cleanup: OpenFailureCleanup,
    ) -> Result<OpenedFile> {
        if self.minor_version == 0 && self.v40_owners.is_uncertain(&self.open_owner) {
            self.open_owner = default_open_owner(&self.builder.host);
            self.builder.open_owner = self.open_owner.clone();
        }
        let owner = self.open_owner.clone();
        self.open_with_owner_failure_cleanup(path, share_access, openhow, cleanup, owner)
            .await
    }

    async fn open_with_owner_failure_cleanup(
        &mut self,
        path: &str,
        share_access: u32,
        openhow: OpenHow,
        cleanup: OpenFailureCleanup,
        owner: Vec<u8>,
    ) -> Result<OpenedFile> {
        let (parent_components, file_name) = split_parent(path)?;
        let mut retry = 0;
        let mut recovered_session = false;

        loop {
            let seqid = self.current_open_seqid();
            let mut ops = vec![Operation::PutRootFh];
            for component in &parent_components {
                ops.push(Operation::Lookup((*component).to_owned()));
            }
            ops.push(Operation::Open(OpenArgs {
                seqid,
                share_access: share_access
                    | if self.delegations.is_some() && share_access == OPEN4_SHARE_ACCESS_READ {
                        OPEN4_SHARE_ACCESS_WANT_READ_DELEG
                    } else {
                        OPEN4_SHARE_ACCESS_WANT_NO_DELEG
                    },
                share_deny: OPEN4_SHARE_DENY_NONE,
                owner: OpenOwner {
                    client_id: self.client_id,
                    owner: owner.clone(),
                },
                openhow: openhow.clone(),
                claim: OpenClaim::Null(file_name.clone()),
            }));
            ops.push(Operation::GetFh);

            let response = match self.compound_status(ops).await {
                Ok(response) => response,
                Err(err) if err.is_session_recoverable() && !recovered_session => {
                    recovered_session = true;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if response_consumed_owner_seqid(&response, OpCode::Open) {
                self.advance_open_seqid();
            }
            if response_operation_has_delayed_status(&response, OpCode::Open)
                && let Some(delay) = self.retry_policy.delay_for_retry(retry)
            {
                retry += 1;
                ::tokio::time::sleep(delay).await;
                continue;
            }
            if response_operation_requires_session_recovery(&response, OpCode::Open)
                && !recovered_session
            {
                self.recover_session().await?;
                recovered_session = true;
                continue;
            }
            if let Err(error) = response.ensure_ok() {
                return Err(self
                    .cleanup_open_response(path, &response, error, cleanup)
                    .await);
            }
            let open = response_open(&response)?;
            let handle = match response_getfh(&response) {
                Ok(handle) => handle,
                Err(error) => {
                    let close_result = self.close_state_by_path(path, open.stateid).await;
                    return Err(self
                        .cleanup_failed_open(path, error, close_result, cleanup)
                        .await);
                }
            };
            let stateid = if self.minor_version == 0
                && open.result_flags & OPEN4_RESULT_CONFIRM != 0
            {
                match self.confirm_open(&handle, open.stateid).await {
                    Ok(stateid) => stateid,
                    Err(error) => {
                        let close = self
                            .close(OpenedFile {
                                handle,
                                stateid: open.stateid,
                            })
                            .await;
                        return Err(self.cleanup_failed_open(path, error, close, cleanup).await);
                    }
                }
            } else {
                open.stateid
            };
            let opened = OpenedFile { handle, stateid };

            let delegation = match validate_open_result(&open, self.minor_version) {
                Ok(delegation) => delegation,
                Err(error) => {
                    let close_result = self.close(opened).await;
                    return Err(self
                        .cleanup_failed_open(path, error, close_result, cleanup)
                        .await);
                }
            };
            // Retain read grants only when a callback/return worker is running.
            let retained = self
                .delegations
                .as_ref()
                .is_some_and(|manager| manager.retain(&opened.handle, &open.delegation));
            if let Some(delegation_stateid) = delegation
                && !retained
                && let Err(error) = self
                    .return_open_delegation(&opened.handle, delegation_stateid)
                    .await
            {
                let close_result = self.close(opened).await;
                return Err(self
                    .cleanup_failed_open(path, error, close_result, cleanup)
                    .await);
            }

            return Ok(opened);
        }
    }

    async fn open_named_attr(
        &mut self,
        path: &str,
        name: &str,
        share_access: u32,
        openhow: OpenHow,
        create_dir: bool,
    ) -> Result<OpenedFile> {
        validate_named_attr_name(name)?;
        if self.minor_version == 0 && self.v40_owners.is_uncertain(&self.open_owner) {
            self.open_owner = default_open_owner(&self.builder.host);
            self.builder.open_owner = self.open_owner.clone();
        }
        let owner = self.open_owner.clone();
        let mut retry = 0;
        let mut recovered_session = false;

        loop {
            let seqid = self.current_open_seqid();
            let response = match self
                .compound_status(path_ops(
                    path,
                    vec![
                        Operation::OpenAttr { create_dir },
                        Operation::Open(OpenArgs {
                            seqid,
                            share_access: share_access
                                | if self.delegations.is_some()
                                    && share_access == OPEN4_SHARE_ACCESS_READ
                                {
                                    OPEN4_SHARE_ACCESS_WANT_READ_DELEG
                                } else {
                                    OPEN4_SHARE_ACCESS_WANT_NO_DELEG
                                },
                            share_deny: OPEN4_SHARE_DENY_NONE,
                            owner: OpenOwner {
                                client_id: self.client_id,
                                owner: owner.clone(),
                            },
                            openhow: openhow.clone(),
                            claim: OpenClaim::Null(name.to_owned()),
                        }),
                        Operation::GetFh,
                    ],
                )?)
                .await
            {
                Ok(response) => response,
                Err(err) if err.is_session_recoverable() && !recovered_session => {
                    recovered_session = true;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if response_consumed_owner_seqid(&response, OpCode::Open) {
                self.advance_open_seqid();
            }
            if response_operation_has_delayed_status(&response, OpCode::Open)
                && let Some(delay) = self.retry_policy.delay_for_retry(retry)
            {
                retry += 1;
                ::tokio::time::sleep(delay).await;
                continue;
            }
            if response_operation_requires_session_recovery(&response, OpCode::Open)
                && !recovered_session
            {
                self.recover_session().await?;
                recovered_session = true;
                continue;
            }
            if let Err(error) = response.ensure_ok() {
                return Err(self
                    .cleanup_named_attr_open_response(path, name, &response, error)
                    .await);
            }

            let open = response_open(&response)?;
            let handle = match response_getfh(&response) {
                Ok(handle) => handle,
                Err(error) => {
                    let close_result = self
                        .close_named_attr_state_by_path(path, name, open.stateid)
                        .await;
                    return Err(open_cleanup_error(error, close_result));
                }
            };
            let stateid =
                if self.minor_version == 0 && open.result_flags & OPEN4_RESULT_CONFIRM != 0 {
                    match self.confirm_open(&handle, open.stateid).await {
                        Ok(stateid) => stateid,
                        Err(error) => {
                            let close = self
                                .close(OpenedFile {
                                    handle,
                                    stateid: open.stateid,
                                })
                                .await;
                            return Err(open_cleanup_error(error, close));
                        }
                    }
                } else {
                    open.stateid
                };
            let opened = OpenedFile { handle, stateid };

            let delegation = match validate_open_result(&open, self.minor_version) {
                Ok(delegation) => delegation,
                Err(error) => {
                    let close_result = self.close(opened).await;
                    return Err(open_cleanup_error(error, close_result));
                }
            };
            let retained = self
                .delegations
                .as_ref()
                .is_some_and(|manager| manager.retain(&opened.handle, &open.delegation));
            if let Some(delegation_stateid) = delegation
                && !retained
                && let Err(error) = self
                    .return_open_delegation(&opened.handle, delegation_stateid)
                    .await
            {
                let close_result = self.close(opened).await;
                return Err(open_cleanup_error(error, close_result));
            }

            return Ok(opened);
        }
    }

    async fn cleanup_named_attr_open_response(
        &mut self,
        path: &str,
        name: &str,
        response: &CompoundResponse,
        error: Error,
    ) -> Error {
        match response_open(response) {
            Ok(open) => {
                let close_result = self
                    .close_named_attr_state_by_path(path, name, open.stateid)
                    .await;
                open_cleanup_error(error, close_result)
            }
            Err(_) => error,
        }
    }

    async fn close_named_attr_state_by_path(
        &mut self,
        path: &str,
        name: &str,
        stateid: StateId,
    ) -> Result<()> {
        let prefix = path_ops(
            path,
            vec![
                Operation::OpenAttr { create_dir: false },
                Operation::Lookup(name.to_owned()),
            ],
        )?;
        self.close_with_current_filehandle(prefix, stateid).await
    }

    async fn cleanup_open_response(
        &mut self,
        path: &str,
        response: &CompoundResponse,
        error: Error,
        cleanup: OpenFailureCleanup,
    ) -> Error {
        match response_open(response) {
            Ok(open) => {
                let close_result = self.close_state_by_path(path, open.stateid).await;
                self.cleanup_failed_open(path, error, close_result, cleanup)
                    .await
            }
            Err(_) => error,
        }
    }

    async fn cleanup_failed_open(
        &mut self,
        path: &str,
        error: Error,
        close_result: Result<()>,
        cleanup: OpenFailureCleanup,
    ) -> Error {
        let error = open_cleanup_error(error, close_result);
        match cleanup {
            OpenFailureCleanup::KeepPath => error,
            OpenFailureCleanup::RemovePath => cleanup_error(
                error,
                "cleanup REMOVE after failed OPEN post-processing",
                self.remove(path).await,
            ),
        }
    }

    async fn ensure_directory_type(
        &mut self,
        path: &str,
        file_type: Option<FileType>,
    ) -> Result<()> {
        let is_directory = match file_type {
            Some(FileType::Directory) => true,
            Some(_) => false,
            None => self.probe_directory(path).await?,
        };
        if is_directory {
            Ok(())
        } else {
            Err(Error::Protocol(format!(
                "{path:?} exists but is not a directory"
            )))
        }
    }

    async fn path_is_directory(&mut self, path: &str, file_type: Option<FileType>) -> Result<bool> {
        match file_type {
            Some(FileType::Directory) => Ok(true),
            Some(_) => Ok(false),
            None => match self.metadata(path).await?.file_type {
                Some(FileType::Directory) => Ok(true),
                Some(_) => Ok(false),
                None => self.probe_directory(path).await,
            },
        }
    }

    async fn probe_directory(&mut self, path: &str) -> Result<bool> {
        match self
            .compound(path_ops(
                path,
                vec![Operation::ReadDir {
                    cookie: 0,
                    cookieverf: [0; NFS4_VERIFIER_SIZE],
                    dircount: 1,
                    maxcount: self.dir_size.clamp(1, 1024),
                    attr_request: Bitmap::empty(),
                }],
            )?)
            .await
        {
            Ok(response) => response_readdir(&response).map(|_| true),
            Err(Error::NfsV4 {
                status: Status::NotDir | Status::BadType | Status::WrongType,
                ..
            }) => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn supported_attr_request(&mut self, path: &str, attrs: &[u32]) -> Result<Bitmap> {
        let supported = self.supported_attrs(path).await?;
        Bitmap::from_supported_attrs(&supported, attrs)
    }

    async fn public_supported_attr_request(&mut self, path: &str, attrs: &[u32]) -> Result<Bitmap> {
        let supported = self.public_supported_attrs(path).await?;
        Bitmap::from_supported_attrs(&supported, attrs)
    }

    async fn parent_supported_attr_request(&mut self, path: &str, attrs: &[u32]) -> Result<Bitmap> {
        let supported = self.parent_supported_attrs(path).await?;
        Bitmap::from_supported_attrs(&supported, attrs)
    }

    async fn named_attr_supported_attr_request(
        &mut self,
        path: &str,
        attrs: &[u32],
    ) -> Result<Bitmap> {
        let supported_attrs = Bitmap::from_known_attrs(&[FATTR4_SUPPORTED_ATTRS]);
        let response = self
            .compound(path_ops(
                path,
                vec![
                    Operation::OpenAttr { create_dir: false },
                    Operation::GetAttr(supported_attrs),
                ],
            )?)
            .await?;
        let supported = response_getattr(&response)?.parse_supported_attrs()?;
        Bitmap::from_supported_attrs(&supported, attrs)
    }

    async fn get_supported_attr_values(&mut self, path: &str, attrs: &[u32]) -> Result<Fattr> {
        let attrs = self.supported_attr_request(path, attrs).await?;
        if attrs.is_empty() {
            return Ok(Fattr {
                attrmask: attrs,
                attr_vals: Vec::new(),
            });
        }
        let response = self
            .compound(path_ops(path, vec![Operation::GetAttr(attrs)])?)
            .await?;
        response_getattr(&response)
    }

    async fn read_opened_at(
        &mut self,
        opened: &OpenedFile,
        offset: u64,
        count: u32,
    ) -> Result<(bool, Vec<u8>)> {
        let response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::Read {
                    stateid: opened.stateid,
                    offset,
                    count,
                },
            ])
            .await?;
        response_read(&response, count)
    }

    async fn read_plus_opened(
        &mut self,
        opened: &OpenedFile,
        offset: u64,
        count: u32,
    ) -> Result<ReadPlusResult> {
        let response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::ReadPlus(ReadPlusArgs {
                    stateid: opened.stateid,
                    offset,
                    count,
                }),
            ])
            .await?;
        response_read_plus(&response, count)
    }

    async fn io_advise_opened(
        &mut self,
        opened: &OpenedFile,
        offset: u64,
        count: u64,
        hints: &[IoAdviceType],
    ) -> Result<IoAdviseResult> {
        let response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::IoAdvise(IoAdviseArgs {
                    stateid: opened.stateid,
                    offset,
                    count,
                    hints: io_advice_bitmap(hints),
                }),
            ])
            .await?;
        response_io_advise(&response)
    }

    async fn lock_opened(
        &mut self,
        opened: &OpenedFile,
        lock_type: LockType,
        offset: u64,
        length: u64,
        owner: Vec<u8>,
    ) -> Result<(StateId, u32)> {
        let mut retry = 0;
        let mut lock_seqid = 1;
        loop {
            let response = self
                .compound_status(vec![
                    Operation::PutFh(opened.handle.clone()),
                    Operation::Lock(LockArgs {
                        lock_type,
                        reclaim: false,
                        offset,
                        length,
                        locker: Locker::New {
                            open_seqid: self.current_open_seqid(),
                            open_stateid: opened.stateid,
                            lock_seqid,
                            lock_owner: LockOwner {
                                client_id: self.client_id,
                                owner: owner.clone(),
                            },
                        },
                    }),
                ])
                .await?;
            if response_consumed_owner_seqid(&response, OpCode::Lock) {
                self.advance_open_seqid();
                lock_seqid = lock_seqid.wrapping_add(1).max(1);
            }
            if response_operation_has_delayed_status(&response, OpCode::Lock)
                && let Some(delay) = self.retry_policy.delay_for_retry(retry)
            {
                retry += 1;
                ::tokio::time::sleep(delay).await;
                continue;
            }
            return response_lock(&response).map(|stateid| (stateid, lock_seqid));
        }
    }

    async fn unlock_opened(&mut self, lock: &LockState) -> Result<StateId> {
        let mut retry = 0;
        let mut lock_seqid = lock.lock_seqid;
        loop {
            let response = self
                .compound_status(vec![
                    Operation::PutFh(lock.handle.clone()),
                    Operation::LockUnlock(LockUnlockArgs {
                        lock_type: lock.lock_type,
                        seqid: lock_seqid,
                        lock_stateid: lock.lock_stateid,
                        offset: lock.offset,
                        length: lock.length,
                    }),
                ])
                .await?;
            if response_consumed_owner_seqid(&response, OpCode::Locku) {
                lock_seqid = lock_seqid.wrapping_add(1).max(1);
            }
            if response_operation_has_delayed_status(&response, OpCode::Locku)
                && let Some(delay) = self.retry_policy.delay_for_retry(retry)
            {
                retry += 1;
                ::tokio::time::sleep(delay).await;
                continue;
            }
            return response_lock_unlock(&response);
        }
    }

    async fn seek_opened(
        &mut self,
        opened: &OpenedFile,
        offset: u64,
        what: SeekContent,
    ) -> Result<SeekResult> {
        let response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::Seek {
                    stateid: opened.stateid,
                    offset,
                    what,
                },
            ])
            .await?;
        response_seek(&response)
    }

    async fn set_opened_size(&mut self, opened: &OpenedFile, size: u64) -> Result<()> {
        self.set_opened_attrs(opened, Fattr::size(size)).await
    }

    async fn set_opened_attrs(&mut self, opened: &OpenedFile, attrs: Fattr) -> Result<()> {
        let setattr_response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::SetAttr {
                    stateid: opened.stateid,
                    attrs,
                },
            ])
            .await?;
        self.ensure_status(setattr_response, "SETATTR")
    }

    async fn return_open_delegation(
        &mut self,
        handle: &FileHandle,
        stateid: StateId,
    ) -> Result<()> {
        let response = self
            .compound(vec![
                Operation::PutFh(handle.clone()),
                Operation::DelegReturn(stateid),
            ])
            .await?;
        self.ensure_status(response, "DELEGRETURN")
    }

    async fn update_allocation(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
        op: SpaceOp,
    ) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        require_minor_version(op.name(), self.minor_version, NFS4_MINOR_VERSION_V42)?;

        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await?;
        let result = self
            .update_opened_allocation(&opened, offset, length, op)
            .await;
        let close_result = self.close(opened).await;
        finish_with_close(result, close_result)
    }

    async fn update_opened_allocation(
        &mut self,
        opened: &OpenedFile,
        offset: u64,
        length: u64,
        op: SpaceOp,
    ) -> Result<()> {
        let response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                op.into_operation(opened.stateid, offset, length),
            ])
            .await?;
        self.ensure_status(response, op.name())
    }

    async fn write_same_opened(
        &mut self,
        opened: &OpenedFile,
        block: AppDataBlock,
        stable: StableHow,
    ) -> Result<WriteResponse> {
        let requested_count = app_data_block_len(&block)?;
        let response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::WriteSame(WriteSameArgs {
                    stateid: opened.stateid,
                    stable,
                    block,
                }),
            ])
            .await?;
        let write = response_write_same(&response, requested_count)?;
        if !write.committed.satisfies(stable) {
            return Err(Error::Protocol(
                "NFSv4 WRITE_SAME returned weaker stability than requested".into(),
            ));
        }
        Ok(write)
    }

    async fn write_opened_at(
        &mut self,
        opened: &OpenedFile,
        mut offset: u64,
        mut data: &[u8],
    ) -> Result<()> {
        while !data.is_empty() {
            let chunk_len = data.len().min(self.write_size as usize);
            let response = self
                .compound(vec![
                    Operation::PutFh(opened.handle.clone()),
                    Operation::Write {
                        stateid: opened.stateid,
                        offset,
                        stable: StableHow::FileSync,
                        data: data[..chunk_len].to_vec(),
                    },
                ])
                .await?;
            let result = response_write(&response, chunk_len as u32)?;
            let written = result.count;
            let written = written as usize;
            if !result.committed.satisfies(StableHow::FileSync) {
                let commit = self.commit_opened(opened, offset, result.count).await?;
                if commit.verifier != result.verifier {
                    return Err(Error::Protocol(
                        "NFSv4 COMMIT verifier changed after unstable WRITE".into(),
                    ));
                }
            }
            advance_offset(&mut offset, written, "NFSv4 WRITE")?;
            data = &data[written..];
        }
        Ok(())
    }

    async fn commit_opened(
        &mut self,
        opened: &OpenedFile,
        offset: u64,
        count: u32,
    ) -> Result<CommitResult> {
        let response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::Commit { offset, count },
            ])
            .await?;
        response_commit(&response)
    }

    async fn write_opened_from_reader<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        opened: &OpenedFile,
        reader: &mut R,
    ) -> Result<u64> {
        self.write_opened_from_reader_at(opened, 0, reader).await
    }

    async fn write_opened_from_reader_at<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        opened: &OpenedFile,
        mut offset: u64,
        reader: &mut R,
    ) -> Result<u64> {
        let mut written = 0;
        let mut buffer = vec![0; self.write_size as usize];
        loop {
            let read = reader.read(&mut buffer).await?;
            if read == 0 {
                return Ok(written);
            }
            self.write_opened_at(opened, offset, &buffer[..read])
                .await?;
            advance_offset(&mut offset, read, "NFSv4 WRITE reader")?;
            advance_offset(&mut written, read, "NFSv4 WRITE reader total")?;
        }
    }

    async fn copy_opened(&mut self, source: &OpenedFile, target: &OpenedFile) -> Result<u64> {
        let mut offset = 0;
        loop {
            let (eof, data) = self.read_opened_at(source, offset, self.read_size).await?;
            if data.is_empty() {
                return Ok(offset);
            }
            self.write_opened_at(target, offset, &data).await?;
            advance_offset(&mut offset, data.len(), "NFSv4 COPY")?;
            if eof {
                return Ok(offset);
            }
        }
    }

    async fn copy_opened_range_offload(
        &mut self,
        source: &OpenedFile,
        target: &OpenedFile,
        options: CopyOffloadOptions,
    ) -> Result<CopyResult> {
        let count = options.count;
        let response = self
            .compound(vec![
                Operation::PutFh(source.handle.clone()),
                Operation::SaveFh,
                Operation::PutFh(target.handle.clone()),
                Operation::Copy(CopyArgs {
                    src_stateid: source.stateid,
                    dst_stateid: target.stateid,
                    src_offset: options.src_offset,
                    dst_offset: options.dst_offset,
                    count,
                    consecutive: options.consecutive,
                    synchronous: options.synchronous,
                    source_servers: options.source_servers,
                }),
            ])
            .await?;
        response_copy(&response, if count == 0 { u64::MAX } else { count })
    }

    async fn copy_notify_opened(
        &mut self,
        source: &OpenedFile,
        destination_server: NetLoc,
    ) -> Result<CopyNotifyResult> {
        let response = self
            .compound(vec![
                Operation::PutFh(source.handle.clone()),
                Operation::CopyNotify(CopyNotifyArgs {
                    src_stateid: source.stateid,
                    destination_server,
                }),
            ])
            .await?;
        response_copy_notify(&response)
    }

    #[allow(clippy::too_many_arguments)]
    async fn layout_get_opened(
        &mut self,
        opened: &OpenedFile,
        layout_type: LayoutType,
        iomode: LayoutIomode,
        offset: u64,
        length: u64,
        min_length: u64,
        max_count: u32,
        signal_layout_avail: bool,
    ) -> Result<LayoutGetResult> {
        let response = self
            .compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::LayoutGet(LayoutGetArgs {
                    signal_layout_avail,
                    layout_type,
                    iomode,
                    offset,
                    length,
                    min_length,
                    stateid: opened.stateid,
                    max_count,
                }),
            ])
            .await?;
        response_layout_get(&response)
    }

    async fn clone_opened_range(
        &mut self,
        source: &OpenedFile,
        target: &OpenedFile,
        src_offset: u64,
        dst_offset: u64,
        count: u64,
    ) -> Result<()> {
        let response = self
            .compound(vec![
                Operation::PutFh(source.handle.clone()),
                Operation::SaveFh,
                Operation::PutFh(target.handle.clone()),
                Operation::Clone(CloneArgs {
                    src_stateid: source.stateid,
                    dst_stateid: target.stateid,
                    src_offset,
                    dst_offset,
                    count,
                }),
            ])
            .await?;
        self.ensure_status(response, "CLONE")
    }

    async fn confirm_open(&mut self, handle: &FileHandle, stateid: StateId) -> Result<StateId> {
        let mut retry = 0;
        loop {
            let response = self
                .recovery_compound(vec![
                    Operation::PutFh(handle.clone()),
                    Operation::OpenConfirm { stateid, seqid: 0 },
                ])
                .await?;
            if response_operation_has_delayed_status(&response, OpCode::OpenConfirm)
                && let Some(delay) = self.retry_policy.delay_for_retry(retry)
            {
                retry += 1;
                ::tokio::time::sleep(delay).await;
                continue;
            }
            response.ensure_ok()?;
            return crate::v4::client::response_open_confirm(&response);
        }
    }

    async fn close(&mut self, opened: OpenedFile) -> Result<()> {
        self.close_with_current_filehandle(vec![Operation::PutFh(opened.handle)], opened.stateid)
            .await
    }

    async fn close_state_by_path(&mut self, path: &str, stateid: StateId) -> Result<()> {
        let prefix = path_ops(path, Vec::new())?;
        self.close_with_current_filehandle(prefix, stateid).await
    }

    async fn close_with_current_filehandle(
        &mut self,
        operations: Vec<Operation>,
        stateid: StateId,
    ) -> Result<()> {
        let stateid = if self.minor_version == 0 && self.v40_owners.needs_confirmation(stateid) {
            let mut confirm = operations.clone();
            confirm.push(Operation::OpenConfirm { stateid, seqid: 0 });
            let response = self.recovery_compound(confirm).await?;
            response.ensure_ok()?;
            crate::v4::client::response_open_confirm(&response)?
        } else {
            stateid
        };
        let mut retry = 0;
        let mut recovered_session = false;
        loop {
            let seqid = self.current_open_seqid();
            let mut compound = operations.clone();
            compound.push(Operation::Close { seqid, stateid });
            let response = match self.compound_status(compound).await {
                Ok(response) => response,
                Err(err) if err.is_session_recoverable() && !recovered_session => {
                    recovered_session = true;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if response_consumed_owner_seqid(&response, OpCode::Close) {
                self.advance_open_seqid();
            }
            if response_operation_has_delayed_status(&response, OpCode::Close)
                && let Some(delay) = self.retry_policy.delay_for_retry(retry)
            {
                retry += 1;
                ::tokio::time::sleep(delay).await;
                continue;
            }
            if response_operation_requires_session_recovery(&response, OpCode::Close)
                && !recovered_session
            {
                let error = response.ensure_ok().err().unwrap_or_else(|| {
                    Error::Protocol("CLOSE required session recovery but response was OK".into())
                });
                self.recover_session().await?;
                return Err(error);
            }
            response.ensure_ok()?;
            return self.ensure_status(response, "CLOSE");
        }
    }

    fn ensure_status(&self, response: CompoundResponse, operation: &'static str) -> Result<()> {
        self.ensure_status_for(&response, operation)
    }

    fn ensure_status_for(
        &self,
        response: &CompoundResponse,
        operation: &'static str,
    ) -> Result<()> {
        ensure_last_status(response, operation)
    }

    fn current_open_seqid(&self) -> u32 {
        self.open_seqid
    }

    fn advance_open_seqid(&mut self) {
        self.open_seqid = self.open_seqid.wrapping_add(1).max(1);
    }
}

async fn raw_compound_with_rpc(
    rpc: &mut RpcClient,
    tag: impl Into<String>,
    minor_version: u32,
    operations: Vec<Operation>,
) -> Result<CompoundResponse> {
    let tag = tag.into();
    let expected = operations
        .iter()
        .map(Operation::op_code)
        .collect::<Vec<_>>();
    #[cfg(feature = "ssv")]
    rpc.select_protection(&expected);
    let payload = rpc
        .call(
            NFS4_PROGRAM,
            NFS4_VERSION,
            1,
            &CompoundArgs {
                tag: tag.clone(),
                minor_version,
                operations,
            },
        )
        .await?;
    let mut decoder = Decoder::new(&payload);
    let response = CompoundResponse::decode(&mut decoder).map_err(|err| {
        Error::Protocol(format!(
            "failed to decode NFSv4 COMPOUND response for tag {tag:?} at byte {} of {}: {err}",
            decoder.position(),
            payload.len()
        ))
    })?;
    decoder.finish().map_err(|err| {
        Error::Protocol(format!(
            "failed to finish NFSv4 COMPOUND response for tag {tag:?} at byte {} of {}: {err}",
            decoder.position(),
            payload.len()
        ))
    })?;
    validate_compound_response_shape(&tag, &expected, &response)?;
    Ok(response)
}

async fn raw_compound_with_delayed_retry(
    rpc: &mut RpcClient,
    tag: &'static str,
    minor_version: u32,
    operations: Vec<Operation>,
    retry_policy: RetryPolicy,
) -> Result<CompoundResponse> {
    let mut retry = 0;
    loop {
        let response = raw_compound_with_rpc(rpc, tag, minor_version, operations.clone()).await?;
        if response_allows_delayed_retry_without_sequence(&operations, &response)
            && let Some(delay) = retry_policy.delay_for_retry(retry)
        {
            retry += 1;
            ::tokio::time::sleep(delay).await;
            continue;
        }
        return Ok(response);
    }
}

async fn reclaim_complete_with_delayed_retry(
    rpc: &mut RpcClient,
    minor_version: u32,
    session_id: SessionId,
    sequence_id: &mut u32,
    max_operations: usize,
    retry_policy: RetryPolicy,
) -> Result<CompoundResponse> {
    let operations = vec![Operation::ReclaimComplete { one_fs: false }];
    validate_session_compound_operation_count(operations.len(), max_operations)?;

    let mut retry = 0;
    loop {
        let mut compound = Vec::with_capacity(operations.len() + 1);
        compound.push(Operation::Sequence(SequenceArgs {
            session_id,
            sequence_id: *sequence_id,
            slot_id: 0,
            highest_slot_id: 0,
            cache_this: false,
        }));
        compound.extend(operations.iter().cloned());

        let response =
            raw_compound_with_rpc(rpc, "reclaim-complete", minor_version, compound).await?;
        if sequence_succeeded(&response) {
            *sequence_id = (*sequence_id).wrapping_add(1);
        }
        if response_allows_delayed_retry(&operations, &response)
            && let Some(delay) = retry_policy.delay_for_retry(retry)
        {
            retry += 1;
            ::tokio::time::sleep(delay).await;
            continue;
        }
        return Ok(response);
    }
}

async fn cleanup_session_setup_error(
    rpc: &mut RpcClient,
    minor_version: u32,
    session_id: SessionId,
    error: Error,
) -> Error {
    cleanup_error(
        error,
        "cleanup DESTROY_SESSION after failed NFSv4 session setup",
        destroy_session_with_rpc(rpc, minor_version, session_id).await,
    )
}

async fn destroy_session_with_rpc(
    rpc: &mut RpcClient,
    minor_version: u32,
    session_id: SessionId,
) -> Result<()> {
    let response = raw_compound_with_rpc(
        rpc,
        "destroy-session",
        minor_version,
        vec![Operation::DestroySession(session_id)],
    )
    .await?;
    response.ensure_ok()
}

fn is_minor_version_mismatch(err: &Error) -> bool {
    matches!(
        err,
        Error::NfsV4 {
            status: Status::MinorVersionMismatch,
            ..
        }
    )
}

#[cfg(test)]
mod recovery_regressions {
    use super::*;
    use crate::v4::recovery_tests::{disconnect_script, lock_state, restart_script, stateid};

    fn builder(addr: std::net::SocketAddr) -> ClientBuilder {
        Client::builder("127.0.0.1")
            .port(addr.port())
            .owner_id(b"client".to_vec())
            .client_owner_verifier([0; 8])
            .timeout(Some(Duration::from_secs(2)))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn initial_path_avoids_denied_root_attributes_and_survives_reconnect() {
        let server = crate::v4::recovery_tests::initial_path_script();
        let connections = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = connections.clone();
        let err = builder(server.addr).connect().await.unwrap_err();
        assert!(matches!(
            err,
            Error::NfsV4 {
                operation: "GETATTR",
                status: Status::Perm
            }
        ));
        let mut client = builder(server.addr)
            .initial_path("/NFS")
            .open_owner(b"download-owner".to_vec())
            .on_connection(move |local, peer| observed.lock().unwrap().push((local, peer)))
            .connect()
            .await
            .unwrap();
        for reconnect in [false, true] {
            if reconnect {
                client.reconnect().await.unwrap();
            }
            assert_eq!(client.root_fsinfo().unwrap().max_read, Some(65_536));
            assert_eq!(client.root_fsinfo().unwrap().max_write, Some(32_768));
            assert_eq!(
                client.lease_renewal_interval(),
                Some(Duration::from_secs(10))
            );
            let mut output = Vec::new();
            assert_eq!(
                client
                    .read_to_writer("/NFS/aa.log", &mut output)
                    .await
                    .unwrap(),
                4
            );
            assert_eq!(output, b"data");
        }
        client.shutdown().await.unwrap();
        let peers = server.client_addresses();
        assert_eq!(peers.len(), 3);
        assert_eq!(
            *connections.lock().unwrap(),
            [(peers[1], server.addr), (peers[2], server.addr)]
        );
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn initial_path_denial_is_returned_and_session_is_cleaned_up() {
        let server = crate::v4::recovery_tests::denied_initial_path_script();
        let err = builder(server.addr)
            .initial_path("/NFS")
            .connect()
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Error::NfsV4 {
                operation: "GETATTR",
                status: Status::Perm
            }
        ));
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn connection_observer_reports_actual_endpoints_when_lookup_fails() {
        let server = crate::v4::recovery_tests::denied_lookup_script();
        let connections = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = connections.clone();
        let err = builder(server.addr)
            .initial_path("/NFS")
            .on_connection(move |local, peer| observed.lock().unwrap().push((local, peer)))
            .connect()
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Error::NfsV4 {
                operation: "LOOKUP",
                status: Status::Perm
            }
        ));
        let peers = server.client_addresses();
        assert_eq!(peers.len(), 1);
        assert_eq!(*connections.lock().unwrap(), [(peers[0], server.addr)]);
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invalid_initial_path_is_rejected_before_connecting() {
        for path in ["", "NFS", "/NFS/../private"] {
            let err = Client::builder("127.0.0.1")
                .initial_path(path)
                .connect()
                .await
                .unwrap_err();
            assert!(matches!(err, Error::InvalidPath(_)));
        }
    }

    #[::tokio::test]
    async fn session_sequence_wraps_from_max_to_zero_on_wire() {
        use crate::v4::recovery_tests::{Server, Step, handshake, sequence};
        let mut steps = handshake(1, true);
        for sequence_id in [u32::MAX, 0, u32::MAX, 0] {
            steps.push(Step::ok(sequence(1, sequence_id, Vec::new())));
        }
        let server = Server::start(vec![steps]);
        let mut client = Client::connect_session(builder(server.addr), true)
            .await
            .unwrap();
        client.sequence_id = u32::MAX;
        client.renew().await.unwrap();
        assert_eq!(client.sequence_id, 0);
        client.recovery_compound(Vec::new()).await.unwrap();
        assert_eq!(client.sequence_id, 1);
        client.sequence_id = u32::MAX;
        client.recovery_compound(Vec::new()).await.unwrap();
        assert_eq!(client.sequence_id, 0);
        client.renew().await.unwrap();
        assert_eq!(client.sequence_id, 1);
        drop(client);
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn restart_reclaims_open_and_lock_before_reclaim_complete() {
        let server = restart_script(None);
        let mut client = Client::connect_session(builder(server.addr), true)
            .await
            .unwrap();
        let lock = client.locks.register(lock_state());
        client.recover_session().await.unwrap();
        assert_eq!(lock.stateid(), stateid(22));
        assert!(!lock.is_lost());
        client.renew().await.unwrap();
        client.unlock(lock).await.unwrap();
        drop(client);
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn expired_grace_reports_lost_lock_and_blocks_further_io() {
        let server = restart_script(Some(Status::NoGrace));
        let mut client = Client::connect_session(builder(server.addr), true)
            .await
            .unwrap();
        let lock = client.locks.register(lock_state());
        assert!(client.recover_session().await.unwrap_err().is_lost_state());
        assert!(lock.is_lost());
        assert!(client.renew().await.unwrap_err().is_lost_state());
        assert!(client.unlock(lock).await.unwrap_err().is_lost_state());
        client.locks.ensure_valid().unwrap();
        drop(client);
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn read_only_rpc_recovers_after_disconnect() {
        let (server, ops) = disconnect_script(false);
        let mut client = Client::connect_session(builder(server.addr), true)
            .await
            .unwrap();
        client.compound(ops).await.unwrap();
        drop(client);
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mutation_with_lost_reply_is_not_replayed() {
        let (server, ops) = disconnect_script(true);
        let mut client = Client::connect_session(builder(server.addr), true)
            .await
            .unwrap();
        let err = client.compound(ops).await.unwrap_err();
        assert!(err.is_outcome_unknown());
        assert!(!err.is_retryable());
        drop(client);
        server.finish();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn session_reconnect_preserves_existing_locks() {
        let server = crate::v4::recovery_tests::same_client_script();
        let mut client = Client::connect_session(builder(server.addr), true)
            .await
            .unwrap();
        let lock = client.locks.register(lock_state());
        client.recover_session().await.unwrap();
        assert_eq!(lock.stateid(), stateid(5));
        assert!(!lock.is_lost());
        client.unlock(lock).await.unwrap();
        drop(client);
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn background_renewal_uses_separate_session_and_shuts_it_down() {
        let (server, observed) = crate::v4::recovery_tests::lease_script();
        let mut client =
            Client::connect_session(builder(server.addr).automatic_lease_renewal(true), true)
                .await
                .unwrap();
        client.root_fsinfo = Some(
            Fattr {
                attrmask: Bitmap::from_attrs(&[FATTR4_LEASE_TIME]).unwrap(),
                attr_vals: 1_u32.to_be_bytes().to_vec(),
            }
            .parse_fsinfo()
            .unwrap(),
        );
        client.start_lease_renewal().await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !observed.load(std::sync::atomic::Ordering::Acquire) {
            assert!(std::time::Instant::now() < deadline, "no idle heartbeat");
            ::tokio::time::sleep(Duration::from_millis(5)).await;
        }
        client.shutdown().await.unwrap();
        server.finish();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn interrupted_recovery_keeps_successfully_reclaimed_state() {
        let server = crate::v4::recovery_tests::interrupted_reclaim_script();
        let mut client = Client::connect_session(builder(server.addr), true)
            .await
            .unwrap();
        let lock = client.locks.register(lock_state());
        assert!(
            client
                .recover_session()
                .await
                .unwrap_err()
                .is_outcome_unknown()
        );
        assert!(client.recovery_pending);
        client.recover_session().await.unwrap();
        assert_eq!(lock.stateid(), stateid(22));
        client.renew().await.unwrap();
        drop(client);
        server.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn partial_revocation_checks_actual_state_and_acknowledges_only_lost_locks() {
        for lost in [false, true] {
            let server = crate::v4::recovery_tests::revocation_script(lost);
            let mut client = Client::connect_session(builder(server.addr), true)
                .await
                .unwrap();
            let lock = client.locks.register(lock_state());
            let result = client.renew().await;
            assert_eq!(lock.is_lost(), lost);
            if lost {
                assert!(result.unwrap_err().is_lost_state());
            } else {
                result.unwrap();
            }
            let result = client.unlock(lock).await;
            if lost {
                assert!(result.unwrap_err().is_lost_state());
            } else {
                result.unwrap();
            }
            drop(client);
            server.finish();
        }
    }
}

#[cfg(test)]
mod minor_zero_tests {
    use super::*;
    use crate::v4::v40_tests::*;

    fn builder(addr: std::net::SocketAddr) -> ClientBuilder {
        ClientBuilder::new("127.0.0.1")
            .port(addr.port())
            .owner_id(b"v40-client".to_vec())
            .open_owner(b"main".to_vec())
            .client_owner_verifier([7; 8])
            .max_minor_version(0)
    }

    #[::tokio::test]
    async fn confirms_open_and_sequences_independent_owners() {
        let mut steps = connect(1);
        steps.push(Step::open(open(1, b"main", "file"), true, state(1)));
        steps.push(Step::ok(vec![
            Operation::PutFh(fh()),
            Operation::OpenConfirm {
                stateid: state(1),
                seqid: 2,
            },
        ]));
        steps.push(Step::open(open(1, b"other", "second"), false, state(2)));
        steps.push(close(2, state(2)));
        let confirmed = StateId {
            seqid: 2,
            ..state(1)
        };
        steps.push(Step::ok(vec![
            Operation::PutFh(fh()),
            Operation::Read {
                stateid: confirmed,
                offset: 0,
                count: 4,
            },
        ]));
        steps.push(close(3, confirmed));
        steps.push(Step::ok(vec![Operation::Renew(1)]));
        let peer = Peer::start(vec![steps]);
        let mut client = Client::connect_session(builder(peer.addr), true)
            .await
            .unwrap();
        assert_eq!(client.minor_version(), 0);
        assert_eq!(client.session_id(), None);
        let first = client
            .open("/file", OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await
            .unwrap();
        let second = client
            .open_with_owner(
                "/second",
                OPEN4_SHARE_ACCESS_READ,
                OpenHow::NoCreate,
                b"other".to_vec(),
            )
            .await
            .unwrap();
        client.close(second).await.unwrap();
        assert_eq!(
            client.read_opened_at(&first, 0, 4).await.unwrap().1,
            b"data"
        );
        client.close(first).await.unwrap();
        client.renew().await.unwrap();
        client.shutdown().await.unwrap();
        peer.finish();
    }

    #[::tokio::test]
    async fn negotiates_down_to_minor_zero() {
        let peer = Peer::start(vec![mismatch(2), mismatch(1), connect(1)]);
        let client = Client::connect_session(builder(peer.addr).max_minor_version(2), true)
            .await
            .unwrap();
        assert_eq!(client.minor_version(), 0);
        client.shutdown().await.unwrap();
        peer.finish();
    }

    #[::tokio::test]
    async fn confirm_delay_consumes_owner_sequence() {
        let mut steps = connect(1);
        steps.push(Step::open(open(1, b"main", "file"), true, state(1)));
        steps.push(Step {
            status: Status::Delay,
            ..Step::ok(vec![
                Operation::PutFh(fh()),
                Operation::OpenConfirm {
                    stateid: state(1),
                    seqid: 2,
                },
            ])
        });
        steps.push(Step::ok(vec![
            Operation::PutFh(fh()),
            Operation::OpenConfirm {
                stateid: state(1),
                seqid: 3,
            },
        ]));
        steps.push(close(
            4,
            StateId {
                seqid: 2,
                ..state(1)
            },
        ));
        let peer = Peer::start(vec![steps]);
        let mut client = Client::connect_session(builder(peer.addr), true)
            .await
            .unwrap();
        let opened = client
            .open("/file", OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await
            .unwrap();
        client.close(opened).await.unwrap();
        client.shutdown().await.unwrap();
        peer.finish();
    }
    #[::tokio::test]
    async fn reclaims_v40_lock_without_session_only_operations() {
        let mut initial = connect(1);
        initial.push(Step::open(open(1, b"main", "file"), false, state(1)));
        initial.push(Step::ok(vec![
            Operation::PutFh(fh()),
            Operation::Lock(LockArgs {
                lock_type: LockType::Read,
                reclaim: false,
                offset: 10,
                length: 20,
                locker: Locker::New {
                    open_seqid: 2,
                    open_stateid: state(1),
                    lock_seqid: 1,
                    lock_owner: LockOwner {
                        client_id: 1,
                        owner: b"lock".to_vec(),
                    },
                },
            }),
        ]));
        let mut recovered = connect(2);
        recovered.push(Step::open(
            vec![
                Operation::PutFh(fh()),
                Operation::Open(OpenArgs {
                    seqid: 1,
                    share_access: OPEN4_SHARE_ACCESS_READ,
                    share_deny: OPEN4_SHARE_DENY_NONE,
                    owner: OpenOwner {
                        client_id: 2,
                        owner: b"main".to_vec(),
                    },
                    openhow: OpenHow::NoCreate,
                    claim: OpenClaim::Previous(OpenDelegationType::None),
                }),
            ],
            false,
            state(3),
        ));
        recovered.push(Step::ok(vec![
            Operation::PutFh(fh()),
            Operation::Lock(LockArgs {
                lock_type: LockType::Read,
                reclaim: true,
                offset: 10,
                length: 20,
                locker: Locker::New {
                    open_seqid: 2,
                    open_stateid: state(3),
                    lock_seqid: 1,
                    lock_owner: LockOwner {
                        client_id: 2,
                        owner: b"lock".to_vec(),
                    },
                },
            }),
        ]));
        recovered.push(Step::ok(vec![
            Operation::PutFh(fh()),
            Operation::LockUnlock(LockUnlockArgs {
                lock_type: LockType::Read,
                seqid: 2,
                lock_stateid: state(8),
                offset: 10,
                length: 20,
            }),
        ]));
        recovered.push(Step::ok(vec![Operation::ReleaseLockOwner(LockOwner {
            client_id: 2,
            owner: b"lock".to_vec(),
        })]));
        recovered.push(close(3, state(3)));
        let peer = Peer::start(vec![initial, recovered]);
        let mut client = Client::connect_session(builder(peer.addr), true)
            .await
            .unwrap();
        let opened = client
            .open("/file", OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await
            .unwrap();
        let (lock_stateid, lock_seqid) = client
            .lock_opened(&opened, LockType::Read, 10, 20, b"lock".to_vec())
            .await
            .unwrap();
        let lock = client.locks.register(LockState {
            client_id: 1,
            handle: opened.handle,
            open_stateid: opened.stateid,
            lock_stateid,
            lock_seqid,
            lock_type: LockType::Read,
            offset: 10,
            length: 20,
            owner: b"lock".to_vec(),
            open_owner: b"main".to_vec(),
            lost: None,
        });
        client.reconnect().await.unwrap();
        assert!(!lock.is_lost());
        client.unlock(lock).await.unwrap();
        client.shutdown().await.unwrap();
        peer.finish();
    }

    #[::tokio::test]
    async fn confirms_unconfirmed_open_before_cleanup_after_getfh_failure() {
        let mut steps = connect(1);
        steps.push(Step {
            status: Status::Io,
            ..Step::open(open(1, b"main", "file"), true, state(1))
        });
        steps.push(Step::ok(vec![
            Operation::PutRootFh,
            Operation::Lookup("file".into()),
            Operation::OpenConfirm {
                stateid: state(1),
                seqid: 2,
            },
        ]));
        steps.push(Step::ok(vec![
            Operation::PutRootFh,
            Operation::Lookup("file".into()),
            Operation::Close {
                stateid: StateId {
                    seqid: 2,
                    ..state(1)
                },
                seqid: 3,
            },
        ]));
        let peer = Peer::start(vec![steps]);
        let mut client = Client::connect_session(builder(peer.addr), true)
            .await
            .unwrap();
        let error = client
            .open("/file", OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::NfsV4 {
                    status: Status::Io,
                    ..
                }
            ),
            "{error:?}"
        );
        client.shutdown().await.unwrap();
        peer.finish();
    }
}

#[path = "pnfs/tokio.rs"]
mod pnfs_io;

#[path = "append_tokio.rs"]
mod locked_append;

#[path = "slots_tokio.rs"]
mod parallel_reads;
