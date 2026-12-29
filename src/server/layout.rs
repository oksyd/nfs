//! Metadata-server adapter for non-file pNFS layouts.
//!
//! Install a [Provider] with [ServerBuilder::pnfs_layout](super::ServerBuilder::pnfs_layout).
//! A provider serves one layout type and one logical device. It must map
//! the same filesystem as the server, enforce storage access and lease
//! fencing independently, and keep ordinary file I/O coherent.
//!
//! Callbacks run synchronously under the metadata state lock. Avoid reentry,
//! unbounded waits and holding a lock across calls into the NFS server.
//!
//! # Provider lifecycle
//!
//! 1. [Provider::device] returns a topology or object device for one client.
//! 2. After verifying the OPEN, the server calls [Provider::grant]. Each
//!    grant holds one encoded segment of at most 16 KiB. Multiple readers
//!    may coexist. A write grant excludes other layouts on that file.
//! 3. [Grant::commit] records initialized extents and publishes metadata.
//! 4. [Grant::report] receives file-specific return data. The server drops
//!    the grant on final return, lease expiration or server shutdown.
//!
//! Storage must enforce its own block access policy, including protection
//! of unused space, and prevent reuse until old clients have been fenced.
//! The metadata server alone cannot constrain direct access to a raw LUN.
//!
//! ```no_run
//! use nfs::server::{FileSystem, Server, layout::Provider};
//!
//! fn serve(fs: impl FileSystem, layouts: impl Provider) -> nfs::Result<Server> {
//!     Server::builder(fs)
//!         .pnfs_layout(layouts)
//!         .bind("127.0.0.1:2049")
//! }
//! ```

use super::{Credentials, FsResult, NodeId};
use crate::v3::NfsStatus;
use crate::v4::{DeviceAddr, DeviceId, Layout, LayoutType};

/// Authorized LAYOUTGET parameters supplied to a storage provider.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Device identifier assigned by this server instance.
    pub device_id: DeviceId,
    /// Object in the exported filesystem.
    pub node: NodeId,
    /// Effective credentials after export policy mapping.
    pub credentials: &'a Credentials,
    /// Client identity established by EXCHANGE_ID.
    pub client_id: u64,
    /// Whether read/write access has been requested.
    pub write: bool,
    /// Beginning of requested range, in bytes.
    pub offset: u64,
    /// Requested length in bytes. All ones means through the end of the file.
    pub length: u64,
    /// Minimum contiguous length needed by the client.
    pub minimum: u64,
    /// Last RFC 5663 layout hint in seconds. All ones means unbounded.
    pub maximum_io_time: Option<u64>,
}

/// Allocates storage layouts for one export. The layout type and block size
/// must remain constant for the lifetime of the server.
pub trait Provider: std::fmt::Debug + Send + Sync + 'static {
    /// Selects the block, SCSI or OSD-2 layout.
    fn layout_type(&self) -> LayoutType;
    /// Allocation granularity, a power of two between 512 bytes and 1 MiB.
    fn block_size(&self) -> u32;
    /// Returns a GETDEVICEINFO address with at most 4096 bytes of opaque data.
    /// Discovery can precede OPEN. Any authority issued here must be
    /// independently limited to the requesting client.
    ///
    /// # Errors
    ///
    /// Reject unknown clients and failures to register a safe storage identity.
    fn device(&self, client_id: u64, device_id: DeviceId) -> FsResult<DeviceAddr>;
    /// Pins a mapping for a checked OPEN or lock stateid. Only one grant per
    /// client and file can be held at a time. The server drops an unused grant
    /// immediately if it cannot deliver the mapping.
    ///
    /// # Errors
    ///
    /// Reject requests without adequate authorization, safe fencing, or a
    /// coherent mapping. Block clients can advertise unbounded I/O times, in
    /// which case fencing must be enforced directly by storage.
    fn grant(&self, req: Request<'_>) -> FsResult<Box<dyn Grant>>;
}

/// A pinned mapping. Implement Drop to synchronously fence the client and
/// release reservations on final return, expiration, recall or server shutdown.
/// After a partial return the provider must keep all blocks pinned until drop.
/// Provider implementations must also handle server crashes out of band.
pub trait Grant: Send + Sync + 'static {
    /// Returns the granted range, mode and encoded layout content.
    fn layout(&self) -> Layout;
    /// Persists storage changes and updates the visible file size and time.
    /// RFC 5664 object updates normally have zero offset and length. Use
    /// the optional last written byte and storage state to refresh metadata.
    /// The update body is layout-specific. For block and SCSI layouts the
    /// server also checks that initialized ranges belong to this grant.
    ///
    /// # Errors
    ///
    /// Reject invalid storage updates and report durability failures.
    fn commit(&self, offset: u64, length: u64, last: Option<u64>, body: &[u8]) -> FsResult<()>;
    /// Processes a file-specific LAYOUTRETURN report before releasing a range.
    ///
    /// # Errors
    ///
    /// The default accepts only empty reports. Object providers can parse and
    /// record device errors here.
    fn report(&self, body: &[u8]) -> FsResult<()> {
        if body.is_empty() {
            Ok(())
        } else {
            Err(NfsStatus::Inval)
        }
    }
}
