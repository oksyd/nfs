//! NFSv3 client support.
//!
//! NFSv3 uses a separate MOUNT service to resolve an export such as
//! `host:/export` into a server file handle. The high-level clients hide that
//! setup and operate on paths inside the mounted export.
//!
//! Builders can select TCP or UDP using [`Transport`]. Byte-range locking is
//! available through the [`nlm`] module. For lock recovery after a server
//! restart, use the monitored clients in `nsm` with a local `rpc.statd`.
//!
//! Use `blocking::Client` with the default `blocking` feature or
//! `tokio::Client` with the `tokio` feature.
//!
//! # Discovery and forwarded connections
//!
//! The client normally queries portmapper for MOUNT and NFS. Set both
//! `mount_port` and `nfs_port` to connect directly to known endpoints.
//! [POSIX ACLs](acl) use the optional NFSACL v3 program.
//! Locking uses a separate NLM endpoint. A TCP proxy opens its own connection
//! to the server, so it can change the source address and port the server sees.
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! # {
//! use nfs::v3::blocking::Client;
//! use std::time::Duration;
//!
//! let mut client = Client::builder("127.0.0.1", "/export")
//!     .mount_port(12048)
//!     .nfs_port(12049)
//!     .timeout(Some(Duration::from_secs(5)))
//!     .connect()?;
//! let bytes = client.read("/hello.txt")?;
//! client.unmount()?;
//! # }
//! # Ok::<(), nfs::Error>(())
//! ```

#[cfg(feature = "blocking")]
pub mod blocking;
pub(crate) mod blocking_rpc;
pub(crate) mod client;
#[cfg(feature = "tokio")]
pub(crate) mod tokio_rpc;
mod transport;
pub use transport::Transport;
mod mount;
pub(crate) mod portmap;
pub(crate) mod proto;

#[cfg(feature = "tokio")]
pub mod tokio;

/// Low-level NFSv3, MOUNT, and portmapper wire types.
///
/// Enable `protocol` for direct RPC calls. Use [`MountClient`](self::protocol::MountClient)
/// to acquire a handle and [`Nfs3Client`](self::protocol::Nfs3Client) to perform
/// operations on it. Choose an authentication flavor the export accepts.
///
/// # Examples
///
/// Look up the root attributes on a server that accepts AUTH_SYS.
///
/// ```no_run
/// use nfs::AuthSys;
/// use nfs::v3::protocol::{MOUNT_PROGRAM, MOUNT_VERSION, MountClient, NFS_PORT,
///                         Nfs3Client, get_tcp_port};
///
/// let host = "files.example.com";
/// let port = get_tcp_port(host, MOUNT_PROGRAM, MOUNT_VERSION)?;
/// let mut mount = MountClient::connect((host, port), AuthSys::current())?;
/// let mut nfs = Nfs3Client::connect((host, NFS_PORT), AuthSys::current())?;
/// let root = mount.mount("/export")?;
/// let attrs = nfs.getattr(&root.file_handle);
/// mount.unmount("/export")?;
/// assert!(attrs?.is_dir());
/// # Ok::<(), nfs::Error>(())
/// ```
#[cfg(feature = "protocol")]
pub mod protocol {
    pub use super::mount::*;
    pub use super::portmap::*;
    pub use super::proto::*;
}

pub use client::{DirEntry, DirPage, DirPageCursor, RemoteTarget};
pub use mount::{Export, MountEntry, MountStatus};
pub use proto::{
    ACCESS3_DELETE, ACCESS3_EXECUTE, ACCESS3_EXTEND, ACCESS3_LOOKUP, ACCESS3_MODIFY, ACCESS3_READ,
    AccessResult, CommitResult, FSF3_CANSETTIME, FSF3_HOMOGENEOUS, FSF3_LINK, FSF3_SYMLINK,
    FileAttr, FileHandle, FileType, FsInfo, FsStat, NFS_PORT, NFS_PROGRAM, NFS_VERSION,
    NFS3_COOKIEVERFSIZE, NFS3_CREATEVERFSIZE, NFS3_FHSIZE, NFS3_NSECONDS_PER_SECOND,
    NFS3_WRITEVERFSIZE, NfsStatus, NfsTime, PathConf, SetAttr, SetTime, StableHow,
};

pub mod acl;
pub use acl::{PosixAcl, PosixAcls};
pub mod nlm;
pub use nlm::{NlmHolder, NlmLock, NlmLockRequest, NlmLockToken, NlmStatus};

#[cfg(all(test, any(feature = "blocking", feature = "tokio")))]
mod transport_tests;

#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod nsm;
