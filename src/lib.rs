//! Userspace NFS clients and an embeddable NFS server.
//!
//! Use [`v3`] or [`v4`] to access remote files without a local mount.
//! Both clients support TCP. NFSv3 also supports UDP.
//! Use [`path::from_bytes`] and [`path::to_bytes`] for non-UTF-8 file names.
//!
//! # Cargo features
//!
//! | Feature | API |
//! | --- | --- |
//! | `blocking` (default) | Synchronous NFSv2, NFSv3 and NFSv4 clients |
//! | `tokio` | Async clients using Tokio I/O |
//! | `tls` | RPC-with-TLS over TCP for blocking clients and the server |
//! | `tokio-tls` | RPC-with-TLS for Tokio clients, includes `tokio` and `tls` |
//! | `server` | Embeddable NFS server and filesystem backends |
//! | `kerberos` | System GSS provider for [`rpcsec_gss`] |
//! | `ssv` | NFSv4.1+ shared secret state protection with RPCSEC_GSS privacy for bootstrap |
//! | `rdma` | RPC-over-RDMA v1 using an application-provided endpoint, includes `protocol` |
//! | `protocol` | Low-level wire types and XDR codecs |
//!
//! Disable default features to build a server or Tokio application without
//! the blocking clients.
//!
//! # Choosing a client
//!
//! | Task | NFSv3 | NFSv4 |
//! | --- | --- | --- |
//! | Connect | `host:/export` | `host` |
//! | Read the same file | `/hello.txt` | `/export/hello.txt` |
//! | Choose ports | `mount_port` and `nfs_port` | `port` |
//! | Close the client | `unmount` | `shutdown` |
//!
//! The blocking and Tokio APIs use the same path conventions. With Tokio,
//! await network operations, including cleanup, inside a running runtime.
//!
//! Use `v2` for legacy endpoints with 32-bit file sizes and 8 KiB transfers.
//! The server accepts NFSv2 and MOUNT v1 only when `nfsv2(true)` is set.
//! The separate [`quota`] clients query user and group quotas. Administrative
//! updates require explicit server configuration.
//!
//! For concurrent NFSv4.1+ reads, configure `session_slots` on the client
//! builder and call `read_range_parallel`. Ordinary operations use slot zero.
//!
//! # Reading a file
//!
//! With NFSv3, select the export when connecting. File paths start at
//! the root of that export.
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! # {
//! let mut client = nfs::v3::blocking::Client::connect("nfs.example.com:/export")?;
//! let bytes = client.read("/hello.txt")?;
//! client.unmount()?;
//! # }
//! # Ok::<(), nfs::Error>(())
//! ```
//!
//! With NFSv4, include the export in the file path. `initial_path` selects
//! the directory used for filesystem discovery. Use `read_to_writer` to
//! stream a file without buffering its entire contents.
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! # {
//! let mut client = nfs::v4::blocking::Client::builder("nfs.example.com")
//!     .initial_path("/export")
//!     .connect()?;
//! client.read_to_writer("/export/hello.txt", &mut std::io::stdout())?;
//! client.shutdown()?;
//! # }
//! # Ok::<(), nfs::Error>(())
//! ```
//!
//! # Writing and replacing files
//!
//! Use `write` for in-place replacement. A failed transfer can leave an empty
//! or partially written file. Use `write_atomic` when readers should see the
//! old file until a temporary sibling is ready to be renamed into place.
//! Existing open handles then continue to refer to the old object.
//!
//! Use `append_locked` when multiple writers append to the same existing
//! file. Every writer must follow the same locking convention. An interrupted
//! append can leave part of a record on the server.
//!
//! # Authentication and retries
//!
//! Clients use [`AuthSys::current`] by default. For exports requiring a
//! privileged source port, set `reserved_port(true)` on the client builder.
//! For Kerberos authentication and message protection, see [`rpcsec_gss`].
//!
//! If [`Error::is_outcome_unknown`] returns true, check the remote state
//! before retrying a write. The server may have applied the change.
//! [`RetryPolicy`] controls backoff for retryable replies. A socket timeout
//! bounds an individual I/O operation, so a transfer involving several
//! requests can take longer.
//!
//! # Serving files
//!
//! Enable `server` to build a listener with `server::Server::builder`.
//! On Linux, `server::LocalFileSystem` exports an existing directory.
//! Implement `server::FileSystem` for a custom storage backend. The server
//! can run independently of both client APIs.

#![deny(missing_docs)]

mod error;
pub mod path;
pub mod quota;
#[cfg(feature = "rdma")]
pub mod rdma;
mod retry;
pub(crate) mod rpc;
pub mod rpcsec_gss;
#[cfg(feature = "server")]
pub mod server;
mod socket;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "tokio")]
mod tokio_rpc;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod v2;
pub mod v3;
pub mod v4;
#[cfg(not(feature = "protocol"))]
pub(crate) mod xdr;
#[cfg(feature = "protocol")]
pub mod xdr;

pub use error::{Error, Result};
pub use retry::RetryPolicy;
pub use rpc::{AUTH_SYS_MACHINE_NAME_MAX, AUTH_SYS_MAX_GROUPS, Auth, AuthSys};
