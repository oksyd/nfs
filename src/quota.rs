//! RQUOTA v1 (users) and v2 (users and groups).
//!
//! Use the quota service address, which can differ from the NFS port.
//! A server built with `ServerBuilder::quota` serves both programs on the
//! same port. Queries return `None` for accounts without a matching record.
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! # {
//! use nfs::quota::{Client, Options, QuotaSubject};
//! let mut client = Client::connect("files.example.com:2049", Options::default())?;
//! let account = QuotaSubject::User(nfs::AuthSys::current().uid);
//! if let Some(record) = client.get_quota("/export", account, true)? {
//!     println!("{} bytes used", record.used_bytes);
//! }
//! # }
//! # Ok::<(), nfs::Error>(())
//! ```

/// An account on the exported filesystem.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaSubject {
    /// A user quota identified by the numeric UID.
    User(u32),
    /// A group quota identified by the numeric GID. Requires RQUOTA v2.
    Group(u32),
}

/// Limits and current usage. A zero limit denotes unlimited usage.
///
/// Space is in bytes. RQUOTA reports 32-bit block counts, so replies round
/// up to KiB or larger power-of-two blocks for large volumes. Counts that
/// still do not fit saturate at the wire maximum.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Quota {
    /// Whether the quota is enabled. Inactive records are omitted from
    /// GETACTIVEQUOTA replies.
    pub active: bool,
    /// Maximum space the account can consume, in bytes.
    pub hard_bytes: u64,
    /// Space threshold in bytes above which the grace period applies.
    pub soft_bytes: u64,
    /// Space currently charged to the account, in bytes.
    pub used_bytes: u64,
    /// Maximum number of filesystem objects charged to the account.
    pub hard_files: u64,
    /// File count above which the file grace period applies.
    pub soft_files: u64,
    /// Current number of charged filesystem objects.
    pub used_files: u64,
    /// Seconds remaining before the space soft limit is enforced.
    pub space_grace_seconds: u64,
    /// Seconds remaining before the file count soft limit is enforced.
    pub file_grace_seconds: u64,
}

/// Which fields to replace in a Linux RQUOTA SET request.
/// The service controls activation. The record's `active` flag is ignored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaUpdate {
    /// Set limits and grace periods, leaving kernel usage counters alone.
    Limits(Quota),
    /// Replace only the byte and file usage counters.
    Usage(Quota),
    /// Replace both usage and limits, including grace periods.
    All(Quota),
}

#[cfg(any(feature = "blocking", feature = "tokio"))]
mod client;
#[cfg(feature = "tokio")]
pub use client::AsyncClient;
#[cfg(feature = "blocking")]
pub use client::Client;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use client::Options;
