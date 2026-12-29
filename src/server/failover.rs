//! Single-active Linux failover for one or more exports and private state on shared storage.
//!
//! Hosts must see the same native file handles, UID mappings, and filesystem
//! identity. The state filesystem must provide coherent reads, cluster-wide
//! exclusive flock, atomic rename and durable fsync. Use external fencing to
//! exclude a partitioned or stalled host before its storage locks are recovered.
//! This module does not manage a floating IP, replication or host fencing.
//!
//! Use identical export and authentication settings on every candidate. Mount
//! the shared filesystems before starting candidates. Keep the state directory
//! outside the export and preserve it, including lock files, across restarts.
//! A newly elected server uses the normal NFS restart grace and reclaim paths.
//! For a planned handoff, call [`Server::shutdown`] on the active server and
//! retry activation on the standby. See `examples/failover.rs`.

use super::state::Directory;
use super::{Server, Shared};
use crate::{Error, Result};
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[cfg(target_os = "linux")]
pub(super) use linux::Lease;
#[cfg(target_os = "linux")]
pub use linux::Standby;
#[cfg(not(target_os = "linux"))]
pub(super) struct Lease {
    epoch: u64,
    recovery: Arc<Directory>,
}

pub(super) fn recovery_directory(
    state: Option<std::path::PathBuf>,
    lease: Option<&Lease>,
) -> Result<Option<Arc<Directory>>> {
    if let Some(lease) = lease {
        return Ok(Some(lease.recovery.clone()));
    }
    Ok(state.map(Directory::open).transpose()?.map(Arc::new))
}

impl Shared {
    pub(super) fn check_failover(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(lease) = &self.failover {
            lease.verify(self.recovery.as_deref())?;
        }
        Ok(())
    }
}

impl Server {
    /// Checks the listener and active ownership. Returns the durable activation
    /// number, or `None` for a running server started without failover.
    ///
    /// # Errors
    ///
    /// Fails if the listener stopped or the server can no longer verify its
    /// exclusive ownership. Withdraw the instance from client routing on error.
    pub fn active_epoch(&self) -> Result<Option<u64>> {
        if self.control.stopped.load(Ordering::Acquire)
            || self
                .thread
                .as_ref()
                .is_none_or(|thread| thread.is_finished())
        {
            return Err(Error::Protocol("NFS listener stopped".into()));
        }
        self.shared.check_failover()?;
        Ok(self.shared.failover.as_ref().map(|lease| lease.epoch))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::super::ServerBuilder;
    use super::*;
    use crate::xdr::{Decoder, Encoder};
    use std::io;
    use std::net::ToSocketAddrs;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;

    const RECORD: &str = "active-epoch";
    const MAX_RECORD: usize = 8192;
    const MAGIC: &[u8] = b"NFSRSHA1";

    /// A candidate for an existing private shared state directory.
    #[derive(Clone, Debug)]
    pub struct Standby {
        path: PathBuf,
        identity: (u64, u64),
    }

    fn identity(path: &Path) -> io::Result<(u64, u64)> {
        let meta = path.symlink_metadata()?;
        // SAFETY: geteuid has no preconditions.
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "failover state must be a private directory owned by the server",
            ));
        }
        Ok((meta.dev(), meta.ino()))
    }

    impl Standby {
        /// Opens a candidate for a pre-existing 0700 shared state directory.
        /// The directory is never automatically recreated after a mount loss.
        ///
        /// # Errors
        ///
        /// Rejects missing directories, symlinks, paths owned by another
        /// account or directories with group or other permission bits.
        pub fn new(path: impl AsRef<Path>) -> Result<Self> {
            let path = std::path::absolute(path)?;
            let identity = identity(&path)?;
            Ok(Self { path, identity })
        }

        /// Acquires the election lock without waiting. Returns `Ok(None)` if
        /// another candidate owns it. Only the winner opens a backend and binds.
        ///
        /// The factory receives the shared `handles` path for persistent file
        /// handles. For [`Server::from_exports`], create one subdirectory under
        /// that path per backend. Preserve this mapping on every candidate.
        /// The server's protocol recovery directory is set automatically.
        /// A successful activation holds the election through worker shutdown.
        ///
        /// # Errors
        ///
        /// Returns an error if the shared state or export identity has changed,
        /// the backend cannot recover its root handle, or listener startup
        /// fails. The factory must leave the protocol recovery directory unset.
        ///
        /// # Examples
        ///
        /// ```no_run
        /// use nfs::server::{LocalFileSystem, Server, failover::Standby};
        ///
        /// let candidate = Standby::new("/srv/shared/nfs-state")?;
        /// let active = candidate.try_activate("127.0.0.1:12049", |handles| {
        ///     let fs = LocalFileSystem::with_persistent_handles("/srv/shared/files", handles)?;
        ///     Ok(Server::builder(fs).read_only(true))
        /// })?;
        /// if let Some(server) = active {
        ///     server.wait()?;
        /// }
        /// # Ok::<(), nfs::Error>(())
        /// ```
        pub fn try_activate(
            &self,
            address: impl ToSocketAddrs,
            build: impl FnOnce(&Path) -> Result<ServerBuilder>,
        ) -> Result<Option<Server>> {
            if identity(&self.path)? != self.identity {
                return Err(Error::Protocol("failover state directory changed".into()));
            }
            let directory = match Directory::open_existing(&self.path) {
                Ok(directory) => directory,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            directory.verify_owner(&self.path)?;
            let mut builder = build(&self.path.join("handles"))?;
            if builder.state_directory.is_some() {
                return Err(Error::Protocol(
                    "failover manages the recovery directory".into(),
                ));
            }
            let protocol = self.path.join("protocol");
            let existing = directory.load(RECORD, MAX_RECORD)?.is_some();
            let recovery = if existing {
                Directory::open_existing(&protocol)?
            } else {
                Directory::open(&protocol)?
            };
            recovery.verify_owner(&protocol)?;
            let mut roots = Encoder::new();
            if let Some(exports) = &builder.exports {
                roots.write_fixed_opaque(&super::super::exports::recovery::prepare_failover(
                    exports, &self.path, &recovery, !existing,
                )?);
            } else {
                builder
                    .fs
                    .validate_shared_control_directory(&self.path)
                    .map_err(|_| {
                        Error::Protocol("failover state must be outside the export".into())
                    })?;
                let handle = super::super::exports::recovery::persistent_root(builder.fs.as_ref())?;
                roots.write_string(&builder.options.export_path, 1024)?;
                roots.write_opaque(&handle, 64)?;
            }
            let server_identity = match recovery.load("v4-server-identity", 16)? {
                Some(bytes) if bytes.len() == 16 => bytes,
                None if !existing => {
                    let mut identity = vec![0u8; 16];
                    getrandom::fill(&mut identity).map_err(io::Error::other)?;
                    recovery.store("v4-server-identity", &identity)?;
                    identity
                }
                _ => {
                    return Err(Error::Protocol(
                        "missing or damaged failover server identity".into(),
                    ));
                }
            };
            let mut signature = Encoder::new();
            signature.write_u64(self.path.join("lock").symlink_metadata()?.ino());
            signature.write_u64(protocol.join("lock").symlink_metadata()?.ino());
            signature.write_fixed_opaque(&server_identity);
            signature.write_fixed_opaque(roots.as_slice());
            let lease = Lease::acquire(directory, recovery, &self.path, signature.as_slice())?;
            builder.failover = Some(Arc::new(lease));
            let server = builder.bind(address)?;
            server.active_epoch()?;
            Ok(Some(server))
        }
    }

    pub(crate) struct Lease {
        pub(super) epoch: u64,
        pub(super) recovery: Arc<Directory>,
        directory: Directory,
        path: PathBuf,
        record: Vec<u8>,
        lost: AtomicBool,
    }

    impl Lease {
        fn acquire(
            directory: Directory,
            recovery: Directory,
            path: &Path,
            signature: &[u8],
        ) -> Result<Self> {
            let previous = directory.load(RECORD, MAX_RECORD)?;
            let epoch = match previous {
                None => 1,
                Some(bytes) => {
                    let mut d = Decoder::new(&bytes);
                    let magic = d.read_fixed_opaque(MAGIC.len())?;
                    let epoch = d.read_u64()?;
                    if magic != MAGIC
                        || epoch == 0
                        || d.read_fixed_opaque(signature.len())? != signature
                    {
                        return Err(Error::Protocol(
                            "failover lock or export identity changed".into(),
                        ));
                    }
                    d.finish()?;
                    epoch
                        .checked_add(1)
                        .ok_or_else(|| Error::Protocol("failover epoch exhausted".into()))?
                }
            };
            let record = [MAGIC, &epoch.to_be_bytes(), signature].concat();
            directory.verify_owner(path)?;
            directory.store(RECORD, &record)?;
            Ok(Self {
                epoch,
                recovery: Arc::new(recovery),
                directory,
                path: path.to_owned(),
                record,
                lost: AtomicBool::new(false),
            })
        }

        pub(super) fn verify(&self, recovery: Option<&Directory>) -> Result<()> {
            if self.lost.load(Ordering::Acquire) {
                return Err(Error::Protocol("lost active NFS ownership".into()));
            }
            let result = self.verify_inner(recovery);
            if result.is_err() {
                self.lost.store(true, Ordering::Release);
            }
            result
        }

        fn verify_inner(&self, recovery: Option<&Directory>) -> Result<()> {
            self.directory.verify_owner(&self.path)?;
            if let Some(directory) = recovery {
                directory.verify_owner(&self.path.join("protocol"))?;
            }
            if self.directory.load(RECORD, MAX_RECORD)?.as_deref() != Some(self.record.as_slice()) {
                return Err(Error::Protocol("failover epoch changed".into()));
            }
            Ok(())
        }
    }
}
