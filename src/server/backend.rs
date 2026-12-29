//! Filesystem interface shared by the NFSv3 and NFSv4 servers.

use crate::v3::{FileAttr, FsStat, NfsStatus, NfsTime, SetAttr};
use std::sync::Arc;
mod native_acl;
pub use native_acl::{AclAttributes, AclCapabilities, NfsAcl};

/// An authorized open file description returned by [`FileSystem::open`].
///
/// Hold a reference to the opened object and enforce the access granted at
/// OPEN time. Renaming or unlinking the path must leave the descriptor usable.
/// A later permission change affects new opens. Use positional I/O because
/// several workers can share a descriptor.
///
/// Successful mutations (`write`, `set_len`, `allocate`, `deallocate`,
/// `copy_to`, and `clone_to`) must be durable before returning, matching the
/// [`FileSystem`] contract. Asynchronous COPY progress relies on this guarantee.
///
/// # Errors
///
/// Report failures using [`NfsStatus`]. Reject reads or writes outside the
/// granted access with [`NfsStatus::Access`]. Optional operations default to
/// [`NfsStatus::NotSupported`].
pub trait OpenedFile: Send + Sync + 'static {
    /// Returns a generation-aware object locator for a trusted shared-storage
    /// pNFS control plane. Never expose this locator as a client filehandle.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. A shared backend must fail
    /// if it cannot produce a locator for this exact file generation.
    fn shared_storage_handle(&self) -> FsResult<Vec<u8>> {
        Err(NfsStatus::NotSupported)
    }

    /// Applies I/O hints to a byte range and returns the subset honored.
    /// A zero count extends the range through the end of the file.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. Backends that accept hints
    /// can omit unsupported bits and report an invalid range separately.
    fn advise(
        &self,
        _offset: u64,
        _count: u64,
        _hints: &crate::v4::Bitmap,
    ) -> FsResult<crate::v4::Bitmap> {
        Err(NfsStatus::NotSupported)
    }
    /// Exposes the concrete descriptor for backend-specific COPY and CLONE
    /// operations. Implementations normally return `self`.
    fn as_any(&self) -> &dyn std::any::Any;
    /// Identifies the opened object in the backend's node namespace.
    fn node_id(&self) -> NodeId;
    /// Reads current metadata from the open object, even after unlink.
    ///
    /// # Errors
    ///
    /// Report a metadata read failure even if previously cached attributes are
    /// available. Unlinking a file alone does not invalidate a retained open.
    fn getattr(&self) -> FsResult<FileAttr>;
    /// Reads up to `count` bytes at `offset`. The second result is true
    /// when the read reaches or starts beyond the end of the file.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::Access`] if the descriptor lacks read access. Propagate
    /// range and storage errors separately from a successful EOF read.
    fn read(&self, offset: u64, count: u32) -> FsResult<(Vec<u8>, bool)>;
    /// Writes at a byte offset and returns the number of bytes made durable.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::Access`] for a read-only descriptor. A write or sync
    /// failure may leave a prefix of the data in place.
    fn write(&self, offset: u64, data: &[u8]) -> FsResult<u32>;
    /// Flushes the object's data and metadata to stable storage.
    ///
    /// # Errors
    ///
    /// Report deferred write failures and any error syncing the descriptor. The
    /// server cannot confirm stable storage after a failed commit.
    fn commit(&self) -> FsResult<()>;
    /// Truncates or extends the file to `size` bytes. Newly exposed bytes read as zero.
    ///
    /// # Errors
    ///
    /// Reject a read-only descriptor with [`NfsStatus::Access`] and an
    /// unrepresentable file size with [`NfsStatus::Fbig`].
    fn set_len(&self, size: u64) -> FsResult<()>;
    /// Reserves storage for a byte range, extending the file if necessary.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. Implementations may report
    /// [`NfsStatus::NoSpc`] or [`NfsStatus::Dquot`] if the reservation fails.
    fn allocate(&self, _offset: u64, _length: u64) -> FsResult<()> {
        Err(NfsStatus::NotSupported)
    }
    /// Punches a hole in the byte range while preserving the file length.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. The Linux backend rejects
    /// zero-length requests and ranges beyond its signed offset limit.
    fn deallocate(&self, _offset: u64, _length: u64) -> FsResult<()> {
        Err(NfsStatus::NotSupported)
    }
    /// Finds the next data or hole extent at or after the byte offset.
    /// For an offset within the file, report EOF if no such extent remains.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. The Linux backend returns
    /// [`NfsStatus::Nxio`] for an initial offset at or beyond EOF.
    fn seek(
        &self,
        _offset: u64,
        _content: crate::v4::SeekContent,
    ) -> FsResult<crate::v4::SeekResult> {
        Err(NfsStatus::NotSupported)
    }
    /// Copies up to `count` bytes between the given offsets and returns
    /// the durable byte count. A zero count requests all remaining source
    /// data.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. Reject overlapping source
    /// and target ranges on the same file with [`NfsStatus::Inval`]. A failed
    /// transfer can leave the target partially modified.
    fn copy_to(
        &self,
        _target: &dyn OpenedFile,
        _source_offset: u64,
        _target_offset: u64,
        _count: u64,
    ) -> FsResult<u64> {
        Err(NfsStatus::NotSupported)
    }
    /// Clones a byte range atomically into a compatible target. A zero count
    /// extends through source EOF. Honor the alignment reported by
    /// [`FileSystem::clone_block_size`].
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. Reject incompatible
    /// backing filesystems with [`NfsStatus::Xdev`] and invalid alignment with
    /// [`NfsStatus::Inval`].
    fn clone_to(
        &self,
        _target: &dyn OpenedFile,
        _source_offset: u64,
        _target_offset: u64,
        _count: u64,
    ) -> FsResult<()> {
        Err(NfsStatus::NotSupported)
    }
}

/// An opaque filesystem object identifier, valid for this backend's lifetime.
pub type NodeId = u64;
/// A filesystem result using NFS status codes.
pub type FsResult<T> = std::result::Result<T, NfsStatus>;

/// The RPC identity after the server's export policy has been applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    /// Effective user ID for backend permission checks.
    pub uid: u32,
    /// Effective primary group ID.
    pub gid: u32,
    /// Supplementary group IDs after identity mapping.
    pub groups: Vec<u32>,
}

/// A directory child. Names never contain path separators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    /// Backend identifier for the child returned by [`FileSystem::lookup`].
    pub id: NodeId,
    /// Relative name using [`crate::path`] for non-UTF-8 bytes.
    pub name: String,
}

/// Object type requested by CREATE, MKDIR, SYMLINK or MKNOD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateKind {
    /// Regular file for byte-oriented I/O.
    File,
    /// Empty directory.
    Directory,
    /// Symbolic link target in [`crate::path`] representation.
    Symlink(String),
    /// Named pipe.
    Fifo,
    /// Unix-domain socket node.
    Socket,
    /// Block device node. The Linux backend disables device creation by default.
    BlockDevice {
        /// Device driver number.
        major: u32,
        /// Device number within the driver.
        minor: u32,
    },
    /// Character device node. The Linux backend disables device creation by default.
    CharacterDevice {
        /// Device driver number.
        major: u32,
        /// Device number within the driver.
        minor: u32,
    },
}

/// NFS create collision and replay semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateMode {
    /// An existing regular file may be reused and its attributes updated.
    Unchecked,
    /// Require an unused name. Return [`NfsStatus::Exist`] on collision.
    Guarded,
    /// Record the eight-byte verifier on creation. A replay with the same
    /// verifier returns the original node without reapplying attributes.
    /// Reject a different verifier with [`NfsStatus::Exist`].
    Exclusive([u8; 8]),
}

/// A node in the NFSv4 named attribute namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedAttrKind {
    /// The special directory returned by OPENATTR.
    Directory,
    /// A file stored inside an attribute directory.
    File,
}

/// Storage operations used by all server protocols.
///
/// Pass a backend to [`Server::builder`](super::Server::builder). Each request
/// receives the credentials remaining after export policy checks. The backend
/// must enforce those credentials and confine all operations to its root,
/// including when clients race a rename or replace a path with a symlink.
///
/// File names and symbolic link targets use [`crate::path`]. For byte-oriented
/// storage use [`crate::path::to_bytes`] before OS calls and [`crate::path::from_bytes`]
/// when listing a directory or returning a link target. Validate single names
/// independently and confine any parent traversal to the export.
///
/// Server threads may call the same backend concurrently. Keep each [`NodeId`]
/// bound to one object for as long as a handle can reference it. Make successful
/// writes and metadata changes durable before returning. For NFSv4 regular-file
/// I/O, implement [`Self::open`] and retain the authorized [`OpenedFile`].
///
/// # Errors
///
/// Return [`NfsStatus::Stale`] for an expired object handle and
/// [`NfsStatus::NoEnt`] for an absent name in a live directory. Use
/// [`NfsStatus::Access`] for denied access. Optional extensions can return
/// [`NfsStatus::NotSupported`]. The server maps these statuses to each wire protocol.
///
/// # Examples
///
/// Open a child using the caller's credentials and read only its first block.
///
/// ```
/// use nfs::server::{Credentials, FileSystem, FsResult};
///
/// fn first_block(fs: &dyn FileSystem, caller: &Credentials) -> FsResult<(Vec<u8>, bool)> {
///     let id = fs.lookup(fs.root(), "report.txt", caller)?;
///     let file = fs.open(id, true, false, caller)?;
///     file.read(0, 4096)
/// }
/// ```
pub trait FileSystem: Send + Sync + 'static {
    /// Reports whether an object has a nonempty NFSv4 named attribute directory.
    ///
    /// # Errors
    ///
    /// Propagate failures checking the object. The default reports no attributes.
    fn has_named_attributes(&self, _id: NodeId, _cred: &Credentials) -> FsResult<bool> {
        Ok(false)
    }
    /// Classifies a named attribute file or directory. Ordinary objects return
    /// `None`. Use this for every node reachable via [`Self::open_attr`].
    ///
    /// # Errors
    ///
    /// Propagate invalid handle or access errors.
    fn named_attr_kind(&self, _id: NodeId, _cred: &Credentials) -> FsResult<Option<NamedAttrKind>> {
        Ok(None)
    }
    /// Resolves an object's detached attribute directory for OPENATTR.
    /// All operations on its children must enforce authorization independently
    /// of the initial lookup. Prevent links or renames into ordinary directories.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::NoEnt`] for a missing directory unless `create`
    /// permits creation. The default returns [`NfsStatus::NotSupported`].
    fn open_attr(&self, _id: NodeId, _create: bool, _cred: &Credentials) -> FsResult<NodeId> {
        Err(NfsStatus::NotSupported)
    }

    /// Checks that the trusted pNFS control directory cannot be reached through this export.
    ///
    /// # Errors
    ///
    /// Reject an exposed control directory with [`NfsStatus::Access`]. The default
    /// returns [`NfsStatus::NotSupported`] because it cannot establish isolation.
    fn validate_shared_control_directory(&self, _path: &std::path::Path) -> FsResult<()> {
        Err(NfsStatus::NotSupported)
    }
    /// Identifies the exact shared filesystem and export root across servers.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. Fail if the export root
    /// cannot be identified consistently on all participating nodes.
    fn shared_storage_identity(&self) -> FsResult<Vec<u8>> {
        Err(NfsStatus::NotSupported)
    }
    /// Imports authority granted by a trusted metadata server from an authorized
    /// OPEN. Callers must authenticate the control plane and root identity.
    /// The grant survives later permission changes.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. Reject handles outside the
    /// shared filesystem and requests without read or write access.
    fn open_shared_handle(
        &self,
        _handle: &[u8],
        _read: bool,
        _write: bool,
    ) -> FsResult<Arc<dyn OpenedFile>> {
        Err(NfsStatus::NotSupported)
    }

    /// Reports the byte alignment required by CLONE on the object's filesystem.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. Propagate errors obtaining
    /// the alignment for the specified object.
    fn clone_block_size(&self, _id: NodeId, _cred: &Credentials) -> FsResult<u64> {
        Err(NfsStatus::NotSupported)
    }
    /// Returns a private on-disk handle registry or named attribute store for
    /// cross-export isolation checks. Other backends may return `None`.
    ///
    /// # Errors
    ///
    /// Report any failure to determine the location of an existing registry.
    fn handle_registry_path(&self) -> FsResult<Option<std::path::PathBuf>> {
        Ok(None)
    }

    /// Returns a stable, opaque wire handle of 1 to 64 bytes that survives
    /// restarts. Return `Ok(None)` for a server-managed volatile handle.
    ///
    /// # Errors
    ///
    /// Propagate registry errors for an object that already has a persistent
    /// handle. Return [`NfsStatus::Stale`] for a deleted node.
    fn persistent_handle(&self, _id: NodeId) -> FsResult<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Resolves a handle issued by [`Self::persistent_handle`]. Return `Ok(None)`
    /// for an unrelated format so the server can check volatile handles.
    ///
    /// # Errors
    ///
    /// For recognized handles, return [`NfsStatus::BadHandle`] for malformed data
    /// and [`NfsStatus::Stale`] for an obsolete namespace or vanished object.
    fn resolve_persistent_handle(&self, _handle: &[u8]) -> FsResult<Option<NodeId>> {
        Ok(None)
    }
    /// Reports support for all four RFC 8276 user extended attribute operations
    /// on the filesystem containing `id`. Disabled by default.
    ///
    /// # Errors
    ///
    /// Propagate failures to resolve the handle or check the filesystem.
    fn supports_xattrs(&self, _id: NodeId, _cred: &Credentials) -> FsResult<bool> {
        Ok(false)
    }

    /// Checks permission to read/list or change user extended attributes.
    /// The default checks Unix read or write permissions on the object.
    ///
    /// # Errors
    ///
    /// Reject unauthorized access and propagate stale handle errors.
    fn check_xattr_access(&self, id: NodeId, cred: &Credentials, write: bool) -> FsResult<()> {
        self.check_access(id, cred, if write { 2 } else { 4 })
    }

    /// Reads one opaque user extended attribute by its unprefixed key.
    /// The Linux backend maps `b"digest"` to `user.digest`.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::NoEnt`] for a missing key. Never expose system
    /// metadata or private attributes used for protocol state.
    fn get_xattr(&self, _id: NodeId, _key: &[u8], _cred: &Credentials) -> FsResult<Vec<u8>> {
        Err(NfsStatus::NotSupported)
    }

    /// Returns the complete set of accessible user extended attribute keys
    /// without the namespace prefix.
    ///
    /// # Errors
    ///
    /// Reject unauthorized requests. The default returns [`NfsStatus::NotSupported`].
    fn list_xattrs(&self, _id: NodeId, _cred: &Credentials) -> FsResult<Vec<Vec<u8>>> {
        Err(NfsStatus::NotSupported)
    }

    /// Atomically tests the existence condition and stores the complete value.
    /// Successful changes must update the file change indicator and be durable.
    ///
    /// # Errors
    ///
    /// Report conflicts with [`NfsStatus::Exist`], missing keys with [`NfsStatus::NoEnt`]
    /// and oversized values with [`NfsStatus::Fbig`].
    fn set_xattr(
        &self,
        _id: NodeId,
        _key: &[u8],
        _value: &[u8],
        _option: crate::v4::SetXattrOption,
        _cred: &Credentials,
    ) -> FsResult<()> {
        Err(NfsStatus::NotSupported)
    }

    /// Durably removes one user extended attribute by its unprefixed key.
    ///
    /// # Errors
    ///
    /// Report an absent key with [`NfsStatus::NoEnt`]. Reject private metadata
    /// keys and unauthorized mutations.
    fn remove_xattr(&self, _id: NodeId, _key: &[u8], _cred: &Credentials) -> FsResult<()> {
        Err(NfsStatus::NotSupported)
    }

    /// Enables discovery of the NFSACL v3 program for this filesystem.
    /// Implement both POSIX ACL operations when enabling it. NFSv4 native
    /// ACL support does not imply POSIX semantics.
    fn supports_posix_acl(&self) -> bool {
        false
    }

    /// Returns the access and optional default ACL for the exact inode.
    ///
    /// # Errors
    ///
    /// Return [NfsStatus::NotSupported] when the object or ACL cannot be
    /// faithfully represented. Reject unauthorized callers.
    fn get_posix_acl(&self, _id: NodeId, _cred: &Credentials) -> FsResult<crate::v3::PosixAcls> {
        Err(NfsStatus::NotSupported)
    }
    /// Applies the selected POSIX ACLs after checking ownership and authority.
    /// None leaves the corresponding list unchanged. An empty access list
    /// resets it to mode bits and an empty default list removes inheritance.
    ///
    /// # Errors
    ///
    /// Reject invalid permissions, lossy conversions, non-directory inheritance,
    /// or denied changes. Successful changes must be durable.
    fn set_posix_acl(
        &self,
        _id: NodeId,
        _access: Option<Option<&crate::v3::PosixAcl>>,
        _default: Option<Option<&crate::v3::PosixAcl>>,
        _cred: &Credentials,
    ) -> FsResult<()> {
        Err(NfsStatus::NotSupported)
    }

    /// Enables ALLOW and DENY ACL entries in the default [`Self::acl_capabilities`].
    fn supports_acl(&self) -> bool {
        false
    }
    /// Whether CREATE and OPEN can initialize an explicit ACL on new objects.
    fn supports_create_acl(&self) -> bool {
        false
    }
    /// Native ACL backends override this and the four ACL attribute methods.
    /// The default adapts the existing POSIX-compatible ALLOW/DENY interface.
    ///
    /// # Errors
    ///
    /// Propagate failures to inspect the object. A successful result with no
    /// supported ACE types indicates that ACLs are unavailable.
    fn acl_capabilities(&self, _id: NodeId, _cred: &Credentials) -> FsResult<AclCapabilities> {
        Ok(AclCapabilities {
            ace_types: if self.supports_acl() { 3 } else { 0 },
            create: self.supports_create_acl(),
            ..AclCapabilities::default()
        })
    }
    /// Return each requested component as `Some` in a consistent snapshot.
    /// Leave unrequested components as `None` and check read authority
    /// separately for each requested component.
    ///
    /// # Errors
    ///
    /// The default delegates DACL-only requests to [`Self::get_acl`] and
    /// returns [`NfsStatus::NotSupported`] for other requests. Reject
    /// unauthorized reads without returning a partial snapshot.
    fn get_acl_attributes(
        &self,
        id: NodeId,
        dacl: bool,
        sacl: bool,
        cred: &Credentials,
    ) -> FsResult<AclAttributes> {
        if sacl || !dacl {
            return Err(NfsStatus::NotSupported);
        }
        Ok(AclAttributes {
            dacl: Some(NfsAcl {
                flags: 0,
                entries: self.get_acl(id, cred)?,
            }),
            sacl: None,
        })
    }
    /// Authorize and atomically replace the supplied components. Preserve
    /// omitted components and keep mode bits consistent with the DACL.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::Inval`] if both components are absent. It
    /// rejects SACLs, ACL flags and inherited entries with
    /// [`NfsStatus::NotSupported`] before calling [`Self::set_acl`].
    fn set_acl_attributes(
        &self,
        id: NodeId,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<()> {
        self.set_acl(id, acl.legacy()?.ok_or(NfsStatus::Inval)?, cred)
    }
    /// Initialize ACLs before publication. An absent component follows the
    /// backend's inheritance policy. Do not modify ACLs on existing objects.
    ///
    /// # Errors
    ///
    /// The default rejects ACLs that cannot be converted to a plain ALLOW/DENY
    /// list and propagates [`Self::create_with_acl`] errors. Check ACL support
    /// before publishing the new object.
    #[allow(clippy::too_many_arguments)]
    fn create_with_acl_attributes(
        &self,
        dir: NodeId,
        name: &str,
        kind: CreateKind,
        attrs: &SetAttr,
        mode: CreateMode,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<NodeId> {
        self.create_with_acl(dir, name, kind, attrs, mode, acl.legacy()?, cred)
    }
    /// As for CREATE, also retaining OPEN authority. A matching EXCLUSIVE
    /// verifier is a replay and must never reapply ACLs or truncate the file.
    ///
    /// # Errors
    ///
    /// The default propagates ACL conversion and [`Self::create_open_with_acl`]
    /// failures. Never grant an open with weaker access checks after a failed ACL
    /// installation.
    #[allow(clippy::too_many_arguments)]
    fn create_open_with_acl_attributes(
        &self,
        dir: NodeId,
        name: &str,
        attrs: &SetAttr,
        mode: CreateMode,
        read: bool,
        write: bool,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<(NodeId, Arc<dyn OpenedFile>)> {
        self.create_open_with_acl(dir, name, attrs, mode, read, write, acl.legacy()?, cred)
    }
    /// EXCLUSIVE4_1 support for this object's filesystem.
    ///
    /// # Errors
    ///
    /// Return an error when the object cannot be inspected. Use `Ok(false)` for a
    /// known lack of durable verifier support.
    fn supports_exclusive_create_on(&self, _id: NodeId, _cred: &Credentials) -> FsResult<bool> {
        Ok(self.supports_exclusive_create())
    }
    /// Reads the ordered access entries used by the default ACL adapter.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. The Linux backend also
    /// returns this for symlinks and propagates errors reading stored ACLs.
    fn get_acl(&self, _id: NodeId, _cred: &Credentials) -> FsResult<Vec<crate::v4::NfsAce>> {
        Err(NfsStatus::NotSupported)
    }
    /// Replaces the access entries after checking the caller's authority.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::NotSupported`] if the entries cannot be represented or
    /// enforced. The Linux backend returns [`NfsStatus::Perm`] for callers other
    /// than the owner or root.
    fn set_acl(
        &self,
        _id: NodeId,
        _acl: &[crate::v4::NfsAce],
        _cred: &Credentials,
    ) -> FsResult<()> {
        Err(NfsStatus::NotSupported)
    }
    /// Checks the requested Unix access bits (read 4, write 2, execute or
    /// directory search 1). The default uses mode bits, ownership and group
    /// membership. Override this method for ACL-aware access checks.
    ///
    /// # Errors
    ///
    /// The default propagates [`Self::getattr`] errors and returns
    /// [`NfsStatus::Access`] if any requested permission is missing.
    fn check_access(&self, id: NodeId, cred: &Credentials, bits: u32) -> FsResult<()> {
        let attr = self.getattr(id, cred)?;
        if cred.uid == 0 && (bits & 1 == 0 || attr.is_dir() || attr.mode & 0o111 != 0) {
            return Ok(());
        }
        let shift = if cred.uid == attr.uid {
            6
        } else if cred.gid == attr.gid || cred.groups.contains(&attr.gid) {
            3
        } else {
            0
        };
        if (attr.mode >> shift) & bits == bits {
            Ok(())
        } else {
            Err(NfsStatus::Access)
        }
    }
    /// Checks the requested read and write permissions and pins a regular
    /// file for later use. Implement this to support stateful NFSv4 file I/O.
    ///
    /// # Errors
    ///
    /// The default returns [`NfsStatus::NotSupported`]. Reject requests for
    /// unavailable access with [`NfsStatus::Access`] and directory opens with
    /// [`NfsStatus::IsDir`].
    fn open(
        &self,
        _id: NodeId,
        _read: bool,
        _write: bool,
        _cred: &Credentials,
    ) -> FsResult<Arc<dyn OpenedFile>> {
        Err(NfsStatus::NotSupported)
    }
    /// Creates or reuses a regular file and grants the requested open access.
    /// The default calls [`Self::create`] then [`Self::open`]. Override this
    /// to apply both steps together.
    ///
    /// # Errors
    ///
    /// Propagates creation and authorization failures. If creation succeeds and
    /// the subsequent open fails, the default leaves the created file in place.
    #[allow(clippy::too_many_arguments)] // Mirrors CREATE plus the requested OPEN access.
    fn create_open(
        &self,
        dir: NodeId,
        name: &str,
        attrs: &SetAttr,
        mode: CreateMode,
        read: bool,
        write: bool,
        cred: &Credentials,
    ) -> FsResult<(NodeId, Arc<dyn OpenedFile>)> {
        let id = self.create(dir, name, CreateKind::File, attrs, mode, cred)?;
        Ok((id, self.open(id, read, write, cred)?))
    }
    /// Apply an explicit ACL as part of creation, retaining the OPEN authority
    /// even if the final ACL denies new opens. Never apply it to a replay.
    ///
    /// # Errors
    ///
    /// The default rejects an explicit ACL with [`NfsStatus::NotSupported`] before
    /// creating a file and otherwise propagates [`Self::create_open`] errors.
    #[allow(clippy::too_many_arguments)]
    fn create_open_with_acl(
        &self,
        dir: NodeId,
        name: &str,
        attrs: &SetAttr,
        mode: CreateMode,
        read: bool,
        write: bool,
        acl: Option<&[crate::v4::NfsAce]>,
        cred: &Credentials,
    ) -> FsResult<(NodeId, Arc<dyn OpenedFile>)> {
        if acl.is_some() {
            return Err(NfsStatus::NotSupported);
        }
        self.create_open(dir, name, attrs, mode, read, write, cred)
    }
    /// Whether this backend implements persistent EXCLUSIVE create verifiers.
    /// A particular filesystem can still reject the operation if its storage
    /// does not support the required metadata mechanism.
    fn supports_exclusive_create(&self) -> bool {
        false
    }
    /// Returns the stable identifier of the exported root directory.
    fn root(&self) -> NodeId;
    /// Returns current attributes for the identified object.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::Stale`] when the object has vanished. Propagate
    /// failures to read the metadata of a live object.
    fn getattr(&self, id: NodeId, cred: &Credentials) -> FsResult<FileAttr>;
    /// Resolves one child name without following symlinks. Resolve `.` to
    /// the directory itself and prevent `..` from traversing above the root.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::NotDir`] for a non-directory parent,
    /// [`NfsStatus::Access`] if search is denied, or [`NfsStatus::NoEnt`] for a
    /// missing child.
    fn lookup(&self, dir: NodeId, name: &str, cred: &Credentials) -> FsResult<NodeId>;
    /// Changes only the supplied attributes. When `guard` is present,
    /// compare it with the current change time (`ctime`) before modifying
    /// the object.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::NotSync`] without changing attributes if the guard
    /// fails. Report permission errors or failures to apply or persist requested
    /// changes.
    fn setattr(
        &self,
        id: NodeId,
        attrs: &SetAttr,
        guard: Option<NfsTime>,
        cred: &Credentials,
    ) -> FsResult<()>;
    /// Reads up to `count` bytes starting at the byte offset. Return the
    /// data and an EOF flag. A short read alone does not signal EOF.
    ///
    /// # Errors
    ///
    /// Reject reads from a directory with [`NfsStatus::IsDir`]. Return
    /// [`NfsStatus::Access`] when the caller has no read permission and propagate
    /// failures reading the requested range.
    fn read(
        &self,
        id: NodeId,
        offset: u64,
        count: u32,
        cred: &Credentials,
    ) -> FsResult<(Vec<u8>, bool)>;
    /// Writes at the byte offset and returns the number of bytes made durable.
    /// The server reports the result to NFSv3 clients as FILE_SYNC.
    ///
    /// # Errors
    ///
    /// Report a size limit with [`NfsStatus::Fbig`] and insufficient space with
    /// [`NfsStatus::NoSpc`]. A failure to sync may occur after data has changed.
    fn write(&self, id: NodeId, offset: u64, data: &[u8], cred: &Credentials) -> FsResult<u32>;
    /// Commits file data and metadata to stable storage for an NFS COMMIT.
    ///
    /// # Errors
    ///
    /// Propagate errors flushing previous writes. A failed commit leaves the
    /// durability of the affected data uncertain.
    fn commit(&self, id: NodeId, cred: &Credentials) -> FsResult<()>;
    /// Creates a child with the supplied attributes and returns its identifier.
    /// Apply [`CreateMode`] when resolving name collisions and retries.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::Exist`] on a guarded collision or a mismatched
    /// exclusive verifier. Reject unsupported object types or creation modes
    /// before making the name visible.
    fn create(
        &self,
        dir: NodeId,
        name: &str,
        kind: CreateKind,
        attrs: &SetAttr,
        mode: CreateMode,
        cred: &Credentials,
    ) -> FsResult<NodeId>;
    /// Creates a child with an optional access ACL applied before publication.
    ///
    /// # Errors
    ///
    /// An explicit ACL makes the default return [`NfsStatus::NotSupported`]
    /// without creating the object. Otherwise [`Self::create`] determines the
    /// result.
    #[allow(clippy::too_many_arguments)]
    fn create_with_acl(
        &self,
        dir: NodeId,
        name: &str,
        kind: CreateKind,
        attrs: &SetAttr,
        mode: CreateMode,
        acl: Option<&[crate::v4::NfsAce]>,
        cred: &Credentials,
    ) -> FsResult<NodeId> {
        if acl.is_some() {
            return Err(NfsStatus::NotSupported);
        }
        self.create(dir, name, kind, attrs, mode, cred)
    }
    /// Removes an empty directory when `directory` is true, or a
    /// non-directory entry otherwise. Preserve existing open descriptors.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::NotEmpty`] for a populated directory. Reject a mismatch
    /// between the requested removal mode and the child type with
    /// [`NfsStatus::IsDir`] or [`NfsStatus::NotDir`].
    fn remove(&self, dir: NodeId, name: &str, directory: bool, cred: &Credentials) -> FsResult<()>;
    /// Atomically moves `from/name` to `to/new_name` while preserving the
    /// moved object's identity and updating its parent when necessary.
    ///
    /// # Errors
    ///
    /// Reject a cross-filesystem move with [`NfsStatus::Xdev`] and replacement of
    /// a populated directory with [`NfsStatus::NotEmpty`]. A directory sync error
    /// may occur after the name has changed.
    fn rename(
        &self,
        from: NodeId,
        name: &str,
        to: NodeId,
        new_name: &str,
        cred: &Credentials,
    ) -> FsResult<()>;
    /// Creates a hard link named `name` in `dir` to the existing object `id`.
    ///
    /// # Errors
    ///
    /// Reject directory links with [`NfsStatus::Perm`], name collisions with
    /// [`NfsStatus::Exist`] and cross-filesystem links with [`NfsStatus::Xdev`].
    fn link(&self, id: NodeId, dir: NodeId, name: &str, cred: &Credentials) -> FsResult<()>;
    /// Returns the stored target of a symbolic link without resolving it.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::Inval`] for a non-symlink and
    /// [`NfsStatus::NameTooLong`] if the target exceeds the supported size.
    fn readlink(&self, id: NodeId, cred: &Credentials) -> FsResult<String>;
    /// Lists children excluding `.` and `..`. Keep the order stable for
    /// unchanged directories so clients can resume a paginated listing.
    ///
    /// # Errors
    ///
    /// Report denied listing access with [`NfsStatus::Access`]. Use
    /// [`NfsStatus::Inval`] for entries with NUL or a slash in their names.
    fn readdir(&self, dir: NodeId, cred: &Credentials) -> FsResult<Vec<DirectoryEntry>>;
    /// Reports byte and file counts for the filesystem containing `id`,
    /// including the capacity available to the caller.
    ///
    /// # Errors
    ///
    /// Return [`NfsStatus::Stale`] for an obsolete identifier and propagate
    /// failures querying the underlying filesystem counters.
    fn fsstat(&self, id: NodeId, cred: &Credentials) -> FsResult<FsStat>;
}

#[cfg(target_os = "linux")]
pub use local::LocalFileSystem;
#[cfg(target_os = "linux")]
#[path = "backend/acl.rs"]
mod acl;
#[cfg(target_os = "linux")]
#[path = "backend/opened.rs"]
mod opened;
#[cfg(target_os = "linux")]
#[path = "backend/persistent.rs"]
mod persistent;
#[cfg(target_os = "linux")]
mod shared;

#[cfg(target_os = "linux")]
mod xattr;

#[cfg(target_os = "linux")]
mod local {
    use super::*;
    use crate::v3::proto::SpecData;
    use crate::v3::{FileType, SetTime};
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::fs::{File, Metadata};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::path::Path;
    use std::sync::{Mutex, MutexGuard};

    const ROOT: NodeId = 1;
    const MAX_HANDLES: usize = 65_536;
    const MAX_IO: usize = 1024 * 1024;

    mod named;

    struct Node {
        named: Option<NodeId>,
        file: File,
        parent: NodeId,
    }

    struct Nodes {
        entries: HashMap<NodeId, Node>,
        identities: HashMap<(u64, u64), NodeId>,
        next: NodeId,
        persistent: Option<super::persistent::Registry>,
    }

    /// A local Linux directory exported through descriptor-relative operations.
    ///
    /// Object lookups use pinned `O_PATH | O_NOFOLLOW` descriptors. Symlinks
    /// are returned to clients, never followed by the backend. Opening an object
    /// for I/O uses its pinned `/proc/self/fd` reference, so renaming a directory
    /// or replacing a pathname with a symlink cannot redirect an existing handle.
    /// Linux 5.8 or newer and a mounted `/proc` are required. The export root
    /// itself must be a real directory.
    ///
    /// Authorization implements Unix UID/GID/mode, POSIX access/default ACLs,
    /// and sticky-directory rules. The daemon's own OS permissions also
    /// apply. Run unprivileged when all exported objects belong to one account;
    /// serving multiple numeric owners requires OS permission to change owners.
    /// Keep previously exported directories within the root while clients
    /// retain handles to them.
    ///
    /// Handles are stable across rename. Use [`Self::with_persistent_handles`] for
    /// restart persistence. At most 65,536 live objects are retained. Deleted
    /// handles are reclaimed when this limit is reached. Use [`crate::path`]
    /// to preserve non-UTF-8 names and link targets. EXCLUSIVE create stores
    /// a persistent eight-byte verifier in `user.nfs_rs.create_verifier`. The
    /// backing filesystem must support user extended attributes and `O_TMPFILE`.
    /// An exclusive inode is initialized and synced before it is linked into
    /// the export. Failed initialization leaves no named partial file. Applications
    /// must not remove, modify or copy this reserved attribute to another file.
    pub struct LocalFileSystem {
        named: Option<named::Store>,
        nodes: Mutex<Nodes>,
        allow_device_nodes: bool,
    }

    impl LocalFileSystem {
        /// Opens an export root without following a symlink at its final component.
        ///
        /// # Errors
        ///
        /// Fails if the path contains a NUL byte, the final component is a
        /// symlink or the operating system cannot open the directory.
        pub fn new(path: impl AsRef<Path>) -> crate::Result<Self> {
            let path = CString::new(path.as_ref().as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "export path contains NUL")
            })?;
            // SAFETY: path is NUL terminated; the returned descriptor is owned below.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error().into());
            }
            // SAFETY: fd is a newly opened descriptor owned by this File.
            let file = unsafe { File::from_raw_fd(fd) };
            let metadata = file.metadata()?;
            let mut entries = HashMap::new();
            entries.insert(
                ROOT,
                Node {
                    file,
                    parent: ROOT,
                    named: None,
                },
            );
            let mut identities = HashMap::new();
            identities.insert((metadata.dev(), metadata.ino()), ROOT);
            Ok(Self {
                allow_device_nodes: false,
                named: None,
                nodes: Mutex::new(Nodes {
                    entries,
                    identities,
                    next: ROOT + 1,
                    persistent: None,
                }),
            })
        }

        /// Permit creation of character and block devices by an unsquashed
        /// UID 0 on a trusted export. Disabled by default. The daemon also
        /// needs the corresponding operating system privileges. NFS READ,
        /// WRITE, COMMIT and OPEN never open these devices on the server.
        pub fn allow_device_nodes(mut self, enabled: bool) -> Self {
            self.allow_device_nodes = enabled;
            self
        }

        /// Enables generation-aware handles that survive process and system
        /// restarts. Requires Linux native file-handle support and
        /// `CAP_DAC_READ_SEARCH`. `state_directory` must be private, outside the
        /// export, and dedicated to this backend (separate from NFSv4 recovery).
        ///
        /// # Errors
        ///
        /// Fails if the server cannot reopen native handles, validate the
        /// export identity, or lock the registry. A state directory inside
        /// the export or accessible by other users is rejected.
        pub fn with_persistent_handles(
            path: impl AsRef<Path>,
            state_directory: impl AsRef<Path>,
        ) -> crate::Result<Self> {
            let root_path = std::fs::canonicalize(path.as_ref())?;
            let state_path = match std::fs::canonicalize(state_directory.as_ref()) {
                Ok(path) => path,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let parent = state_directory
                        .as_ref()
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    std::fs::canonicalize(parent)?.join(
                        state_directory.as_ref().file_name().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "missing state directory name",
                            )
                        })?,
                    )
                }
                Err(error) => return Err(error.into()),
            };
            if state_path.starts_with(&root_path) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "persistent handle state must be outside the export",
                )
                .into());
            }
            let backend = Self::new(path)?;
            {
                let mut nodes = backend
                    .nodes
                    .lock()
                    .map_err(|_| io::Error::other("filesystem mutex poisoned"))?;
                let registry = super::persistent::Registry::new(
                    &nodes.entries[&ROOT].file,
                    state_directory.as_ref(),
                )?;
                if std::fs::canonicalize(state_directory.as_ref())?.starts_with(&root_path) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "persistent handle state must be outside the export",
                    )
                    .into());
                }
                nodes.persistent = Some(registry);
            }
            Ok(backend)
        }

        #[allow(clippy::too_many_arguments)] // One locked create transaction also captures OPEN authority.
        fn create_impl(
            &self,
            dir: NodeId,
            name: &str,
            kind: CreateKind,
            attrs: &SetAttr,
            mode: CreateMode,
            cred: &Credentials,
            opened: Option<(bool, bool)>,
            acl: Option<&[crate::v4::NfsAce]>,
        ) -> FsResult<(NodeId, Option<Arc<dyn OpenedFile>>)> {
            if matches!(mode, CreateMode::Exclusive(_)) && !matches!(kind, CreateKind::File) {
                return Err(NfsStatus::Inval);
            }
            let name = component(name)?;
            let mut nodes = self.authorized(&[dir], cred)?;
            let (parent, parent_metadata) = directory(&nodes, dir, cred, 3)?;
            if parent.named.is_some() && !matches!(kind, CreateKind::File) {
                return Err(NfsStatus::NotSupported);
            }
            let parent_fd = parent.file.as_raw_fd();
            // Validate all client-controlled attributes before creating anything.
            if attrs.mode.is_some_and(|mode| mode & !0o7777 != 0)
                || attrs.size.is_some_and(|size| size > i64::MAX as u64)
                || attrs.uid == Some(u32::MAX)
                || attrs.gid == Some(u32::MAX)
            {
                return Err(NfsStatus::Inval);
            }
            timestamp(attrs.atime)?;
            timestamp(attrs.mtime)?;
            let uid = attrs.uid.unwrap_or(cred.uid);
            let inherited_gid = if parent_metadata.mode() & 0o2000 != 0 {
                parent_metadata.gid()
            } else {
                cred.gid
            };
            let gid = attrs.gid.unwrap_or(inherited_gid);
            if uid == u32::MAX || gid == u32::MAX {
                return Err(NfsStatus::Inval);
            }
            if cred.uid != 0
                && (uid != cred.uid
                    || (attrs.gid.is_some() && gid != inherited_gid && !group(cred, gid)))
            {
                return Err(NfsStatus::Perm);
            }
            if !matches!(kind, CreateKind::File) && attrs.size.is_some() {
                return Err(NfsStatus::Inval);
            }
            if acl.is_some() && matches!(kind, CreateKind::Symlink(_)) {
                return Err(NfsStatus::NotSupported);
            }
            let acl = acl
                .map(|aces| super::acl::prepare(aces, matches!(kind, CreateKind::Directory)))
                .transpose()?;
            // An explicit ACL must be fully applied before publishing a new
            // regular file. Use the same unnamed inode path as EXCLUSIVE.
            let unnamed = matches!(mode, CreateMode::Exclusive(_))
                || (acl.is_some() && matches!(kind, CreateKind::File));
            let created = match &kind {
                CreateKind::File => {
                    let fd = if unnamed {
                        match open_child(parent_fd, &name) {
                            Ok(file) => {
                                let CreateMode::Exclusive(verifier) = mode else {
                                    if mode == CreateMode::Guarded {
                                        return Err(NfsStatus::Exist);
                                    }
                                    // UNCHECKED cannot replace an existing ACL.
                                    return finish_create(
                                        &mut nodes, file, dir, opened, false, cred,
                                    );
                                };
                                exclusive_matches(&file, &verifier)?;
                                // Also completes a retry after the inode was
                                // published but the previous directory fsync failed.
                                reopen(&file, libc::O_RDONLY)
                                    .or_else(|_| reopen(&file, libc::O_WRONLY))?
                                    .sync_all()
                                    .map_err(map_io)?;
                                sync_dir(&parent.file)?;
                                return finish_create(&mut nodes, file, dir, opened, false, cred);
                            }
                            Err(NfsStatus::NoEnt) => {}
                            Err(error) => return Err(error),
                        }
                        // SAFETY: create an unnamed inode in the pinned directory.
                        // Closing it removes it automatically on initialization failure.
                        let fd = unsafe {
                            libc::openat(
                                parent_fd,
                                c".".as_ptr(),
                                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                                0o600,
                            )
                        };
                        if fd < 0 {
                            let error = io::Error::last_os_error();
                            return Err(match error.raw_os_error() {
                                Some(
                                    libc::EINVAL | libc::EISDIR | libc::ENOENT | libc::EOPNOTSUPP,
                                ) => NfsStatus::NotSupported,
                                _ => map_io(error),
                            });
                        }
                        fd
                    } else {
                        // SAFETY: parent is pinned and name is one validated component.
                        unsafe {
                            libc::openat(
                                parent_fd,
                                name.as_ptr(),
                                libc::O_CREAT
                                    | libc::O_EXCL
                                    | libc::O_RDWR
                                    | libc::O_CLOEXEC
                                    | libc::O_NOFOLLOW,
                                0o600,
                            )
                        }
                    };
                    if fd < 0 {
                        let error = map_io(io::Error::last_os_error());
                        if error == NfsStatus::Exist && mode == CreateMode::Unchecked {
                            let file = open_child(parent_fd, &name)?;
                            let metadata = file.metadata().map_err(map_io)?;
                            regular(&metadata)?;
                            let descriptor = opened
                                .map(|(read, write)| {
                                    authorized_open(&file, &metadata, read, write, cred)
                                })
                                .transpose()?;
                            apply_attrs(&file, &metadata, attrs, cred)?;
                            return finish_open(&mut nodes, file, dir, opened, descriptor);
                        }
                        return Err(error);
                    }
                    // SAFETY: fd is newly opened and transferred to File.
                    unsafe { File::from_raw_fd(fd) }
                }
                CreateKind::Directory => {
                    // SAFETY: pinned parent and validated single component.
                    result(unsafe { libc::mkdirat(parent_fd, name.as_ptr(), 0o700) })?;
                    reopen(
                        &open_child(parent_fd, &name)?,
                        libc::O_RDONLY | libc::O_DIRECTORY,
                    )?
                }
                CreateKind::Symlink(target) => {
                    let target =
                        CString::new(crate::path::to_bytes(target).map_err(|_| NfsStatus::Inval)?)
                            .map_err(|_| NfsStatus::Inval)?;
                    // SAFETY: both strings are NUL terminated and parent is valid.
                    result(unsafe { libc::symlinkat(target.as_ptr(), parent_fd, name.as_ptr()) })?;
                    open_child(parent_fd, &name)?
                }
                CreateKind::Fifo
                | CreateKind::Socket
                | CreateKind::BlockDevice { .. }
                | CreateKind::CharacterDevice { .. } => {
                    let (file_type, device) = match kind {
                        CreateKind::Fifo => (libc::S_IFIFO, 0),
                        CreateKind::Socket => (libc::S_IFSOCK, 0),
                        CreateKind::BlockDevice { major, minor }
                        | CreateKind::CharacterDevice { major, minor } => {
                            if !self.allow_device_nodes || cred.uid != 0 {
                                return Err(NfsStatus::Perm);
                            }
                            // Linux dev_t uses a 12-bit major and a 20-bit minor.
                            if major > 0xfff || minor > 0xfffff {
                                return Err(NfsStatus::Inval);
                            }
                            let ty = if matches!(kind, CreateKind::BlockDevice { .. }) {
                                libc::S_IFBLK
                            } else {
                                libc::S_IFCHR
                            };
                            (ty, libc::makedev(major, minor))
                        }
                        _ => unreachable!(),
                    };
                    // SAFETY: The parent is pinned and the path is one validated name.
                    // Never obtain an I/O descriptor for a FIFO, socket or device.
                    result(unsafe { libc::mknodat(parent_fd, name.as_ptr(), file_type, device) })?;
                    let file = open_child(parent_fd, &name)?;
                    if file.metadata().map_err(map_io)?.mode() & libc::S_IFMT != file_type {
                        return Err(NfsStatus::Stale);
                    }
                    file
                }
            };
            let initialized = (|| -> FsResult<()> {
                if let CreateMode::Exclusive(verifier) = mode {
                    // Store while the new inode is still owned by the daemon and
                    // writable; subsequent chmod/chown can remove these permissions.
                    store_exclusive(&created, &verifier)?;
                }
                // SAFETY: ownership is applied to the created inode, never to a symlink target.
                result(unsafe {
                    libc::fchownat(
                        created.as_raw_fd(),
                        c"".as_ptr(),
                        uid,
                        gid,
                        libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                    )
                })?;
                let mut desired = attrs.clone();
                desired.uid = None;
                desired.gid = None;
                if matches!(kind, CreateKind::Symlink(_)) {
                    desired.mode = None;
                } else {
                    let default_mode = if matches!(kind, CreateKind::Directory) {
                        0o777
                    } else if matches!(mode, CreateMode::Exclusive(_)) {
                        0o600
                    } else {
                        0o666
                    };
                    let mut mode = desired.mode.unwrap_or(default_mode);
                    if matches!(kind, CreateKind::Directory) && parent_metadata.mode() & 0o2000 != 0
                    {
                        mode |= 0o2000;
                    }
                    // With an explicit ACL the low bits come entirely from the
                    // ACL. Do not expose a broader intermediate mode.
                    desired.mode = Some(if acl.is_some() { mode & 0o7000 } else { mode });
                }
                // Creation initializes attributes even when the requested final mode
                // is read-only; subsequent SETATTR must use the caller's normal rights.
                let privileged = Credentials {
                    uid: 0,
                    gid: 0,
                    groups: vec![],
                };
                if cred.uid != 0
                    && !group(cred, gid)
                    && !(matches!(kind, CreateKind::Directory)
                        && parent_metadata.mode() & 0o2000 != 0)
                {
                    desired.mode = desired.mode.map(|mode| mode & !0o2000);
                }
                apply_attrs(
                    &created,
                    &created.metadata().map_err(map_io)?,
                    &desired,
                    &privileged,
                )?;
                if !matches!(kind, CreateKind::Symlink(_)) {
                    if let Some(acl) = &acl {
                        acl.install(&created)?;
                    } else {
                        super::acl::inherit(
                            &parent.file,
                            &created,
                            desired.mode.unwrap_or(0o600),
                            matches!(kind, CreateKind::Directory),
                        )?;
                    }
                    if matches!(kind, CreateKind::File | CreateKind::Directory) {
                        // The original descriptor remains usable even with mode 000.
                        created.sync_all().map_err(map_io)?;
                    }
                }
                Ok(())
            })();
            if let Err(error) = initialized {
                if !unnamed {
                    discard_incomplete(parent_fd, &name, &created);
                }
                return Err(error);
            }
            if unnamed {
                let path = proc_path(&created);
                // SAFETY: atomically publish the fully initialized unnamed inode.
                // linkat never overwrites an entry that raced with this create.
                let linked = unsafe {
                    libc::linkat(
                        libc::AT_FDCWD,
                        path.as_ptr(),
                        parent_fd,
                        name.as_ptr(),
                        libc::AT_SYMLINK_FOLLOW,
                    )
                };
                if linked < 0 {
                    let error = map_io(io::Error::last_os_error());
                    if error == NfsStatus::Exist
                        && let CreateMode::Exclusive(verifier) = mode
                    {
                        let existing = open_child(parent_fd, &name)?;
                        exclusive_matches(&existing, &verifier)?;
                        reopen(&existing, libc::O_RDONLY)
                            .or_else(|_| reopen(&existing, libc::O_WRONLY))?
                            .sync_all()
                            .map_err(map_io)?;
                        sync_dir(&parent.file)?;
                        return finish_create(&mut nodes, existing, dir, opened, false, cred);
                    }
                    return Err(error);
                }
            }
            sync_dir(&parent.file)?;
            finish_create(&mut nodes, created, dir, opened, true, cred)
        }

        fn lock(&self) -> FsResult<MutexGuard<'_, Nodes>> {
            self.nodes.lock().map_err(|_| NfsStatus::ServerFault)
        }
        fn lock_for(&self, ids: &[NodeId]) -> FsResult<MutexGuard<'_, Nodes>> {
            let mut nodes = self.lock()?;
            for &id in ids {
                if !nodes.entries.contains_key(&id)
                    && let Some(registry) = &nodes.persistent
                {
                    let (parent, file) = registry.open(id)?;
                    let metadata = file.metadata().map_err(map_io)?;
                    nodes
                        .identities
                        .insert((metadata.dev(), metadata.ino()), id);
                    nodes.entries.insert(
                        id,
                        Node {
                            file,
                            parent,
                            named: None,
                        },
                    );
                }
            }
            Ok(nodes)
        }
    }

    pub(super) fn map_io(error: io::Error) -> NfsStatus {
        match error.raw_os_error() {
            Some(libc::EPERM) => NfsStatus::Perm,
            Some(libc::ENOENT) => NfsStatus::NoEnt,
            Some(libc::EACCES) => NfsStatus::Access,
            Some(libc::EEXIST) => NfsStatus::Exist,
            Some(libc::EXDEV) => NfsStatus::Xdev,
            Some(libc::ENOTDIR) => NfsStatus::NotDir,
            Some(libc::EISDIR) => NfsStatus::IsDir,
            Some(libc::EINVAL | libc::ELOOP) => NfsStatus::Inval,
            Some(libc::EFBIG | libc::EOVERFLOW) => NfsStatus::Fbig,
            Some(libc::ENOSPC) => NfsStatus::NoSpc,
            Some(libc::EROFS) => NfsStatus::ReadOnlyFs,
            Some(libc::EMLINK) => NfsStatus::Mlink,
            Some(libc::ENAMETOOLONG) => NfsStatus::NameTooLong,
            Some(libc::ENOTEMPTY) => NfsStatus::NotEmpty,
            Some(libc::EDQUOT) => NfsStatus::Dquot,
            Some(libc::ESTALE) => NfsStatus::Stale,
            Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::ENOTTY) => NfsStatus::NotSupported,
            Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM) => NfsStatus::Jukebox,
            _ => NfsStatus::Io,
        }
    }

    fn result(value: libc::c_int) -> FsResult<()> {
        if value < 0 {
            Err(map_io(io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }

    fn component(name: &str) -> FsResult<CString> {
        if matches!(name, "." | "..") {
            return Err(NfsStatus::Inval);
        }
        let name = crate::path::name_bytes(name).map_err(|_| NfsStatus::Inval)?;
        if name.len() > 255 {
            return Err(NfsStatus::NameTooLong);
        }
        CString::new(name.into_owned()).map_err(|_| NfsStatus::Inval)
    }

    fn node(nodes: &Nodes, id: NodeId) -> FsResult<(&Node, Metadata)> {
        let node = nodes.entries.get(&id).ok_or(NfsStatus::Stale)?;
        let metadata = node.file.metadata().map_err(map_io)?;
        if metadata.nlink() == 0 {
            return Err(NfsStatus::Stale);
        }
        Ok((node, metadata))
    }

    fn group(cred: &Credentials, gid: u32) -> bool {
        cred.gid == gid || cred.groups.contains(&gid)
    }

    fn access(file: &File, metadata: &Metadata, cred: &Credentials, bits: u32) -> FsResult<()> {
        super::acl::access(file, metadata, cred, bits)
    }

    fn directory<'a>(
        nodes: &'a Nodes,
        id: NodeId,
        cred: &Credentials,
        bits: u32,
    ) -> FsResult<(&'a Node, Metadata)> {
        let (node, metadata) = node(nodes, id)?;
        if !metadata.is_dir() {
            return Err(NfsStatus::NotDir);
        }
        if node.named.is_none() {
            access(&node.file, &metadata, cred, bits)?;
        }
        Ok((node, metadata))
    }

    fn sticky(dir: &Metadata, child: &Metadata, cred: &Credentials) -> FsResult<()> {
        if dir.mode() & 0o1000 != 0
            && cred.uid != 0
            && cred.uid != dir.uid()
            && cred.uid != child.uid()
        {
            Err(NfsStatus::Perm)
        } else {
            Ok(())
        }
    }

    fn open_child(parent: RawFd, name: &CString) -> FsResult<File> {
        // SAFETY: a valid directory descriptor and NUL-terminated single component.
        let fd = unsafe {
            libc::openat(
                parent,
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(map_io(io::Error::last_os_error()));
        }
        // SAFETY: fd is newly opened and transferred to File.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn discard_incomplete(parent: RawFd, name: &CString, created: &File) {
        // The backend lock excludes all competing NFS mutations. If a local
        // process moved the object, never knowingly remove its replacement.
        if let Ok(original) = created.metadata()
            && let Ok(file) = open_child(parent, name)
            && let Ok(current) = file.metadata()
            && (original.dev(), original.ino()) == (current.dev(), current.ino())
        {
            let flags = if original.is_dir() {
                libc::AT_REMOVEDIR
            } else {
                0
            };
            // SAFETY: The directory and leaf name are still valid.
            unsafe { libc::unlinkat(parent, name.as_ptr(), flags) };
        }
    }

    fn insert(nodes: &mut Nodes, file: File, parent: NodeId) -> FsResult<NodeId> {
        let named = nodes.entries.get(&parent).and_then(|node| node.named);
        insert_scoped(nodes, file, parent, named)
    }

    fn insert_scoped(
        nodes: &mut Nodes,
        file: File,
        parent: NodeId,
        named: Option<NodeId>,
    ) -> FsResult<NodeId> {
        let metadata = file.metadata().map_err(map_io)?;
        let key = (metadata.dev(), metadata.ino());
        if named.is_some_and(|base| base != parent)
            && (!metadata.is_file() || metadata.nlink() != 1)
        {
            return Err(NfsStatus::Access);
        }
        if let Some(id) = nodes.identities.get(&key).copied() {
            if nodes.entries.get(&id).ok_or(NfsStatus::Stale)?.named != named {
                return Err(NfsStatus::Xdev);
            }
            if metadata.is_dir() && id != ROOT {
                if let Some(registry) = &mut nodes.persistent {
                    registry.register(&file, parent)?;
                }
                nodes.entries.get_mut(&id).ok_or(NfsStatus::Stale)?.parent = parent;
            }
            return Ok(id);
        }
        if nodes.entries.len() >= MAX_HANDLES {
            nodes.entries.retain(|id, node| {
                *id == ROOT || node.file.metadata().is_ok_and(|m| m.nlink() != 0)
            });
            nodes
                .identities
                .retain(|_, id| nodes.entries.contains_key(id));
            if nodes.entries.len() >= MAX_HANDLES {
                return Err(NfsStatus::Jukebox);
            }
        }
        let id = if let Some(registry) = &mut nodes.persistent {
            registry.register(&file, parent)?
        } else {
            let id = nodes.next;
            nodes.next = nodes.next.checked_add(1).ok_or(NfsStatus::Jukebox)?;
            id
        };
        nodes.entries.insert(
            id,
            Node {
                file,
                parent,
                named,
            },
        );
        nodes.identities.insert(key, id);
        Ok(id)
    }

    fn forget_deleted(nodes: &mut Nodes, file: &File) {
        if let Ok(metadata) = file.metadata()
            && metadata.nlink() == 0
        {
            let key = (metadata.dev(), metadata.ino());
            if let Some(id) = nodes.identities.remove(&key) {
                nodes.entries.remove(&id);
                if let Some(registry) = &mut nodes.persistent {
                    let _ = registry.forget(id);
                }
            }
        }
    }

    fn finish_create(
        nodes: &mut Nodes,
        file: File,
        parent: NodeId,
        requested: Option<(bool, bool)>,
        created: bool,
        cred: &Credentials,
    ) -> FsResult<(NodeId, Option<Arc<dyn OpenedFile>>)> {
        let descriptor = if let Some((read, write)) = requested {
            if created {
                Some(file.try_clone().map_err(map_io)?)
            } else {
                let metadata = file.metadata().map_err(map_io)?;
                regular(&metadata)?;
                Some(authorized_open(&file, &metadata, read, write, cred)?)
            }
        } else {
            None
        };
        finish_open(nodes, file, parent, requested, descriptor)
    }

    fn authorized_open(
        file: &File,
        metadata: &Metadata,
        read: bool,
        write: bool,
        cred: &Credentials,
    ) -> FsResult<File> {
        access(
            file,
            metadata,
            cred,
            (if read { 4 } else { 0 }) | (if write { 2 } else { 0 }),
        )?;
        reopen(
            file,
            if read && write {
                libc::O_RDWR
            } else if write {
                libc::O_WRONLY
            } else {
                libc::O_RDONLY
            },
        )
    }

    fn finish_open(
        nodes: &mut Nodes,
        file: File,
        parent: NodeId,
        requested: Option<(bool, bool)>,
        descriptor: Option<File>,
    ) -> FsResult<(NodeId, Option<Arc<dyn OpenedFile>>)> {
        let id = insert(nodes, file, parent)?;
        let opened = descriptor.map(|file| {
            let (readable, writable) = requested.expect("descriptor only requested for OPEN");
            Arc::new(super::opened::LocalOpened {
                file,
                id,
                readable,
                writable,
            }) as Arc<dyn OpenedFile>
        });
        Ok((id, opened))
    }

    pub(super) fn proc_path(file: &File) -> CString {
        CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .expect("numeric file descriptor")
    }

    pub(super) fn reopen(file: &File, flags: libc::c_int) -> FsResult<File> {
        let path = proc_path(file);
        // SAFETY: this procfs magic link refers to a pinned descriptor, not an
        // attacker-controlled path. Callers reject symlinks and special files.
        let fd = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if fd < 0 {
            return Err(map_io(io::Error::last_os_error()));
        }
        // SAFETY: fd is newly opened and transferred to File.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn regular(metadata: &Metadata) -> FsResult<()> {
        if metadata.is_file() {
            Ok(())
        } else if metadata.is_dir() {
            Err(NfsStatus::IsDir)
        } else {
            Err(NfsStatus::Inval)
        }
    }

    fn sync_dir(file: &File) -> FsResult<()> {
        reopen(file, libc::O_RDONLY | libc::O_DIRECTORY)?
            .sync_all()
            .map_err(map_io)
    }

    impl LocalFileSystem {
        fn with_xattr<T>(
            &self,
            id: NodeId,
            cred: &Credentials,
            write: bool,
            action: impl FnOnce(&File) -> FsResult<T>,
        ) -> FsResult<T> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            super::xattr::check(&node.file, &metadata, cred, write)?;
            let file = reopen(&node.file, libc::O_RDONLY).or_else(|error| {
                if write && metadata.is_file() {
                    reopen(&node.file, libc::O_WRONLY)
                } else {
                    Err(error)
                }
            })?;
            action(&file)
        }
    }

    fn exclusive_matches(file: &File, verifier: &[u8; 8]) -> FsResult<()> {
        if !file.metadata().map_err(map_io)?.is_file() {
            return Err(NfsStatus::Exist);
        }
        let path = proc_path(file);
        let mut stored = [0u8; 8];
        // SAFETY: the procfs path addresses a pinned regular inode, the xattr
        // name is NUL terminated, and stored is a valid eight-byte buffer.
        let size = unsafe {
            libc::getxattr(
                path.as_ptr(),
                c"user.nfs_rs.create_verifier".as_ptr(),
                stored.as_mut_ptr().cast(),
                stored.len(),
            )
        };
        if size < 0 {
            let error = io::Error::last_os_error();
            return Err(match error.raw_os_error() {
                Some(libc::ENODATA | libc::ERANGE) => NfsStatus::Exist,
                _ => map_io(error),
            });
        }
        if size as usize != stored.len() || &stored != verifier {
            return Err(NfsStatus::Exist);
        }
        Ok(())
    }

    fn store_exclusive(file: &File, verifier: &[u8; 8]) -> FsResult<()> {
        // SAFETY: file is the newly created regular file, verifier is eight
        // initialized bytes, and XATTR_CREATE prevents replacing an attribute.
        result(unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                c"user.nfs_rs.create_verifier".as_ptr(),
                verifier.as_ptr().cast(),
                verifier.len(),
                libc::XATTR_CREATE,
            )
        })
    }

    fn time(seconds: i64, nanos: i64) -> NfsTime {
        NfsTime {
            seconds: seconds.clamp(0, u32::MAX as i64) as u32,
            nseconds: nanos as u32,
        }
    }

    pub(super) fn attributes(metadata: &Metadata) -> FileAttr {
        let file_type = match metadata.mode() & libc::S_IFMT {
            libc::S_IFDIR => FileType::Directory,
            libc::S_IFLNK => FileType::Symlink,
            libc::S_IFBLK => FileType::BlockDevice,
            libc::S_IFCHR => FileType::CharacterDevice,
            libc::S_IFSOCK => FileType::Socket,
            libc::S_IFIFO => FileType::Fifo,
            _ => FileType::Regular,
        };
        FileAttr {
            file_type,
            mode: metadata.mode() & 0o7777,
            nlink: metadata.nlink().min(u32::MAX as u64) as u32,
            uid: metadata.uid(),
            gid: metadata.gid(),
            size: metadata.len(),
            used: metadata.blocks().saturating_mul(512),
            rdev: SpecData {
                specdata1: libc::major(metadata.rdev()),
                specdata2: libc::minor(metadata.rdev()),
            },
            fsid: metadata.dev(),
            fileid: metadata.ino(),
            atime: time(metadata.atime(), metadata.atime_nsec()),
            mtime: time(metadata.mtime(), metadata.mtime_nsec()),
            ctime: time(metadata.ctime(), metadata.ctime_nsec()),
        }
    }

    #[allow(clippy::unnecessary_fallible_conversions)] // time_t/c_long may be 32-bit.
    fn timestamp(value: SetTime) -> FsResult<libc::timespec> {
        Ok(match value {
            SetTime::DontChange => libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            SetTime::ServerTime => libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_NOW,
            },
            SetTime::ClientTime(value) => {
                if value.nseconds >= 1_000_000_000 {
                    return Err(NfsStatus::Inval);
                }
                libc::timespec {
                    tv_sec: value.seconds.try_into().map_err(|_| NfsStatus::Inval)?,
                    tv_nsec: value.nseconds.try_into().map_err(|_| NfsStatus::Inval)?,
                }
            }
        })
    }

    fn validate_attrs(
        file: &File,
        metadata: &Metadata,
        attrs: &SetAttr,
        cred: &Credentials,
    ) -> FsResult<()> {
        if attrs.mode.is_some_and(|mode| mode & !0o7777 != 0) {
            return Err(NfsStatus::Inval);
        }
        if attrs.uid == Some(u32::MAX) || attrs.gid == Some(u32::MAX) {
            return Err(NfsStatus::Inval);
        }
        if attrs.size.is_some_and(|size| size > i64::MAX as u64) {
            return Err(NfsStatus::Fbig);
        }
        timestamp(attrs.atime)?;
        timestamp(attrs.mtime)?;
        let owner = cred.uid == 0 || cred.uid == metadata.uid();
        if (attrs.mode.is_some() || attrs.uid.is_some() || attrs.gid.is_some()) && !owner {
            return Err(NfsStatus::Perm);
        }
        if cred.uid != 0 {
            if attrs.uid.is_some_and(|uid| uid != metadata.uid()) {
                return Err(NfsStatus::Perm);
            }
            if attrs
                .gid
                .is_some_and(|gid| gid != metadata.gid() && !group(cred, gid))
            {
                return Err(NfsStatus::Perm);
            }
        }
        let changing_time =
            attrs.atime != SetTime::DontChange || attrs.mtime != SetTime::DontChange;
        if changing_time && !owner {
            if matches!(attrs.atime, SetTime::ClientTime(_))
                || matches!(attrs.mtime, SetTime::ClientTime(_))
            {
                return Err(NfsStatus::Perm);
            }
            access(file, metadata, cred, 2)?;
        }
        if attrs.size.is_some() {
            regular(metadata)?;
            access(file, metadata, cred, 2)?;
        }
        if metadata.is_symlink() && attrs.mode.is_some() {
            return Err(NfsStatus::NotSupported);
        }
        Ok(())
    }

    fn apply_attrs(
        file: &File,
        metadata: &Metadata,
        attrs: &SetAttr,
        cred: &Credentials,
    ) -> FsResult<()> {
        validate_attrs(file, metadata, attrs, cred)?;
        // Hold a usable descriptor before chmod/chown can remove the daemon's
        // ability to reopen this inode, including an unprivileged creator.
        let sync_file = if !metadata.is_file() && !metadata.is_dir() {
            None
        } else if attrs.size.is_some() {
            Some(reopen(file, libc::O_WRONLY)?)
        } else {
            reopen(file, libc::O_RDONLY)
                .or_else(|_| reopen(file, libc::O_WRONLY))
                .ok()
        };
        if attrs.uid.is_some() || attrs.gid.is_some() {
            // SAFETY: AT_EMPTY_PATH targets the pinned inode, including symlinks.
            result(unsafe {
                libc::fchownat(
                    file.as_raw_fd(),
                    c"".as_ptr(),
                    attrs.uid.unwrap_or(u32::MAX),
                    attrs.gid.unwrap_or(u32::MAX),
                    libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                )
            })?;
        }
        if let Some(size) = attrs.size {
            let writable = sync_file.as_ref().ok_or(NfsStatus::Access)?;
            // Clearing privilege bits must follow the remote identity, not daemon UID.
            if metadata.mode() & 0o6000 != 0 {
                // SAFETY: writable is a regular file descriptor.
                result(unsafe { libc::fchmod(writable.as_raw_fd(), metadata.mode() & 0o1777) })?;
            }
            writable.set_len(size).map_err(map_io)?;
            writable.sync_all().map_err(map_io)?;
        }
        if let Some(mode) = attrs.mode {
            let gid = attrs.gid.unwrap_or(metadata.gid());
            let mode = if cred.uid != 0 && !group(cred, gid) {
                mode & !0o2000
            } else {
                mode
            };
            let path = proc_path(file);
            // SAFETY: symlinks are rejected above; procfs references the held inode.
            result(unsafe { libc::chmod(path.as_ptr(), mode) })?;
        }
        if attrs.atime != SetTime::DontChange || attrs.mtime != SetTime::DontChange {
            let times = [timestamp(attrs.atime)?, timestamp(attrs.mtime)?];
            // SAFETY: times contains two initialized timespecs; empty-path keeps
            // timestamp changes on the pinned symlink inode rather than its target.
            result(unsafe {
                libc::utimensat(
                    file.as_raw_fd(),
                    c"".as_ptr(),
                    times.as_ptr(),
                    libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                )
            })?;
        }
        if metadata.is_file() || metadata.is_dir() {
            let sync_file = match sync_file {
                Some(file) => file,
                None => reopen(file, libc::O_RDONLY).or_else(|_| reopen(file, libc::O_WRONLY))?,
            };
            sync_file.sync_all().map_err(map_io)?;
        }
        Ok(())
    }

    impl LocalFileSystem {
        fn update_acl(
            &self,
            id: NodeId,
            cred: &Credentials,
            apply: impl FnOnce(&Node, &Metadata) -> FsResult<()>,
        ) -> FsResult<()> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            if node.named.is_some() && metadata.is_dir() {
                return Err(NfsStatus::Perm);
            }
            if metadata.is_symlink() {
                return Err(NfsStatus::NotSupported);
            }
            // An unprivileged owner can restore access to a mode-000 file
            // with SETACL. Hold a descriptor across the change if possible,
            // otherwise obtain it with the newly installed permissions.
            let open = || {
                reopen(&node.file, libc::O_RDONLY).or_else(|_| reopen(&node.file, libc::O_WRONLY))
            };
            let regular = metadata.is_file() || metadata.is_dir();
            let sync = if regular { open().ok() } else { None };
            apply(node, &metadata)?;
            if regular {
                return sync.map_or_else(open, Ok)?.sync_all().map_err(map_io);
            }
            // A device or FIFO must never be opened for I/O to flush metadata.
            let parent = nodes
                .entries
                .get(&node.parent)
                .unwrap_or(&nodes.entries[&ROOT]);
            sync_dir(&parent.file)
        }
    }

    impl FileSystem for LocalFileSystem {
        fn named_attr_kind(
            &self,
            id: NodeId,
            cred: &Credentials,
        ) -> FsResult<Option<NamedAttrKind>> {
            if self.named.is_none() {
                return Ok(None);
            }
            let nodes = self.authorized(&[id], cred)?;
            let (object, metadata) = node(&nodes, id)?;
            Ok(object.named.map(|_| {
                if metadata.is_dir() {
                    NamedAttrKind::Directory
                } else {
                    NamedAttrKind::File
                }
            }))
        }

        fn open_attr(&self, id: NodeId, create: bool, cred: &Credentials) -> FsResult<NodeId> {
            if self.named.is_none() {
                return Err(NfsStatus::NotSupported);
            }
            let mut nodes = self.authorized(&[id], cred)?;
            let (_, metadata) = node(&nodes, id)?;
            if cred.uid != 0 && cred.uid != metadata.uid() {
                return Err(NfsStatus::Access);
            }
            let directory = self.attribute_directory(&nodes, id, create)?;
            insert_scoped(&mut nodes, directory, id, Some(id))
        }

        fn has_named_attributes(&self, id: NodeId, cred: &Credentials) -> FsResult<bool> {
            if self.named.is_none() {
                return Ok(false);
            }
            let nodes = self.authorized(&[id], cred)?;
            let (object, metadata) = node(&nodes, id)?;
            if object.named.is_some() || (cred.uid != 0 && cred.uid != metadata.uid()) {
                return Ok(false);
            }
            let directory = match self.attribute_directory(&nodes, id, false) {
                Ok(dir) => dir,
                Err(NfsStatus::NoEnt | NfsStatus::NotSupported) => return Ok(false),
                Err(status) => return Err(status),
            };
            std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))
                .map_err(map_io)?
                .next()
                .transpose()
                .map(|entry| entry.is_some())
                .map_err(map_io)
        }

        fn clone_block_size(&self, id: NodeId, cred: &Credentials) -> FsResult<u64> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, _) = node(&nodes, id)?;
            let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: the syscall initializes the output on success.
            result(unsafe { libc::fstatvfs(node.file.as_raw_fd(), info.as_mut_ptr()) })?;
            let info = unsafe { info.assume_init() };
            #[allow(clippy::unnecessary_cast)]
            let block = info.f_frsize as u64;
            Ok(block)
        }
        fn supports_xattrs(&self, id: NodeId, cred: &Credentials) -> FsResult<bool> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            Ok(super::xattr::supported(&node.file, &metadata))
        }
        fn check_xattr_access(&self, id: NodeId, cred: &Credentials, write: bool) -> FsResult<()> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            super::xattr::check(&node.file, &metadata, cred, write)
        }
        fn get_xattr(&self, id: NodeId, key: &[u8], cred: &Credentials) -> FsResult<Vec<u8>> {
            self.with_xattr(id, cred, false, |file| super::xattr::get(file, key))
        }
        fn list_xattrs(&self, id: NodeId, cred: &Credentials) -> FsResult<Vec<Vec<u8>>> {
            self.with_xattr(id, cred, false, super::xattr::list)
        }
        fn set_xattr(
            &self,
            id: NodeId,
            key: &[u8],
            value: &[u8],
            option: crate::v4::SetXattrOption,
            cred: &Credentials,
        ) -> FsResult<()> {
            self.with_xattr(id, cred, true, |file| {
                super::xattr::set(file, key, value, option)
            })
        }
        fn remove_xattr(&self, id: NodeId, key: &[u8], cred: &Credentials) -> FsResult<()> {
            self.with_xattr(id, cred, true, |file| super::xattr::remove(file, key))
        }
        fn supports_posix_acl(&self) -> bool {
            true
        }
        fn get_posix_acl(&self, id: NodeId, cred: &Credentials) -> FsResult<crate::v3::PosixAcls> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            if node.named.is_some() {
                return Err(NfsStatus::NotSupported);
            }
            super::acl::get_posix(&node.file, &metadata)
        }
        fn set_posix_acl(
            &self,
            id: NodeId,
            access: Option<Option<&crate::v3::PosixAcl>>,
            default: Option<Option<&crate::v3::PosixAcl>>,
            cred: &Credentials,
        ) -> FsResult<()> {
            self.update_acl(id, cred, |node, metadata| {
                if node.named.is_some() {
                    return Err(NfsStatus::NotSupported);
                }
                super::acl::set_posix(&node.file, metadata, access, default, cred)
            })
        }
        fn supports_acl(&self) -> bool {
            true
        }
        fn supports_create_acl(&self) -> bool {
            true
        }
        fn check_access(&self, id: NodeId, cred: &Credentials, bits: u32) -> FsResult<()> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            if node.named.is_some() && metadata.is_dir() {
                return Ok(());
            }
            access(&node.file, &metadata, cred, bits)
        }
        fn get_acl(&self, id: NodeId, cred: &Credentials) -> FsResult<Vec<crate::v4::NfsAce>> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            super::acl::get(&node.file, &metadata)
        }
        fn set_acl(
            &self,
            id: NodeId,
            acl: &[crate::v4::NfsAce],
            cred: &Credentials,
        ) -> FsResult<()> {
            self.update_acl(id, cred, |node, metadata| {
                super::acl::set(&node.file, metadata, acl, cred)
            })
        }
        fn validate_shared_control_directory(&self, path: &std::path::Path) -> FsResult<()> {
            let nodes = self.lock()?;
            let root = nodes
                .entries
                .get(&ROOT)
                .ok_or(NfsStatus::Stale)?
                .file
                .metadata()
                .map_err(map_io)?;
            let path = path.canonicalize().map_err(map_io)?;
            let export = std::fs::canonicalize(format!(
                "/proc/self/fd/{}",
                nodes.entries[&ROOT].file.as_raw_fd()
            ))
            .map_err(map_io)?;
            if export.starts_with(&path) {
                return Err(NfsStatus::Access);
            }
            for ancestor in path.ancestors() {
                let meta = std::fs::metadata(ancestor).map_err(map_io)?;
                if meta.dev() == root.dev() && meta.ino() == root.ino() {
                    return Err(NfsStatus::Access);
                }
            }
            Ok(())
        }
        fn shared_storage_identity(&self) -> FsResult<Vec<u8>> {
            let nodes = self.lock()?;
            let root = &nodes.entries.get(&ROOT).ok_or(NfsStatus::Stale)?.file;
            super::shared::identity(root)
        }
        fn open_shared_handle(
            &self,
            handle: &[u8],
            read: bool,
            write: bool,
        ) -> FsResult<Arc<dyn super::OpenedFile>> {
            let nodes = self.lock()?;
            let root = &nodes.entries.get(&ROOT).ok_or(NfsStatus::Stale)?.file;
            super::shared::open(root, handle, read, write)
        }
        fn handle_registry_path(&self) -> FsResult<Option<std::path::PathBuf>> {
            if let Some(store) = &self.named {
                return Ok(Some(store.path.clone()));
            }
            Ok(self
                .lock()?
                .persistent
                .as_ref()
                .map(|r| r.directory().to_owned()))
        }
        fn persistent_handle(&self, id: NodeId) -> FsResult<Option<Vec<u8>>> {
            let nodes = self.lock_for(&[id])?;
            nodes
                .persistent
                .as_ref()
                .map(|registry| registry.handle(id))
                .transpose()
        }
        fn resolve_persistent_handle(&self, handle: &[u8]) -> FsResult<Option<NodeId>> {
            let mut nodes = self.lock()?;
            let Some(registry) = &nodes.persistent else {
                return Ok(None);
            };
            let Some((id, parent, file)) = registry.resolve(handle)? else {
                return Ok(None);
            };
            let metadata = file.metadata().map_err(map_io)?;
            nodes
                .identities
                .insert((metadata.dev(), metadata.ino()), id);
            nodes.entries.insert(
                id,
                Node {
                    file,
                    parent,
                    named: None,
                },
            );
            Ok(Some(id))
        }
        fn open(
            &self,
            id: NodeId,
            read: bool,
            write: bool,
            cred: &Credentials,
        ) -> FsResult<Arc<dyn OpenedFile>> {
            if !read && !write {
                return Err(NfsStatus::Inval);
            }
            let nodes = self.authorized(&[id], cred)?;
            let (object, metadata) = node(&nodes, id)?;
            regular(&metadata)?;
            access(
                &object.file,
                &metadata,
                cred,
                (if read { 4 } else { 0 }) | (if write { 2 } else { 0 }),
            )?;
            let file = reopen(
                &object.file,
                if read && write {
                    libc::O_RDWR
                } else if write {
                    libc::O_WRONLY
                } else {
                    libc::O_RDONLY
                },
            )?;
            Ok(Arc::new(super::opened::LocalOpened {
                file,
                id,
                readable: read,
                writable: write,
            }))
        }
        fn supports_exclusive_create(&self) -> bool {
            true
        }

        fn root(&self) -> NodeId {
            ROOT
        }

        fn getattr(&self, id: NodeId, cred: &Credentials) -> FsResult<FileAttr> {
            let nodes = self.authorized(&[id], cred)?;
            Ok(attributes(&node(&nodes, id)?.1))
        }

        fn lookup(&self, dir: NodeId, name: &str, cred: &Credentials) -> FsResult<NodeId> {
            let mut nodes = self.authorized(&[dir], cred)?;
            let (parent, _) = directory(&nodes, dir, cred, 1)?;
            if name == "." {
                return Ok(dir);
            }
            if name == ".." {
                return Ok(parent.parent);
            }
            let file = open_child(parent.file.as_raw_fd(), &component(name)?)?;
            insert(&mut nodes, file, dir)
        }

        fn setattr(
            &self,
            id: NodeId,
            attrs: &SetAttr,
            guard: Option<NfsTime>,
            cred: &Credentials,
        ) -> FsResult<()> {
            let nodes = self.authorized(&[id], cred)?;
            let (object, metadata) = node(&nodes, id)?;
            if object.named.is_some() && metadata.is_dir() {
                return Err(NfsStatus::Perm);
            }
            if guard.is_some_and(|guard| guard != time(metadata.ctime(), metadata.ctime_nsec())) {
                return Err(NfsStatus::NotSync);
            }
            apply_attrs(&object.file, &metadata, attrs, cred)?;
            if !metadata.is_file() && !metadata.is_dir() {
                sync_dir(&node(&nodes, object.parent)?.0.file)?;
            }
            Ok(())
        }

        fn read(
            &self,
            id: NodeId,
            offset: u64,
            count: u32,
            cred: &Credentials,
        ) -> FsResult<(Vec<u8>, bool)> {
            if count as usize > MAX_IO || offset > i64::MAX as u64 {
                return Err(NfsStatus::Inval);
            }
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            regular(&metadata)?;
            access(&node.file, &metadata, cred, 4)?;
            let file = reopen(&node.file, libc::O_RDONLY)?;
            let mut bytes = vec![0; count as usize];
            let read = file.read_at(&mut bytes, offset).map_err(map_io)?;
            bytes.truncate(read);
            let size = file.metadata().map_err(map_io)?.len();
            Ok((bytes, offset.saturating_add(read as u64) >= size))
        }

        fn write(&self, id: NodeId, offset: u64, data: &[u8], cred: &Credentials) -> FsResult<u32> {
            if data.len() > MAX_IO {
                return Err(NfsStatus::Inval);
            }
            if offset
                .checked_add(data.len() as u64)
                .is_none_or(|end| end > i64::MAX as u64)
            {
                return Err(NfsStatus::Fbig);
            }
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            regular(&metadata)?;
            access(&node.file, &metadata, cred, 2)?;
            let file = reopen(&node.file, libc::O_WRONLY)?;
            if !data.is_empty() && metadata.mode() & 0o6000 != 0 {
                // SAFETY: file refers to the pinned regular inode.
                result(unsafe { libc::fchmod(file.as_raw_fd(), metadata.mode() & 0o1777) })?;
            }
            file.write_all_at(data, offset).map_err(map_io)?;
            file.sync_all().map_err(map_io)?;
            Ok(data.len() as u32)
        }

        fn commit(&self, id: NodeId, cred: &Credentials) -> FsResult<()> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            regular(&metadata)?;
            access(&node.file, &metadata, cred, 2)?;
            reopen(&node.file, libc::O_WRONLY)?
                .sync_all()
                .map_err(map_io)
        }

        fn create(
            &self,
            dir: NodeId,
            name: &str,
            kind: CreateKind,
            attrs: &SetAttr,
            mode: CreateMode,
            cred: &Credentials,
        ) -> FsResult<NodeId> {
            self.create_with_acl(dir, name, kind, attrs, mode, None, cred)
        }

        fn create_with_acl(
            &self,
            dir: NodeId,
            name: &str,
            kind: CreateKind,
            attrs: &SetAttr,
            mode: CreateMode,
            acl: Option<&[crate::v4::NfsAce]>,
            cred: &Credentials,
        ) -> FsResult<NodeId> {
            self.create_impl(dir, name, kind, attrs, mode, cred, None, acl)
                .map(|(id, _)| id)
        }

        fn create_open(
            &self,
            dir: NodeId,
            name: &str,
            attrs: &SetAttr,
            mode: CreateMode,
            read: bool,
            write: bool,
            cred: &Credentials,
        ) -> FsResult<(NodeId, Arc<dyn OpenedFile>)> {
            self.create_open_with_acl(dir, name, attrs, mode, read, write, None, cred)
        }

        fn create_open_with_acl(
            &self,
            dir: NodeId,
            name: &str,
            attrs: &SetAttr,
            mode: CreateMode,
            read: bool,
            write: bool,
            acl: Option<&[crate::v4::NfsAce]>,
            cred: &Credentials,
        ) -> FsResult<(NodeId, Arc<dyn OpenedFile>)> {
            if !read && !write {
                return Err(NfsStatus::Inval);
            }
            let (id, opened) = self.create_impl(
                dir,
                name,
                CreateKind::File,
                attrs,
                mode,
                cred,
                Some((read, write)),
                acl,
            )?;
            Ok((id, opened.ok_or(NfsStatus::ServerFault)?))
        }

        fn remove(
            &self,
            dir: NodeId,
            name: &str,
            is_directory: bool,
            cred: &Credentials,
        ) -> FsResult<()> {
            let name = component(name)?;
            let mut nodes = self.authorized(&[dir], cred)?;
            let (parent, metadata) = directory(&nodes, dir, cred, 3)?;
            let child = open_child(parent.file.as_raw_fd(), &name)?;
            sticky(&metadata, &child.metadata().map_err(map_io)?, cred)?;
            let flags = if is_directory { libc::AT_REMOVEDIR } else { 0 };
            // SAFETY: unlinkat never traverses the final component.
            result(unsafe { libc::unlinkat(parent.file.as_raw_fd(), name.as_ptr(), flags) })?;
            let synced = sync_dir(&parent.file);
            if parent.named.is_none() {
                let _ = self.cleanup_attributes(&child);
            }
            // An unlinked cached descriptor retains all of the inode's disk
            // blocks. Release it immediately rather than waiting for cache pressure.
            forget_deleted(&mut nodes, &child);
            synced
        }

        fn rename(
            &self,
            from: NodeId,
            name: &str,
            to: NodeId,
            new_name: &str,
            cred: &Credentials,
        ) -> FsResult<()> {
            let name = component(name)?;
            let new_name = component(new_name)?;
            let mut nodes = self.authorized(&[from, to], cred)?;
            let (source, source_meta) = directory(&nodes, from, cred, 3)?;
            let (target, target_meta) = directory(&nodes, to, cred, 3)?;
            if source.named != target.named {
                return Err(NfsStatus::Xdev);
            }
            let child = open_child(source.file.as_raw_fd(), &name)?;
            let child_meta = child.metadata().map_err(map_io)?;
            sticky(&source_meta, &child_meta, cred)?;
            let replaced = match open_child(target.file.as_raw_fd(), &new_name) {
                Ok(existing) => {
                    sticky(&target_meta, &existing.metadata().map_err(map_io)?, cred)?;
                    Some(existing)
                }
                Err(NfsStatus::NoEnt) => None,
                Err(error) => return Err(error),
            };
            // SAFETY: both names are single components and both parents are pinned.
            result(unsafe {
                libc::renameat(
                    source.file.as_raw_fd(),
                    name.as_ptr(),
                    target.file.as_raw_fd(),
                    new_name.as_ptr(),
                )
            })?;
            let synced = sync_dir(&source.file).and_then(|()| {
                if from != to {
                    sync_dir(&target.file)
                } else {
                    Ok(())
                }
            });
            if let Some(replaced) = replaced {
                if target.named.is_none() {
                    let _ = self.cleanup_attributes(&replaced);
                }
                forget_deleted(&mut nodes, &replaced);
            }
            let id = nodes
                .identities
                .get(&(child_meta.dev(), child_meta.ino()))
                .copied();
            if child_meta.is_dir()
                && let Some(id) = id
            {
                if let Some(registry) = &mut nodes.persistent {
                    registry.register(&child, to)?;
                }
                nodes.entries.get_mut(&id).ok_or(NfsStatus::Stale)?.parent = to;
            }
            synced
        }

        fn link(&self, id: NodeId, dir: NodeId, name: &str, cred: &Credentials) -> FsResult<()> {
            let name = component(name)?;
            let nodes = self.authorized(&[id, dir], cred)?;
            if node(&nodes, id)?.0.named.is_some() || node(&nodes, dir)?.0.named.is_some() {
                return Err(NfsStatus::Xdev);
            }
            let (source, metadata) = node(&nodes, id)?;
            if metadata.is_dir() {
                return Err(NfsStatus::Perm);
            }
            // Match Linux protected_hardlinks: callers may link their own objects
            // or writable ordinary files without privilege bits.
            if cred.uid != 0 && cred.uid != metadata.uid() {
                if !metadata.is_file() || metadata.mode() & 0o6000 != 0 {
                    return Err(NfsStatus::Perm);
                }
                access(&source.file, &metadata, cred, 6)?;
            }
            let (target, _) = directory(&nodes, dir, cred, 3)?;
            let path = proc_path(&source.file);
            // SAFETY: following this procfs magic link refers to the held inode,
            // including an O_PATH symlink inode, without resolving its contents.
            result(unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    target.file.as_raw_fd(),
                    name.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            })?;
            sync_dir(&target.file)
        }

        fn readlink(&self, id: NodeId, cred: &Credentials) -> FsResult<String> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            if !metadata.is_symlink() {
                return Err(NfsStatus::Inval);
            }
            let mut buffer = vec![0u8; 4096];
            // SAFETY: the empty name addresses the pinned symlink, buffer is writable.
            let count = unsafe {
                libc::readlinkat(
                    node.file.as_raw_fd(),
                    c"".as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if count < 0 {
                return Err(map_io(io::Error::last_os_error()));
            }
            if count as usize == buffer.len() {
                return Err(NfsStatus::NameTooLong);
            }
            buffer.truncate(count as usize);
            crate::path::from_bytes(&buffer).map_err(|_| NfsStatus::Inval)
        }

        fn readdir(&self, dir: NodeId, cred: &Credentials) -> FsResult<Vec<DirectoryEntry>> {
            let mut nodes = self.authorized(&[dir], cred)?;
            let (parent, _) = directory(&nodes, dir, cred, 5)?;
            let parent_fd = parent.file.as_raw_fd();
            let path = format!("/proc/self/fd/{parent_fd}");
            let mut entries = Vec::new();
            for entry in std::fs::read_dir(path).map_err(map_io)? {
                let raw = entry.map_err(map_io)?.file_name();
                let name = crate::path::from_bytes(raw.as_bytes()).map_err(|_| NfsStatus::Inval)?;
                let file = match open_child(parent_fd, &component(&name)?) {
                    Ok(file) => file,
                    Err(NfsStatus::NoEnt) => continue,
                    Err(error) => return Err(error),
                };
                entries.push(DirectoryEntry {
                    id: insert(&mut nodes, file, dir)?,
                    name,
                });
            }
            entries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
            Ok(entries)
        }

        #[allow(clippy::unnecessary_cast)] // statvfs field widths vary between Linux ABIs.
        fn fsstat(&self, id: NodeId, cred: &Credentials) -> FsResult<FsStat> {
            let nodes = self.authorized(&[id], cred)?;
            let (node, metadata) = node(&nodes, id)?;
            let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: fstatvfs initializes info on success and accepts O_PATH fds.
            result(unsafe { libc::fstatvfs(node.file.as_raw_fd(), info.as_mut_ptr()) })?;
            // SAFETY: the call succeeded, fully initializing the structure.
            let info = unsafe { info.assume_init() };
            let block = info.f_frsize as u64;
            Ok(FsStat {
                object_attributes: Some(attributes(&metadata)),
                total_bytes: (info.f_blocks as u64).saturating_mul(block),
                free_bytes: (info.f_bfree as u64).saturating_mul(block),
                available_bytes: (info.f_bavail as u64).saturating_mul(block),
                total_files: info.f_files as u64,
                free_files: info.f_ffree as u64,
                available_files: info.f_favail as u64,
                invariant_seconds: 0,
            })
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Tree(PathBuf);
    impl Tree {
        fn new() -> Self {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "nfs-server-backend-{}-{stamp}-{serial}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn backend(&self) -> LocalFileSystem {
            LocalFileSystem::new(&self.0).unwrap()
        }
        fn owner(&self) -> Credentials {
            let metadata = fs::metadata(&self.0).unwrap();
            Credentials {
                uid: metadata.uid(),
                gid: metadata.gid(),
                groups: vec![],
            }
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn opened_authority_survives_chmod_unlink_without_granting_new_access() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        fs::write(tree.0.join("held"), b"original").unwrap();
        fs::set_permissions(tree.0.join("held"), fs::Permissions::from_mode(0o666)).unwrap();
        let id = backend.lookup(backend.root(), "held", &cred).unwrap();
        let other = Credentials {
            uid: cred.uid.wrapping_add(1234).max(1),
            gid: cred.gid.wrapping_add(1234),
            groups: vec![],
        };
        let opened = backend.open(id, true, true, &other).unwrap();
        let readonly = backend.open(id, true, false, &other).unwrap();
        assert_eq!(readonly.write(0, b"bad"), Err(NfsStatus::Access));
        fs::set_permissions(tree.0.join("held"), fs::Permissions::from_mode(0o0)).unwrap();
        assert!(matches!(
            backend.open(id, true, false, &other),
            Err(NfsStatus::Access)
        ));
        backend
            .remove(backend.root(), "held", false, &cred)
            .unwrap();
        assert_eq!(backend.getattr(id, &cred), Err(NfsStatus::Stale));
        assert_eq!(opened.getattr().unwrap().nlink, 0);
        opened.write(0, b"after").unwrap();
        opened.set_len(5).unwrap();
        assert_eq!(opened.read(0, 32).unwrap(), (b"after".to_vec(), true));
        assert_eq!(readonly.read(0, 32).unwrap().0, b"after");
    }

    #[test]
    fn create_open_keeps_creation_descriptor_and_checks_existing_before_truncate() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        let (id, opened) = backend
            .create_open(
                backend.root(),
                "zero",
                &SetAttr::mode(0),
                CreateMode::Guarded,
                true,
                true,
                &cred,
            )
            .unwrap();
        assert_eq!(backend.getattr(id, &cred).unwrap().mode, 0);
        opened.write(0, b"created mode zero").unwrap();
        assert_eq!(opened.read(0, 64).unwrap().0, b"created mode zero");
        fs::set_permissions(&tree.0, fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(tree.0.join("zero"), fs::Permissions::from_mode(0o622)).unwrap();
        let other = Credentials {
            uid: cred.uid.wrapping_add(1234).max(1),
            gid: cred.gid.wrapping_add(1234),
            groups: vec![],
        };
        assert!(matches!(
            backend.create_open(
                backend.root(),
                "zero",
                &SetAttr::size(0),
                CreateMode::Unchecked,
                true,
                true,
                &other
            ),
            Err(NfsStatus::Access)
        ));
        assert_eq!(opened.read(0, 64).unwrap().0, b"created mode zero");
        fs::set_permissions(tree.0.join("zero"), fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn opened_sparse_copy_advice_and_clone_use_real_storage() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        let (id, source) = backend
            .create_open(
                backend.root(),
                "source",
                &SetAttr::mode(0o600),
                CreateMode::Guarded,
                true,
                true,
                &cred,
            )
            .unwrap();
        let (_, target) = backend
            .create_open(
                backend.root(),
                "target",
                &SetAttr::mode(0o600),
                CreateMode::Guarded,
                true,
                true,
                &cred,
            )
            .unwrap();
        let block = backend.clone_block_size(id, &cred).unwrap().max(4096);
        source.allocate(0, block * 4).unwrap();
        assert_eq!(source.getattr().unwrap().size, block * 4);
        source.write(block, b"data").unwrap();
        assert_eq!(source.copy_to(target.as_ref(), block, 3, 4), Ok(4));
        assert_eq!(target.read(0, 16).unwrap().0, b"\0\0\0data");
        assert_eq!(
            source.copy_to(source.as_ref(), 0, 1, block),
            Err(NfsStatus::Inval)
        );
        source.deallocate(block, block).unwrap();
        assert_eq!(source.getattr().unwrap().size, block * 4);
        assert_eq!(source.read(block, 4).unwrap().0, [0; 4]);
        let hole = source.seek(block, crate::v4::SeekContent::Hole).unwrap();
        assert!(hole.offset >= block && hole.offset <= block * 4);
        assert_eq!(
            source.seek(block * 4, crate::v4::SeekContent::Data),
            Err(NfsStatus::Nxio)
        );
        let advised = source
            .advise(
                0,
                block,
                &crate::v4::Bitmap::from_known_attrs(&[1, 2, 3, 8]),
            )
            .unwrap();
        assert!(advised.contains(1) && advised.contains(3));
        assert!(!advised.contains(2) && !advised.contains(8));
        source.write(0, b"clone").unwrap();
        match source.clone_to(target.as_ref(), 0, 0, block) {
            Ok(()) => assert_eq!(target.read(0, 5).unwrap().0, b"clone"),
            Err(NfsStatus::NotSupported) => assert_eq!(target.read(0, 7).unwrap().0, b"\0\0\0data"),
            error => panic!("unexpected aligned CLONE result: {error:?}"),
        }
    }

    #[test]
    #[ignore = "requires CAP_DAC_READ_SEARCH and a filesystem with native handles; use TMPDIR on tmpfs/ext4"]
    fn persistent_handles_survive_restart_rename_and_reject_deleted_generations() {
        let tree = Tree::new();
        let state = Tree::new();
        fs::set_permissions(&state.0, fs::Permissions::from_mode(0o700)).unwrap();
        let cred = tree.owner();
        let backend = LocalFileSystem::with_persistent_handles(&tree.0, &state.0).unwrap();
        let id = backend
            .create(
                backend.root(),
                "a",
                CreateKind::File,
                &SetAttr::mode(0o600),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        backend.write(id, 0, b"durable identity", &cred).unwrap();
        let handle = backend.persistent_handle(id).unwrap().unwrap();
        let root = backend.persistent_handle(backend.root()).unwrap().unwrap();
        assert!(
            LocalFileSystem::with_persistent_handles(&tree.0, &state.0).is_err(),
            "state directory must be exclusively locked"
        );
        backend
            .rename(backend.root(), "a", backend.root(), "b", &cred)
            .unwrap();
        drop(backend);
        let backend = LocalFileSystem::with_persistent_handles(&tree.0, &state.0).unwrap();
        assert_eq!(backend.resolve_persistent_handle(&handle), Ok(Some(id)));
        assert_eq!(
            backend.resolve_persistent_handle(&root),
            Ok(Some(backend.root()))
        );
        assert_eq!(
            backend.read(id, 0, 64, &cred).unwrap().0,
            b"durable identity"
        );
        assert_eq!(backend.lookup(backend.root(), "b", &cred), Ok(id));
        let mut wrong = handle.clone();
        wrong[8] ^= 1;
        assert_eq!(
            backend.resolve_persistent_handle(&wrong),
            Err(NfsStatus::Stale)
        );
        assert_eq!(
            backend.resolve_persistent_handle(b"NFSRSP01bad"),
            Err(NfsStatus::BadHandle)
        );
        assert_eq!(backend.resolve_persistent_handle(b"unrelated"), Ok(None));
        drop(backend);
        fs::remove_file(tree.0.join("b")).unwrap();
        fs::write(tree.0.join("b"), b"replacement").unwrap();
        let backend = LocalFileSystem::with_persistent_handles(&tree.0, &state.0).unwrap();
        assert_eq!(
            backend.resolve_persistent_handle(&handle),
            Err(NfsStatus::Stale)
        );
        assert_ne!(backend.lookup(backend.root(), "b", &cred).unwrap(), id);
    }

    #[test]
    fn local_handles_survive_rename_hardlink_but_not_last_unlink() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        let file = backend
            .create(
                backend.root(),
                "a",
                CreateKind::File,
                &SetAttr::mode(0o640),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        assert_eq!(backend.write(file, 3, b"data", &cred), Ok(4));
        backend
            .rename(backend.root(), "a", backend.root(), "b", &cred)
            .unwrap();
        assert_eq!(backend.lookup(backend.root(), "b", &cred), Ok(file));
        assert_eq!(
            backend.read(file, 0, 32, &cred),
            Ok((b"\0\0\0data".to_vec(), true))
        );
        backend.link(file, backend.root(), "c", &cred).unwrap();
        assert_eq!(backend.lookup(backend.root(), "c", &cred), Ok(file));
        backend.remove(backend.root(), "b", false, &cred).unwrap();
        assert_eq!(backend.getattr(file, &cred).unwrap().nlink, 1);
        backend.remove(backend.root(), "c", false, &cred).unwrap();
        assert_eq!(backend.read(file, 0, 32, &cred), Err(NfsStatus::Stale));
        let replacement = backend
            .create(
                backend.root(),
                "b",
                CreateKind::File,
                &SetAttr::mode(0o600),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        assert_ne!(file, replacement);
    }

    #[test]
    fn local_traversal_and_symlinks_cannot_escape_the_export() {
        let tree = Tree::new();
        let outside = Tree::new();
        fs::write(outside.0.join("secret"), b"outside").unwrap();
        let backend = tree.backend();
        let cred = tree.owner();
        assert_eq!(
            backend.lookup(backend.root(), "..", &cred),
            Ok(backend.root())
        );
        for name in ["", "../secret", "/secret", "a/b", "a\0b"] {
            assert_eq!(
                backend.lookup(backend.root(), name, &cred),
                Err(NfsStatus::Inval)
            );
        }
        let link = backend
            .create(
                backend.root(),
                "link",
                CreateKind::Symlink(outside.0.join("secret").to_str().unwrap().to_owned()),
                &SetAttr::default(),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        assert_eq!(
            backend.readlink(link, &cred).unwrap(),
            outside.0.join("secret").to_str().unwrap()
        );
        assert_eq!(backend.read(link, 0, 100, &cred), Err(NfsStatus::Inval));
        assert_eq!(
            backend.write(link, 0, b"changed", &cred),
            Err(NfsStatus::Inval)
        );
        assert_eq!(
            backend.setattr(link, &SetAttr::size(0), None, &cred),
            Err(NfsStatus::Inval)
        );
        assert_eq!(fs::read(outside.0.join("secret")).unwrap(), b"outside");
        backend.link(link, backend.root(), "link2", &cred).unwrap();
        let link2 = backend.lookup(backend.root(), "link2", &cred).unwrap();
        assert_eq!(link, link2);
        assert!(
            fs::symlink_metadata(tree.0.join("link2"))
                .unwrap()
                .is_symlink()
        );
        symlink(&outside.0, tree.0.join("root-link")).unwrap();
        assert!(LocalFileSystem::new(tree.0.join("root-link")).is_err());
    }

    #[test]
    fn local_pinned_directory_ignores_replacement_symlink() {
        let tree = Tree::new();
        let outside = Tree::new();
        fs::create_dir(tree.0.join("child")).unwrap();
        let backend = tree.backend();
        let cred = tree.owner();
        let dir = backend.lookup(backend.root(), "child", &cred).unwrap();
        fs::rename(tree.0.join("child"), tree.0.join("moved")).unwrap();
        symlink(&outside.0, tree.0.join("child")).unwrap();
        let file = backend
            .create(
                dir,
                "new",
                CreateKind::File,
                &SetAttr::mode(0o600),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        backend.write(file, 0, b"inside", &cred).unwrap();
        assert_eq!(fs::read(tree.0.join("moved/new")).unwrap(), b"inside");
        assert!(!outside.0.join("new").exists());
        let replaced = backend.lookup(backend.root(), "child", &cred).unwrap();
        assert_eq!(
            backend.lookup(replaced, "new", &cred),
            Err(NfsStatus::NotDir)
        );
    }

    #[test]
    fn local_concurrent_symlink_swaps_never_read_an_outside_file() {
        let tree = Tree::new();
        let outside = Tree::new();
        fs::create_dir(tree.0.join("child")).unwrap();
        fs::write(tree.0.join("child/value"), b"inside").unwrap();
        fs::write(outside.0.join("value"), b"outside").unwrap();
        let backend = tree.backend();
        let cred = tree.owner();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..300 {
                    fs::rename(tree.0.join("child"), tree.0.join("held")).unwrap();
                    symlink(&outside.0, tree.0.join("child")).unwrap();
                    std::thread::yield_now();
                    fs::remove_file(tree.0.join("child")).unwrap();
                    fs::rename(tree.0.join("held"), tree.0.join("child")).unwrap();
                }
            });
            for _ in 0..600 {
                let dir = match backend.lookup(backend.root(), "child", &cred) {
                    Ok(id) => id,
                    Err(NfsStatus::NoEnt) => continue,
                    other => panic!("unexpected lookup result: {other:?}"),
                };
                match backend.lookup(dir, "value", &cred) {
                    Ok(file) => assert_eq!(backend.read(file, 0, 64, &cred).unwrap().0, b"inside"),
                    Err(NfsStatus::NotDir | NfsStatus::Stale) => {}
                    other => panic!("unexpected child result: {other:?}"),
                }
            }
        });
    }

    #[test]
    fn local_permissions_and_sticky_directory_are_enforced_for_remote_uid() {
        let tree = Tree::new();
        fs::set_permissions(&tree.0, fs::Permissions::from_mode(0o1777)).unwrap();
        fs::write(tree.0.join("owned"), b"private").unwrap();
        fs::set_permissions(tree.0.join("owned"), fs::Permissions::from_mode(0o600)).unwrap();
        let backend = tree.backend();
        let owner = tree.owner();
        let other = Credentials {
            uid: owner.uid.wrapping_add(1234).max(1),
            gid: owner.gid.wrapping_add(1234),
            groups: vec![],
        };
        let id = backend.lookup(backend.root(), "owned", &other).unwrap();
        assert_eq!(backend.read(id, 0, 64, &other), Err(NfsStatus::Access));
        assert_eq!(backend.write(id, 0, b"bad", &other), Err(NfsStatus::Access));
        assert_eq!(
            backend.setattr(id, &SetAttr::mode(0o777), None, &other),
            Err(NfsStatus::Perm)
        );
        assert_eq!(
            backend.remove(backend.root(), "owned", false, &other),
            Err(NfsStatus::Perm)
        );
        assert_eq!(
            backend.rename(backend.root(), "owned", backend.root(), "stolen", &other),
            Err(NfsStatus::Perm)
        );
        assert_eq!(fs::read(tree.0.join("owned")).unwrap(), b"private");
    }

    #[test]
    fn local_guarded_create_and_ctime_guard_preserve_existing_data() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        let id = backend
            .create(
                backend.root(),
                "file",
                CreateKind::File,
                &SetAttr::mode(0o600),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        backend.write(id, 0, b"preserved", &cred).unwrap();
        assert_eq!(
            backend.create(
                backend.root(),
                "file",
                CreateKind::File,
                &SetAttr::size(0),
                CreateMode::Guarded,
                &cred
            ),
            Err(NfsStatus::Exist)
        );
        assert_eq!(
            backend.setattr(
                id,
                &SetAttr::size(0),
                Some(NfsTime {
                    seconds: 0,
                    nseconds: 0
                }),
                &cred
            ),
            Err(NfsStatus::NotSync)
        );
        assert_eq!(backend.read(id, 0, 64, &cred).unwrap().0, b"preserved");
        let before = backend.getattr(id, &cred).unwrap();
        backend
            .setattr(id, &SetAttr::size(4), Some(before.ctime), &cred)
            .unwrap();
        assert_eq!(
            backend.read(id, 0, 64, &cred).unwrap(),
            (b"pres".to_vec(), true)
        );
        let stat = backend.fsstat(id, &cred).unwrap();
        assert!(stat.total_bytes >= stat.free_bytes);
        assert!(stat.free_bytes >= stat.available_bytes);
    }

    #[test]
    fn local_readdir_and_parent_lookup_follow_server_rename() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        let a = backend
            .create(
                backend.root(),
                "a",
                CreateKind::Directory,
                &SetAttr::mode(0o700),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        let b = backend
            .create(
                backend.root(),
                "b",
                CreateKind::Directory,
                &SetAttr::mode(0o700),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        let child = backend
            .create(
                a,
                "child",
                CreateKind::Directory,
                &SetAttr::mode(0o700),
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        backend.rename(a, "child", b, "child", &cred).unwrap();
        assert_eq!(backend.lookup(child, "..", &cred), Ok(b));
        let entries = backend.readdir(backend.root(), &cred).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(
            backend.remove(backend.root(), "b", true, &cred),
            Err(NfsStatus::NotEmpty)
        );
        backend.remove(b, "child", true, &cred).unwrap();
        assert_eq!(backend.getattr(child, &cred), Err(NfsStatus::Stale));
    }

    #[test]
    fn local_create_and_setattr_can_remove_all_access_for_unprivileged_owner() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        let attrs = SetAttr {
            mode: Some(0),
            size: Some(4),
            ..SetAttr::default()
        };
        let file = backend
            .create(
                backend.root(),
                "file",
                CreateKind::File,
                &attrs,
                CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        assert_eq!(backend.getattr(file, &cred).unwrap().mode, 0);
        assert_eq!(backend.getattr(file, &cred).unwrap().size, 4);
        backend
            .setattr(file, &SetAttr::mode(0o600), None, &cred)
            .unwrap();
        assert_eq!(backend.read(file, 0, 8, &cred).unwrap(), (vec![0; 4], true));
        backend
            .setattr(file, &SetAttr::mode(0o4600), None, &cred)
            .unwrap();
        backend
            .setattr(
                file,
                &SetAttr {
                    mode: Some(0o400),
                    size: Some(2),
                    ..SetAttr::default()
                },
                None,
                &cred,
            )
            .unwrap();
        let attr = backend.getattr(file, &cred).unwrap();
        assert_eq!(attr.mode, 0o400);
        assert_eq!(attr.size, 2);
        assert_eq!(
            backend.setattr(file, &SetAttr::uid(u32::MAX), None, &cred),
            Err(NfsStatus::Inval)
        );
    }

    #[test]
    fn local_symlink_timestamps_and_ownership_do_not_modify_target() {
        let tree = Tree::new();
        let outside = Tree::new();
        fs::write(outside.0.join("target"), b"untouched").unwrap();
        symlink(outside.0.join("target"), tree.0.join("link")).unwrap();
        let backend = tree.backend();
        let cred = tree.owner();
        let id = backend.lookup(backend.root(), "link", &cred).unwrap();
        let before = fs::metadata(outside.0.join("target")).unwrap();
        let timestamp = NfsTime {
            seconds: 1234,
            nseconds: 5678,
        };
        backend
            .setattr(
                id,
                &SetAttr {
                    uid: Some(cred.uid),
                    gid: Some(cred.gid),
                    atime: crate::v3::SetTime::ClientTime(timestamp),
                    mtime: crate::v3::SetTime::ClientTime(timestamp),
                    ..SetAttr::default()
                },
                None,
                &cred,
            )
            .unwrap();
        assert_eq!(backend.getattr(id, &cred).unwrap().mtime, timestamp);
        let after = fs::metadata(outside.0.join("target")).unwrap();
        assert_eq!(
            (
                before.mtime(),
                before.mtime_nsec(),
                before.uid(),
                before.gid()
            ),
            (after.mtime(), after.mtime_nsec(), after.uid(), after.gid())
        );
        assert_eq!(fs::read(outside.0.join("target")).unwrap(), b"untouched");
    }

    #[test]
    fn local_exclusive_replay_persists_across_backend_restart_without_truncation() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        let verifier = [1, 2, 3, 4, 5, 6, 7, 8];
        let id = backend
            .create(
                backend.root(),
                "file",
                CreateKind::File,
                &SetAttr::default(),
                CreateMode::Exclusive(verifier),
                &cred,
            )
            .unwrap();
        assert_eq!(backend.getattr(id, &cred).unwrap().mode, 0o600);
        backend
            .write(id, 0, b"preserved after create", &cred)
            .unwrap();
        backend
            .setattr(id, &SetAttr::mode(0o640), None, &cred)
            .unwrap();
        let original = backend.getattr(id, &cred).unwrap();
        let attrs = SetAttr {
            mode: Some(0),
            size: Some(0),
            ..SetAttr::default()
        };
        assert_eq!(
            backend
                .create(
                    backend.root(),
                    "file",
                    CreateKind::File,
                    &attrs,
                    CreateMode::Exclusive(verifier),
                    &cred
                )
                .unwrap(),
            id
        );
        drop(backend);
        let backend = tree.backend();
        let replay = backend
            .create(
                backend.root(),
                "file",
                CreateKind::File,
                &attrs,
                CreateMode::Exclusive(verifier),
                &cred,
            )
            .unwrap();
        let replayed = backend.getattr(replay, &cred).unwrap();
        assert_eq!(
            (
                replayed.fileid,
                replayed.mode,
                replayed.size,
                replayed.mtime
            ),
            (
                original.fileid,
                original.mode,
                original.size,
                original.mtime
            )
        );
        assert_eq!(
            backend.read(replay, 0, 64, &cred).unwrap().0,
            b"preserved after create"
        );
        assert_eq!(
            backend.create(
                backend.root(),
                "file",
                CreateKind::File,
                &SetAttr::default(),
                CreateMode::Exclusive([9; 8]),
                &cred
            ),
            Err(NfsStatus::Exist)
        );
    }

    #[test]
    fn local_exclusive_collision_never_changes_existing_files_or_symlink_targets() {
        let tree = Tree::new();
        let outside = Tree::new();
        fs::write(tree.0.join("normal"), b"existing").unwrap();
        fs::write(outside.0.join("target"), b"outside").unwrap();
        symlink(outside.0.join("target"), tree.0.join("link")).unwrap();
        let backend = tree.backend();
        let cred = tree.owner();
        for name in ["normal", "link"] {
            assert_eq!(
                backend.create(
                    backend.root(),
                    name,
                    CreateKind::File,
                    &SetAttr::size(0),
                    CreateMode::Exclusive([0; 8]),
                    &cred
                ),
                Err(NfsStatus::Exist)
            );
        }
        assert_eq!(fs::read(tree.0.join("normal")).unwrap(), b"existing");
        assert_eq!(fs::read(outside.0.join("target")).unwrap(), b"outside");
        let id = backend
            .create(
                backend.root(),
                "new",
                CreateKind::File,
                &SetAttr {
                    mode: Some(0o400),
                    size: Some(4),
                    ..SetAttr::default()
                },
                CreateMode::Exclusive([0; 8]),
                &cred,
            )
            .unwrap();
        assert_eq!(backend.getattr(id, &cred).unwrap().mode, 0o400);
        assert_eq!(backend.read(id, 0, 8, &cred).unwrap(), (vec![0; 4], true));
    }

    #[test]
    fn local_create_rejects_sentinel_credentials_before_creating_a_privileged_file() {
        let tree = Tree::new();
        fs::set_permissions(&tree.0, fs::Permissions::from_mode(0o777)).unwrap();
        let backend = tree.backend();
        let owner = tree.owner();
        for (uid, gid) in [(u32::MAX, owner.gid), (owner.uid, u32::MAX)] {
            let cred = Credentials {
                uid,
                gid,
                groups: vec![],
            };
            for mode in [CreateMode::Guarded, CreateMode::Exclusive([1; 8])] {
                assert_eq!(
                    backend.create(
                        backend.root(),
                        "privileged",
                        CreateKind::File,
                        &SetAttr::mode(0o4755),
                        mode,
                        &cred
                    ),
                    Err(NfsStatus::Inval)
                );
                assert!(!tree.0.join("privileged").exists());
            }
        }
    }

    #[test]
    fn local_unlink_and_rename_replacement_release_deleted_inode_descriptors() {
        let tree = Tree::new();
        let backend = tree.backend();
        let cred = tree.owner();
        for _ in 0..8 {
            let source = backend
                .create(
                    backend.root(),
                    "source",
                    CreateKind::File,
                    &SetAttr::mode(0o600),
                    CreateMode::Guarded,
                    &cred,
                )
                .unwrap();
            let victim = backend
                .create(
                    backend.root(),
                    "victim",
                    CreateKind::File,
                    &SetAttr::mode(0o600),
                    CreateMode::Guarded,
                    &cred,
                )
                .unwrap();
            backend
                .write(victim, 0, b"blocks must be released", &cred)
                .unwrap();
            backend
                .rename(backend.root(), "source", backend.root(), "victim", &cred)
                .unwrap();
            assert_eq!(backend.getattr(victim, &cred), Err(NfsStatus::Stale));
            backend
                .remove(backend.root(), "victim", false, &cred)
                .unwrap();
            assert_eq!(backend.getattr(source, &cred), Err(NfsStatus::Stale));
        }
        let retained: Vec<_> = fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .filter(|path| {
                path.starts_with(&tree.0) && path.to_string_lossy().ends_with(" (deleted)")
            })
            .collect();
        assert!(
            retained.is_empty(),
            "deleted inodes still pinned: {retained:?}"
        );
    }
}
