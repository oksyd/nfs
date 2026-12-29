#![cfg_attr(not(feature = "protocol"), allow(dead_code))]

use crate::AuthSys;
use crate::error::{Error, Result};
use crate::xdr::{Decode, Decoder, Encode, Encoder};

/// ONC RPC program number shared by NFS protocol versions.
pub const NFS4_PROGRAM: u32 = 100003;
/// RPC program version used for every NFSv4 minor version.
pub const NFS4_VERSION: u32 = 4;
/// Default TCP port for the NFSv4 service.
pub const NFS4_PORT: u16 = 2049;
/// First minor version with session slots and replay protection.
pub const NFS4_MINOR_VERSION_SESSION_MIN: u32 = 1;
/// Minor version that introduced server-side copy and sparse I/O.
pub const NFS4_MINOR_VERSION_V42: u32 = 2;
/// Highest minor version supported by this implementation.
pub const NFS4_MINOR_VERSION_LATEST: u32 = 2;

/// Maximum length in bytes of an opaque filehandle.
pub const NFS4_FHSIZE: usize = 128;
/// Length in bytes of a creation, directory or write verifier.
pub const NFS4_VERIFIER_SIZE: usize = 8;
/// Byte limit for bounded opaque identifiers and strings.
pub const NFS4_OPAQUE_LIMIT: usize = 1024;
/// Size in bytes of a session identifier.
pub const NFS4_SESSIONID_SIZE: usize = 16;
/// Size in bytes of a pNFS device identifier.
pub const NFS4_DEVICEID_SIZE: usize = 16;
/// Local limit on operations or results in one `COMPOUND`.
pub const NFS4_MAX_OPS: usize = 128;
/// Local byte limit for a single I/O payload or large opaque field.
pub const NFS4_MAX_IO: usize = 64 * 1024 * 1024;
/// Local limit on entries decoded from one `READDIR` reply.
pub const NFS4_MAX_DIR_ENTRIES: usize = 1_000_000;
/// Local limit on data and hole segments in a `READ_PLUS` reply.
pub const NFS4_MAX_READ_PLUS_SEGMENTS: usize = 1_000_000;
/// Local limit on security flavors in one discovery reply.
pub const NFS4_MAX_SECINFO_FLAVORS: usize = 128;
/// Local limit on network locations in a server-side copy exchange.
pub const NFS4_MAX_NETLOCATIONS: usize = 128;
/// Local limit on security choices for callback authentication.
pub const NFS4_MAX_CALLBACK_SEC_PARMS: usize = 16;
/// Local limit on device identifiers in one `GETDEVICELIST` reply.
pub const NFS4_MAX_DEVICEIDS: usize = 1_000_000;
/// Local limit on layout segments in one `LAYOUTGET` reply.
pub const NFS4_MAX_LAYOUTS: usize = 1_000_000;
/// Local limit on per-device errors reported by `LAYOUTERROR`.
pub const NFS4_MAX_LAYOUT_ERRORS: usize = 1_000_000;
/// Largest signed 64-bit XDR integer.
pub const NFS4_INT64_MAX: i64 = 0x7fff_ffff_ffff_ffff;
/// Largest unsigned 64-bit XDR integer.
pub const NFS4_UINT64_MAX: u64 = 0xffff_ffff_ffff_ffff;
/// Largest signed 32-bit XDR integer.
pub const NFS4_INT32_MAX: i32 = 0x7fff_ffff;
/// Largest unsigned 32-bit XDR integer.
pub const NFS4_UINT32_MAX: u32 = 0xffff_ffff;
/// Largest file length in bytes, also used for open-ended byte ranges.
pub const NFS4_MAXFILELEN: u64 = 0xffff_ffff_ffff_ffff;
/// Largest zero-based file byte offset.
pub const NFS4_MAXFILEOFF: u64 = 0xffff_ffff_ffff_fffe;
/// Number of nanoseconds in one second, the exclusive limit for fractional timestamps.
pub const NFS4_NSECONDS_PER_SECOND: u32 = 1_000_000_000;

const DEFAULT_SESSION_CHANNEL_SIZE: u32 = 1024 * 1024;
const NFS4_MAX_BITMAP_WORDS: usize = 128;
const NFS4_MAX_STATE_PROTECT_HANDLES: usize = 1024;

/// Attribute number for the bitmap of attributes supported by this object.
pub const FATTR4_SUPPORTED_ATTRS: u32 = 0;
/// Attribute number for the filesystem object type.
pub const FATTR4_TYPE: u32 = 1;
/// Attribute number for filehandle expiration and volatility flags.
pub const FATTR4_FH_EXPIRE_TYPE: u32 = 2;
/// Attribute number for the object change indicator used for cache validation.
pub const FATTR4_CHANGE: u32 = 3;
/// Attribute number for the logical file size in bytes.
pub const FATTR4_SIZE: u32 = 4;
/// Attribute number for hard link support.
pub const FATTR4_LINK_SUPPORT: u32 = 5;
/// Attribute number for symbolic link support.
pub const FATTR4_SYMLINK_SUPPORT: u32 = 6;
/// Attribute number for the presence of named attributes.
pub const FATTR4_NAMED_ATTR: u32 = 7;
/// Attribute number for the major and minor filesystem identifier.
pub const FATTR4_FSID: u32 = 8;
/// Attribute number for whether each object has a unique filehandle.
pub const FATTR4_UNIQUE_HANDLES: u32 = 9;
/// Attribute number for the client lease duration in seconds.
pub const FATTR4_LEASE_TIME: u32 = 10;
/// Attribute number for the error encountered retrieving an entry's attributes in `READDIR`.
pub const FATTR4_RDATTR_ERROR: u32 = 11;
/// Attribute number for the ordered access control list.
pub const FATTR4_ACL: u32 = 12;
/// Attribute number for the supported access control entry types.
pub const FATTR4_ACLSUPPORT: u32 = 13;
/// Attribute number for the archive flag.
pub const FATTR4_ARCHIVE: u32 = 14;
/// Attribute number for whether clients can set timestamps.
pub const FATTR4_CANSETTIME: u32 = 15;
/// Attribute number for whether name lookup ignores case.
pub const FATTR4_CASE_INSENSITIVE: u32 = 16;
/// Attribute number for whether names retain their original case.
pub const FATTR4_CASE_PRESERVING: u32 = 17;
/// Attribute number for restrictions on changing ownership.
pub const FATTR4_CHOWN_RESTRICTED: u32 = 18;
/// Attribute number for the opaque handle of the object.
pub const FATTR4_FILEHANDLE: u32 = 19;
/// Attribute number for the filesystem-local file identifier.
pub const FATTR4_FILEID: u32 = 20;
/// Attribute number for the number of objects the caller can still create.
pub const FATTR4_FILES_AVAIL: u32 = 21;
/// Attribute number for the number of free file slots.
pub const FATTR4_FILES_FREE: u32 = 22;
/// Attribute number for the filesystem's total file capacity.
pub const FATTR4_FILES_TOTAL: u32 = 23;
/// Attribute number for the filesystem's alternate server locations.
pub const FATTR4_FS_LOCATIONS: u32 = 24;
/// Attribute number for the hidden flag.
pub const FATTR4_HIDDEN: u32 = 25;
/// Attribute number for whether filesystem capabilities are uniform across objects.
pub const FATTR4_HOMOGENEOUS: u32 = 26;
/// Attribute number for the maximum file size in bytes.
pub const FATTR4_MAXFILESIZE: u32 = 27;
/// Attribute number for the maximum hard link count.
pub const FATTR4_MAXLINK: u32 = 28;
/// Attribute number for the maximum component length in bytes.
pub const FATTR4_MAXNAME: u32 = 29;
/// Attribute number for the maximum bytes per read.
pub const FATTR4_MAXREAD: u32 = 30;
/// Attribute number for the maximum bytes per write.
pub const FATTR4_MAXWRITE: u32 = 31;
/// Attribute number for the object's media type.
pub const FATTR4_MIMETYPE: u32 = 32;
/// Attribute number for permission and special mode bits.
pub const FATTR4_MODE: u32 = 33;
/// Attribute number for whether overlong names are rejected.
pub const FATTR4_NO_TRUNC: u32 = 34;
/// Attribute number for the number of hard links.
pub const FATTR4_NUMLINKS: u32 = 35;
/// Attribute number for the file owner's name.
pub const FATTR4_OWNER: u32 = 36;
/// Attribute number for the owning group's name.
pub const FATTR4_OWNER_GROUP: u32 = 37;
/// Attribute number for the remaining hard quota in bytes.
pub const FATTR4_QUOTA_AVAIL_HARD: u32 = 38;
/// Attribute number for the remaining soft quota in bytes.
pub const FATTR4_QUOTA_AVAIL_SOFT: u32 = 39;
/// Attribute number for the bytes charged to the quota.
pub const FATTR4_QUOTA_USED: u32 = 40;
/// Attribute number for the major and minor device numbers.
pub const FATTR4_RAWDEV: u32 = 41;
/// Attribute number for bytes available to the caller.
pub const FATTR4_SPACE_AVAIL: u32 = 42;
/// Attribute number for free bytes in the filesystem.
pub const FATTR4_SPACE_FREE: u32 = 43;
/// Attribute number for total filesystem capacity in bytes.
pub const FATTR4_SPACE_TOTAL: u32 = 44;
/// Attribute number for storage allocated to the object in bytes.
pub const FATTR4_SPACE_USED: u32 = 45;
/// Attribute number for the system file flag.
pub const FATTR4_SYSTEM: u32 = 46;
/// Attribute number for the last access timestamp.
pub const FATTR4_TIME_ACCESS: u32 = 47;
/// Attribute number for setting the last access time.
pub const FATTR4_TIME_ACCESS_SET: u32 = 48;
/// Attribute number for the last backup timestamp.
pub const FATTR4_TIME_BACKUP: u32 = 49;
/// Attribute number for the creation timestamp.
pub const FATTR4_TIME_CREATE: u32 = 50;
/// Attribute number for the filesystem's timestamp resolution.
pub const FATTR4_TIME_DELTA: u32 = 51;
/// Attribute number for the last metadata change timestamp.
pub const FATTR4_TIME_METADATA: u32 = 52;
/// Attribute number for the last data modification timestamp.
pub const FATTR4_TIME_MODIFY: u32 = 53;
/// Attribute number for setting the last data modification time.
pub const FATTR4_TIME_MODIFY_SET: u32 = 54;
/// Attribute number for the file identifier of the covered mount point.
pub const FATTR4_MOUNTED_ON_FILEID: u32 = 55;
/// Attribute number for the directory attribute notification delay.
pub const FATTR4_DIR_NOTIF_DELAY: u32 = 56;
/// Attribute number for the directory entry notification delay.
pub const FATTR4_DIRENT_NOTIF_DELAY: u32 = 57;
/// Attribute number for the discretionary access control list.
pub const FATTR4_DACL: u32 = 58;
/// Attribute number for the system audit and alarm list.
pub const FATTR4_SACL: u32 = 59;
/// Attribute number for the change policy identifier.
pub const FATTR4_CHANGE_POLICY: u32 = 60;
/// Attribute number for the filesystem's migration and replica status.
pub const FATTR4_FS_STATUS: u32 = 61;
/// Attribute number for pNFS layout types supported by the filesystem.
pub const FATTR4_FS_LAYOUT_TYPE: u32 = 62;
/// Attribute number for the preferred layout for new files.
pub const FATTR4_LAYOUT_HINT: u32 = 63;
/// Attribute number for the layout types supported by this object.
pub const FATTR4_LAYOUT_TYPE: u32 = 64;
/// Attribute number for the preferred pNFS I/O block size in bytes.
pub const FATTR4_LAYOUT_BLKSIZE: u32 = 65;
/// Attribute number for the preferred pNFS I/O alignment.
pub const FATTR4_LAYOUT_ALIGNMENT: u32 = 66;
/// Attribute number for extended location and replica information.
pub const FATTR4_FS_LOCATIONS_INFO: u32 = 67;
/// Attribute number for I/O thresholds for choosing the metadata server.
pub const FATTR4_MDSTHRESHOLD: u32 = 68;
/// Attribute number for the current retention period and start time.
pub const FATTR4_RETENTION_GET: u32 = 69;
/// Attribute number for setting the retention policy.
pub const FATTR4_RETENTION_SET: u32 = 70;
/// Attribute number for event-based retention information.
pub const FATTR4_RETENTEVT_GET: u32 = 71;
/// Attribute number for configuring event-based retention.
pub const FATTR4_RETENTEVT_SET: u32 = 72;
/// Attribute number for the retention hold count.
pub const FATTR4_RETENTION_HOLD: u32 = 73;
/// Attribute number for updating selected mode bits.
pub const FATTR4_MODE_SET_MASKED: u32 = 74;
/// Attribute number for attributes supported during exclusive creation.
pub const FATTR4_SUPPATTR_EXCLCREAT: u32 = 75;
/// Attribute number for filesystem character set capabilities.
pub const FATTR4_FS_CHARSET_CAP: u32 = 76;
/// Attribute number for the minimum alignment for cloning file ranges.
pub const FATTR4_CLONE_BLKSIZE: u32 = 77;
/// Attribute number for the estimated bytes freed by deleting the file.
pub const FATTR4_SPACE_FREED: u32 = 78;
/// Attribute number for the interpretation of the change indicator.
pub const FATTR4_CHANGE_ATTR_TYPE: u32 = 79;
/// Attribute number for the file security label.
pub const FATTR4_SEC_LABEL: u32 = 80;
/// Attribute number for support of RFC 8276 extended attributes.
pub const FATTR4_XATTR_SUPPORT: u32 = 82;
/// Attribute numbers decoded by `Fattr::parse_basic`.
pub const FATTR4_BASIC_ATTRS: &[u32] = &[
    FATTR4_TYPE,
    FATTR4_CHANGE,
    FATTR4_SIZE,
    FATTR4_FILEID,
    FATTR4_MODE,
    FATTR4_NUMLINKS,
    FATTR4_OWNER,
    FATTR4_OWNER_GROUP,
    FATTR4_SPACE_USED,
    FATTR4_TIME_ACCESS,
    FATTR4_TIME_METADATA,
    FATTR4_TIME_MODIFY,
];
/// Filesystem space and file counts decoded by `Fattr::parse_fsstat`.
pub const FATTR4_FSSTAT_ATTRS: &[u32] = &[
    FATTR4_FILES_AVAIL,
    FATTR4_FILES_FREE,
    FATTR4_FILES_TOTAL,
    FATTR4_SPACE_AVAIL,
    FATTR4_SPACE_FREE,
    FATTR4_SPACE_TOTAL,
];
/// Capability and transfer limit attributes decoded by `Fattr::parse_fsinfo`.
pub const FATTR4_FSINFO_ATTRS: &[u32] = &[
    FATTR4_FH_EXPIRE_TYPE,
    FATTR4_LINK_SUPPORT,
    FATTR4_SYMLINK_SUPPORT,
    FATTR4_UNIQUE_HANDLES,
    FATTR4_LEASE_TIME,
    FATTR4_CANSETTIME,
    FATTR4_HOMOGENEOUS,
    FATTR4_MAXFILESIZE,
    FATTR4_MAXREAD,
    FATTR4_MAXWRITE,
    FATTR4_TIME_DELTA,
];
/// Name and ownership restrictions decoded by `Fattr::parse_pathconf`.
pub const FATTR4_PATHCONF_ATTRS: &[u32] = &[
    FATTR4_CASE_INSENSITIVE,
    FATTR4_CASE_PRESERVING,
    FATTR4_CHOWN_RESTRICTED,
    FATTR4_MAXLINK,
    FATTR4_MAXNAME,
    FATTR4_NO_TRUNC,
];
/// Wire type for regular files.
pub const NF4REG: u32 = 1;
/// Wire type for directories.
pub const NF4DIR: u32 = 2;
/// Wire type for block devices.
pub const NF4BLK: u32 = 3;
/// Wire type for character devices.
pub const NF4CHR: u32 = 4;
/// Wire type for symbolic links.
pub const NF4LNK: u32 = 5;
/// Wire type for sockets.
pub const NF4SOCK: u32 = 6;
/// Wire type for named pipes.
pub const NF4FIFO: u32 = 7;
/// `EXCHANGE_ID` support for filesystem referrals.
pub const EXCHGID4_FLAG_SUPP_MOVED_REFER: u32 = 0x0000_0001;
/// `EXCHANGE_ID` support for filesystem migration.
pub const EXCHGID4_FLAG_SUPP_MOVED_MIGR: u32 = 0x0000_0002;
/// Bind state identifiers to the principal that created them.
pub const EXCHGID4_FLAG_BIND_PRINC_STATEID: u32 = 0x0000_0100;
/// Negotiate ordinary NFS access without a pNFS role.
pub const EXCHGID4_FLAG_USE_NON_PNFS: u32 = 0x0001_0000;
/// Negotiate the pNFS metadata server role.
pub const EXCHGID4_FLAG_USE_PNFS_MDS: u32 = 0x0002_0000;
/// Negotiate the pNFS data server role.
pub const EXCHGID4_FLAG_USE_PNFS_DS: u32 = 0x0004_0000;
/// Mask selecting all server role bits in `EXCHANGE_ID`.
pub const EXCHGID4_FLAG_MASK_PNFS: u32 = 0x0007_0000;
/// Request an update to a confirmed client record.
pub const EXCHGID4_FLAG_UPD_CONFIRMED_REC_A: u32 = 0x4000_0000;
/// The returned client record was already confirmed.
pub const EXCHGID4_FLAG_CONFIRMED_R: u32 = 0x8000_0000;
/// Request session persistence across server restarts.
pub const CREATE_SESSION4_FLAG_PERSIST: u32 = 0x0000_0001;
/// Associate the connection with the session backchannel.
pub const CREATE_SESSION4_FLAG_CONN_BACK_CHAN: u32 = 0x0000_0002;
/// Negotiate RDMA mode for the connection.
pub const CREATE_SESSION4_FLAG_CONN_RDMA: u32 = 0x0000_0004;
/// The client callback path is unavailable.
pub const SEQ4_STATUS_CB_PATH_DOWN: u32 = 0x0000_0001;
/// Callback GSS contexts need renewal soon.
pub const SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRING: u32 = 0x0000_0002;
/// Callback GSS contexts have expired.
pub const SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRED: u32 = 0x0000_0004;
/// Lease expiration revoked all client state.
pub const SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED: u32 = 0x0000_0008;
/// Lease expiration revoked part of the client state.
pub const SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED: u32 = 0x0000_0010;
/// Administrative action revoked client state.
pub const SEQ4_STATUS_ADMIN_STATE_REVOKED: u32 = 0x0000_0020;
/// The server revoked recallable state.
pub const SEQ4_STATUS_RECALLABLE_STATE_REVOKED: u32 = 0x0000_0040;
/// The client lease has moved to another server.
pub const SEQ4_STATUS_LEASE_MOVED: u32 = 0x0000_0080;
/// Server restart requires the client to reclaim state.
pub const SEQ4_STATUS_RESTART_RECLAIM_NEEDED: u32 = 0x0000_0100;
/// The callback path for this session is unavailable.
pub const SEQ4_STATUS_CB_PATH_DOWN_SESSION: u32 = 0x0000_0200;
/// The server detected a backchannel protocol fault.
pub const SEQ4_STATUS_BACKCHANNEL_FAULT: u32 = 0x0000_0400;
/// The address information for a pNFS device changed.
pub const SEQ4_STATUS_DEVID_CHANGED: u32 = 0x0000_0800;
/// A pNFS device identifier was deleted.
pub const SEQ4_STATUS_DEVID_DELETED: u32 = 0x0000_1000;
/// Request read access on open.
pub const OPEN4_SHARE_ACCESS_READ: u32 = 0x0000_0001;
/// Request write access on open.
pub const OPEN4_SHARE_ACCESS_WRITE: u32 = 0x0000_0002;
/// Request both read and write access on open.
pub const OPEN4_SHARE_ACCESS_BOTH: u32 = 0x0000_0003;
/// Mask selecting the delegation preference within share access.
pub const OPEN4_SHARE_ACCESS_WANT_DELEG_MASK: u32 = 0x0000_ff00;
/// Leave delegation selection to the server.
pub const OPEN4_SHARE_ACCESS_WANT_NO_PREFERENCE: u32 = 0x0000_0000;
/// Request a read delegation.
pub const OPEN4_SHARE_ACCESS_WANT_READ_DELEG: u32 = 0x0000_0100;
/// Request a write delegation.
pub const OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG: u32 = 0x0000_0200;
/// Request any available delegation.
pub const OPEN4_SHARE_ACCESS_WANT_ANY_DELEG: u32 = 0x0000_0300;
/// Decline a delegation on this open.
pub const OPEN4_SHARE_ACCESS_WANT_NO_DELEG: u32 = 0x0000_0400;
/// Cancel an outstanding delegation request.
pub const OPEN4_SHARE_ACCESS_WANT_CANCEL: u32 = 0x0000_0500;
/// Ask for notification when resources permit a delegation.
pub const OPEN4_SHARE_ACCESS_WANT_SIGNAL_DELEG_WHEN_RESRC_AVAIL: u32 = 0x0001_0000;
/// Ask the server to offer a delegation when contention ends.
pub const OPEN4_SHARE_ACCESS_WANT_PUSH_DELEG_WHEN_UNCONTENDED: u32 = 0x0002_0000;
/// Allow conflicting readers and writers under this share reservation.
pub const OPEN4_SHARE_DENY_NONE: u32 = 0x0000_0000;
/// Deny other opens requesting read access.
pub const OPEN4_SHARE_DENY_READ: u32 = 0x0000_0001;
/// Deny other opens requesting write access.
pub const OPEN4_SHARE_DENY_WRITE: u32 = 0x0000_0002;
/// Deny both read and write access to other opens.
pub const OPEN4_SHARE_DENY_BOTH: u32 = 0x0000_0003;
/// NFSv4.0 requires `OPEN_CONFIRM` for this open.
pub const OPEN4_RESULT_CONFIRM: u32 = 0x0000_0002;
/// The server supports POSIX byte-range lock semantics.
pub const OPEN4_RESULT_LOCKTYPE_POSIX: u32 = 0x0000_0004;
/// The server preserves open files after unlink.
pub const OPEN4_RESULT_PRESERVE_UNLINKED: u32 = 0x0000_0008;
/// The server may notify clients when a conflicting lock is released.
pub const OPEN4_RESULT_MAY_NOTIFY_LOCK: u32 = 0x0000_0020;
/// `ACCESS` bit for reading data or listing a directory.
pub const ACCESS4_READ: u32 = 0x0001;
/// `ACCESS` bit for searching a directory.
pub const ACCESS4_LOOKUP: u32 = 0x0002;
/// `ACCESS` bit for modifying existing data.
pub const ACCESS4_MODIFY: u32 = 0x0004;
/// `ACCESS` bit for extending a file or adding directory entries.
pub const ACCESS4_EXTEND: u32 = 0x0008;
/// `ACCESS` bit for deleting directory entries.
pub const ACCESS4_DELETE: u32 = 0x0010;
/// `ACCESS` bit for executing a file.
pub const ACCESS4_EXECUTE: u32 = 0x0020;
/// Permission to read the value of a user extended attribute.
pub const ACCESS4_XAREAD: u32 = 0x0040;
/// Permission to change user extended attributes.
pub const ACCESS4_XAWRITE: u32 = 0x0080;
/// Permission to enumerate user extended attribute keys.
pub const ACCESS4_XALIST: u32 = 0x0100;
/// Discriminant for file data in `SEEK` and `READ_PLUS`.
pub const NFS4_CONTENT_DATA: u32 = 0;
/// Discriminant for a sparse hole in `SEEK` and `READ_PLUS`.
pub const NFS4_CONTENT_HOLE: u32 = 1;
/// RPC flavor for anonymous requests.
pub const AUTH_NONE: u32 = 0;
/// RPC flavor for client-supplied Unix credentials.
pub const AUTH_SYS: u32 = 1;
/// RPC flavor for GSS authentication and optional message protection.
pub const RPCSEC_GSS: u32 = 6;
/// GSS service for authentication alone.
pub const RPC_GSS_SVC_NONE: u32 = 1;
/// GSS service for authentication and integrity.
pub const RPC_GSS_SVC_INTEGRITY: u32 = 2;
/// GSS service for authenticated encryption of RPC payloads.
pub const RPC_GSS_SVC_PRIVACY: u32 = 3;
/// Layout identifier for NFSv4.1 file striping.
pub const LAYOUT4_NFSV4_1_FILES: u32 = 1;
/// Layout identifier for OSD-2 object storage.
pub const LAYOUT4_OSD2_OBJECTS: u32 = 2;
/// Layout identifier for block volumes.
pub const LAYOUT4_BLOCK_VOLUME: u32 = 3;
/// Layout identifier for flexible files.
pub const LAYOUT4_FLEX_FILES: u32 = 4;
/// Layout identifier for SCSI volumes with persistent reservations.
pub const LAYOUT4_SCSI: u32 = 5;
/// Layout access mode permitting reads.
pub const LAYOUTIOMODE4_READ: u32 = 1;
/// Layout access mode permitting reads and writes.
pub const LAYOUTIOMODE4_RW: u32 = 2;
/// Wildcard access mode for returning layouts.
pub const LAYOUTIOMODE4_ANY: u32 = 3;
/// Return layout segments for a single file range.
pub const LAYOUTRETURN4_FILE: u32 = 1;
/// Return layouts for the current filesystem.
pub const LAYOUTRETURN4_FSID: u32 = 2;
/// Return all matching layouts held by the client.
pub const LAYOUTRETURN4_ALL: u32 = 3;
/// Successful directory delegation grant.
pub const GDD4_OK: u32 = 0;
/// Directory delegation unavailable without failing the compound.
pub const GDD4_UNAVAIL: u32 = 1;

/// NFSv4 verifier value.
pub type Verifier = [u8; NFS4_VERIFIER_SIZE];
/// NFSv4 session id.
pub type SessionId = [u8; NFS4_SESSIONID_SIZE];
/// NFSv4 pNFS device id.
pub type DeviceId = [u8; NFS4_DEVICEID_SIZE];

/// NFSv4 status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The operation succeeded.
    Ok,
    /// The caller lacks a privilege required for this operation.
    Perm,
    /// A named component does not exist.
    NoEnt,
    /// The server encountered an I/O error.
    Io,
    /// The target device or address is unavailable.
    Nxio,
    /// The caller lacks the requested access rights.
    Access,
    /// A directory entry already exists where a new one was required.
    Exist,
    /// The operation crosses a filesystem boundary.
    Xdev,
    /// A path component expected to be a directory has a different type.
    NotDir,
    /// An operation on a non-directory encountered a directory.
    IsDir,
    /// An argument is invalid for this operation.
    Inval,
    /// The write or resize would exceed a file size limit.
    Fbig,
    /// The filesystem lacks space for the operation.
    NoSpc,
    /// The operation attempts to modify a read-only filesystem.
    ReadOnlyFs,
    /// The operation would exceed the hard link limit.
    Mlink,
    /// A supplied name exceeds the server's length limit.
    NameTooLong,
    /// The directory still contains entries.
    NotEmpty,
    /// The caller would exceed a storage quota.
    Dquot,
    /// The filehandle no longer identifies a live object.
    Stale,
    /// The attributes passed to `NVERIFY` all matched.
    Same,
    /// A conflicting byte-range lock prevented the requested lock.
    Denied,
    /// The client's lease expired.
    Expired,
    /// An existing lock prevents this I/O.
    Locked,
    /// The server is in its recovery grace period.
    Grace,
    /// A volatile filehandle expired.
    FhExpired,
    /// A conflicting share reservation prevents the open.
    ShareDenied,
    /// The filehandle is malformed or otherwise invalid.
    BadHandle,
    /// The directory continuation cookie is invalid.
    BadCookie,
    /// The server does not implement this operation.
    NotSupported,
    /// The requested response buffer is too small.
    TooSmall,
    /// An internal server error prevented completion.
    ServerFault,
    /// The server cannot create an object of the requested type.
    BadType,
    /// The server needs more time before the request can complete.
    Delay,
    /// Another client or principal owns the supplied client identity.
    ClidInUse,
    /// The server lacks a resource needed for the request.
    Resource,
    /// The filesystem moved or must be accessed via a referral.
    Moved,
    /// The client identifier predates the current server incarnation.
    StaleClientId,
    /// The state identifier predates the current server incarnation.
    StaleStateId,
    /// The supplied state sequence is older than the server's current state.
    OldStateId,
    /// The state identifier is invalid for this operation.
    BadStateId,
    /// The owner sequence number is out of order.
    BadSeqId,
    /// A comparison of attributes or identifiers failed.
    NotSame,
    /// An overlapping request cannot be applied to the existing lock range.
    LockRange,
    /// The operation encountered a symbolic link that the client must resolve.
    Symlink,
    /// `RESTOREFH` has no saved handle to restore.
    RestoreFh,
    /// The lease covers state on a migrated filesystem.
    LeaseMoved,
    /// The server does not support a requested attribute.
    AttrNotSupp,
    /// The server cannot accept a reclaim outside the applicable grace period.
    NoGrace,
    /// The server has no matching record for the requested reclaim.
    ReclaimBad,
    /// The reclaim conflicts with another grant.
    ReclaimConflict,
    /// The server could not decode the request's XDR.
    BadXdr,
    /// Outstanding locks prevent closing or releasing state.
    LocksHeld,
    /// The open mode does not authorize this access.
    OpenMode,
    /// An owner or group name cannot be mapped to a local identity.
    BadOwner,
    /// A name contains an invalid character.
    BadChar,
    /// The server rejects the supplied name.
    BadName,
    /// The requested lock range exceeds server limits.
    BadRange,
    /// The server does not support the requested locking semantics.
    LockNotSupp,
    /// The operation number is undefined for this protocol version.
    OpIllegal,
    /// The requested blocking lock would cause a deadlock.
    Deadlock,
    /// An open file prevents the requested namespace change.
    FileOpen,
    /// The current security flavor is unacceptable for this object.
    WrongSec,
    /// The compound has no current filehandle.
    NoFileHandle,
    /// The server does not support the requested NFSv4 minor version.
    MinorVersionMismatch,
    /// An administrator revoked this state.
    AdminRevoked,
    /// The server cannot reach the client callback service.
    CbPathDown,
    /// The layout I/O mode is invalid for this request.
    BadIoMode,
    /// The layout is invalid or fails the minimum range requirement.
    BadLayout,
    /// The `SET_SSV` session digest failed validation.
    BadSessionDigest,
    /// The server does not recognize the session.
    BadSession,
    /// The requested slot lies outside the session's slot table.
    BadSlot,
    /// The client already reported reclaim completion.
    CompleteAlready,
    /// The connection has not been bound to this session.
    ConnNotBoundToSession,
    /// The client already requested this delegation.
    DelegAlreadyWanted,
    /// Busy callback slots prevent the backchannel change.
    BackChanBusy,
    /// The file's layouts are temporarily unavailable.
    LayoutTryLater,
    /// The file or filesystem does not offer layouts.
    LayoutUnavailable,
    /// The client holds no layout matching the recall.
    NoMatchingLayout,
    /// A pending recall conflicts with the requested grant.
    RecallConflict,
    /// The server does not recognize the layout type.
    UnknownLayoutType,
    /// The session sequence number is out of order.
    SeqMisordered,
    /// `SEQUENCE` appears at the wrong position in the compound.
    SequencePos,
    /// The request exceeds the negotiated channel size.
    ReqTooBig,
    /// The reply would exceed the negotiated channel size.
    RepTooBig,
    /// The reply would exceed the negotiated replay cache limit.
    RepTooBigToCache,
    /// The replayed request has no cached reply and may already have executed.
    RetryUncachedRep,
    /// A non-idempotent filehandle change lacks a following `GETFH`.
    UnsafeCompound,
    /// The compound exceeds the negotiated operation count.
    TooManyOps,
    /// The same slot and sequence number were reused for a different request.
    SeqFalseRetry,
    /// The operation requires a session.
    OpNotInSession,
    /// No offered hash algorithm is supported.
    HashAlgUnsupported,
    /// Outstanding sessions or state prevent client identifier destruction.
    ClientIdBusy,
    /// The advertised highest slot exceeds the server's limit.
    BadHighSlot,
    /// The persistent session can no longer process new operations.
    DeadSession,
    /// No offered encryption algorithm is supported.
    EncrAlgUnsupported,
    /// Data-server I/O targeted a hole belonging to another stripe.
    PnfsIoHole,
    /// No valid layout permits the requested data-server I/O.
    PnfsNoLayout,
    /// The operation must be the sole operation in the compound.
    NotOnlyOp,
    /// The supplied credentials do not meet state protection requirements.
    WrongCred,
    /// The object type is incompatible with the operation.
    WrongType,
    /// The server cannot provide a directory delegation.
    DirDelegUnavailable,
    /// The client rejected a delegation offered by callback.
    RejectDeleg,
    /// The server is waiting for a conflicting layout return.
    ReturnConflict,
    /// The server revoked the delegation.
    DelegRevoked,
    /// The partner server does not support inter-server copy.
    PartnerNotSupp,
    /// One server denied authorization for an inter-server copy.
    PartnerNoAuth,
    /// The server does not implement the selected union arm.
    UnionNotSupported,
    /// The server declined to offload the copy.
    OffloadDenied,
    /// The subject and object use incompatible security label formats.
    WrongLfs,
    /// The supplied security label is invalid.
    BadLabel,
    /// The destination cannot satisfy the requested copy ordering or completion mode.
    OffloadNoReqs,
    /// The requested extended attribute does not exist.
    NoXattr,
    /// The extended attribute would exceed a filesystem limit.
    XattrTooBig,
    /// Unrecognized status, retaining its numeric wire value.
    Unknown(u32),
}

impl Status {
    /// Converts a raw NFSv4 status code into [`Status`].
    pub fn from_u32(value: u32) -> Self {
        match value {
            0 => Self::Ok,
            1 => Self::Perm,
            2 => Self::NoEnt,
            5 => Self::Io,
            6 => Self::Nxio,
            13 => Self::Access,
            17 => Self::Exist,
            18 => Self::Xdev,
            20 => Self::NotDir,
            21 => Self::IsDir,
            22 => Self::Inval,
            27 => Self::Fbig,
            28 => Self::NoSpc,
            30 => Self::ReadOnlyFs,
            31 => Self::Mlink,
            63 => Self::NameTooLong,
            66 => Self::NotEmpty,
            69 => Self::Dquot,
            70 => Self::Stale,
            10009 => Self::Same,
            10010 => Self::Denied,
            10011 => Self::Expired,
            10012 => Self::Locked,
            10013 => Self::Grace,
            10014 => Self::FhExpired,
            10015 => Self::ShareDenied,
            10001 => Self::BadHandle,
            10003 => Self::BadCookie,
            10004 => Self::NotSupported,
            10005 => Self::TooSmall,
            10006 => Self::ServerFault,
            10007 => Self::BadType,
            10008 => Self::Delay,
            10017 => Self::ClidInUse,
            10018 => Self::Resource,
            10019 => Self::Moved,
            10022 => Self::StaleClientId,
            10023 => Self::StaleStateId,
            10024 => Self::OldStateId,
            10025 => Self::BadStateId,
            10026 => Self::BadSeqId,
            10027 => Self::NotSame,
            10028 => Self::LockRange,
            10029 => Self::Symlink,
            10030 => Self::RestoreFh,
            10031 => Self::LeaseMoved,
            10032 => Self::AttrNotSupp,
            10033 => Self::NoGrace,
            10034 => Self::ReclaimBad,
            10035 => Self::ReclaimConflict,
            10036 => Self::BadXdr,
            10037 => Self::LocksHeld,
            10038 => Self::OpenMode,
            10039 => Self::BadOwner,
            10040 => Self::BadChar,
            10041 => Self::BadName,
            10042 => Self::BadRange,
            10043 => Self::LockNotSupp,
            10044 => Self::OpIllegal,
            10045 => Self::Deadlock,
            10046 => Self::FileOpen,
            10016 => Self::WrongSec,
            10020 => Self::NoFileHandle,
            10021 => Self::MinorVersionMismatch,
            10047 => Self::AdminRevoked,
            10048 => Self::CbPathDown,
            10049 => Self::BadIoMode,
            10050 => Self::BadLayout,
            10051 => Self::BadSessionDigest,
            10052 => Self::BadSession,
            10053 => Self::BadSlot,
            10054 => Self::CompleteAlready,
            10055 => Self::ConnNotBoundToSession,
            10056 => Self::DelegAlreadyWanted,
            10057 => Self::BackChanBusy,
            10058 => Self::LayoutTryLater,
            10059 => Self::LayoutUnavailable,
            10060 => Self::NoMatchingLayout,
            10061 => Self::RecallConflict,
            10062 => Self::UnknownLayoutType,
            10063 => Self::SeqMisordered,
            10064 => Self::SequencePos,
            10065 => Self::ReqTooBig,
            10066 => Self::RepTooBig,
            10067 => Self::RepTooBigToCache,
            10068 => Self::RetryUncachedRep,
            10069 => Self::UnsafeCompound,
            10070 => Self::TooManyOps,
            10076 => Self::SeqFalseRetry,
            10071 => Self::OpNotInSession,
            10072 => Self::HashAlgUnsupported,
            10074 => Self::ClientIdBusy,
            10077 => Self::BadHighSlot,
            10078 => Self::DeadSession,
            10079 => Self::EncrAlgUnsupported,
            10075 => Self::PnfsIoHole,
            10080 => Self::PnfsNoLayout,
            10081 => Self::NotOnlyOp,
            10082 => Self::WrongCred,
            10083 => Self::WrongType,
            10084 => Self::DirDelegUnavailable,
            10085 => Self::RejectDeleg,
            10086 => Self::ReturnConflict,
            10087 => Self::DelegRevoked,
            10088 => Self::PartnerNotSupp,
            10089 => Self::PartnerNoAuth,
            10090 => Self::UnionNotSupported,
            10091 => Self::OffloadDenied,
            10092 => Self::WrongLfs,
            10093 => Self::BadLabel,
            10094 => Self::OffloadNoReqs,
            10095 => Self::NoXattr,
            10096 => Self::XattrTooBig,
            value => Self::Unknown(value),
        }
    }

    /// Returns the raw NFSv4 status code.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Perm => 1,
            Self::NoEnt => 2,
            Self::Io => 5,
            Self::Nxio => 6,
            Self::Access => 13,
            Self::Exist => 17,
            Self::Xdev => 18,
            Self::NotDir => 20,
            Self::IsDir => 21,
            Self::Inval => 22,
            Self::Fbig => 27,
            Self::NoSpc => 28,
            Self::ReadOnlyFs => 30,
            Self::Mlink => 31,
            Self::NameTooLong => 63,
            Self::NotEmpty => 66,
            Self::Dquot => 69,
            Self::Stale => 70,
            Self::Same => 10009,
            Self::Denied => 10010,
            Self::Expired => 10011,
            Self::Locked => 10012,
            Self::Grace => 10013,
            Self::FhExpired => 10014,
            Self::ShareDenied => 10015,
            Self::BadHandle => 10001,
            Self::BadCookie => 10003,
            Self::NotSupported => 10004,
            Self::TooSmall => 10005,
            Self::ServerFault => 10006,
            Self::BadType => 10007,
            Self::Delay => 10008,
            Self::ClidInUse => 10017,
            Self::Resource => 10018,
            Self::Moved => 10019,
            Self::StaleClientId => 10022,
            Self::StaleStateId => 10023,
            Self::OldStateId => 10024,
            Self::BadStateId => 10025,
            Self::BadSeqId => 10026,
            Self::NotSame => 10027,
            Self::LockRange => 10028,
            Self::Symlink => 10029,
            Self::RestoreFh => 10030,
            Self::LeaseMoved => 10031,
            Self::AttrNotSupp => 10032,
            Self::NoGrace => 10033,
            Self::ReclaimBad => 10034,
            Self::ReclaimConflict => 10035,
            Self::BadXdr => 10036,
            Self::LocksHeld => 10037,
            Self::OpenMode => 10038,
            Self::BadOwner => 10039,
            Self::BadChar => 10040,
            Self::BadName => 10041,
            Self::BadRange => 10042,
            Self::LockNotSupp => 10043,
            Self::OpIllegal => 10044,
            Self::Deadlock => 10045,
            Self::FileOpen => 10046,
            Self::WrongSec => 10016,
            Self::NoFileHandle => 10020,
            Self::MinorVersionMismatch => 10021,
            Self::AdminRevoked => 10047,
            Self::CbPathDown => 10048,
            Self::BadIoMode => 10049,
            Self::BadLayout => 10050,
            Self::BadSessionDigest => 10051,
            Self::BadSession => 10052,
            Self::BadSlot => 10053,
            Self::CompleteAlready => 10054,
            Self::ConnNotBoundToSession => 10055,
            Self::DelegAlreadyWanted => 10056,
            Self::BackChanBusy => 10057,
            Self::LayoutTryLater => 10058,
            Self::LayoutUnavailable => 10059,
            Self::NoMatchingLayout => 10060,
            Self::RecallConflict => 10061,
            Self::UnknownLayoutType => 10062,
            Self::SeqMisordered => 10063,
            Self::SequencePos => 10064,
            Self::ReqTooBig => 10065,
            Self::RepTooBig => 10066,
            Self::RepTooBigToCache => 10067,
            Self::RetryUncachedRep => 10068,
            Self::UnsafeCompound => 10069,
            Self::TooManyOps => 10070,
            Self::SeqFalseRetry => 10076,
            Self::OpNotInSession => 10071,
            Self::HashAlgUnsupported => 10072,
            Self::ClientIdBusy => 10074,
            Self::BadHighSlot => 10077,
            Self::DeadSession => 10078,
            Self::EncrAlgUnsupported => 10079,
            Self::PnfsIoHole => 10075,
            Self::PnfsNoLayout => 10080,
            Self::NotOnlyOp => 10081,
            Self::WrongCred => 10082,
            Self::WrongType => 10083,
            Self::DirDelegUnavailable => 10084,
            Self::RejectDeleg => 10085,
            Self::ReturnConflict => 10086,
            Self::DelegRevoked => 10087,
            Self::PartnerNotSupp => 10088,
            Self::PartnerNoAuth => 10089,
            Self::UnionNotSupported => 10090,
            Self::OffloadDenied => 10091,
            Self::WrongLfs => 10092,
            Self::BadLabel => 10093,
            Self::OffloadNoReqs => 10094,
            Self::NoXattr => 10095,
            Self::XattrTooBig => 10096,
            Self::Unknown(value) => value,
        }
    }

    /// Returns true for `NFS4_OK`.
    pub fn is_ok(self) -> bool {
        self == Self::Ok
    }

    /// Returns true when the same operation can be retried after a delay.
    ///
    /// Session recovery statuses are intentionally excluded here because safe
    /// replay depends on the operation and client state. Use
    /// [`Status::requires_session_recovery`] for those statuses.
    pub fn is_retryable(self) -> bool {
        matches!(self, Self::Delay | Self::Grace)
    }

    /// Returns true when session or client state needs recovery before further use.
    /// Check whether replay is safe before retrying the original operation.
    pub fn requires_session_recovery(self) -> bool {
        matches!(
            self,
            Self::BadSession
                | Self::ConnNotBoundToSession
                | Self::DeadSession
                | Self::StaleClientId
                | Self::Expired
        )
    }

    /// Returns true when the status indicates lost NFSv4 state.
    pub fn indicates_lost_state(self) -> bool {
        matches!(
            self,
            Self::AdminRevoked
                | Self::BadStateId
                | Self::DelegRevoked
                | Self::Expired
                | Self::LeaseMoved
                | Self::NoGrace
                | Self::OldStateId
                | Self::ReclaimBad
                | Self::ReclaimConflict
                | Self::StaleClientId
                | Self::StaleStateId
        )
    }
}

/// Operation number carried by each request and result in an NFSv4 `COMPOUND`.
///
/// The operation set extends [NFSv4.1](https://www.rfc-editor.org/rfc/rfc8881#section-18) with
/// [NFSv4.2 operations](https://www.rfc-editor.org/rfc/rfc7862#section-15). A known number does
/// not imply server support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum OpCode {
    /// Check selected access rights for the current object.
    Access = 3,
    /// Release an open state and its share reservation.
    Close = 4,
    /// Flush previously unstable writes to persistent storage.
    Commit = 5,
    /// Create a non-regular object in the current directory.
    Create = 6,
    /// Dispose of unreclaimed delegations for a client identifier.
    DelegPurge = 7,
    /// Return a delegation identified by its stateid.
    DelegReturn = 8,
    /// Read the attributes selected by a bitmap.
    GetAttr = 9,
    /// Retrieve the current filehandle.
    GetFh = 10,
    /// Create a hard link to the saved object in the current directory.
    Link = 11,
    /// Acquire a byte-range lock.
    Lock = 12,
    /// Test a byte-range lock for conflicts without acquiring it.
    Lockt = 13,
    /// Release a byte-range lock.
    Locku = 14,
    /// Select a child by a single directory entry name.
    Lookup = 15,
    /// Select the parent of the current directory.
    Lookupp = 16,
    /// Continue only if at least one supplied attribute differs.
    NVerify = 17,
    /// Open or create a regular file and establish share reservations.
    Open = 18,
    /// Select the current object's named attribute directory.
    OpenAttr = 19,
    /// Confirm an NFSv4.0 open owner.
    OpenConfirm = 20,
    /// Reduce an existing open's share access or deny modes.
    OpenDowngrade = 21,
    /// Set the current filehandle to a supplied opaque handle.
    PutFh = 22,
    /// Select the server's public filehandle.
    PutPubFh = 23,
    /// Select the root of the server's NFSv4 namespace.
    PutRootFh = 24,
    /// Read a byte range from the current file.
    Read = 25,
    /// List entries and selected attributes in the current directory.
    ReadDir = 26,
    /// Read the target text of a symbolic link.
    ReadLink = 27,
    /// Unlink a named entry from the current directory.
    Remove = 28,
    /// Move an entry from the saved directory to the current directory.
    Rename = 29,
    /// Renew an NFSv4.0 client's lease.
    Renew = 30,
    /// Replace the current filehandle with the saved handle.
    RestoreFh = 31,
    /// Save the current filehandle for later operations.
    SaveFh = 32,
    /// Discover permitted security flavors for a named child.
    SecInfo = 33,
    /// Update selected attributes of the current object.
    SetAttr = 34,
    /// Register an NFSv4.0 client and its callback address.
    SetClientId = 35,
    /// Confirm a provisional NFSv4.0 client identifier.
    SetClientIdConfirm = 36,
    /// Continue only if all supplied attributes match.
    Verify = 37,
    /// Write bytes with the requested stability level.
    Write = 38,
    /// Release an unused NFSv4.0 lock owner.
    ReleaseLockOwner = 39,
    /// Change callback program and security settings for the backchannel.
    BackchannelCtl = 40,
    /// Associate the current connection with an existing session.
    BindConnToSession = 41,
    /// Negotiate client identity and server roles before session creation.
    ExchangeId = 42,
    /// Establish a session and negotiate its channel limits.
    CreateSession = 43,
    /// Release a session and its slot table.
    DestroySession = 44,
    /// Release server resources for an unused state identifier.
    FreeStateId = 45,
    /// Request delegation of a directory and change notifications.
    GetDirDelegation = 46,
    /// Resolve a pNFS device identifier to layout-specific addressing information.
    GetDeviceInfo = 47,
    /// Enumerate devices for the selected layout type.
    GetDeviceList = 48,
    /// Report file changes made through a pNFS layout.
    LayoutCommit = 49,
    /// Request a pNFS layout for a file range.
    LayoutGet = 50,
    /// Relinquish matching pNFS layouts or layout segments.
    LayoutReturn = 51,
    /// Discover security flavors for the current object or its parent.
    SecInfoNoName = 52,
    /// Sequence a session request and manage slot replay.
    Sequence = 53,
    /// Update the shared secret used for state protection.
    SetSsv = 54,
    /// Check the validity of a list of state identifiers.
    TestStateId = 55,
    /// Request a delegation independently of an open.
    WantDelegation = 56,
    /// Release a client identifier after its state and sessions are gone.
    DestroyClientId = 57,
    /// Report completion of state recovery.
    ReclaimComplete = 58,
    /// Reserve storage for a byte range.
    Allocate = 59,
    /// Copy a file range on or between servers.
    Copy = 60,
    /// Authorize a destination server to read from a copy source.
    CopyNotify = 61,
    /// Release storage backing a byte range.
    Deallocate = 62,
    /// Provide hints about expected I/O patterns.
    IoAdvise = 63,
    /// Report pNFS data-server errors to the metadata server.
    LayoutError = 64,
    /// Report pNFS I/O statistics to the metadata server.
    LayoutStats = 65,
    /// Request cancellation of an asynchronous offload.
    OffloadCancel = 66,
    /// Poll an asynchronous offload for progress and completion.
    OffloadStatus = 67,
    /// Read a byte range as data and sparse hole segments.
    ReadPlus = 68,
    /// Locate the next data or hole extent.
    Seek = 69,
    /// Write a sequence of patterned blocks.
    WriteSame = 70,
    /// Clone a file range atomically within a filesystem.
    Clone = 71,
    /// Read a user extended attribute.
    GetXattr = 72,
    /// Create or replace a user extended attribute.
    SetXattr = 73,
    /// Enumerate user extended attribute keys.
    ListXattrs = 74,
    /// Remove a user extended attribute.
    RemoveXattr = 75,
    /// Report an operation number the server does not recognize.
    Illegal = 10044,
}

impl OpCode {
    /// Returns the operation matching a wire number, or `None` for an unrecognized value.
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            3 => Self::Access,
            4 => Self::Close,
            5 => Self::Commit,
            6 => Self::Create,
            7 => Self::DelegPurge,
            8 => Self::DelegReturn,
            9 => Self::GetAttr,
            10 => Self::GetFh,
            11 => Self::Link,
            12 => Self::Lock,
            13 => Self::Lockt,
            14 => Self::Locku,
            15 => Self::Lookup,
            16 => Self::Lookupp,
            17 => Self::NVerify,
            18 => Self::Open,
            19 => Self::OpenAttr,
            20 => Self::OpenConfirm,
            21 => Self::OpenDowngrade,
            22 => Self::PutFh,
            23 => Self::PutPubFh,
            24 => Self::PutRootFh,
            25 => Self::Read,
            26 => Self::ReadDir,
            27 => Self::ReadLink,
            28 => Self::Remove,
            29 => Self::Rename,
            30 => Self::Renew,
            31 => Self::RestoreFh,
            32 => Self::SaveFh,
            33 => Self::SecInfo,
            34 => Self::SetAttr,
            35 => Self::SetClientId,
            36 => Self::SetClientIdConfirm,
            37 => Self::Verify,
            38 => Self::Write,
            39 => Self::ReleaseLockOwner,
            40 => Self::BackchannelCtl,
            41 => Self::BindConnToSession,
            42 => Self::ExchangeId,
            43 => Self::CreateSession,
            44 => Self::DestroySession,
            45 => Self::FreeStateId,
            46 => Self::GetDirDelegation,
            47 => Self::GetDeviceInfo,
            48 => Self::GetDeviceList,
            49 => Self::LayoutCommit,
            50 => Self::LayoutGet,
            51 => Self::LayoutReturn,
            52 => Self::SecInfoNoName,
            53 => Self::Sequence,
            54 => Self::SetSsv,
            55 => Self::TestStateId,
            56 => Self::WantDelegation,
            57 => Self::DestroyClientId,
            58 => Self::ReclaimComplete,
            59 => Self::Allocate,
            60 => Self::Copy,
            61 => Self::CopyNotify,
            62 => Self::Deallocate,
            63 => Self::IoAdvise,
            64 => Self::LayoutError,
            65 => Self::LayoutStats,
            66 => Self::OffloadCancel,
            67 => Self::OffloadStatus,
            68 => Self::ReadPlus,
            69 => Self::Seek,
            70 => Self::WriteSame,
            71 => Self::Clone,
            72 => Self::GetXattr,
            73 => Self::SetXattr,
            74 => Self::ListXattrs,
            75 => Self::RemoveXattr,
            10044 => Self::Illegal,
            _ => return None,
        })
    }

    /// Returns the numeric discriminant encoded in XDR.
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    /// Returns the uppercase protocol name for diagnostics.
    pub fn name(self) -> &'static str {
        match self {
            Self::Access => "ACCESS",
            Self::Close => "CLOSE",
            Self::Commit => "COMMIT",
            Self::Create => "CREATE",
            Self::DelegPurge => "DELEGPURGE",
            Self::DelegReturn => "DELEGRETURN",
            Self::GetAttr => "GETATTR",
            Self::GetFh => "GETFH",
            Self::Link => "LINK",
            Self::Lock => "LOCK",
            Self::Lockt => "LOCKT",
            Self::Locku => "LOCKU",
            Self::Lookup => "LOOKUP",
            Self::Lookupp => "LOOKUPP",
            Self::NVerify => "NVERIFY",
            Self::Open => "OPEN",
            Self::OpenAttr => "OPENATTR",
            Self::OpenConfirm => "OPEN_CONFIRM",
            Self::OpenDowngrade => "OPEN_DOWNGRADE",
            Self::PutFh => "PUTFH",
            Self::PutPubFh => "PUTPUBFH",
            Self::PutRootFh => "PUTROOTFH",
            Self::Read => "READ",
            Self::ReadDir => "READDIR",
            Self::ReadLink => "READLINK",
            Self::Remove => "REMOVE",
            Self::Rename => "RENAME",
            Self::Renew => "RENEW",
            Self::RestoreFh => "RESTOREFH",
            Self::SaveFh => "SAVEFH",
            Self::SecInfo => "SECINFO",
            Self::SetAttr => "SETATTR",
            Self::SetClientId => "SETCLIENTID",
            Self::SetClientIdConfirm => "SETCLIENTID_CONFIRM",
            Self::Verify => "VERIFY",
            Self::Write => "WRITE",
            Self::ReleaseLockOwner => "RELEASE_LOCKOWNER",
            Self::BackchannelCtl => "BACKCHANNEL_CTL",
            Self::BindConnToSession => "BIND_CONN_TO_SESSION",
            Self::ExchangeId => "EXCHANGE_ID",
            Self::CreateSession => "CREATE_SESSION",
            Self::DestroySession => "DESTROY_SESSION",
            Self::FreeStateId => "FREE_STATEID",
            Self::GetDirDelegation => "GET_DIR_DELEGATION",
            Self::GetDeviceInfo => "GETDEVICEINFO",
            Self::GetDeviceList => "GETDEVICELIST",
            Self::LayoutCommit => "LAYOUTCOMMIT",
            Self::LayoutGet => "LAYOUTGET",
            Self::LayoutReturn => "LAYOUTRETURN",
            Self::SecInfoNoName => "SECINFO_NO_NAME",
            Self::Sequence => "SEQUENCE",
            Self::SetSsv => "SET_SSV",
            Self::TestStateId => "TEST_STATEID",
            Self::WantDelegation => "WANT_DELEGATION",
            Self::DestroyClientId => "DESTROY_CLIENTID",
            Self::ReclaimComplete => "RECLAIM_COMPLETE",
            Self::Allocate => "ALLOCATE",
            Self::Copy => "COPY",
            Self::CopyNotify => "COPY_NOTIFY",
            Self::Deallocate => "DEALLOCATE",
            Self::IoAdvise => "IO_ADVISE",
            Self::LayoutError => "LAYOUTERROR",
            Self::LayoutStats => "LAYOUTSTATS",
            Self::OffloadCancel => "OFFLOAD_CANCEL",
            Self::OffloadStatus => "OFFLOAD_STATUS",
            Self::ReadPlus => "READ_PLUS",
            Self::Seek => "SEEK",
            Self::WriteSame => "WRITE_SAME",
            Self::Clone => "CLONE",
            Self::GetXattr => "GETXATTR",
            Self::SetXattr => "SETXATTR",
            Self::ListXattrs => "LISTXATTRS",
            Self::RemoveXattr => "REMOVEXATTR",
            Self::Illegal => "ILLEGAL",
        }
    }
}

/// Opaque server-issued reference to a filesystem object. Preserve the bytes unchanged when
/// reusing the handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileHandle {
    data: Vec<u8>,
}

impl FileHandle {
    /// Wraps a filehandle without contacting the server.
    ///
    /// # Errors
    ///
    /// Returns a protocol error when `data` exceeds the NFSv4 limit of 128 bytes.
    pub fn new(data: Vec<u8>) -> Result<Self> {
        if data.len() > NFS4_FHSIZE {
            return Err(Error::Protocol(format!(
                "NFSv4 file handle is {} bytes, maximum is {NFS4_FHSIZE}",
                data.len()
            )));
        }
        Ok(Self { data })
    }

    /// Borrows the opaque bytes without the XDR length or padding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

impl Encode for FileHandle {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_opaque(&self.data, NFS4_FHSIZE)
    }
}

impl Decode for FileHandle {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            data: decoder.read_opaque_vec(NFS4_FHSIZE)?,
        })
    }
}

/// Identifier for server-managed state, such as an open, byte-range lock, delegation or layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateId {
    /// Sequence number updated as the associated state changes.
    pub seqid: u32,
    /// Opaque identifier that distinguishes state records on the server.
    pub other: [u8; 12],
}

impl StateId {
    /// Returns the all-zero stateid for operations permitting anonymous access.
    pub fn anonymous() -> Self {
        Self {
            seqid: 0,
            other: [0; 12],
        }
    }

    /// Tests whether both the sequence number and opaque identifier are zero.
    pub fn is_anonymous(self) -> bool {
        self == Self::anonymous()
    }
}

impl Encode for StateId {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.seqid);
        encoder.write_fixed_opaque(&self.other);
        Ok(())
    }
}

impl Decode for StateId {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        let seqid = decoder.read_u32()?;
        let bytes = decoder.read_fixed_opaque(12)?;
        let other: [u8; 12] = bytes
            .try_into()
            .map_err(|_| crate::xdr::Error::UnexpectedEof {
                needed: 12,
                remaining: bytes.len(),
            })?;
        Ok(Self { seqid, other })
    }
}

impl Encode for DeviceId {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_fixed_opaque(self);
        Ok(())
    }
}

impl Decode for DeviceId {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        let bytes = decoder.read_fixed_opaque(NFS4_DEVICEID_SIZE)?;
        let device_id: DeviceId =
            bytes
                .try_into()
                .map_err(|_| crate::xdr::Error::UnexpectedEof {
                    needed: NFS4_DEVICEID_SIZE,
                    remaining: bytes.len(),
                })?;
        Ok(device_id)
    }
}

/// NFSv4 file type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// Regular file with byte-addressable contents.
    Regular,
    /// Directory containing named entries.
    Directory,
    /// Block device special file.
    BlockDevice,
    /// Character device special file.
    CharacterDevice,
    /// Symbolic link containing a target path.
    Symlink,
    /// Local socket in the filesystem namespace.
    Socket,
    /// Named pipe for first-in, first-out I/O.
    Fifo,
    /// Directory containing an object's named attributes.
    AttrDir,
    /// Named attribute exposed as a file.
    NamedAttr,
    /// Unrecognized object type, retaining its wire value.
    Unknown(u32),
}

impl FileType {
    /// Returns true for regular files.
    pub fn is_file(self) -> bool {
        self == Self::Regular
    }

    /// Returns true for directories.
    pub fn is_dir(self) -> bool {
        self == Self::Directory
    }

    /// Returns true for symbolic links.
    pub fn is_symlink(self) -> bool {
        self == Self::Symlink
    }

    /// Converts a raw `type` attribute value into [`FileType`].
    pub fn from_u32(value: u32) -> Self {
        match value {
            1 => Self::Regular,
            2 => Self::Directory,
            3 => Self::BlockDevice,
            4 => Self::CharacterDevice,
            5 => Self::Symlink,
            6 => Self::Socket,
            7 => Self::Fifo,
            8 => Self::AttrDir,
            9 => Self::NamedAttr,
            value => Self::Unknown(value),
        }
    }
}

/// NFSv4 attribute bitmap.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bitmap {
    words: Vec<u32>,
}

impl Bitmap {
    /// Creates an empty bitmap.
    pub fn empty() -> Self {
        Self { words: Vec::new() }
    }

    /// Builds a bitmap containing the given attribute numbers.
    ///
    /// The client caps bitmap construction to the same word count accepted by
    /// the decoder, preventing accidental huge allocations from untrusted attr
    /// ids.
    ///
    /// # Errors
    ///
    /// Fails if an attribute would require more than 128 bitmap words.
    ///
    /// ```
    /// use nfs::v4::{Bitmap, FATTR4_SIZE, FATTR4_MODE};
    ///
    /// let mask = Bitmap::from_attrs(&[FATTR4_SIZE, FATTR4_MODE])?;
    /// assert!(mask.contains(FATTR4_MODE));
    /// assert_eq!(mask.words(), &[1 << 4, 1 << 1]);
    /// # Ok::<(), nfs::Error>(())
    /// ```
    pub fn from_attrs(attrs: &[u32]) -> Result<Self> {
        validate_bitmap_attrs(attrs)?;
        Ok(Self::from_valid_attrs(attrs))
    }

    pub(crate) fn from_known_attrs(attrs: &[u32]) -> Self {
        debug_assert!(validate_bitmap_attrs(attrs).is_ok());
        Self::from_valid_attrs(attrs)
    }

    fn from_valid_attrs(attrs: &[u32]) -> Self {
        let max = attrs.iter().copied().max();
        let mut words = max
            .map(|attr| vec![0; attr as usize / 32 + 1])
            .unwrap_or_default();
        for attr in attrs {
            let word = (*attr / 32) as usize;
            let bit = *attr % 32;
            words[word] |= 1 << bit;
        }
        Self { words }
    }

    /// Builds a bitmap containing requested attributes that are supported.
    ///
    /// # Errors
    ///
    /// Fails if any requested number exceeds the bitmap limit, even if the server does not
    /// support that attribute.
    pub fn from_supported_attrs(supported: &Self, attrs: &[u32]) -> Result<Self> {
        validate_bitmap_attrs(attrs)?;
        let attrs = attrs
            .iter()
            .copied()
            .filter(|attr| supported.contains(*attr))
            .collect::<Vec<_>>();
        Self::from_attrs(&attrs)
    }

    /// Returns the raw bitmap words.
    pub fn words(&self) -> &[u32] {
        &self.words
    }

    /// Returns true when no attribute bits are set.
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|word| *word == 0)
    }

    /// Returns true when `attr` is present in the bitmap.
    pub fn contains(&self, attr: u32) -> bool {
        let word = attr as usize / 32;
        let bit = attr % 32;
        self.words
            .get(word)
            .map(|word| (word & (1 << bit)) != 0)
            .unwrap_or(false)
    }

    fn attrs(&self) -> impl Iterator<Item = u32> + '_ {
        self.words
            .iter()
            .enumerate()
            .flat_map(|(word_index, word)| {
                (0..32).filter_map(move |bit| {
                    if (word & (1 << bit)) != 0 {
                        Some((word_index as u32) * 32 + bit)
                    } else {
                        None
                    }
                })
            })
    }
}

impl Encode for Bitmap {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_array(&self.words, NFS4_MAX_BITMAP_WORDS)
    }
}

impl Decode for Bitmap {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            words: decoder.read_array::<u32>(NFS4_MAX_BITMAP_WORDS)?,
        })
    }
}

fn validate_bitmap_attrs(attrs: &[u32]) -> Result<()> {
    let Some(attr) = attrs
        .iter()
        .copied()
        .find(|attr| (*attr as usize / 32) >= NFS4_MAX_BITMAP_WORDS)
    else {
        return Ok(());
    };

    Err(Error::Protocol(format!(
        "NFSv4 bitmap attribute {attr} exceeds supported bitmap word limit {NFS4_MAX_BITMAP_WORDS}"
    )))
}

/// Raw NFSv4 attribute payload.
///
/// High-level APIs usually return parsed structures such as
/// [`BasicAttributes`], [`FsInfo`], [`FsStat`], and [`PathConf`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fattr {
    /// Attribute bitmap describing the encoded values.
    pub attrmask: Bitmap,
    /// XDR-encoded attribute values in bitmap order.
    pub attr_vals: Vec<u8>,
}

impl Fattr {
    /// Creates an empty attribute payload.
    pub fn empty() -> Self {
        Self {
            attrmask: Bitmap::empty(),
            attr_vals: Vec::new(),
        }
    }

    /// Creates an attribute payload that sets file size.
    pub fn size(size: u64) -> Self {
        let mut encoder = Encoder::new();
        encoder.write_u64(size);
        Self {
            attrmask: Bitmap::from_known_attrs(&[FATTR4_SIZE]),
            attr_vals: encoder.into_bytes(),
        }
    }

    /// Creates an attribute payload that sets mode bits.
    pub fn mode(mode: u32) -> Self {
        let mut encoder = Encoder::new();
        encoder.write_u32(mode);
        Self {
            attrmask: Bitmap::from_known_attrs(&[FATTR4_MODE]),
            attr_vals: encoder.into_bytes(),
        }
    }

    /// Encodes high-level settable attributes.
    ///
    /// # Errors
    ///
    /// Fails if an owner or group name exceeds 1024 bytes or a timestamp contains an invalid
    /// fractional second.
    pub fn from_set_attrs(attrs: &SetAttrs) -> Result<Self> {
        let mut attr_ids = Vec::new();
        let mut encoder = Encoder::new();

        if let Some(size) = attrs.size {
            attr_ids.push(FATTR4_SIZE);
            encoder.write_u64(size);
        }
        if let Some(mode) = attrs.mode {
            attr_ids.push(FATTR4_MODE);
            encoder.write_u32(mode);
        }
        if let Some(owner) = &attrs.owner {
            attr_ids.push(FATTR4_OWNER);
            encoder.write_string(owner, NFS4_OPAQUE_LIMIT)?;
        }
        if let Some(owner_group) = &attrs.owner_group {
            attr_ids.push(FATTR4_OWNER_GROUP);
            encoder.write_string(owner_group, NFS4_OPAQUE_LIMIT)?;
        }
        if attrs.access_time != SetTime::DontChange {
            attr_ids.push(FATTR4_TIME_ACCESS_SET);
            encode_set_time(&mut encoder, attrs.access_time)?;
        }
        if attrs.modify_time != SetTime::DontChange {
            attr_ids.push(FATTR4_TIME_MODIFY_SET);
            encode_set_time(&mut encoder, attrs.modify_time)?;
        }

        Ok(Self {
            attrmask: Bitmap::from_known_attrs(&attr_ids),
            attr_vals: encoder.into_bytes(),
        })
    }

    /// Parses a `supported_attrs` response.
    ///
    /// # Errors
    ///
    /// Fails if the response omits `supported_attrs`, includes other attributes or contains
    /// malformed or trailing XDR data.
    pub fn parse_supported_attrs(&self) -> Result<Bitmap> {
        let mut decoder = Decoder::new(&self.attr_vals);
        let mut supported = None;

        for attr in self.attrmask.attrs() {
            match attr {
                FATTR4_SUPPORTED_ATTRS => supported = Some(Bitmap::decode(&mut decoder)?),
                _ => {
                    return Err(Error::Protocol(format!(
                        "cannot parse unsupported NFSv4 supported_attrs attribute {attr}"
                    )));
                }
            }
        }

        decoder.finish()?;
        supported.ok_or_else(|| {
            Error::Protocol("NFSv4 supported_attrs response did not include attr 0".into())
        })
    }

    /// Parses the basic attribute set used by the high-level client.
    ///
    /// # Errors
    ///
    /// Fails if the bitmap contains attributes outside the basic set or the values contain
    /// malformed or trailing XDR data.
    ///
    /// ```
    /// use nfs::v4::Fattr;
    ///
    /// let attrs = Fattr::size(1024).parse_basic()?;
    /// assert_eq!(attrs.size, Some(1024));
    /// assert_eq!(attrs.mode, None);
    /// # Ok::<(), nfs::Error>(())
    /// ```
    pub fn parse_basic(&self) -> Result<BasicAttributes> {
        let mut decoder = Decoder::new(&self.attr_vals);
        let mut parsed = BasicAttributes {
            file_type: None,
            change: None,
            size: None,
            fileid: None,
            mode: None,
            numlinks: None,
            owner: None,
            owner_group: None,
            space_used: None,
            access_time: None,
            metadata_time: None,
            modify_time: None,
            raw: self.clone(),
        };

        for attr in self.attrmask.attrs() {
            match attr {
                FATTR4_TYPE => parsed.file_type = Some(FileType::from_u32(decoder.read_u32()?)),
                FATTR4_CHANGE => parsed.change = Some(decoder.read_u64()?),
                FATTR4_SIZE => parsed.size = Some(decoder.read_u64()?),
                FATTR4_FILEID => parsed.fileid = Some(decoder.read_u64()?),
                FATTR4_MODE => parsed.mode = Some(decoder.read_u32()?),
                FATTR4_NUMLINKS => parsed.numlinks = Some(decoder.read_u32()?),
                FATTR4_OWNER => parsed.owner = Some(decoder.read_string(NFS4_OPAQUE_LIMIT)?),
                FATTR4_OWNER_GROUP => {
                    parsed.owner_group = Some(decoder.read_string(NFS4_OPAQUE_LIMIT)?);
                }
                FATTR4_SPACE_USED => parsed.space_used = Some(decoder.read_u64()?),
                FATTR4_TIME_ACCESS => parsed.access_time = Some(NfsTime::decode(&mut decoder)?),
                FATTR4_TIME_METADATA => {
                    parsed.metadata_time = Some(NfsTime::decode(&mut decoder)?);
                }
                FATTR4_TIME_MODIFY => parsed.modify_time = Some(NfsTime::decode(&mut decoder)?),
                _ => {
                    return Err(Error::Protocol(format!(
                        "cannot parse unsupported NFSv4 basic attribute {attr}"
                    )));
                }
            }
        }

        decoder.finish()?;
        Ok(parsed)
    }

    /// Decodes filesystem capacity and available space. Omitted attributes stay `None`.
    ///
    /// # Errors
    ///
    /// Fails if the bitmap includes an unrelated attribute or the values contain malformed or
    /// trailing XDR data.
    pub fn parse_fsstat(&self) -> Result<FsStat> {
        let mut decoder = Decoder::new(&self.attr_vals);
        let mut parsed = FsStat {
            total_bytes: None,
            free_bytes: None,
            available_bytes: None,
            total_files: None,
            free_files: None,
            available_files: None,
            raw: self.clone(),
        };

        for attr in self.attrmask.attrs() {
            match attr {
                FATTR4_FILES_AVAIL => parsed.available_files = Some(decoder.read_u64()?),
                FATTR4_FILES_FREE => parsed.free_files = Some(decoder.read_u64()?),
                FATTR4_FILES_TOTAL => parsed.total_files = Some(decoder.read_u64()?),
                FATTR4_SPACE_AVAIL => parsed.available_bytes = Some(decoder.read_u64()?),
                FATTR4_SPACE_FREE => parsed.free_bytes = Some(decoder.read_u64()?),
                FATTR4_SPACE_TOTAL => parsed.total_bytes = Some(decoder.read_u64()?),
                _ => {
                    return Err(Error::Protocol(format!(
                        "cannot parse unsupported NFSv4 fsstat attribute {attr}"
                    )));
                }
            }
        }

        decoder.finish()?;
        Ok(parsed)
    }

    /// Decodes filesystem capabilities and I/O limits. Omitted attributes stay `None`.
    ///
    /// # Errors
    ///
    /// Fails if the bitmap includes an unrelated attribute or the values contain malformed or
    /// trailing XDR data.
    pub fn parse_fsinfo(&self) -> Result<FsInfo> {
        let mut decoder = Decoder::new(&self.attr_vals);
        let mut parsed = FsInfo {
            fh_expire_type: None,
            link_support: None,
            symlink_support: None,
            unique_handles: None,
            lease_time_seconds: None,
            can_set_time: None,
            homogeneous: None,
            max_file_size: None,
            max_read: None,
            max_write: None,
            time_delta: None,
            raw: self.clone(),
        };

        for attr in self.attrmask.attrs() {
            match attr {
                FATTR4_FH_EXPIRE_TYPE => parsed.fh_expire_type = Some(decoder.read_u32()?),
                FATTR4_LINK_SUPPORT => parsed.link_support = Some(decoder.read_bool()?),
                FATTR4_SYMLINK_SUPPORT => parsed.symlink_support = Some(decoder.read_bool()?),
                FATTR4_UNIQUE_HANDLES => parsed.unique_handles = Some(decoder.read_bool()?),
                FATTR4_LEASE_TIME => parsed.lease_time_seconds = Some(decoder.read_u32()?),
                FATTR4_CANSETTIME => parsed.can_set_time = Some(decoder.read_bool()?),
                FATTR4_HOMOGENEOUS => parsed.homogeneous = Some(decoder.read_bool()?),
                FATTR4_MAXFILESIZE => parsed.max_file_size = Some(decoder.read_u64()?),
                FATTR4_MAXREAD => parsed.max_read = Some(decoder.read_u64()?),
                FATTR4_MAXWRITE => parsed.max_write = Some(decoder.read_u64()?),
                FATTR4_TIME_DELTA => parsed.time_delta = Some(NfsTime::decode(&mut decoder)?),
                _ => {
                    return Err(Error::Protocol(format!(
                        "cannot parse unsupported NFSv4 fsinfo attribute {attr}"
                    )));
                }
            }
        }

        decoder.finish()?;
        Ok(parsed)
    }

    /// Decodes name limits and ownership rules. Omitted attributes stay `None`.
    ///
    /// # Errors
    ///
    /// Fails if the bitmap includes an unrelated attribute or the values contain malformed or
    /// trailing XDR data.
    pub fn parse_pathconf(&self) -> Result<PathConf> {
        let mut decoder = Decoder::new(&self.attr_vals);
        let mut parsed = PathConf {
            link_max: None,
            name_max: None,
            no_trunc: None,
            chown_restricted: None,
            case_insensitive: None,
            case_preserving: None,
            raw: self.clone(),
        };

        for attr in self.attrmask.attrs() {
            match attr {
                FATTR4_CASE_INSENSITIVE => parsed.case_insensitive = Some(decoder.read_bool()?),
                FATTR4_CASE_PRESERVING => parsed.case_preserving = Some(decoder.read_bool()?),
                FATTR4_CHOWN_RESTRICTED => {
                    parsed.chown_restricted = Some(decoder.read_bool()?);
                }
                FATTR4_MAXLINK => parsed.link_max = Some(decoder.read_u32()?),
                FATTR4_MAXNAME => parsed.name_max = Some(decoder.read_u32()?),
                FATTR4_NO_TRUNC => parsed.no_trunc = Some(decoder.read_bool()?),
                _ => {
                    return Err(Error::Protocol(format!(
                        "cannot parse unsupported NFSv4 pathconf attribute {attr}"
                    )));
                }
            }
        }

        decoder.finish()?;
        Ok(parsed)
    }
}

impl Decode for Fattr {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            attrmask: Bitmap::decode(decoder)?,
            attr_vals: decoder.read_opaque_vec(NFS4_MAX_IO)?,
        })
    }
}

impl Encode for Fattr {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.attrmask.encode(encoder)?;
        encoder.write_opaque(&self.attr_vals, NFS4_MAX_IO)
    }
}

/// Parsed basic NFSv4 attributes.
///
/// NFSv4 servers may omit attributes. Optional fields reflect exactly what was
/// returned by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicAttributes {
    /// Kind of object addressed by the filehandle.
    pub file_type: Option<FileType>,
    /// Server change indicator for detecting stale cached data or attributes.
    pub change: Option<u64>,
    /// Logical length in bytes, including sparse holes.
    pub size: Option<u64>,
    /// Object identifier within the containing filesystem.
    pub fileid: Option<u64>,
    /// Permission and special mode bits.
    pub mode: Option<u32>,
    /// Number of hard links to this object.
    pub numlinks: Option<u32>,
    /// Server-supplied owner name, typically `user@domain`.
    pub owner: Option<String>,
    /// Server-supplied group name, typically `group@domain`.
    pub owner_group: Option<String>,
    /// Allocated storage in bytes, which can differ from the logical size.
    pub space_used: Option<u64>,
    /// Last access to the object's data.
    pub access_time: Option<NfsTime>,
    /// Last modification of the object's metadata.
    pub metadata_time: Option<NfsTime>,
    /// Last modification of the object's data.
    pub modify_time: Option<NfsTime>,
    /// Original attribute bitmap and encoded values.
    pub raw: Fattr,
}

impl BasicAttributes {
    /// Returns the file type or an error if the server omitted it.
    ///
    /// # Errors
    ///
    /// Returns a protocol error when the server omitted the file type.
    pub fn required_file_type(&self) -> Result<FileType> {
        self.file_type.ok_or_else(|| {
            Error::Protocol("NFSv4 file type attribute was not returned by the server".to_owned())
        })
    }

    /// Returns true when the object is a regular file.
    ///
    /// # Errors
    ///
    /// Returns a protocol error when the server omitted the file type.
    pub fn is_file(&self) -> Result<bool> {
        Ok(self.required_file_type()?.is_file())
    }

    /// Returns true when the object is a directory.
    ///
    /// # Errors
    ///
    /// Returns a protocol error when the server omitted the file type.
    pub fn is_dir(&self) -> Result<bool> {
        Ok(self.required_file_type()?.is_dir())
    }

    /// Returns true when the object is a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns a protocol error when the server omitted the file type.
    pub fn is_symlink(&self) -> Result<bool> {
        Ok(self.required_file_type()?.is_symlink())
    }
}

/// Parsed NFSv4 filesystem capacity attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsStat {
    /// Total filesystem capacity in bytes.
    pub total_bytes: Option<u64>,
    /// Bytes free across the filesystem, including reserved space.
    pub free_bytes: Option<u64>,
    /// Bytes available for allocation by this caller.
    pub available_bytes: Option<u64>,
    /// Total number of file slots in the filesystem.
    pub total_files: Option<u64>,
    /// Unallocated file slots across the filesystem.
    pub free_files: Option<u64>,
    /// Remaining file slots available to this caller.
    pub available_files: Option<u64>,
    /// Original attribute bitmap and encoded values.
    pub raw: Fattr,
}

/// Parsed NFSv4 filesystem capability attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsInfo {
    /// Filehandle volatility and expiration flags.
    pub fh_expire_type: Option<u32>,
    /// Whether hard links are supported.
    pub link_support: Option<bool>,
    /// Whether symbolic links are supported.
    pub symlink_support: Option<bool>,
    /// Whether distinct handles necessarily refer to distinct objects.
    pub unique_handles: Option<bool>,
    /// Lease lifetime in seconds for state held by the client.
    pub lease_time_seconds: Option<u32>,
    /// Whether clients can set access and modification times.
    pub can_set_time: Option<bool>,
    /// Whether filesystem properties apply uniformly to all objects.
    pub homogeneous: Option<bool>,
    /// Maximum file length in bytes.
    pub max_file_size: Option<u64>,
    /// Maximum bytes the server accepts in a single read request.
    pub max_read: Option<u64>,
    /// Maximum bytes the server accepts in a single write request.
    pub max_write: Option<u64>,
    /// Smallest timestamp increment supported by the filesystem.
    pub time_delta: Option<NfsTime>,
    /// Original attribute bitmap and encoded values.
    pub raw: Fattr,
}

/// Time-setting mode used by [`SetAttrs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SetTime {
    /// Leave the timestamp unchanged.
    #[default]
    DontChange,
    /// Ask the server to set the timestamp to its current time.
    ServerTime,
    /// Set the timestamp to a client-provided value.
    ClientTime(NfsTime),
}

/// NFSv4 attribute update.
///
/// Fields left empty are not sent to the server. Use constructors such as
/// [`SetAttrs::mode`], [`SetAttrs::size`], and [`SetAttrs::touch`] for common
/// updates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SetAttrs {
    /// New length in bytes. Shrinking discards data beyond the new end.
    pub size: Option<u64>,
    /// Replacement permission and special mode bits.
    pub mode: Option<u32>,
    /// New owner name in the server's identity namespace.
    pub owner: Option<String>,
    /// New group name in the server's identity namespace.
    pub owner_group: Option<String>,
    /// How to update the last access timestamp.
    pub access_time: SetTime,
    /// How to update the last data modification timestamp.
    pub modify_time: SetTime,
}

impl SetAttrs {
    /// Builds an attribute update that sets file size.
    pub fn size(size: u64) -> Self {
        Self {
            size: Some(size),
            ..Self::default()
        }
    }

    /// Builds an attribute update that sets POSIX mode bits.
    pub fn mode(mode: u32) -> Self {
        Self {
            mode: Some(mode),
            ..Self::default()
        }
    }

    /// Builds an attribute update that sets owner.
    pub fn owner(owner: impl Into<String>) -> Self {
        Self {
            owner: Some(owner.into()),
            ..Self::default()
        }
    }

    /// Builds an attribute update that sets owner group.
    pub fn owner_group(owner_group: impl Into<String>) -> Self {
        Self {
            owner_group: Some(owner_group.into()),
            ..Self::default()
        }
    }

    /// Builds an attribute update that sets owner and owner group.
    pub fn ownership(owner: impl Into<String>, owner_group: impl Into<String>) -> Self {
        Self {
            owner: Some(owner.into()),
            owner_group: Some(owner_group.into()),
            ..Self::default()
        }
    }

    /// Builds an attribute update that sets access and modification times.
    pub fn times(access_time: Option<NfsTime>, modify_time: Option<NfsTime>) -> Self {
        Self {
            access_time: access_time.map_or(SetTime::DontChange, SetTime::ClientTime),
            modify_time: modify_time.map_or(SetTime::DontChange, SetTime::ClientTime),
            ..Self::default()
        }
    }

    /// Builds an attribute update that asks the server to update both times.
    pub fn touch() -> Self {
        Self {
            access_time: SetTime::ServerTime,
            modify_time: SetTime::ServerTime,
            ..Self::default()
        }
    }
}

/// Parsed NFSv4 path configuration attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathConf {
    /// Maximum number of hard links to one object.
    pub link_max: Option<u32>,
    /// Maximum byte length of a single name component.
    pub name_max: Option<u32>,
    /// Whether the server rejects overlong components instead of truncating them.
    pub no_trunc: Option<bool>,
    /// Whether changing ownership requires special privileges.
    pub chown_restricted: Option<bool>,
    /// Whether names differing only in case match during lookup.
    pub case_insensitive: Option<bool>,
    /// Whether the server preserves case when storing a name.
    pub case_preserving: Option<bool>,
    /// Original attribute bitmap and encoded values.
    pub raw: Fattr,
}

/// NFSv4 timestamp with second and nanosecond components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NfsTime {
    /// Seconds since the Unix epoch.
    pub seconds: i64,
    /// Nanoseconds within the second. Must be less than
    /// [`NFS4_NSECONDS_PER_SECOND`] when encoded.
    pub nseconds: u32,
}

impl Decode for NfsTime {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        let time = Self {
            seconds: decoder.read_i64()?,
            nseconds: decoder.read_u32()?,
        };
        time.validate()?;
        Ok(time)
    }
}

impl Encode for NfsTime {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.validate()?;
        encoder.write_i64(self.seconds);
        encoder.write_u32(self.nseconds);
        Ok(())
    }
}

impl NfsTime {
    pub(crate) fn validate(self) -> crate::xdr::Result<()> {
        validate_nseconds(self.nseconds)
    }
}

fn encode_set_time(encoder: &mut Encoder, value: SetTime) -> crate::xdr::Result<()> {
    match value {
        SetTime::DontChange | SetTime::ServerTime => encoder.write_u32(0),
        SetTime::ClientTime(time) => {
            time.validate()?;
            encoder.write_u32(1);
            time.encode(encoder)?;
        }
    }
    Ok(())
}

fn validate_nseconds(nseconds: u32) -> crate::xdr::Result<()> {
    if nseconds >= NFS4_NSECONDS_PER_SECOND {
        return Err(crate::xdr::Error::LengthLimitExceeded {
            len: nseconds as usize,
            max: (NFS4_NSECONDS_PER_SECOND - 1) as usize,
        });
    }
    Ok(())
}

/// Permissions checked for the current object and RPC credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessResult {
    /// Requested `ACCESS4_*` bits the server could evaluate.
    pub supported: u32,
    /// Subset of `supported` granted to this caller.
    pub access: u32,
}

/// RPCSEC_GSS service advertised by `SECINFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcGssService {
    /// Authenticate the RPC without protecting its payload.
    None,
    /// Authenticate the caller and detect payload modification.
    Integrity,
    /// Authenticate the caller and encrypt the payload.
    Privacy,
    /// Unrecognized GSS service number.
    Unknown(u32),
}

impl RpcGssService {
    /// Converts a protocol discriminant into [`RpcGssService`].
    pub fn from_u32(value: u32) -> Self {
        match value {
            RPC_GSS_SVC_NONE => Self::None,
            RPC_GSS_SVC_INTEGRITY => Self::Integrity,
            RPC_GSS_SVC_PRIVACY => Self::Privacy,
            value => Self::Unknown(value),
        }
    }

    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::None => RPC_GSS_SVC_NONE,
            Self::Integrity => RPC_GSS_SVC_INTEGRITY,
            Self::Privacy => RPC_GSS_SVC_PRIVACY,
            Self::Unknown(value) => value,
        }
    }
}

/// Security flavor advertised by `SECINFO` and `SECINFO_NO_NAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecInfo {
    /// Anonymous RPC requests.
    AuthNone,
    /// RPC requests carrying client-supplied Unix credentials.
    AuthSys,
    /// GSS mechanism and message protection accepted by the server.
    RpcSecGss {
        /// Encoded GSS mechanism object identifier.
        oid: Vec<u8>,
        /// Mechanism-specific quality of protection, with zero selecting the default.
        qop: u32,
        /// Required RPC message protection.
        service: RpcGssService,
    },
    /// Unrecognized RPC authentication flavor number.
    Unknown(u32),
}

impl Decode for SecInfo {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        match decoder.read_u32()? {
            AUTH_NONE => Ok(Self::AuthNone),
            AUTH_SYS => Ok(Self::AuthSys),
            RPCSEC_GSS => Ok(Self::RpcSecGss {
                oid: decoder.read_opaque_vec(NFS4_OPAQUE_LIMIT)?,
                qop: decoder.read_u32()?,
                service: RpcGssService::from_u32(decoder.read_u32()?),
            }),
            flavor => Ok(Self::Unknown(flavor)),
        }
    }
}

/// RPC universal network address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetAddr {
    /// Transport identifier such as `tcp` or `tcp6`.
    pub netid: String,
    /// RPC universal address including transport-specific port information.
    pub addr: String,
}

impl Encode for NetAddr {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_string(&self.netid, NFS4_OPAQUE_LIMIT)?;
        encoder.write_string(&self.addr, NFS4_OPAQUE_LIMIT)
    }
}

impl Decode for NetAddr {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            netid: decoder.read_string(NFS4_OPAQUE_LIMIT)?,
            addr: decoder.read_string(NFS4_OPAQUE_LIMIT)?,
        })
    }
}

/// Callback security parameter used by `CREATE_SESSION` and `BACKCHANNEL_CTL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallbackSecParms {
    /// Allow callbacks with anonymous credentials.
    AuthNone,
    /// Use these Unix credentials for callbacks.
    AuthSys(AuthSys),
    /// Use a negotiated GSS security context for callbacks.
    RpcSecGss {
        /// Message protection for the callback.
        service: RpcGssService,
        /// Opaque security context handle issued by the server.
        handle_from_server: Vec<u8>,
        /// Opaque security context handle issued by the client.
        handle_from_client: Vec<u8>,
    },
}

impl Encode for CallbackSecParms {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        match self {
            Self::AuthNone => {
                encoder.write_u32(AUTH_NONE);
                Ok(())
            }
            Self::AuthSys(auth) => {
                encoder.write_u32(AUTH_SYS);
                auth.encode(encoder)
            }
            Self::RpcSecGss {
                service,
                handle_from_server,
                handle_from_client,
            } => {
                encoder.write_u32(RPCSEC_GSS);
                encoder.write_u32(service.as_u32());
                encoder.write_opaque(handle_from_server, NFS4_OPAQUE_LIMIT)?;
                encoder.write_opaque(handle_from_client, NFS4_OPAQUE_LIMIT)
            }
        }
    }
}

/// `SECINFO_NO_NAME` selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecInfoStyle {
    /// Query the object identified by the current filehandle.
    CurrentFileHandle,
    /// Query the parent of the current object.
    Parent,
}

impl SecInfoStyle {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::CurrentFileHandle => 0,
            Self::Parent => 1,
        }
    }

    /// Converts a protocol discriminant into [`SecInfoStyle`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::CurrentFileHandle,
            1 => Self::Parent,
            _ => return None,
        })
    }
}

/// NFSv4.1 state protection selector used by `EXCHANGE_ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateProtectHow {
    /// No state protection is requested.
    None,
    /// Machine credentials protect state-changing operations.
    MachineCredentials,
    /// Secret state verifier protection.
    SecretStateVerifier,
}

impl StateProtectHow {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::MachineCredentials => 1,
            Self::SecretStateVerifier => 2,
        }
    }

    /// Converts a protocol discriminant into [`StateProtectHow`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::None,
            1 => Self::MachineCredentials,
            2 => Self::SecretStateVerifier,
            _ => return None,
        })
    }
}

/// Operation-number masks for NFSv4.1 state protection (RFC 8881 §18.35).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateProtectOps {
    /// Operations requiring the negotiated state credential.
    pub must_enforce: Bitmap,
    /// Operations permitting that credential on behalf of other users.
    pub must_allow: Bitmap,
}

impl StateProtectOps {
    /// Protect client identity, session management and callback configuration.
    /// No operations gain permission to act on another user's behalf.
    pub fn machine_credentials() -> Self {
        Self {
            must_enforce: Bitmap::from_known_attrs(&[7, 40, 41, 42, 43, 44, 57]),
            must_allow: Bitmap::empty(),
        }
    }
    pub(crate) fn protects_session(&self) -> bool {
        Self::machine_credentials()
            .must_enforce
            .attrs()
            .all(|op| self.must_enforce.contains(op))
    }
}

impl Encode for StateProtectOps {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.must_enforce.encode(encoder)?;
        self.must_allow.encode(encoder)
    }
}
impl Decode for StateProtectOps {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            must_enforce: Bitmap::decode(decoder)?,
            must_allow: Bitmap::decode(decoder)?,
        })
    }
}

/// A security mechanism or algorithm identifier in the XDR `sec_oid4` format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityOid(pub Vec<u8>);

impl Encode for SecurityOid {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_opaque(&self.0, NFS4_OPAQUE_LIMIT)
    }
}
impl Decode for SecurityOid {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self(decoder.read_opaque_vec(NFS4_OPAQUE_LIMIT)?))
    }
}

/// Low-level `SP4_SSV` negotiation arguments (RFC 8881 §18.35).
/// Encoding these fields does not establish an SSV GSS context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsvParameters {
    /// Operation policy proposed by the initiator.
    pub ops: StateProtectOps,
    /// Supported hash algorithm OIDs in preference order.
    pub hash_algorithms: Vec<SecurityOid>,
    /// Supported encryption algorithm OIDs in preference order.
    pub encryption_algorithms: Vec<SecurityOid>,
    /// Number of secret versions to retain. Must be nonzero.
    pub window: u32,
    /// Number of new RPCSEC_GSS handles requested.
    pub handles: u32,
}
impl Encode for SsvParameters {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.ops.encode(encoder)?;
        encoder.write_array(&self.hash_algorithms, NFS4_MAX_SECINFO_FLAVORS)?;
        encoder.write_array(&self.encryption_algorithms, NFS4_MAX_SECINFO_FLAVORS)?;
        encoder.write_u32(self.window);
        encoder.write_u32(self.handles);
        Ok(())
    }
}
impl Decode for SsvParameters {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            ops: StateProtectOps::decode(decoder)?,
            hash_algorithms: decoder.read_array(NFS4_MAX_SECINFO_FLAVORS)?,
            encryption_algorithms: decoder.read_array(NFS4_MAX_SECINFO_FLAVORS)?,
            window: decoder.read_u32()?,
            handles: decoder.read_u32()?,
        })
    }
}

/// Negotiated `SP4_SSV` parameters. Algorithm indexes refer to the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsvInfo {
    /// Operations requiring or permitting the negotiated credential.
    pub ops: StateProtectOps,
    /// Selected index in [`SsvParameters::hash_algorithms`].
    pub hash_algorithm: u32,
    /// Selected index in [`SsvParameters::encryption_algorithms`].
    pub encryption_algorithm: u32,
    /// Secret length in bytes.
    pub length: u32,
    /// Number of versions the server retains.
    pub window: u32,
    /// Opaque RPCSEC_GSS handles associated with the client identity.
    pub handles: Vec<Vec<u8>>,
}

/// State protection selected by the server in a successful `EXCHANGE_ID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateProtection {
    /// No additional state protection.
    None,
    /// Protected operations require the original RPCSEC_GSS principal and mechanism.
    MachineCredentials(StateProtectOps),
    /// The server returned SSV parameters. High-level support requires the `ssv` feature.
    SecretStateVerifier(SsvInfo),
}

/// Persistent client name and verifier distinguishing successive incarnations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOwner {
    /// Value changed when the client restarts and loses its state.
    pub verifier: Verifier,
    /// Stable opaque name unique to the client.
    pub owner_id: Vec<u8>,
}

impl Encode for ClientOwner {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_fixed_opaque(&self.verifier);
        encoder.write_opaque(&self.owner_id, NFS4_OPAQUE_LIMIT)
    }
}

/// NFSv4.0 endpoint for server-initiated callback RPCs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackClient {
    /// RPC program number served by the client.
    pub program: u32,
    /// Client transport and callback address.
    pub location: NetAddr,
}

impl Encode for CallbackClient {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.program);
        self.location.encode(encoder)
    }
}

/// NFSv4.0 registration request preceding `SETCLIENTID_CONFIRM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetClientIdArgs {
    /// Identity and incarnation of the registering client.
    pub client: ClientOwner,
    /// Endpoint for delegation recalls and other callbacks.
    pub callback: CallbackClient,
    /// Client-selected value echoed in callback compounds.
    pub callback_ident: u32,
}

impl Encode for SetClientIdArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.client.encode(encoder)?;
        self.callback.encode(encoder)?;
        encoder.write_u32(self.callback_ident);
        Ok(())
    }
}

/// Confirmation of a provisional identity returned by `SETCLIENTID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetClientIdConfirmArgs {
    /// Provisional client identifier issued by the server.
    pub client_id: u64,
    /// Server verifier returned with the provisional identifier.
    pub verifier: Verifier,
}

impl Encode for SetClientIdConfirmArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.client_id);
        encoder.write_fixed_opaque(&self.verifier);
        Ok(())
    }
}

/// NFSv4.0 identity awaiting confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetClientIdResult {
    /// Identifier to send in `SETCLIENTID_CONFIRM`.
    pub client_id: u64,
    /// Confirmation token to return unchanged to the server.
    pub verifier: Verifier,
}

/// `EXCHANGE_ID` request using no state protection or implementation identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeIdArgs {
    /// Stable client name and current incarnation.
    pub client_owner: ClientOwner,
    /// Requested roles and capabilities encoded as `EXCHGID4_FLAG_*` bits.
    pub flags: u32,
}

impl Encode for ExchangeIdArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.client_owner.encode(encoder)?;
        encoder.write_u32(self.flags);
        encoder.write_u32(StateProtectHow::None.as_u32());
        encoder.write_u32(0); // eia_client_impl_id<1>
        Ok(())
    }
}

/// Identity and roles negotiated before creating an NFSv4.1 or later session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeIdResult {
    /// Server-assigned identifier to use for session creation.
    pub client_id: u64,
    /// Sequence number for the next `CREATE_SESSION` request.
    pub sequence_id: u32,
    /// Server roles and capabilities reported in `EXCHGID4_FLAG_*` bits.
    pub flags: u32,
    /// The state protection policy negotiated with the server.
    pub state_protection: StateProtection,
}

/// Request, response and concurrency limits for one direction of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelAttrs {
    /// Requested RPC header padding in bytes.
    pub header_pad_size: u32,
    /// Largest complete RPC request in bytes.
    pub max_request_size: u32,
    /// Largest complete RPC response in bytes.
    pub max_response_size: u32,
    /// Maximum reply size in bytes eligible for the session replay cache.
    pub max_response_size_cached: u32,
    /// Maximum operations per compound request.
    pub max_operations: u32,
    /// Maximum concurrent requests, determining the channel's slot count.
    pub max_requests: u32,
    /// Optional RDMA inbound read depth, encoded as a zero- or one-element array.
    pub rdma_ird: Vec<u32>,
}

impl ChannelAttrs {
    /// Proposes one slot, 64 operations per request and 1 MiB messages.
    pub fn fore_channel_default() -> Self {
        Self {
            header_pad_size: 0,
            max_request_size: DEFAULT_SESSION_CHANNEL_SIZE,
            max_response_size: DEFAULT_SESSION_CHANNEL_SIZE,
            max_response_size_cached: DEFAULT_SESSION_CHANNEL_SIZE,
            max_operations: 64,
            max_requests: 1,
            rdma_ird: Vec::new(),
        }
    }

    /// Returns placeholder limits for a session that does not request a backchannel. The session
    /// flags determine whether the connection carries callbacks.
    pub fn back_channel_disabled() -> Self {
        Self {
            header_pad_size: 0,
            max_request_size: DEFAULT_SESSION_CHANNEL_SIZE,
            max_response_size: DEFAULT_SESSION_CHANNEL_SIZE,
            max_response_size_cached: DEFAULT_SESSION_CHANNEL_SIZE,
            max_operations: 8,
            max_requests: 1,
            rdma_ird: Vec::new(),
        }
    }
}

impl Encode for ChannelAttrs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.header_pad_size);
        encoder.write_u32(self.max_request_size);
        encoder.write_u32(self.max_response_size);
        encoder.write_u32(self.max_response_size_cached);
        encoder.write_u32(self.max_operations);
        encoder.write_u32(self.max_requests);
        encoder.write_array(&self.rdma_ird, 1)?;
        Ok(())
    }
}

impl Decode for ChannelAttrs {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            header_pad_size: decoder.read_u32()?,
            max_request_size: decoder.read_u32()?,
            max_response_size: decoder.read_u32()?,
            max_response_size_cached: decoder.read_u32()?,
            max_operations: decoder.read_u32()?,
            max_requests: decoder.read_u32()?,
            rdma_ird: decoder.read_array::<u32>(1)?,
        })
    }
}

/// Parameters for creating a session with an exchanged client identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSessionArgs {
    /// Identifier returned by `EXCHANGE_ID`.
    pub client_id: u64,
    /// Per-client sequence number for session creation.
    pub sequence_id: u32,
    /// Requested `CREATE_SESSION4_FLAG_*` capabilities.
    pub flags: u32,
    /// Limits proposed for client-initiated requests.
    pub fore_channel_attrs: ChannelAttrs,
    /// Limits proposed for server-initiated callbacks.
    pub back_channel_attrs: ChannelAttrs,
    /// RPC program the server should use for callbacks.
    pub callback_program: u32,
    /// Callback credentials and protection modes offered by the client.
    pub callback_sec_parms: Vec<CallbackSecParms>,
}

impl Encode for CreateSessionArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.client_id);
        encoder.write_u32(self.sequence_id);
        encoder.write_u32(self.flags);
        self.fore_channel_attrs.encode(encoder)?;
        self.back_channel_attrs.encode(encoder)?;
        encoder.write_u32(self.callback_program);
        encoder.write_array(&self.callback_sec_parms, NFS4_MAX_CALLBACK_SEC_PARMS)?;
        Ok(())
    }
}

/// Negotiated session identifier, capabilities and channel limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSessionResult {
    /// Opaque identifier used in subsequent `SEQUENCE` requests.
    pub session_id: SessionId,
    /// Accepted session creation sequence number.
    pub sequence_id: u32,
    /// Capabilities granted by the server.
    pub flags: u32,
    /// Negotiated limits for client requests.
    pub fore_channel_attrs: ChannelAttrs,
    /// Negotiated limits for server callbacks.
    pub back_channel_attrs: ChannelAttrs,
}

/// Replacement callback settings for an existing session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelCtlArgs {
    /// New callback RPC program number.
    pub callback_program: u32,
    /// Security options accepted on the backchannel.
    pub callback_sec_parms: Vec<CallbackSecParms>,
}

impl Encode for BackchannelCtlArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.callback_program);
        encoder.write_array(&self.callback_sec_parms, NFS4_MAX_CALLBACK_SEC_PARMS)
    }
}

/// Session and replay metadata for the first operation of a sequenced compound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceArgs {
    /// Session containing the replay slot.
    pub session_id: SessionId,
    /// Per-slot sequence number, reused unchanged for a replay.
    pub sequence_id: u32,
    /// Zero-based slot used to identify the request and its reply.
    pub slot_id: u32,
    /// Highest slot currently in use by the client on this channel.
    pub highest_slot_id: u32,
    /// Whether the server must cache the full reply for replay.
    pub cache_this: bool,
}

impl Encode for SequenceArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_fixed_opaque(&self.session_id);
        encoder.write_u32(self.sequence_id);
        encoder.write_u32(self.slot_id);
        encoder.write_u32(self.highest_slot_id);
        encoder.write_bool(self.cache_this);
        Ok(())
    }
}

/// Session and slot information returned by a successful `SEQUENCE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceResult {
    /// Session that accepted the request.
    pub session_id: SessionId,
    /// Sequence number accepted for the slot.
    pub sequence_id: u32,
    /// Slot that executed the compound.
    pub slot_id: u32,
    /// Highest slot the server currently allows.
    pub highest_slot_id: u32,
    /// Highest slot the server wants the client to use going forward.
    pub target_highest_slot_id: u32,
    /// `SEQ4_STATUS_*` flags reporting recovery needs, recalls and callback health.
    pub status_flags: u32,
}

/// Direction requested by `BIND_CONN_TO_SESSION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelDirFromClient {
    /// Require the connection for client-initiated requests only.
    Fore,
    /// Require the connection for server callbacks only.
    Back,
    /// Require the forechannel and permit callbacks as well.
    ForeOrBoth,
    /// Require the backchannel and permit client requests as well.
    BackOrBoth,
}

impl ChannelDirFromClient {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Fore => 0x1,
            Self::Back => 0x2,
            Self::ForeOrBoth => 0x3,
            Self::BackOrBoth => 0x7,
        }
    }

    /// Converts a protocol discriminant into [`ChannelDirFromClient`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0x1 => Self::Fore,
            0x2 => Self::Back,
            0x3 => Self::ForeOrBoth,
            0x7 => Self::BackOrBoth,
            _ => return None,
        })
    }
}

/// Direction accepted by `BIND_CONN_TO_SESSION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelDirFromServer {
    /// The connection carries client-initiated requests.
    Fore,
    /// The connection carries server callbacks.
    Back,
    /// The connection carries both directions of session traffic.
    Both,
}

impl ChannelDirFromServer {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Fore => 0x1,
            Self::Back => 0x2,
            Self::Both => 0x3,
        }
    }

    /// Converts a protocol discriminant into [`ChannelDirFromServer`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0x1 => Self::Fore,
            0x2 => Self::Back,
            0x3 => Self::Both,
            _ => return None,
        })
    }
}

/// Arguments for `BIND_CONN_TO_SESSION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindConnToSessionArgs {
    /// Existing session to associate with this connection.
    pub session_id: SessionId,
    /// Requested directions of RPC traffic.
    pub direction: ChannelDirFromClient,
    /// Whether the client requests RDMA mode.
    pub use_conn_in_rdma_mode: bool,
}

impl Encode for BindConnToSessionArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_fixed_opaque(&self.session_id);
        encoder.write_u32(self.direction.as_u32());
        encoder.write_bool(self.use_conn_in_rdma_mode);
        Ok(())
    }
}

/// Result of `BIND_CONN_TO_SESSION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindConnToSessionResult {
    /// Session to which the connection was bound.
    pub session_id: SessionId,
    /// Directions of RPC traffic accepted by the server.
    pub direction: ChannelDirFromServer,
    /// Whether RDMA mode was negotiated.
    pub use_conn_in_rdma_mode: bool,
}

/// Owner of open state and share reservations within a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenOwner {
    /// Identifier assigned when the client registered.
    pub client_id: u64,
    /// Client-selected opaque name distinguishing this owner from its peers.
    pub owner: Vec<u8>,
}

impl Encode for OpenOwner {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.client_id);
        encoder.write_opaque(&self.owner, NFS4_OPAQUE_LIMIT)
    }
}

/// NFSv4 OPEN create mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateMode {
    /// Create if needed and do not fail when the object already exists.
    Unchecked,
    /// Fail with `NFS4ERR_EXIST` when the object already exists.
    Guarded,
    /// Deprecated v4.0-style exclusive create verifier.
    Exclusive,
    /// v4.1 exclusive create verifier with attributes.
    Exclusive4_1,
}

impl CreateMode {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Unchecked => 0,
            Self::Guarded => 1,
            Self::Exclusive => 2,
            Self::Exclusive4_1 => 3,
        }
    }

    /// Converts a protocol discriminant into [`CreateMode`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Unchecked,
            1 => Self::Guarded,
            2 => Self::Exclusive,
            3 => Self::Exclusive4_1,
            _ => return None,
        })
    }
}

/// NFSv4 OPEN `openflag4` selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenType {
    /// Open an existing object.
    NoCreate,
    /// Create the object when needed.
    Create,
}

impl OpenType {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::NoCreate => 0,
            Self::Create => 1,
        }
    }

    /// Converts a protocol discriminant into [`OpenType`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::NoCreate,
            1 => Self::Create,
            _ => return None,
        })
    }
}

/// NFSv4 OPEN delegation type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenDelegationType {
    /// No delegation was granted.
    None,
    /// A read delegation was granted.
    Read,
    /// A write delegation was granted.
    Write,
    /// No delegation was granted, with v4.1 reason details.
    NoneExt,
}

impl OpenDelegationType {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Read => 1,
            Self::Write => 2,
            Self::NoneExt => 3,
        }
    }

    /// Converts a protocol discriminant into [`OpenDelegationType`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::None,
            1 => Self::Read,
            2 => Self::Write,
            3 => Self::NoneExt,
            _ => return None,
        })
    }
}

/// NFSv4 ACE used in ACLs and delegation permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsAce {
    /// Access control entry kind, such as allow, deny, audit or alarm.
    pub ace_type: u32,
    /// Inheritance, audit and principal-type flags.
    pub flag: u32,
    /// Permission bits to which this entry applies.
    pub access_mask: u32,
    /// Named principal or special identity such as `OWNER@` or `EVERYONE@`.
    pub who: String,
}

impl Decode for NfsAce {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            ace_type: decoder.read_u32()?,
            flag: decoder.read_u32()?,
            access_mask: decoder.read_u32()?,
            who: decoder.read_string(NFS4_OPAQUE_LIMIT)?,
        })
    }
}

/// Space limit returned with write delegations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfsSpaceLimit {
    /// Maximum file size in bytes permitted by the delegation.
    Size(u64),
    /// Allocation limit expressed as a block count and unit size.
    Blocks {
        /// Number of additional blocks the client may allocate.
        num_blocks: u32,
        /// Allocation unit in bytes.
        bytes_per_block: u32,
    },
}

impl Decode for NfsSpaceLimit {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        match decoder.read_u32()? {
            1 => Ok(Self::Size(decoder.read_u64()?)),
            2 => Ok(Self::Blocks {
                num_blocks: decoder.read_u32()?,
                bytes_per_block: decoder.read_u32()?,
            }),
            value => Err(crate::xdr::Error::InvalidDiscriminant {
                type_name: "limit_by4",
                value: value as i32,
            }),
        }
    }
}

/// Read delegation payload returned by OPEN or WANT_DELEGATION.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReadDelegation {
    /// Delegation stateid to use for delegated access and return.
    pub stateid: StateId,
    /// Whether the server is already recalling this delegation.
    pub recall: bool,
    /// Access rule for evaluating opens locally.
    pub permissions: NfsAce,
}

/// Write delegation payload returned by OPEN or WANT_DELEGATION.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWriteDelegation {
    /// Delegation stateid to use for delegated access and return.
    pub stateid: StateId,
    /// Whether the server is already recalling this delegation.
    pub recall: bool,
    /// Limit on writes the client can perform without consulting the server.
    pub space_limit: NfsSpaceLimit,
    /// Access rule for evaluating opens locally.
    pub permissions: NfsAce,
}

/// Reason why the server did not grant an OPEN delegation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhyNoDelegation {
    /// The client requested no delegation.
    NotWanted,
    /// Conflicting access prevents the grant.
    Contention,
    /// The server lacks resources for another delegation.
    Resource,
    /// The object type does not support delegation.
    NotSupportedFileType,
    /// The object type does not support a write delegation.
    WriteDelegationNotSupportedFileType,
    /// The server cannot upgrade the existing delegation.
    NotSupportedUpgrade,
    /// The server cannot downgrade the existing delegation.
    NotSupportedDowngrade,
    /// The client cancelled a pending request.
    Cancelled,
    /// The target is a directory requiring a directory delegation.
    IsDirectory,
    /// Unrecognized refusal reason, preserving its wire value.
    Unknown(u32),
}

impl WhyNoDelegation {
    /// Converts a protocol discriminant into [`WhyNoDelegation`].
    pub fn from_u32(value: u32) -> Self {
        match value {
            0 => Self::NotWanted,
            1 => Self::Contention,
            2 => Self::Resource,
            3 => Self::NotSupportedFileType,
            4 => Self::WriteDelegationNotSupportedFileType,
            5 => Self::NotSupportedUpgrade,
            6 => Self::NotSupportedDowngrade,
            7 => Self::Cancelled,
            8 => Self::IsDirectory,
            value => Self::Unknown(value),
        }
    }
}

/// Extended no-delegation payload returned by NFSv4.1+ servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenNoneDelegation {
    /// Reason the server declined to delegate.
    pub why: WhyNoDelegation,
    /// For contention, whether the server will offer a delegation later.
    pub server_will_push_deleg: Option<bool>,
    /// For resource exhaustion, whether the server will signal availability.
    pub server_will_signal_avail: Option<bool>,
}

/// Delegation returned by OPEN or WANT_DELEGATION.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenDelegation {
    /// The server granted no delegation and supplied no reason.
    None,
    /// The client may cache reads subject to recall.
    Read(OpenReadDelegation),
    /// The client may cache reads and writes within the granted space limit.
    Write(OpenWriteDelegation),
    /// The server declined delegation and supplied a reason.
    NoneExt(OpenNoneDelegation),
}

impl Decode for OpenDelegation {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        match decoder.read_u32()? {
            0 => Ok(Self::None),
            1 => Ok(Self::Read(OpenReadDelegation {
                stateid: StateId::decode(decoder)?,
                recall: bool::decode(decoder)?,
                permissions: NfsAce::decode(decoder)?,
            })),
            2 => Ok(Self::Write(OpenWriteDelegation {
                stateid: StateId::decode(decoder)?,
                recall: bool::decode(decoder)?,
                space_limit: NfsSpaceLimit::decode(decoder)?,
                permissions: NfsAce::decode(decoder)?,
            })),
            3 => {
                let why = WhyNoDelegation::from_u32(decoder.read_u32()?);
                let (server_will_push_deleg, server_will_signal_avail) = match why {
                    WhyNoDelegation::Contention => (Some(bool::decode(decoder)?), None),
                    WhyNoDelegation::Resource => (None, Some(bool::decode(decoder)?)),
                    _ => (None, None),
                };
                Ok(Self::NoneExt(OpenNoneDelegation {
                    why,
                    server_will_push_deleg,
                    server_will_signal_avail,
                }))
            }
            value => Err(crate::xdr::Error::InvalidDiscriminant {
                type_name: "open_delegation_type4",
                value: value as i32,
            }),
        }
    }
}

/// NFSv4 OPEN claim selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenClaimType {
    /// Ordinary OPEN by file name.
    Null,
    /// Reclaim previous open state after server restart.
    Previous,
    /// OPEN by current delegation and file name.
    DelegateCurrent,
    /// Reclaim previous delegation by file name.
    DelegatePrevious,
    /// Ordinary OPEN by current filehandle.
    FileHandle,
    /// OPEN by current delegation and current filehandle.
    DelegateCurrentFileHandle,
    /// Reclaim previous delegation by current filehandle.
    DelegatePreviousFileHandle,
}

impl OpenClaimType {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Null => 0,
            Self::Previous => 1,
            Self::DelegateCurrent => 2,
            Self::DelegatePrevious => 3,
            Self::FileHandle => 4,
            Self::DelegateCurrentFileHandle => 5,
            Self::DelegatePreviousFileHandle => 6,
        }
    }

    /// Converts a protocol discriminant into [`OpenClaimType`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Null,
            1 => Self::Previous,
            2 => Self::DelegateCurrent,
            3 => Self::DelegatePrevious,
            4 => Self::FileHandle,
            5 => Self::DelegateCurrentFileHandle,
            6 => Self::DelegatePreviousFileHandle,
            _ => return None,
        })
    }
}

/// NFSv4 byte-range lock type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockType {
    /// Shared read lock.
    Read,
    /// Exclusive write lock.
    Write,
    /// Blocking shared read lock.
    ReadBlocking,
    /// Blocking exclusive write lock.
    WriteBlocking,
}

impl LockType {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
            Self::ReadBlocking => 3,
            Self::WriteBlocking => 4,
        }
    }

    /// Converts a protocol discriminant into [`LockType`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            1 => Self::Read,
            2 => Self::Write,
            3 => Self::ReadBlocking,
            4 => Self::WriteBlocking,
            _ => return None,
        })
    }
}

/// NFSv4 byte-range lock owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockOwner {
    /// Client identifier associated with the lock owner.
    pub client_id: u64,
    /// Client-selected opaque name for this lock owner.
    pub owner: Vec<u8>,
}

impl Encode for LockOwner {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.client_id);
        encoder.write_opaque(&self.owner, NFS4_OPAQUE_LIMIT)
    }
}

impl Decode for LockOwner {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            client_id: decoder.read_u64()?,
            owner: decoder.read_opaque_vec(NFS4_OPAQUE_LIMIT)?,
        })
    }
}

/// NFSv4 `LOCK` owner selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Locker {
    /// First lock for this lock owner, transitioning from an OPEN stateid.
    New {
        /// Open owner's sequence number for the initial lock.
        open_seqid: u32,
        /// Open state from which to derive the lock.
        open_stateid: StateId,
        /// Initial sequence number for the lock owner.
        lock_seqid: u32,
        /// Identity to associate with the new lock state.
        lock_owner: LockOwner,
    },
    /// Existing lock owner identified by its lock stateid.
    Existing {
        /// State returned by a previous successful `LOCK` or `LOCKU`.
        lock_stateid: StateId,
        /// Next sequence number for this lock owner.
        lock_seqid: u32,
    },
}

impl Encode for Locker {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        match self {
            Self::New {
                open_seqid,
                open_stateid,
                lock_seqid,
                lock_owner,
            } => {
                encoder.write_bool(true);
                encoder.write_u32(*open_seqid);
                open_stateid.encode(encoder)?;
                encoder.write_u32(*lock_seqid);
                lock_owner.encode(encoder)
            }
            Self::Existing {
                lock_stateid,
                lock_seqid,
            } => {
                encoder.write_bool(false);
                lock_stateid.encode(encoder)?;
                encoder.write_u32(*lock_seqid);
                Ok(())
            }
        }
    }
}

/// Arguments for the NFSv4 `LOCK` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockArgs {
    /// Requested read or write lock and waiting behavior.
    pub lock_type: LockType,
    /// Whether this restores a previously held lock during recovery.
    pub reclaim: bool,
    /// First byte to lock, measured from the start of the file.
    pub offset: u64,
    /// Byte count, with `u64::MAX` extending through the end of the file.
    pub length: u64,
    /// Open or existing lock state authorizing this request.
    pub locker: Locker,
}

impl Encode for LockArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.lock_type.as_u32());
        encoder.write_bool(self.reclaim);
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        self.locker.encode(encoder)
    }
}

/// Arguments for the NFSv4 `LOCKT` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockTestArgs {
    /// Proposed lock mode to test for conflicts.
    pub lock_type: LockType,
    /// First byte of the range to test.
    pub offset: u64,
    /// Byte count, with `u64::MAX` selecting an open-ended range.
    pub length: u64,
    /// Owner on whose behalf to test the lock.
    pub owner: LockOwner,
}

impl Encode for LockTestArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.lock_type.as_u32());
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        self.owner.encode(encoder)
    }
}

/// Arguments for the NFSv4 `LOCKU` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockUnlockArgs {
    /// Mode of the lock being released.
    pub lock_type: LockType,
    /// Lock owner's sequence number for the unlock.
    pub seqid: u32,
    /// Current lock state to update.
    pub lock_stateid: StateId,
    /// First byte to unlock.
    pub offset: u64,
    /// Byte count, with `u64::MAX` selecting an open-ended range.
    pub length: u64,
}

impl Encode for LockUnlockArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.lock_type.as_u32());
        encoder.write_u32(self.seqid);
        self.lock_stateid.encode(encoder)?;
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        Ok(())
    }
}

/// Conflicting lock returned by `LOCK` or `LOCKT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockDenied {
    /// First byte of the reported conflicting lock.
    pub offset: u64,
    /// Length of the conflicting range in bytes, possibly `u64::MAX`.
    pub length: u64,
    /// Mode held by the conflicting owner.
    pub lock_type: LockType,
    /// Conflicting owner as reported by the server.
    pub owner: LockOwner,
}

impl Decode for LockDenied {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        let offset = decoder.read_u64()?;
        let length = decoder.read_u64()?;
        let raw_lock_type = decoder.read_u32()?;
        let lock_type =
            LockType::from_u32(raw_lock_type).ok_or(crate::xdr::Error::InvalidDiscriminant {
                type_name: "nfs_lock_type4",
                value: raw_lock_type as i32,
            })?;
        Ok(Self {
            offset,
            length,
            lock_type,
            owner: LockOwner::decode(decoder)?,
        })
    }
}

/// NFSv4.2 IO_ADVISE hint type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoAdviceType {
    /// Default access behavior.
    Normal,
    /// Sequential access from lower to higher offsets.
    Sequential,
    /// Sequential access from higher to lower offsets.
    SequentialBackwards,
    /// Random access.
    Random,
    /// Data will likely be needed.
    WillNeed,
    /// Data may be needed speculatively.
    WillNeedOpportunistic,
    /// Data will likely not be needed.
    DontNeed,
    /// Data will be used once.
    NoReuse,
    /// Data will likely be read.
    Read,
    /// Data will likely be written.
    Write,
    /// Data recently accessed locally remains important.
    InitProximity,
}

impl IoAdviceType {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Normal => 0,
            Self::Sequential => 1,
            Self::SequentialBackwards => 2,
            Self::Random => 3,
            Self::WillNeed => 4,
            Self::WillNeedOpportunistic => 5,
            Self::DontNeed => 6,
            Self::NoReuse => 7,
            Self::Read => 8,
            Self::Write => 9,
            Self::InitProximity => 10,
        }
    }

    /// Converts a protocol discriminant into [`IoAdviceType`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Normal,
            1 => Self::Sequential,
            2 => Self::SequentialBackwards,
            3 => Self::Random,
            4 => Self::WillNeed,
            5 => Self::WillNeedOpportunistic,
            6 => Self::DontNeed,
            7 => Self::NoReuse,
            8 => Self::Read,
            9 => Self::Write,
            10 => Self::InitProximity,
            _ => return None,
        })
    }
}

/// File creation policy and associated arguments for `OPEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenHow {
    /// Require an existing file.
    NoCreate,
    /// Allow an existing file or create one with the supplied attributes.
    Unchecked(Fattr),
    /// Create with these attributes only if the name is absent.
    Guarded(Fattr),
    /// Use a verifier to distinguish a replay from a name collision.
    Exclusive(Verifier),
    /// Use an exclusive verifier together with creation attributes in NFSv4.1 and later.
    ExclusiveWithAttrs {
        /// Replay verifier chosen by the creator.
        verifier: Verifier,
        /// Attributes requested when the server creates the file.
        attrs: Fattr,
    },
}

impl Encode for OpenHow {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        match self {
            Self::NoCreate => {
                encoder.write_u32(OpenType::NoCreate.as_u32());
            }
            Self::Unchecked(attrs) => {
                encoder.write_u32(OpenType::Create.as_u32());
                encoder.write_u32(CreateMode::Unchecked.as_u32());
                attrs.encode(encoder)?;
            }
            Self::Guarded(attrs) => {
                encoder.write_u32(OpenType::Create.as_u32());
                encoder.write_u32(CreateMode::Guarded.as_u32());
                attrs.encode(encoder)?;
            }
            Self::Exclusive(verifier) => {
                encoder.write_u32(OpenType::Create.as_u32());
                encoder.write_u32(CreateMode::Exclusive.as_u32());
                encoder.write_fixed_opaque(verifier);
            }
            Self::ExclusiveWithAttrs { verifier, attrs } => {
                encoder.write_u32(OpenType::Create.as_u32());
                encoder.write_u32(CreateMode::Exclusive4_1.as_u32());
                encoder.write_fixed_opaque(verifier);
                attrs.encode(encoder)?;
            }
        }
        Ok(())
    }
}

/// How `OPEN` identifies a file and relates it to previously held state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenClaim {
    /// Open a named child of the current directory.
    Null(String),
    /// Reclaim a previous open and report its prior delegation type.
    Previous(OpenDelegationType),
    /// Materialize an open performed under a current delegation.
    DelegateCurrent {
        /// Stateid of the delegation covering the open.
        delegate_stateid: StateId,
        /// Entry name relative to the current directory.
        file: String,
    },
    /// Claim a named open previously covered by a delegation.
    DelegatePrevious(String),
    /// Open the object selected by the current filehandle.
    CurrentFileHandle,
    /// Claim an open by filehandle under the supplied current delegation.
    DelegateCurrentFileHandle(StateId),
    /// Claim a previously delegated open by filehandle.
    DelegatePreviousFileHandle,
}

impl Encode for OpenClaim {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        match self {
            Self::Null(name) => {
                encoder.write_u32(OpenClaimType::Null.as_u32());
                encoder.write_name(name, NFS4_OPAQUE_LIMIT)?;
            }
            Self::Previous(delegation_type) => {
                encoder.write_u32(OpenClaimType::Previous.as_u32());
                encoder.write_u32(delegation_type.as_u32());
            }
            Self::DelegateCurrent {
                delegate_stateid,
                file,
            } => {
                encoder.write_u32(OpenClaimType::DelegateCurrent.as_u32());
                delegate_stateid.encode(encoder)?;
                encoder.write_name(file, NFS4_OPAQUE_LIMIT)?;
            }
            Self::DelegatePrevious(file) => {
                encoder.write_u32(OpenClaimType::DelegatePrevious.as_u32());
                encoder.write_name(file, NFS4_OPAQUE_LIMIT)?;
            }
            Self::CurrentFileHandle => {
                encoder.write_u32(OpenClaimType::FileHandle.as_u32());
            }
            Self::DelegateCurrentFileHandle(delegate_stateid) => {
                encoder.write_u32(OpenClaimType::DelegateCurrentFileHandle.as_u32());
                delegate_stateid.encode(encoder)?;
            }
            Self::DelegatePreviousFileHandle => {
                encoder.write_u32(OpenClaimType::DelegatePreviousFileHandle.as_u32());
            }
        }
        Ok(())
    }
}

/// Open ownership, share reservation and file selection for `OPEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenArgs {
    /// Open-owner sequence number used in NFSv4.0.
    pub seqid: u32,
    /// Requested access bits and optional delegation preferences.
    pub share_access: u32,
    /// Read or write access to deny to conflicting opens.
    pub share_deny: u32,
    /// Client and owner acquiring the share reservation.
    pub owner: OpenOwner,
    /// Creation policy for an absent or existing file.
    pub openhow: OpenHow,
    /// Name, filehandle or recovery claim selecting the target.
    pub claim: OpenClaim,
}

impl Encode for OpenArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.seqid);
        encoder.write_u32(self.share_access);
        encoder.write_u32(self.share_deny);
        self.owner.encode(encoder)?;
        self.openhow.encode(encoder)?;
        self.claim.encode(encoder)
    }
}

/// New open state, applied attributes and any granted delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenResult {
    /// Current stateid for the open, subject to confirmation in NFSv4.0.
    pub stateid: StateId,
    /// `OPEN4_RESULT_*` flags describing confirmation and locking behavior.
    pub result_flags: u32,
    /// Bitmap of creation attributes actually set by the server.
    pub attrset: Bitmap,
    /// Delegated access or the reason it was unavailable.
    pub delegation: OpenDelegation,
}

/// NFSv4 write stability requested or reported by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StableHow {
    /// Server may cache data without committing it to stable storage.
    Unstable,
    /// Server commits file data, but not necessarily metadata.
    DataSync,
    /// Server commits file data and metadata.
    FileSync,
}

impl StableHow {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Unstable => 0,
            Self::DataSync => 1,
            Self::FileSync => 2,
        }
    }

    /// Converts a protocol discriminant into [`StableHow`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Unstable,
            1 => Self::DataSync,
            2 => Self::FileSync,
            _ => return None,
        })
    }

    #[cfg(any(test, feature = "blocking", feature = "tokio"))]
    pub(crate) fn satisfies(self, requested: Self) -> bool {
        self >= requested
    }
}

/// Result of an NFSv4 WRITE operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteResult {
    /// Number of bytes written.
    pub count: u32,
    /// Stability level committed by the server.
    pub committed: StableHow,
    /// Server write verifier.
    pub verifier: Verifier,
}

/// Result of an NFSv4 COMMIT operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitResult {
    /// Server write verifier.
    pub verifier: Verifier,
}

/// NFSv4.2 SEEK content selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeekContent {
    /// Find data.
    Data,
    /// Find a hole.
    Hole,
}

impl SeekContent {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Data => NFS4_CONTENT_DATA,
            Self::Hole => NFS4_CONTENT_HOLE,
        }
    }

    /// Converts a protocol discriminant into [`SeekContent`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            NFS4_CONTENT_DATA => Self::Data,
            NFS4_CONTENT_HOLE => Self::Hole,
            _ => return None,
        })
    }
}

/// NFSv4.2 change attribute evolution classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeAttrType {
    /// Change values monotonically increase.
    MonotonicIncr,
    /// Change values are version counters.
    VersionCounter,
    /// Change values are version counters, without pNFS write preservation.
    VersionCounterNoPnfs,
    /// Change values are derived from `time_metadata`.
    TimeMetadata,
    /// The server does not define the evolution model.
    Undefined,
}

impl ChangeAttrType {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::MonotonicIncr => 0,
            Self::VersionCounter => 1,
            Self::VersionCounterNoPnfs => 2,
            Self::TimeMetadata => 3,
            Self::Undefined => 4,
        }
    }

    /// Converts a protocol discriminant into [`ChangeAttrType`].
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::MonotonicIncr,
            1 => Self::VersionCounter,
            2 => Self::VersionCounterNoPnfs,
            3 => Self::TimeMetadata,
            4 => Self::Undefined,
            _ => return None,
        })
    }
}

/// Result of an NFSv4.2 SEEK operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeekResult {
    /// Whether the server reached EOF before finding the requested content.
    pub eof: bool,
    /// Found offset, or EOF offset when `eof` is true.
    pub offset: u64,
}

impl SeekResult {
    /// Returns the found offset, or `None` when EOF was reached.
    pub fn found_offset(self) -> Option<u64> {
        (!self.eof).then_some(self.offset)
    }
}

/// Arguments for the NFSv4.2 `READ_PLUS` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadPlusArgs {
    /// Stateid authorizing the sparse read.
    pub stateid: StateId,
    /// First file byte to read.
    pub offset: u64,
    /// Requested range length in bytes.
    pub count: u32,
}

impl Encode for ReadPlusArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.stateid.encode(encoder)?;
        encoder.write_u64(self.offset);
        encoder.write_u32(self.count);
        Ok(())
    }
}

/// One content segment returned by `READ_PLUS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadPlusContent {
    /// A data segment with its file offset and payload.
    Data {
        /// Absolute file offset of the first data byte.
        offset: u64,
        /// File bytes starting at `offset`.
        data: Vec<u8>,
    },
    /// A hole segment with its file offset and length.
    Hole {
        /// Absolute byte offset of the hole.
        offset: u64,
        /// Logical hole length in bytes.
        length: u64,
    },
}

impl Decode for ReadPlusContent {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        match decoder.read_u32()? {
            NFS4_CONTENT_DATA => Ok(Self::Data {
                offset: decoder.read_u64()?,
                data: decoder.read_opaque_vec(NFS4_MAX_IO)?,
            }),
            NFS4_CONTENT_HOLE => Ok(Self::Hole {
                offset: decoder.read_u64()?,
                length: decoder.read_u64()?,
            }),
            value => Err(crate::xdr::Error::InvalidDiscriminant {
                type_name: "data_content4",
                value: value as i32,
            }),
        }
    }
}

/// Result of an NFSv4.2 `READ_PLUS` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPlusResult {
    /// Whether the returned segments reach the end of the file.
    pub eof: bool,
    /// File extents described as data or holes with absolute offsets.
    pub contents: Vec<ReadPlusContent>,
}

/// Arguments for the NFSv4.2 `IO_ADVISE` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoAdviseArgs {
    /// Stateid associated with the I/O hints.
    pub stateid: StateId,
    /// Starting file offset in bytes.
    pub offset: u64,
    /// Length in bytes, or zero to apply the hints to all data from `offset` onward.
    pub count: u64,
    /// Requested hints indexed by `IoAdviceType`.
    pub hints: Bitmap,
}

impl Encode for IoAdviseArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.stateid.encode(encoder)?;
        encoder.write_u64(self.offset);
        encoder.write_u64(self.count);
        self.hints.encode(encoder)
    }
}

/// Result of an NFSv4.2 `IO_ADVISE` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoAdviseResult {
    /// Subset of requested hints accepted by the server.
    pub hints: Bitmap,
}

/// Result of an NFSv4.2 `OFFLOAD_STATUS` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffloadStatusResult {
    /// Number of bytes processed so far.
    pub count: u64,
    /// Final operation status, or `None` while the offload remains in progress.
    pub complete: Option<Status>,
}

/// pNFS layout type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutType {
    /// NFSv4.1 file layout with stripe and data-server information.
    NfsV4_1Files,
    /// Object-based layout using the OSD-2 storage protocol.
    Osd2Objects,
    /// Block layout mapping file regions to volumes.
    BlockVolume,
    /// RFC 8435 flexible file layout.
    FlexFiles,
    /// RFC 8154 SCSI layout.
    Scsi,
    /// Unrecognized layout type, retaining its numeric value.
    Unknown(u32),
}

impl LayoutType {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::NfsV4_1Files => LAYOUT4_NFSV4_1_FILES,
            Self::Osd2Objects => LAYOUT4_OSD2_OBJECTS,
            Self::BlockVolume => LAYOUT4_BLOCK_VOLUME,
            Self::FlexFiles => LAYOUT4_FLEX_FILES,
            Self::Scsi => LAYOUT4_SCSI,
            Self::Unknown(value) => value,
        }
    }

    /// Converts a protocol discriminant into [`LayoutType`].
    pub fn from_u32(value: u32) -> Self {
        match value {
            LAYOUT4_NFSV4_1_FILES => Self::NfsV4_1Files,
            LAYOUT4_OSD2_OBJECTS => Self::Osd2Objects,
            LAYOUT4_BLOCK_VOLUME => Self::BlockVolume,
            LAYOUT4_FLEX_FILES => Self::FlexFiles,
            LAYOUT4_SCSI => Self::Scsi,
            value => Self::Unknown(value),
        }
    }
}

impl Encode for LayoutType {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.as_u32());
        Ok(())
    }
}

impl Decode for LayoutType {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self::from_u32(decoder.read_u32()?))
    }
}

/// pNFS layout I/O mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutIomode {
    /// Permit read access through the layout.
    Read,
    /// Permit both reads and writes through the layout.
    ReadWrite,
    /// Match layouts regardless of their granted access mode.
    Any,
    /// Unrecognized I/O mode, retaining its numeric value.
    Unknown(u32),
}

impl LayoutIomode {
    /// Returns the protocol discriminant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Read => LAYOUTIOMODE4_READ,
            Self::ReadWrite => LAYOUTIOMODE4_RW,
            Self::Any => LAYOUTIOMODE4_ANY,
            Self::Unknown(value) => value,
        }
    }

    /// Converts a protocol discriminant into [`LayoutIomode`].
    pub fn from_u32(value: u32) -> Self {
        match value {
            LAYOUTIOMODE4_READ => Self::Read,
            LAYOUTIOMODE4_RW => Self::ReadWrite,
            LAYOUTIOMODE4_ANY => Self::Any,
            value => Self::Unknown(value),
        }
    }
}

impl Encode for LayoutIomode {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.as_u32());
        Ok(())
    }
}

impl Decode for LayoutIomode {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self::from_u32(decoder.read_u32()?))
    }
}

/// Opaque layout-type-specific content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutContent {
    /// Layout driver that defines the body encoding.
    pub layout_type: LayoutType,
    /// Opaque layout mapping encoded for the selected driver.
    pub body: Vec<u8>,
}

impl Encode for LayoutContent {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.layout_type.encode(encoder)?;
        encoder.write_opaque(&self.body, NFS4_MAX_IO)
    }
}

impl Decode for LayoutContent {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            layout_type: LayoutType::decode(decoder)?,
            body: decoder.read_opaque_vec(NFS4_MAX_IO)?,
        })
    }
}

/// pNFS layout extent returned by `LAYOUTGET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// First file byte covered by this segment.
    pub offset: u64,
    /// Segment length in bytes, with `u64::MAX` indicating an open-ended range.
    pub length: u64,
    /// I/O permitted on the data servers for this segment.
    pub iomode: LayoutIomode,
    /// Layout-specific mapping from file offsets to storage.
    pub content: LayoutContent,
}

impl Encode for Layout {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        self.iomode.encode(encoder)?;
        self.content.encode(encoder)
    }
}

impl Decode for Layout {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            offset: decoder.read_u64()?,
            length: decoder.read_u64()?,
            iomode: LayoutIomode::decode(decoder)?,
            content: LayoutContent::decode(decoder)?,
        })
    }
}

/// pNFS device address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAddr {
    /// Layout driver that defines the device address encoding.
    pub layout_type: LayoutType,
    /// Opaque description of data-server addresses or storage topology.
    pub body: Vec<u8>,
}

impl Decode for DeviceAddr {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            layout_type: LayoutType::decode(decoder)?,
            body: decoder.read_opaque_vec(NFS4_MAX_IO)?,
        })
    }
}

/// Opaque layout update sent by `LAYOUTCOMMIT` and `LAYOUTSTATS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutUpdate {
    /// Layout driver that defines the update format.
    pub layout_type: LayoutType,
    /// Layout-specific information to report to the metadata server.
    pub body: Vec<u8>,
}

impl Encode for LayoutUpdate {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.layout_type.encode(encoder)?;
        encoder.write_opaque(&self.body, NFS4_MAX_IO)
    }
}

/// `GET_DIR_DELEGATION` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDirDelegationArgs {
    /// Whether the server should notify the client when a delegation becomes available.
    pub signal_deleg_avail: bool,
    /// Directory change notifications requested by the client.
    pub notification_types: Bitmap,
    /// Requested delay for reporting child attribute changes, zero for immediate notification.
    pub child_attr_delay: NfsTime,
    /// Requested delay for reporting directory attribute changes, zero for immediate
    /// notification.
    pub dir_attr_delay: NfsTime,
    /// Child attributes for which the client requests updates.
    pub child_attributes: Bitmap,
    /// Directory attributes for which the client requests updates.
    pub dir_attributes: Bitmap,
}

impl Encode for GetDirDelegationArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_bool(self.signal_deleg_avail);
        self.notification_types.encode(encoder)?;
        self.child_attr_delay.encode(encoder)?;
        self.dir_attr_delay.encode(encoder)?;
        self.child_attributes.encode(encoder)?;
        self.dir_attributes.encode(encoder)
    }
}

/// `GET_DIR_DELEGATION` successful or non-fatal result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetDirDelegationResult {
    /// The client may cache the directory under the following notification agreement.
    Granted {
        /// Verifier for directory cookies associated with this delegation.
        cookieverf: Verifier,
        /// Delegation identifier used for recalls and returns.
        stateid: StateId,
        /// Directory change notification types the server agreed to send.
        notification: Bitmap,
        /// Child attributes covered by the notification agreement.
        child_attributes: Bitmap,
        /// Directory attributes covered by the notification agreement.
        dir_attributes: Bitmap,
    },
    /// The request succeeded but the server could not grant a delegation.
    Unavailable {
        /// Whether the server will notify the client when a grant becomes possible.
        will_signal_deleg_avail: bool,
    },
}

/// `GETDEVICEINFO` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDeviceInfoArgs {
    /// Device identifier obtained from a layout or device list.
    pub device_id: DeviceId,
    /// Layout format used to interpret the device.
    pub layout_type: LayoutType,
    /// Maximum encoded response size in bytes.
    pub max_count: u32,
    /// Requested change or deletion notifications for this device.
    pub notify_types: Bitmap,
}

impl Encode for GetDeviceInfoArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.device_id.encode(encoder)?;
        self.layout_type.encode(encoder)?;
        encoder.write_u32(self.max_count);
        self.notify_types.encode(encoder)
    }
}

/// `GETDEVICEINFO` successful result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDeviceInfoResult {
    /// Device addressing information in the requested layout format.
    pub device_addr: DeviceAddr,
    /// Device notifications enabled by the server.
    pub notification: Bitmap,
}

/// `GETDEVICELIST` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDeviceListArgs {
    /// Restrict the listing to devices of this layout type.
    pub layout_type: LayoutType,
    /// Maximum number of device identifiers to return.
    pub max_devices: u32,
    /// Opaque position from the preceding reply, zero for the first page.
    pub cookie: u64,
    /// Verifier paired with the cookie, initially all zeroes.
    pub cookieverf: Verifier,
}

impl Encode for GetDeviceListArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.layout_type.encode(encoder)?;
        encoder.write_u32(self.max_devices);
        encoder.write_u64(self.cookie);
        encoder.write_fixed_opaque(&self.cookieverf);
        Ok(())
    }
}

/// `GETDEVICELIST` successful result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDeviceListResult {
    /// Position to pass to the next request.
    pub cookie: u64,
    /// Verifier to send with the returned position.
    pub cookieverf: Verifier,
    /// Device identifiers in this page, resolvable with `GETDEVICEINFO`.
    pub device_ids: Vec<DeviceId>,
    /// Whether this page completes the listing.
    pub eof: bool,
}

/// `LAYOUTCOMMIT` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutCommitArgs {
    /// First file byte covered by the commit.
    pub offset: u64,
    /// Range length in bytes.
    pub length: u64,
    /// Whether the operation reclaims layout updates during recovery.
    pub reclaim: bool,
    /// Layout state authorizing this commit.
    pub stateid: StateId,
    /// Offset of the last byte written, when reported by the client.
    pub last_write_offset: Option<u64>,
    /// Modification time suggested to the metadata server.
    pub time_modify: Option<NfsTime>,
    /// Mapping-specific information about the changes to commit.
    pub layout_update: LayoutUpdate,
}

impl Encode for LayoutCommitArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        encoder.write_bool(self.reclaim);
        self.stateid.encode(encoder)?;
        encoder.write_optional(self.last_write_offset.as_ref())?;
        encoder.write_optional(self.time_modify.as_ref())?;
        self.layout_update.encode(encoder)
    }
}

/// `LAYOUTCOMMIT` successful result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutCommitResult {
    /// New file length in bytes when reported by the metadata server.
    pub new_size: Option<u64>,
}

/// `LAYOUTGET` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutGetArgs {
    /// Whether the client requests a callback if a layout becomes available later.
    pub signal_layout_avail: bool,
    /// Requested storage mapping format.
    pub layout_type: LayoutType,
    /// Required access mode for the returned segments.
    pub iomode: LayoutIomode,
    /// First byte of the requested file range.
    pub offset: u64,
    /// Requested byte count, with `u64::MAX` indicating an open-ended range.
    pub length: u64,
    /// Smallest acceptable coverage in bytes starting at `offset`.
    pub min_length: u64,
    /// Open, lock, delegation or existing layout state supporting this request.
    pub stateid: StateId,
    /// Maximum encoded layout response size in bytes.
    pub max_count: u32,
}

impl Encode for LayoutGetArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_bool(self.signal_layout_avail);
        self.layout_type.encode(encoder)?;
        self.iomode.encode(encoder)?;
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        encoder.write_u64(self.min_length);
        self.stateid.encode(encoder)?;
        encoder.write_u32(self.max_count);
        Ok(())
    }
}

/// `LAYOUTGET` successful result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutGetResult {
    /// Whether the layout must be returned on the last close.
    pub return_on_close: bool,
    /// Updated layout stateid to use for subsequent operations.
    pub stateid: StateId,
    /// Segments granted by the metadata server.
    pub layouts: Vec<Layout>,
}

/// File-specific `LAYOUTRETURN` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutReturnFile {
    /// First byte of the file range being returned.
    pub offset: u64,
    /// Number of bytes to return, possibly `u64::MAX` for an open-ended range.
    pub length: u64,
    /// Current stateid for the layout being returned.
    pub stateid: StateId,
    /// Opaque return data defined by the layout type.
    pub body: Vec<u8>,
}

impl Encode for LayoutReturnFile {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        self.stateid.encode(encoder)?;
        encoder.write_opaque(&self.body, NFS4_MAX_IO)
    }
}

/// `LAYOUTRETURN` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutReturn {
    /// Return the indicated range of the current file.
    File(LayoutReturnFile),
    /// Return matching layouts on the filesystem of the current filehandle.
    Fsid,
    /// Return matching layouts on all filesystems for this client.
    All,
}

impl Encode for LayoutReturn {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        match self {
            Self::File(file) => {
                encoder.write_u32(LAYOUTRETURN4_FILE);
                file.encode(encoder)
            }
            Self::Fsid => {
                encoder.write_u32(LAYOUTRETURN4_FSID);
                Ok(())
            }
            Self::All => {
                encoder.write_u32(LAYOUTRETURN4_ALL);
                Ok(())
            }
        }
    }
}

/// `LAYOUTRETURN` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutReturnArgs {
    /// Whether the client is returning layout state during recovery.
    pub reclaim: bool,
    /// Layout format being returned.
    pub layout_type: LayoutType,
    /// Select layouts by access mode or match any mode.
    pub iomode: LayoutIomode,
    /// Scope and optional file range of the return.
    pub layout_return: LayoutReturn,
}

impl Encode for LayoutReturnArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_bool(self.reclaim);
        self.layout_type.encode(encoder)?;
        self.iomode.encode(encoder)?;
        self.layout_return.encode(encoder)
    }
}

/// `LAYOUTRETURN` successful result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutReturnResult {
    /// Updated stateid if the client retains a layout on the file.
    pub stateid: Option<StateId>,
}

/// `SET_SSV` arguments.
#[derive(Clone, PartialEq, Eq)]
pub struct SetSsvArgs {
    /// Random contribution to combine with the current shared secret.
    pub ssv: Vec<u8>,
    /// Authentication code covering the request's `SEQUENCE` arguments.
    pub digest: Vec<u8>,
}

impl std::fmt::Debug for SetSsvArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetSsvArgs(redacted)")
    }
}
#[cfg(feature = "ssv")]
impl Drop for SetSsvArgs {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ssv.zeroize();
    }
}
impl Encode for SetSsvArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_opaque(&self.ssv, NFS4_OPAQUE_LIMIT)?;
        encoder.write_opaque(&self.digest, NFS4_OPAQUE_LIMIT)
    }
}

/// `SET_SSV` successful result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetSsvResult {
    /// Server authentication code covering the `SEQUENCE` reply.
    pub digest: Vec<u8>,
}

/// `WANT_DELEGATION` claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationClaim {
    /// Request a delegation for the current filehandle.
    FileHandle,
    /// Reclaim a delegation of the indicated type after server restart.
    Previous(OpenDelegationType),
    /// Claim a previous delegation for the current filehandle.
    DelegPrevFileHandle,
}

impl Encode for DelegationClaim {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        match self {
            Self::FileHandle => {
                encoder.write_u32(OpenClaimType::FileHandle.as_u32());
            }
            Self::Previous(delegation_type) => {
                encoder.write_u32(OpenClaimType::Previous.as_u32());
                encoder.write_u32(delegation_type.as_u32());
            }
            Self::DelegPrevFileHandle => {
                encoder.write_u32(OpenClaimType::DelegatePreviousFileHandle.as_u32());
            }
        }
        Ok(())
    }
}

/// `WANT_DELEGATION` arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WantDelegationArgs {
    /// Delegation preference and notification bits from `OPEN4_SHARE_ACCESS_WANT_*`.
    pub want: u32,
    /// File selection and any previous delegation claim.
    pub claim: DelegationClaim,
}

impl Encode for WantDelegationArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.want);
        self.claim.encode(encoder)
    }
}

/// pNFS device error entry used by `LAYOUTERROR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceError {
    /// Identifier of the storage device that failed.
    pub device_id: DeviceId,
    /// Protocol error associated with the failed operation.
    pub status: Status,
    /// Operation attempted on the device.
    pub opnum: OpCode,
}

impl Encode for DeviceError {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.device_id.encode(encoder)?;
        encoder.write_u32(self.status.as_u32());
        encoder.write_u32(self.opnum.as_u32());
        Ok(())
    }
}

/// `LAYOUTERROR` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutErrorArgs {
    /// First byte affected by the reported errors.
    pub offset: u64,
    /// Length of the affected file range in bytes.
    pub length: u64,
    /// Layout state associated with the failed I/O.
    pub stateid: StateId,
    /// Failures grouped by affected device and operation.
    pub errors: Vec<DeviceError>,
}

impl Encode for LayoutErrorArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        self.stateid.encode(encoder)?;
        encoder.write_array(&self.errors, NFS4_MAX_LAYOUT_ERRORS)
    }
}

/// I/O counters reported by `LAYOUTSTATS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoInfo {
    /// Number of completed I/O operations.
    pub count: u64,
    /// Total number of bytes transferred by those operations.
    pub bytes: u64,
}

impl Encode for IoInfo {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.count);
        encoder.write_u64(self.bytes);
        Ok(())
    }
}

/// `LAYOUTSTATS` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutStatsArgs {
    /// Starting byte of the file region covered by the statistics.
    pub offset: u64,
    /// Length in bytes of the reported file region.
    pub length: u64,
    /// Layout identifier for the measured I/O.
    pub stateid: StateId,
    /// Read operation and byte counts.
    pub read: IoInfo,
    /// Write operation and byte counts.
    pub write: IoInfo,
    /// Data device to which these measurements apply.
    pub device_id: DeviceId,
    /// Additional statistics defined by the layout driver.
    pub layout_update: LayoutUpdate,
}

impl Encode for LayoutStatsArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.offset);
        encoder.write_u64(self.length);
        self.stateid.encode(encoder)?;
        self.read.encode(encoder)?;
        self.write.encode(encoder)?;
        self.device_id.encode(encoder)?;
        self.layout_update.encode(encoder)
    }
}

/// Server location used by NFSv4.2 copy offload operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetLoc {
    /// Server identified by its network name.
    Name(String),
    /// Server location expressed as a URL.
    Url(String),
    /// Server endpoint expressed as an RPC universal address.
    NetAddr {
        /// RPC network identifier such as `tcp`.
        netid: String,
        /// Universal address in the selected transport's format.
        addr: String,
    },
}

impl Encode for NetLoc {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        match self {
            Self::Name(name) => {
                encoder.write_u32(1);
                encoder.write_string(name, NFS4_OPAQUE_LIMIT)
            }
            Self::Url(url) => {
                encoder.write_u32(2);
                encoder.write_string(url, NFS4_OPAQUE_LIMIT)
            }
            Self::NetAddr { netid, addr } => {
                encoder.write_u32(3);
                encoder.write_string(netid, NFS4_OPAQUE_LIMIT)?;
                encoder.write_string(addr, NFS4_OPAQUE_LIMIT)
            }
        }
    }
}

impl Decode for NetLoc {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        match decoder.read_u32()? {
            1 => Ok(Self::Name(decoder.read_string(NFS4_OPAQUE_LIMIT)?)),
            2 => Ok(Self::Url(decoder.read_string(NFS4_OPAQUE_LIMIT)?)),
            3 => Ok(Self::NetAddr {
                netid: decoder.read_string(NFS4_OPAQUE_LIMIT)?,
                addr: decoder.read_string(NFS4_OPAQUE_LIMIT)?,
            }),
            value => Err(crate::xdr::Error::InvalidDiscriminant {
                type_name: "netloc_type4",
                value: value as i32,
            }),
        }
    }
}

/// Application data block used by `WRITE_SAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDataBlock {
    /// File byte offset of the first block.
    pub offset: u64,
    /// Length of each generated block in bytes.
    pub block_size: u64,
    /// Number of consecutive blocks to generate.
    pub block_count: u64,
    /// Byte position of the number within each block, or `u64::MAX` to omit it.
    pub block_number_offset: u64,
    /// Number assigned to the first block, incremented for subsequent blocks.
    pub block_number: u32,
    /// Byte position of the pattern within each block, or `u64::MAX` to omit it.
    pub pattern_offset: u64,
    /// Bytes to repeat in every generated block.
    pub pattern: Vec<u8>,
}

impl Encode for AppDataBlock {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u64(self.offset);
        encoder.write_u64(self.block_size);
        encoder.write_u64(self.block_count);
        encoder.write_u64(self.block_number_offset);
        encoder.write_u32(self.block_number);
        encoder.write_u64(self.pattern_offset);
        encoder.write_opaque(&self.pattern, NFS4_MAX_IO)
    }
}

/// Shared write response used by `COPY` and `WRITE_SAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteResponse {
    /// Stateid for tracking an asynchronous offload, absent for synchronous completion.
    pub callback_id: Option<StateId>,
    /// Bytes written when the response was issued.
    pub count: u64,
    /// Durability level actually achieved by the server.
    pub committed: StableHow,
    /// Write verifier used to detect loss of unstable data across restarts.
    pub verifier: Verifier,
}

impl Decode for WriteResponse {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        let callback_ids = decoder.read_array::<StateId>(1)?;
        let count = decoder.read_u64()?;
        let raw_committed = decoder.read_u32()?;
        let committed =
            StableHow::from_u32(raw_committed).ok_or(crate::xdr::Error::InvalidDiscriminant {
                type_name: "stable_how4",
                value: raw_committed as i32,
            })?;
        Ok(Self {
            callback_id: callback_ids.into_iter().next(),
            count,
            committed,
            verifier: decode_verifier(decoder)?,
        })
    }
}

/// COPY requirements returned by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyRequirements {
    /// Whether the server can copy bytes in consecutive order.
    pub consecutive: bool,
    /// Whether the server can complete the copy before replying.
    pub synchronous: bool,
}

impl Decode for CopyRequirements {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            consecutive: bool::decode(decoder)?,
            synchronous: bool::decode(decoder)?,
        })
    }
}

/// Arguments for the NFSv4.2 `COPY` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyArgs {
    /// Source read state or the inter-server authorization from `COPY_NOTIFY`.
    pub src_stateid: StateId,
    /// Stateid authorizing writes to the destination.
    pub dst_stateid: StateId,
    /// First source byte to copy.
    pub src_offset: u64,
    /// First destination byte to overwrite.
    pub dst_offset: u64,
    /// Byte count, or zero to copy through source EOF.
    pub count: u64,
    /// Require copying in ascending byte order.
    pub consecutive: bool,
    /// Require the server to finish copying before returning.
    pub synchronous: bool,
    /// Source locations from `COPY_NOTIFY`, empty for a same-server copy.
    pub source_servers: Vec<NetLoc>,
}

impl Encode for CopyArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.src_stateid.encode(encoder)?;
        self.dst_stateid.encode(encoder)?;
        encoder.write_u64(self.src_offset);
        encoder.write_u64(self.dst_offset);
        encoder.write_u64(self.count);
        encoder.write_bool(self.consecutive);
        encoder.write_bool(self.synchronous);
        encoder.write_array(&self.source_servers, NFS4_MAX_NETLOCATIONS)
    }
}

/// Result of the NFSv4.2 `COPY` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyResult {
    /// Write progress and durability on success, absent for `OffloadNoReqs`.
    pub response: Option<WriteResponse>,
    /// Ordering and completion modes reported on success or `OffloadNoReqs`.
    pub requirements: Option<CopyRequirements>,
}

/// Arguments for the NFSv4.2 `COPY_NOTIFY` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyNotifyArgs {
    /// Source state authorizing the destination server to read.
    pub src_stateid: StateId,
    /// Server that will issue reads for the inter-server copy.
    pub destination_server: NetLoc,
}

impl Encode for CopyNotifyArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.src_stateid.encode(encoder)?;
        self.destination_server.encode(encoder)
    }
}

/// Result of the NFSv4.2 `COPY_NOTIFY` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyNotifyResult {
    /// Duration for which the destination may use this authorization.
    pub lease_time: NfsTime,
    /// Authorization to pass as the source stateid of `COPY`.
    pub stateid: StateId,
    /// Source endpoints the destination may contact.
    pub source_servers: Vec<NetLoc>,
}

/// Arguments for the NFSv4.2 `WRITE_SAME` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteSameArgs {
    /// Stateid authorizing writes to the current file.
    pub stateid: StateId,
    /// Requested durability for the generated data.
    pub stable: StableHow,
    /// Pattern and placement of the blocks to write.
    pub block: AppDataBlock,
}

impl Encode for WriteSameArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.stateid.encode(encoder)?;
        encoder.write_u32(self.stable.as_u32());
        self.block.encode(encoder)
    }
}

/// Arguments for the NFSv4.2 `CLONE` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloneArgs {
    /// Stateid authorizing reads from the saved source file.
    pub src_stateid: StateId,
    /// Stateid authorizing writes to the current destination file.
    pub dst_stateid: StateId,
    /// Byte offset at which the source extent begins.
    pub src_offset: u64,
    /// Byte offset at which the replacement extent begins.
    pub dst_offset: u64,
    /// Length in bytes, or zero to clone through source EOF.
    pub count: u64,
}

impl Encode for CloneArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.src_stateid.encode(encoder)?;
        self.dst_stateid.encode(encoder)?;
        encoder.write_u64(self.src_offset);
        encoder.write_u64(self.dst_offset);
        encoder.write_u64(self.count);
        Ok(())
    }
}

/// Object type for raw NFSv4 CREATE operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateKind {
    /// Create an empty directory.
    Directory,
    /// Create a symbolic link containing the supplied target path.
    Symlink(String),
    /// Create a block device node.
    BlockDevice {
        /// Major device number identifying the driver.
        major: u32,
        /// Minor device number identifying the device.
        minor: u32,
    },
    /// Create a character device node.
    CharacterDevice {
        /// Major device number identifying the driver.
        major: u32,
        /// Minor device number identifying the device.
        minor: u32,
    },
    /// Create a socket node.
    Socket,
    /// Create a named pipe.
    Fifo,
}

impl Encode for CreateKind {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        match self {
            Self::Directory => {
                encoder.write_u32(NF4DIR);
            }
            Self::Symlink(target) => {
                encoder.write_u32(NF4LNK);
                encoder.write_path(target, 4096)?;
            }
            Self::BlockDevice { major, minor } => {
                encoder.write_u32(NF4BLK);
                encoder.write_u32(*major);
                encoder.write_u32(*minor);
            }
            Self::CharacterDevice { major, minor } => {
                encoder.write_u32(NF4CHR);
                encoder.write_u32(*major);
                encoder.write_u32(*minor);
            }
            Self::Socket => {
                encoder.write_u32(NF4SOCK);
            }
            Self::Fifo => {
                encoder.write_u32(NF4FIFO);
            }
        }
        Ok(())
    }
}

/// Arguments to create a non-regular object in the current directory. Use `OPEN` to create a
/// regular file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateArgs {
    /// Object type and any type-specific parameters.
    pub kind: CreateKind,
    /// New directory entry name, a single path component.
    pub name: String,
    /// Initial attributes such as mode or ownership.
    pub attrs: Fattr,
}

impl Encode for CreateArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        self.kind.encode(encoder)?;
        encoder.write_name(&self.name, NFS4_OPAQUE_LIMIT)?;
        self.attrs.encode(encoder)
    }
}

/// Atomic existence condition for an NFSv4.2 SETXATTR request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SetXattrOption {
    /// Create a new key or overwrite its current value.
    Either = 0,
    /// Fail with [`Status::Exist`] if the key already exists.
    Create = 1,
    /// Fail with [`Status::NoXattr`] if the key is absent.
    Replace = 2,
}

/// File change indicators returned by SETXATTR and REMOVEXATTR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XattrChange {
    /// Whether the server sampled both values atomically with the modification.
    pub atomic: bool,
    /// File change indicator before the operation.
    pub before: u64,
    /// File change indicator after the operation.
    pub after: u64,
}

/// One page of extended attribute keys. Keys do not include a namespace prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XattrPage {
    /// Opaque continuation token to send with the next LISTXATTRS request.
    pub cookie: u64,
    /// User attribute keys in server traversal order.
    pub names: Vec<Vec<u8>>,
    /// Whether the server has returned the last key.
    pub eof: bool,
}

/// One step in a `COMPOUND` request. Steps share a current and a saved filehandle, both initially
/// unset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// Register an NFSv4.0 client and its callback address.
    SetClientId(SetClientIdArgs),
    /// Confirm a provisional NFSv4.0 client identifier.
    SetClientIdConfirm(SetClientIdConfirmArgs),
    /// Negotiate client identity and server roles before session creation.
    ExchangeId(ExchangeIdArgs),
    /// Request `SP4_MACH_CRED` using an integrity- or privacy-protected GSS call.
    ExchangeIdMachineCredentials(ExchangeIdArgs, StateProtectOps),
    /// Encode an `SP4_SSV` proposal. The high-level clients use this with the `ssv` feature.
    ExchangeIdSsv(ExchangeIdArgs, SsvParameters),
    /// Establish a session and negotiate its channel limits.
    CreateSession(CreateSessionArgs),
    /// Change callback program and security settings for the backchannel.
    BackchannelCtl(BackchannelCtlArgs),
    /// Associate the current connection with an existing session.
    BindConnToSession(BindConnToSessionArgs),
    /// Release a session and its slot table.
    DestroySession(SessionId),
    /// Release a client identifier after its state and sessions are gone.
    DestroyClientId(u64),
    /// Report completion of state recovery.
    ReclaimComplete {
        /// Restrict completion to the current filesystem when true, or finish recovery for all
        /// filesystems when false.
        one_fs: bool,
    },
    /// Sequence a session request and manage slot replay.
    Sequence(SequenceArgs),
    /// Select the root of the server's NFSv4 namespace.
    PutRootFh,
    /// Select the server's public filehandle.
    PutPubFh,
    /// Set the current filehandle to a supplied opaque handle.
    PutFh(FileHandle),
    /// Select a child by a single directory entry name.
    Lookup(String),
    /// Select the parent of the current directory.
    Lookupp,
    /// Check selected access rights for the current object.
    Access(u32),
    /// Discover permitted security flavors for a named child.
    SecInfo(String),
    /// Discover security flavors for the current object or its parent.
    SecInfoNoName(SecInfoStyle),
    /// Dispose of unreclaimed delegations for a client identifier.
    DelegPurge(u64),
    /// Return a delegation identified by its stateid.
    DelegReturn(StateId),
    /// Continue only if at least one supplied attribute differs.
    NVerify(Fattr),
    /// Open or create a regular file and establish share reservations.
    Open(OpenArgs),
    /// Select the current object's named attribute directory.
    OpenAttr {
        /// Create the attribute directory if absent and permitted.
        create_dir: bool,
    },
    /// Confirm an NFSv4.0 open owner.
    OpenConfirm {
        /// Unconfirmed stateid received from `OPEN`.
        stateid: StateId,
        /// Next sequence number for the open owner.
        seqid: u32,
    },
    /// Release an open state and its share reservation.
    Close {
        /// Open-owner sequence number for the close.
        seqid: u32,
        /// Current open state to release.
        stateid: StateId,
    },
    /// Acquire a byte-range lock.
    Lock(LockArgs),
    /// Test a byte-range lock for conflicts without acquiring it.
    LockTest(LockTestArgs),
    /// Release a byte-range lock.
    LockUnlock(LockUnlockArgs),
    /// Reduce an existing open's share access or deny modes.
    OpenDowngrade {
        /// Open-owner sequence number for this change.
        seqid: u32,
        /// Open state whose reservation is being reduced.
        stateid: StateId,
        /// Remaining read and write access bits.
        share_access: u32,
        /// Remaining share-deny bits.
        share_deny: u32,
    },
    /// Release server resources for an unused state identifier.
    FreeStateId(StateId),
    /// Check the validity of a list of state identifiers.
    TestStateIds(Vec<StateId>),
    /// Request delegation of a directory and change notifications.
    GetDirDelegation(GetDirDelegationArgs),
    /// Resolve a pNFS device identifier to layout-specific addressing information.
    GetDeviceInfo(GetDeviceInfoArgs),
    /// Enumerate devices for the selected layout type.
    GetDeviceList(GetDeviceListArgs),
    /// Report file changes made through a pNFS layout.
    LayoutCommit(LayoutCommitArgs),
    /// Request a pNFS layout for a file range.
    LayoutGet(LayoutGetArgs),
    /// Relinquish matching pNFS layouts or layout segments.
    LayoutReturn(LayoutReturnArgs),
    /// Update the shared secret used for state protection.
    SetSsv(SetSsvArgs),
    /// Request a delegation independently of an open.
    WantDelegation(WantDelegationArgs),
    /// Retrieve the current filehandle.
    GetFh,
    /// Read the attributes selected by a bitmap.
    GetAttr(Bitmap),
    /// Update selected attributes of the current object.
    SetAttr {
        /// State used to authorize the attribute update.
        stateid: StateId,
        /// Requested changes in attribute-number order.
        attrs: Fattr,
    },
    /// Read a byte range from the current file.
    Read {
        /// Stateid authorizing the read.
        stateid: StateId,
        /// First file byte to read.
        offset: u64,
        /// Maximum number of bytes requested.
        count: u32,
    },
    /// Write bytes with the requested stability level.
    Write {
        /// Stateid authorizing the write.
        stateid: StateId,
        /// First file byte to overwrite.
        offset: u64,
        /// Requested write durability.
        stable: StableHow,
        /// Bytes to place at the given offset.
        data: Vec<u8>,
    },
    /// Reserve storage for a byte range.
    Allocate {
        /// Stateid authorizing allocation.
        stateid: StateId,
        /// First file byte for which to reserve space.
        offset: u64,
        /// Number of bytes to reserve.
        length: u64,
    },
    /// Release storage backing a byte range.
    Deallocate {
        /// Stateid authorizing deallocation.
        stateid: StateId,
        /// First byte of the range to deallocate.
        offset: u64,
        /// Number of bytes to deallocate.
        length: u64,
    },
    /// Provide hints about expected I/O patterns.
    IoAdvise(IoAdviseArgs),
    /// Copy a file range on or between servers.
    Copy(CopyArgs),
    /// Authorize a destination server to read from a copy source.
    CopyNotify(CopyNotifyArgs),
    /// Report pNFS data-server errors to the metadata server.
    LayoutError(LayoutErrorArgs),
    /// Report pNFS I/O statistics to the metadata server.
    LayoutStats(LayoutStatsArgs),
    /// Request cancellation of an asynchronous offload.
    OffloadCancel(StateId),
    /// Poll an asynchronous offload for progress and completion.
    OffloadStatus(StateId),
    /// Read a byte range as data and sparse hole segments.
    ReadPlus(ReadPlusArgs),
    /// Locate the next data or hole extent.
    Seek {
        /// Stateid authorizing the search.
        stateid: StateId,
        /// First byte from which to search.
        offset: u64,
        /// Whether to search for data or a hole.
        what: SeekContent,
    },
    /// Clone a file range atomically within a filesystem.
    Clone(CloneArgs),
    /// Read an extended attribute by its unprefixed key.
    GetXattr(Vec<u8>),
    /// Atomically create or replace one extended attribute.
    SetXattr {
        /// Required prior state of the key.
        option: SetXattrOption,
        /// Unprefixed user key.
        key: Vec<u8>,
        /// Complete binary attribute value.
        value: Vec<u8>,
    },
    /// Enumerate user keys on the current file or directory.
    ListXattrs {
        /// Zero for the first page, then the last returned cookie.
        cookie: u64,
        /// Maximum encoded success payload size, including XDR overhead.
        max_count: u32,
    },
    /// Remove the given unprefixed user key.
    RemoveXattr(Vec<u8>),
    /// Write a sequence of patterned blocks.
    WriteSame(WriteSameArgs),
    /// Flush previously unstable writes to persistent storage.
    Commit {
        /// First byte to flush to persistent storage.
        offset: u64,
        /// Number of bytes to flush, or zero for all bytes from the offset onward.
        count: u32,
    },
    /// Renew an NFSv4.0 client's lease.
    Renew(u64),
    /// List entries and selected attributes in the current directory.
    ReadDir {
        /// Opaque position from the last entry, or zero to start a listing.
        cookie: u64,
        /// Verifier from the previous page, initially all zeroes.
        cookieverf: Verifier,
        /// Preferred byte budget for directory entries excluding their attributes.
        dircount: u32,
        /// Maximum encoded result size in bytes, including attributes.
        maxcount: u32,
        /// Attribute numbers to fetch for each directory entry.
        attr_request: Bitmap,
    },
    /// Read the target text of a symbolic link.
    ReadLink,
    /// Unlink a named entry from the current directory.
    Remove(String),
    /// Create a hard link to the saved object in the current directory.
    Link(String),
    /// Move an entry from the saved directory to the current directory.
    Rename {
        /// Source name in the saved directory.
        oldname: String,
        /// Destination name in the current directory.
        newname: String,
    },
    /// Continue only if all supplied attributes match.
    Verify(Fattr),
    /// Release an unused NFSv4.0 lock owner.
    ReleaseLockOwner(LockOwner),
    /// Create a non-regular object in the current directory.
    Create(CreateArgs),
    /// Save the current filehandle for later operations.
    SaveFh,
    /// Replace the current filehandle with the saved handle.
    RestoreFh,
}

impl Operation {
    /// Returns the XDR operation number corresponding to this request.
    pub fn op_code(&self) -> OpCode {
        match self {
            Self::SetClientId(_) => OpCode::SetClientId,
            Self::SetClientIdConfirm(_) => OpCode::SetClientIdConfirm,
            Self::ExchangeId(_)
            | Self::ExchangeIdMachineCredentials(..)
            | Self::ExchangeIdSsv(..) => OpCode::ExchangeId,
            Self::CreateSession(_) => OpCode::CreateSession,
            Self::BackchannelCtl(_) => OpCode::BackchannelCtl,
            Self::BindConnToSession(_) => OpCode::BindConnToSession,
            Self::DestroySession(_) => OpCode::DestroySession,
            Self::DestroyClientId(_) => OpCode::DestroyClientId,
            Self::ReclaimComplete { .. } => OpCode::ReclaimComplete,
            Self::Sequence(_) => OpCode::Sequence,
            Self::PutRootFh => OpCode::PutRootFh,
            Self::PutPubFh => OpCode::PutPubFh,
            Self::PutFh(_) => OpCode::PutFh,
            Self::Lookup(_) => OpCode::Lookup,
            Self::Lookupp => OpCode::Lookupp,
            Self::Access(_) => OpCode::Access,
            Self::SecInfo(_) => OpCode::SecInfo,
            Self::SecInfoNoName(_) => OpCode::SecInfoNoName,
            Self::DelegPurge(_) => OpCode::DelegPurge,
            Self::DelegReturn(_) => OpCode::DelegReturn,
            Self::NVerify(_) => OpCode::NVerify,
            Self::Open(_) => OpCode::Open,
            Self::OpenAttr { .. } => OpCode::OpenAttr,
            Self::OpenConfirm { .. } => OpCode::OpenConfirm,
            Self::Close { .. } => OpCode::Close,
            Self::Lock(_) => OpCode::Lock,
            Self::LockTest(_) => OpCode::Lockt,
            Self::LockUnlock(_) => OpCode::Locku,
            Self::OpenDowngrade { .. } => OpCode::OpenDowngrade,
            Self::FreeStateId(_) => OpCode::FreeStateId,
            Self::TestStateIds(_) => OpCode::TestStateId,
            Self::GetDirDelegation(_) => OpCode::GetDirDelegation,
            Self::GetDeviceInfo(_) => OpCode::GetDeviceInfo,
            Self::GetDeviceList(_) => OpCode::GetDeviceList,
            Self::LayoutCommit(_) => OpCode::LayoutCommit,
            Self::LayoutGet(_) => OpCode::LayoutGet,
            Self::LayoutReturn(_) => OpCode::LayoutReturn,
            Self::SetSsv(_) => OpCode::SetSsv,
            Self::WantDelegation(_) => OpCode::WantDelegation,
            Self::GetFh => OpCode::GetFh,
            Self::GetAttr(_) => OpCode::GetAttr,
            Self::SetAttr { .. } => OpCode::SetAttr,
            Self::Read { .. } => OpCode::Read,
            Self::Write { .. } => OpCode::Write,
            Self::Allocate { .. } => OpCode::Allocate,
            Self::Deallocate { .. } => OpCode::Deallocate,
            Self::IoAdvise(_) => OpCode::IoAdvise,
            Self::Copy(_) => OpCode::Copy,
            Self::CopyNotify(_) => OpCode::CopyNotify,
            Self::LayoutError(_) => OpCode::LayoutError,
            Self::LayoutStats(_) => OpCode::LayoutStats,
            Self::OffloadCancel(_) => OpCode::OffloadCancel,
            Self::OffloadStatus(_) => OpCode::OffloadStatus,
            Self::ReadPlus(_) => OpCode::ReadPlus,
            Self::Seek { .. } => OpCode::Seek,
            Self::Clone(_) => OpCode::Clone,
            Self::GetXattr(_) => OpCode::GetXattr,
            Self::SetXattr { .. } => OpCode::SetXattr,
            Self::ListXattrs { .. } => OpCode::ListXattrs,
            Self::RemoveXattr(_) => OpCode::RemoveXattr,
            Self::WriteSame(_) => OpCode::WriteSame,
            Self::Commit { .. } => OpCode::Commit,
            Self::Renew(_) => OpCode::Renew,
            Self::ReadDir { .. } => OpCode::ReadDir,
            Self::ReadLink => OpCode::ReadLink,
            Self::Remove(_) => OpCode::Remove,
            Self::Link(_) => OpCode::Link,
            Self::Rename { .. } => OpCode::Rename,
            Self::Verify(_) => OpCode::Verify,
            Self::ReleaseLockOwner(_) => OpCode::ReleaseLockOwner,
            Self::Create(_) => OpCode::Create,
            Self::SaveFh => OpCode::SaveFh,
            Self::RestoreFh => OpCode::RestoreFh,
        }
    }
}

impl Encode for Operation {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.op_code().as_u32());
        match self {
            Self::SetClientId(args) => args.encode(encoder),
            Self::SetClientIdConfirm(args) => args.encode(encoder),
            Self::ExchangeId(args) => args.encode(encoder),
            Self::ExchangeIdMachineCredentials(args, ops) => {
                args.client_owner.encode(encoder)?;
                encoder.write_u32(args.flags);
                encoder.write_u32(StateProtectHow::MachineCredentials.as_u32());
                ops.encode(encoder)?;
                encoder.write_u32(0); // eia_client_impl_id<1>
                Ok(())
            }
            Self::ExchangeIdSsv(args, params) => {
                args.client_owner.encode(encoder)?;
                encoder.write_u32(args.flags);
                encoder.write_u32(StateProtectHow::SecretStateVerifier.as_u32());
                params.encode(encoder)?;
                encoder.write_u32(0); // eia_client_impl_id<1>
                Ok(())
            }
            Self::CreateSession(args) => args.encode(encoder),
            Self::BackchannelCtl(args) => args.encode(encoder),
            Self::BindConnToSession(args) => args.encode(encoder),
            Self::DestroySession(session_id) => {
                encoder.write_fixed_opaque(session_id);
                Ok(())
            }
            Self::DestroyClientId(client_id) => {
                encoder.write_u64(*client_id);
                Ok(())
            }
            Self::ReclaimComplete { one_fs } => {
                encoder.write_bool(*one_fs);
                Ok(())
            }
            Self::Sequence(args) => args.encode(encoder),
            Self::PutRootFh
            | Self::PutPubFh
            | Self::Lookupp
            | Self::GetFh
            | Self::ReadLink
            | Self::SaveFh
            | Self::RestoreFh => Ok(()),
            Self::PutFh(handle) => handle.encode(encoder),
            Self::Lookup(component) => encoder.write_name(component, NFS4_OPAQUE_LIMIT),
            Self::Access(access) => {
                encoder.write_u32(*access);
                Ok(())
            }
            Self::SecInfo(name) => encoder.write_name(name, NFS4_OPAQUE_LIMIT),
            Self::SecInfoNoName(style) => {
                encoder.write_u32(style.as_u32());
                Ok(())
            }
            Self::DelegPurge(client_id) => {
                encoder.write_u64(*client_id);
                Ok(())
            }
            Self::DelegReturn(stateid) => stateid.encode(encoder),
            Self::NVerify(attrs) => attrs.encode(encoder),
            Self::Open(args) => args.encode(encoder),
            Self::OpenAttr { create_dir } => {
                encoder.write_bool(*create_dir);
                Ok(())
            }
            Self::OpenConfirm { stateid, seqid } => {
                stateid.encode(encoder)?;
                encoder.write_u32(*seqid);
                Ok(())
            }
            Self::Close { seqid, stateid } => {
                encoder.write_u32(*seqid);
                stateid.encode(encoder)
            }
            Self::Lock(args) => args.encode(encoder),
            Self::LockTest(args) => args.encode(encoder),
            Self::LockUnlock(args) => args.encode(encoder),
            Self::OpenDowngrade {
                seqid,
                stateid,
                share_access,
                share_deny,
            } => {
                stateid.encode(encoder)?;
                encoder.write_u32(*seqid);
                encoder.write_u32(*share_access);
                encoder.write_u32(*share_deny);
                Ok(())
            }
            Self::FreeStateId(stateid) => stateid.encode(encoder),
            Self::TestStateIds(stateids) => encoder.write_array(stateids, NFS4_MAX_OPS),
            Self::GetDirDelegation(args) => args.encode(encoder),
            Self::GetDeviceInfo(args) => args.encode(encoder),
            Self::GetDeviceList(args) => args.encode(encoder),
            Self::LayoutCommit(args) => args.encode(encoder),
            Self::LayoutGet(args) => args.encode(encoder),
            Self::LayoutReturn(args) => args.encode(encoder),
            Self::SetSsv(args) => args.encode(encoder),
            Self::WantDelegation(args) => args.encode(encoder),
            Self::GetAttr(bitmap) => bitmap.encode(encoder),
            Self::SetAttr { stateid, attrs } => {
                stateid.encode(encoder)?;
                attrs.encode(encoder)
            }
            Self::Read {
                stateid,
                offset,
                count,
            } => {
                stateid.encode(encoder)?;
                encoder.write_u64(*offset);
                encoder.write_u32(*count);
                Ok(())
            }
            Self::Write {
                stateid,
                offset,
                stable,
                data,
            } => {
                stateid.encode(encoder)?;
                encoder.write_u64(*offset);
                encoder.write_u32(stable.as_u32());
                encoder.write_opaque(data, NFS4_MAX_IO)
            }
            Self::Allocate {
                stateid,
                offset,
                length,
            }
            | Self::Deallocate {
                stateid,
                offset,
                length,
            } => {
                stateid.encode(encoder)?;
                encoder.write_u64(*offset);
                encoder.write_u64(*length);
                Ok(())
            }
            Self::IoAdvise(args) => args.encode(encoder),
            Self::Copy(args) => args.encode(encoder),
            Self::CopyNotify(args) => args.encode(encoder),
            Self::LayoutError(args) => args.encode(encoder),
            Self::LayoutStats(args) => args.encode(encoder),
            Self::OffloadCancel(stateid) | Self::OffloadStatus(stateid) => stateid.encode(encoder),
            Self::ReadPlus(args) => args.encode(encoder),
            Self::Seek {
                stateid,
                offset,
                what,
            } => {
                stateid.encode(encoder)?;
                encoder.write_u64(*offset);
                encoder.write_u32(what.as_u32());
                Ok(())
            }
            Self::Clone(args) => args.encode(encoder),
            Self::GetXattr(key) | Self::RemoveXattr(key) => {
                encoder.write_opaque(key, NFS4_OPAQUE_LIMIT)
            }
            Self::SetXattr { option, key, value } => {
                encoder.write_u32(*option as u32);
                encoder.write_opaque(key, NFS4_OPAQUE_LIMIT)?;
                encoder.write_opaque(value, NFS4_MAX_IO)
            }
            Self::ListXattrs { cookie, max_count } => {
                encoder.write_u64(*cookie);
                encoder.write_u32(*max_count);
                Ok(())
            }
            Self::WriteSame(args) => args.encode(encoder),
            Self::Commit { offset, count } => {
                encoder.write_u64(*offset);
                encoder.write_u32(*count);
                Ok(())
            }
            Self::Renew(client_id) => {
                encoder.write_u64(*client_id);
                Ok(())
            }
            Self::ReadDir {
                cookie,
                cookieverf,
                dircount,
                maxcount,
                attr_request,
            } => {
                encoder.write_u64(*cookie);
                encoder.write_fixed_opaque(cookieverf);
                encoder.write_u32(*dircount);
                encoder.write_u32(*maxcount);
                attr_request.encode(encoder)
            }
            Self::Remove(target) => encoder.write_name(target, NFS4_OPAQUE_LIMIT),
            Self::Link(target) => encoder.write_name(target, NFS4_OPAQUE_LIMIT),
            Self::Rename { oldname, newname } => {
                encoder.write_name(oldname, NFS4_OPAQUE_LIMIT)?;
                encoder.write_name(newname, NFS4_OPAQUE_LIMIT)
            }
            Self::Verify(attrs) => attrs.encode(encoder),
            Self::ReleaseLockOwner(owner) => owner.encode(encoder),
            Self::Create(args) => args.encode(encoder),
        }
    }
}

/// Ordered NFSv4 request. A failed operation stops execution without rolling back earlier
/// changes.
///
/// ```
/// # #[cfg(feature = "protocol")]
/// # {
/// use nfs::v4::protocol::{CompoundArgs, Operation};
/// use nfs::xdr;
///
/// let request = CompoundArgs {
///     tag: "root".into(),
///     minor_version: 0,
///     operations: vec![Operation::PutRootFh, Operation::GetFh],
/// };
/// let bytes = xdr::to_bytes(&request)?;
/// assert_eq!(&bytes[4..8], b"root");
/// # }
/// # Ok::<(), nfs::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompoundArgs {
    /// Client-selected diagnostic string echoed in the response.
    pub tag: String,
    /// Minor protocol version for this request, such as `2` for NFSv4.2.
    pub minor_version: u32,
    /// Steps to execute in order, with a local limit of `NFS4_MAX_OPS`.
    pub operations: Vec<Operation>,
}

impl Encode for CompoundArgs {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_string(&self.tag, NFS4_OPAQUE_LIMIT)?;
        encoder.write_u32(self.minor_version);
        encoder.write_array(&self.operations, NFS4_MAX_OPS)?;
        Ok(())
    }
}

/// Outcome of an NFSv4 compound, including the operations executed before a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompoundResponse {
    /// Overall status, normally that of the final executed operation.
    pub status: Status,
    /// Diagnostic tag echoed from the request.
    pub tag: String,
    /// Replies in request order, stopping at the first failure.
    pub results: Vec<OperationResult>,
}

impl Decode for CompoundResponse {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            status: Status::from_u32(decoder.read_u32()?),
            tag: decoder.read_string(NFS4_OPAQUE_LIMIT)?,
            results: decoder.read_array::<OperationResult>(NFS4_MAX_OPS)?,
        })
    }
}

impl CompoundResponse {
    /// Checks the overall compound status.
    ///
    /// # Errors
    ///
    /// Returns the last operation's failure or the compound status when no individual result was
    /// returned. Earlier operations may have taken effect.
    pub fn ensure_ok(&self) -> Result<()> {
        if self.status.is_ok() {
            Ok(())
        } else if let Some(result) = self.results.last() {
            Err(Error::nfsv4(result.op_name(), result.status()))
        } else {
            Err(Error::nfsv4("COMPOUND", self.status))
        }
    }
}

/// Decoded outcome of one executed operation. Inspect [`Self::status`] before using its payload.
/// Some errors also carry recovery information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationResult {
    /// Contents of an extended attribute.
    GetXattr {
        /// GETXATTR status.
        status: Status,
        /// Complete value on success, including zero-length values.
        value: Option<Vec<u8>>,
    },
    /// Result of a change to one extended attribute.
    XattrChange {
        /// SETXATTR or REMOVEXATTR.
        op: OpCode,
        /// Status of the mutation.
        status: Status,
        /// File change information on success.
        change: Option<XattrChange>,
    },
    /// User extended attribute key enumeration.
    ListXattrs {
        /// LISTXATTRS status.
        status: Status,
        /// Page of keys on success.
        page: Option<XattrPage>,
    },
    /// Provisional NFSv4.0 client registration.
    SetClientId {
        /// Status returned for `SETCLIENTID`.
        status: Status,
        /// On success, the identity and verifier to confirm.
        result: Option<SetClientIdResult>,
        /// Callback address of the conflicting registration on `ClidInUse`.
        client_using: Option<NetAddr>,
    },
    /// Client identity and role negotiation.
    ExchangeId {
        /// Status returned for `EXCHANGE_ID`.
        status: Status,
        /// Negotiated identifier and capabilities on success.
        result: Option<ExchangeIdResult>,
    },
    /// Session creation and channel negotiation.
    CreateSession {
        /// Status returned for `CREATE_SESSION`.
        status: Status,
        /// Session and granted limits on success.
        result: Option<CreateSessionResult>,
    },
    /// Connection association with an existing session.
    BindConnToSession {
        /// Status returned for `BIND_CONN_TO_SESSION`.
        status: Status,
        /// Accepted traffic directions and RDMA mode on success.
        result: Option<BindConnToSessionResult>,
    },
    /// Replay slot and lease processing.
    Sequence {
        /// Status returned for `SEQUENCE`.
        status: Status,
        /// Acknowledged slot, sequence and server status flags on success.
        result: Option<SequenceResult>,
    },
    /// Outcome for which the decoder retains only the operation and status.
    StatusOnly {
        /// Operation whose additional result data, if any, was discarded.
        op: OpCode,
        /// Status returned for the indicated operation.
        status: Status,
    },
    /// Open state and share reservation.
    Open {
        /// Status returned for `OPEN`.
        status: Status,
        /// Open state and delegation information on success.
        result: Option<OpenResult>,
    },
    /// NFSv4.0 open-owner confirmation.
    OpenConfirm {
        /// Status returned for `OPEN_CONFIRM`.
        status: Status,
        /// Confirmed open stateid on success.
        stateid: Option<StateId>,
    },
    /// Release of an open reservation.
    Close {
        /// Status returned for `CLOSE`.
        status: Status,
        /// Final stateid returned by a successful close.
        stateid: Option<StateId>,
    },
    /// Byte-range lock acquisition.
    Lock {
        /// Status returned for `LOCK`.
        status: Status,
        /// New or updated lock stateid on success.
        stateid: Option<StateId>,
        /// Conflicting lock reported on `Denied`.
        denied: Option<LockDenied>,
    },
    /// Conflict check for a proposed lock.
    LockTest {
        /// Status returned for `LOCKT`.
        status: Status,
        /// Conflicting lock reported on `Denied`.
        denied: Option<LockDenied>,
    },
    /// Release of a byte-range lock.
    LockUnlock {
        /// Status returned for `LOCKU`.
        status: Status,
        /// Updated lock stateid on success.
        stateid: Option<StateId>,
    },
    /// Reduction of open access or share-deny bits.
    OpenDowngrade {
        /// Status returned for `OPEN_DOWNGRADE`.
        status: Status,
        /// Updated open stateid on success.
        stateid: Option<StateId>,
    },
    /// Validation of multiple state identifiers.
    TestStateIds {
        /// Status returned for `TEST_STATEID`.
        status: Status,
        /// Per-stateid outcomes in request order, empty on operation failure.
        statuses: Vec<Status>,
    },
    /// Directory delegation negotiation.
    GetDirDelegation {
        /// Status returned for `GET_DIR_DELEGATION`.
        status: Status,
        /// Grant or nonfatal unavailability when the operation succeeds.
        result: Option<GetDirDelegationResult>,
    },
    /// Resolution of a device identifier.
    GetDeviceInfo {
        /// Status returned for `GETDEVICEINFO`.
        status: Status,
        /// Device address and enabled notifications on success.
        result: Option<GetDeviceInfoResult>,
        /// Minimum response size in bytes when the server returns `TooSmall`.
        min_count: Option<u32>,
    },
    /// One page of a pNFS device listing.
    GetDeviceList {
        /// Status returned for `GETDEVICELIST`.
        status: Status,
        /// Device identifiers and continuation position on success.
        result: Option<GetDeviceListResult>,
    },
    /// Metadata update after direct data-server writes.
    LayoutCommit {
        /// Status returned for `LAYOUTCOMMIT`.
        status: Status,
        /// Any change in file size after a successful commit.
        result: Option<LayoutCommitResult>,
    },
    /// Grant or deferral of a file layout.
    LayoutGet {
        /// Status returned for `LAYOUTGET`.
        status: Status,
        /// Granted layout segments and stateid on success.
        result: Option<LayoutGetResult>,
        /// Whether the server will send an availability callback after `LayoutTryLater`.
        will_signal_layout_avail: Option<bool>,
    },
    /// Return of all or part of a layout.
    LayoutReturn {
        /// Status returned for `LAYOUTRETURN`.
        status: Status,
        /// Remaining layout state after a successful return.
        result: Option<LayoutReturnResult>,
    },
    /// Shared secret update for state protection.
    SetSsv {
        /// Status returned for `SET_SSV`.
        status: Status,
        /// Server authentication code on success.
        result: Option<SetSsvResult>,
    },
    /// Delegation request independent of an open.
    WantDelegation {
        /// Status returned for `WANT_DELEGATION`.
        status: Status,
        /// Granted delegation or reason for refusal on success.
        delegation: Option<OpenDelegation>,
    },
    /// Capture of the current filehandle.
    GetFh {
        /// Status returned for `GETFH`.
        status: Status,
        /// Opaque handle of the selected object on success.
        handle: Option<FileHandle>,
    },
    /// Attribute lookup on the current object.
    GetAttr {
        /// Status returned for `GETATTR`.
        status: Status,
        /// Returned attribute bitmap and values on success.
        attrs: Option<Fattr>,
    },
    /// Permission check against the request credentials.
    Access {
        /// Status returned for `ACCESS`.
        status: Status,
        /// Rights evaluated and granted on success.
        result: Option<AccessResult>,
    },
    /// Security flavor discovery by name or filehandle.
    SecInfo {
        /// Distinguishes `SECINFO` from `SECINFO_NO_NAME`.
        op: OpCode,
        /// Status returned for `SECINFO` or `SECINFO_NO_NAME`.
        status: Status,
        /// Authentication options offered for the selected object.
        flavors: Vec<SecInfo>,
    },
    /// Byte-range read from a file.
    Read {
        /// Status returned for `READ`.
        status: Status,
        /// Whether the successful read reached end of file.
        eof: bool,
        /// File bytes returned, possibly fewer than requested.
        data: Vec<u8>,
    },
    /// Write to the current file.
    Write {
        /// Status returned for `WRITE`.
        status: Status,
        /// Byte count, durability and write verifier on success.
        result: Option<WriteResult>,
    },
    /// Flush of unstable writes.
    Commit {
        /// Status returned for `COMMIT`.
        status: Status,
        /// Verifier to compare with the preceding unstable writes.
        result: Option<CommitResult>,
    },
    /// Acknowledgment of access pattern hints.
    IoAdvise {
        /// Status returned for `IO_ADVISE`.
        status: Status,
        /// Hints the server accepted on success.
        result: Option<IoAdviseResult>,
    },
    /// Server-side copy request.
    Copy {
        /// Status returned for `COPY`.
        status: Status,
        /// Write response on success or negotiation details on `OffloadNoReqs`.
        result: Option<CopyResult>,
    },
    /// Authorization of a remote copy destination.
    CopyNotify {
        /// Status returned for `COPY_NOTIFY`.
        status: Status,
        /// Destination authorization, lease and source locations on success.
        result: Option<CopyNotifyResult>,
    },
    /// Progress of an asynchronous offload.
    OffloadStatus {
        /// Status returned for `OFFLOAD_STATUS`.
        status: Status,
        /// Transferred byte count and optional completion status on success.
        result: Option<OffloadStatusResult>,
    },
    /// Sparse read returning data and hole extents.
    ReadPlus {
        /// Status returned for `READ_PLUS`.
        status: Status,
        /// Returned extents and end-of-file indication on success.
        result: Option<ReadPlusResult>,
    },
    /// Search for a data or hole extent.
    Seek {
        /// Status returned for `SEEK`.
        status: Status,
        /// Located offset or end-of-file indication on success.
        result: Option<SeekResult>,
    },
    /// Write of repeated application data blocks.
    WriteSame {
        /// Status returned for `WRITE_SAME`.
        status: Status,
        /// Transfer count, stability and optional callback state on success.
        result: Option<WriteResponse>,
    },
    /// Directory listing with continuation information.
    ReadDir {
        /// Status returned for `READDIR`.
        status: Status,
        /// Verifier paired with the entry cookies in the next request.
        cookieverf: Verifier,
        /// Entries in server traversal order, empty on failure.
        entries: Vec<DirEntry>,
        /// Whether the server reached the end of the directory.
        eof: bool,
    },
    /// Symbolic link target lookup.
    ReadLink {
        /// Status returned for `READLINK`.
        status: Status,
        /// Link target text on success.
        data: Option<String>,
    },
}

impl OperationResult {
    /// Returns the operation number carried by the reply.
    pub fn op_code(&self) -> OpCode {
        match self {
            Self::SetClientId { .. } => OpCode::SetClientId,
            Self::ExchangeId { .. } => OpCode::ExchangeId,
            Self::CreateSession { .. } => OpCode::CreateSession,
            Self::BindConnToSession { .. } => OpCode::BindConnToSession,
            Self::Sequence { .. } => OpCode::Sequence,
            Self::StatusOnly { op, .. } => *op,
            Self::Open { .. } => OpCode::Open,
            Self::OpenConfirm { .. } => OpCode::OpenConfirm,
            Self::Close { .. } => OpCode::Close,
            Self::Lock { .. } => OpCode::Lock,
            Self::LockTest { .. } => OpCode::Lockt,
            Self::LockUnlock { .. } => OpCode::Locku,
            Self::OpenDowngrade { .. } => OpCode::OpenDowngrade,
            Self::TestStateIds { .. } => OpCode::TestStateId,
            Self::GetDirDelegation { .. } => OpCode::GetDirDelegation,
            Self::GetDeviceInfo { .. } => OpCode::GetDeviceInfo,
            Self::GetDeviceList { .. } => OpCode::GetDeviceList,
            Self::LayoutCommit { .. } => OpCode::LayoutCommit,
            Self::LayoutGet { .. } => OpCode::LayoutGet,
            Self::LayoutReturn { .. } => OpCode::LayoutReturn,
            Self::SetSsv { .. } => OpCode::SetSsv,
            Self::WantDelegation { .. } => OpCode::WantDelegation,
            Self::GetFh { .. } => OpCode::GetFh,
            Self::GetAttr { .. } => OpCode::GetAttr,
            Self::Access { .. } => OpCode::Access,
            Self::SecInfo { op, .. } => *op,
            Self::Read { .. } => OpCode::Read,
            Self::Write { .. } => OpCode::Write,
            Self::Commit { .. } => OpCode::Commit,
            Self::IoAdvise { .. } => OpCode::IoAdvise,
            Self::Copy { .. } => OpCode::Copy,
            Self::CopyNotify { .. } => OpCode::CopyNotify,
            Self::OffloadStatus { .. } => OpCode::OffloadStatus,
            Self::ReadPlus { .. } => OpCode::ReadPlus,
            Self::Seek { .. } => OpCode::Seek,
            Self::WriteSame { .. } => OpCode::WriteSame,
            Self::ReadDir { .. } => OpCode::ReadDir,
            Self::ReadLink { .. } => OpCode::ReadLink,
            Self::GetXattr { .. } => OpCode::GetXattr,
            Self::XattrChange { op, .. } => *op,
            Self::ListXattrs { .. } => OpCode::ListXattrs,
        }
    }

    /// Returns the protocol operation name for diagnostics.
    pub fn op_name(&self) -> &'static str {
        self.op_code().name()
    }

    /// Returns the per-operation status, including any failure that ended the compound.
    pub fn status(&self) -> Status {
        match self {
            Self::SetClientId { status, .. }
            | Self::ExchangeId { status, .. }
            | Self::CreateSession { status, .. }
            | Self::BindConnToSession { status, .. }
            | Self::Sequence { status, .. }
            | Self::StatusOnly { status, .. }
            | Self::Open { status, .. }
            | Self::OpenConfirm { status, .. }
            | Self::Close { status, .. }
            | Self::Lock { status, .. }
            | Self::LockTest { status, .. }
            | Self::LockUnlock { status, .. }
            | Self::OpenDowngrade { status, .. }
            | Self::TestStateIds { status, .. }
            | Self::GetDirDelegation { status, .. }
            | Self::GetDeviceInfo { status, .. }
            | Self::GetDeviceList { status, .. }
            | Self::LayoutCommit { status, .. }
            | Self::LayoutGet { status, .. }
            | Self::LayoutReturn { status, .. }
            | Self::SetSsv { status, .. }
            | Self::WantDelegation { status, .. }
            | Self::GetFh { status, .. }
            | Self::GetAttr { status, .. }
            | Self::Access { status, .. }
            | Self::SecInfo { status, .. }
            | Self::Read { status, .. }
            | Self::Write { status, .. }
            | Self::Commit { status, .. }
            | Self::IoAdvise { status, .. }
            | Self::Copy { status, .. }
            | Self::CopyNotify { status, .. }
            | Self::OffloadStatus { status, .. }
            | Self::ReadPlus { status, .. }
            | Self::Seek { status, .. }
            | Self::WriteSame { status, .. }
            | Self::ReadDir { status, .. }
            | Self::GetXattr { status, .. }
            | Self::XattrChange { status, .. }
            | Self::ListXattrs { status, .. }
            | Self::ReadLink { status, .. } => *status,
        }
    }
}

impl Decode for OperationResult {
    fn decode(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        let raw_op = decoder.read_u32()?;
        let op = OpCode::from_u32(raw_op).unwrap_or(OpCode::Illegal);
        let status = Status::from_u32(decoder.read_u32()?);

        match op {
            OpCode::SetClientId => decode_set_client_id_result(decoder, status),
            OpCode::ExchangeId => decode_exchange_id_result(decoder, status),
            OpCode::CreateSession => decode_create_session_result(decoder, status),
            OpCode::BindConnToSession => decode_bind_conn_to_session_result(decoder, status),
            OpCode::Sequence => decode_sequence_result(decoder, status),
            OpCode::Open => decode_open_result(decoder, status),
            OpCode::OpenConfirm => {
                let stateid = if status.is_ok() {
                    Some(StateId::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::OpenConfirm { status, stateid })
            }
            OpCode::Close => {
                let stateid = if status.is_ok() {
                    Some(StateId::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::Close { status, stateid })
            }
            OpCode::Lock => {
                let (stateid, denied) = match status {
                    Status::Ok => (Some(StateId::decode(decoder)?), None),
                    Status::Denied => (None, Some(LockDenied::decode(decoder)?)),
                    _ => (None, None),
                };
                Ok(Self::Lock {
                    status,
                    stateid,
                    denied,
                })
            }
            OpCode::Lockt => {
                let denied = if status == Status::Denied {
                    Some(LockDenied::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::LockTest { status, denied })
            }
            OpCode::Locku => {
                let stateid = if status.is_ok() {
                    Some(StateId::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::LockUnlock { status, stateid })
            }
            OpCode::OpenDowngrade => {
                let stateid = if status.is_ok() {
                    Some(StateId::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::OpenDowngrade { status, stateid })
            }
            OpCode::TestStateId => {
                let statuses = if status.is_ok() {
                    decoder
                        .read_array::<u32>(NFS4_MAX_OPS)?
                        .into_iter()
                        .map(Status::from_u32)
                        .collect()
                } else {
                    Vec::new()
                };
                Ok(Self::TestStateIds { status, statuses })
            }
            OpCode::GetDirDelegation => decode_get_dir_delegation_result(decoder, status),
            OpCode::GetDeviceInfo => decode_get_device_info_result(decoder, status),
            OpCode::GetDeviceList => decode_get_device_list_result(decoder, status),
            OpCode::LayoutCommit => decode_layout_commit_result(decoder, status),
            OpCode::LayoutGet => decode_layout_get_result(decoder, status),
            OpCode::LayoutReturn => decode_layout_return_result(decoder, status),
            OpCode::SetSsv => {
                let result = if status.is_ok() {
                    Some(SetSsvResult {
                        digest: decoder.read_opaque_vec(NFS4_OPAQUE_LIMIT)?,
                    })
                } else {
                    None
                };
                Ok(Self::SetSsv { status, result })
            }
            OpCode::WantDelegation => {
                let delegation = if status.is_ok() {
                    Some(OpenDelegation::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::WantDelegation { status, delegation })
            }
            OpCode::GetFh => {
                let handle = if status.is_ok() {
                    Some(FileHandle::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::GetFh { status, handle })
            }
            OpCode::GetAttr => {
                let attrs = if status.is_ok() {
                    Some(Fattr::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::GetAttr { status, attrs })
            }
            OpCode::Access => {
                let result = if status.is_ok() {
                    Some(AccessResult {
                        supported: decoder.read_u32()?,
                        access: decoder.read_u32()?,
                    })
                } else {
                    None
                };
                Ok(Self::Access { status, result })
            }
            OpCode::SecInfo | OpCode::SecInfoNoName => {
                let flavors = if status.is_ok() {
                    decoder.read_array::<SecInfo>(NFS4_MAX_SECINFO_FLAVORS)?
                } else {
                    Vec::new()
                };
                Ok(Self::SecInfo {
                    op,
                    status,
                    flavors,
                })
            }
            OpCode::Read => {
                if status.is_ok() {
                    Ok(Self::Read {
                        status,
                        eof: bool::decode(decoder)?,
                        data: decoder.read_opaque_vec(NFS4_MAX_IO)?,
                    })
                } else {
                    Ok(Self::Read {
                        status,
                        eof: false,
                        data: Vec::new(),
                    })
                }
            }
            OpCode::Write => {
                let result = if status.is_ok() {
                    let count = decoder.read_u32()?;
                    let raw_committed = decoder.read_u32()?;
                    let committed = StableHow::from_u32(raw_committed).ok_or(
                        crate::xdr::Error::InvalidDiscriminant {
                            type_name: "stable_how4",
                            value: raw_committed as i32,
                        },
                    )?;
                    Some(WriteResult {
                        count,
                        committed,
                        verifier: decode_verifier(decoder)?,
                    })
                } else {
                    None
                };
                Ok(Self::Write { status, result })
            }
            OpCode::Commit => {
                let result = if status.is_ok() {
                    Some(CommitResult {
                        verifier: decode_verifier(decoder)?,
                    })
                } else {
                    None
                };
                Ok(Self::Commit { status, result })
            }
            OpCode::IoAdvise => {
                let result = if status.is_ok() {
                    Some(IoAdviseResult {
                        hints: Bitmap::decode(decoder)?,
                    })
                } else {
                    None
                };
                Ok(Self::IoAdvise { status, result })
            }
            OpCode::Copy => {
                let result = match status {
                    Status::Ok => Some(CopyResult {
                        response: Some(WriteResponse::decode(decoder)?),
                        requirements: Some(CopyRequirements::decode(decoder)?),
                    }),
                    Status::OffloadNoReqs => Some(CopyResult {
                        response: None,
                        requirements: Some(CopyRequirements::decode(decoder)?),
                    }),
                    _ => None,
                };
                Ok(Self::Copy { status, result })
            }
            OpCode::CopyNotify => {
                let result = if status.is_ok() {
                    Some(CopyNotifyResult {
                        lease_time: NfsTime::decode(decoder)?,
                        stateid: StateId::decode(decoder)?,
                        source_servers: decoder.read_array::<NetLoc>(NFS4_MAX_NETLOCATIONS)?,
                    })
                } else {
                    None
                };
                Ok(Self::CopyNotify { status, result })
            }
            OpCode::OffloadStatus => {
                let result = if status.is_ok() {
                    let count = decoder.read_u64()?;
                    let complete = decoder
                        .read_array::<u32>(1)?
                        .into_iter()
                        .next()
                        .map(Status::from_u32);
                    Some(OffloadStatusResult { count, complete })
                } else {
                    None
                };
                Ok(Self::OffloadStatus { status, result })
            }
            OpCode::ReadPlus => {
                let result = if status.is_ok() {
                    Some(ReadPlusResult {
                        eof: bool::decode(decoder)?,
                        contents: decoder
                            .read_array::<ReadPlusContent>(NFS4_MAX_READ_PLUS_SEGMENTS)?,
                    })
                } else {
                    None
                };
                Ok(Self::ReadPlus { status, result })
            }
            OpCode::Seek => {
                let result = if status.is_ok() {
                    Some(SeekResult {
                        eof: bool::decode(decoder)?,
                        offset: decoder.read_u64()?,
                    })
                } else {
                    None
                };
                Ok(Self::Seek { status, result })
            }
            OpCode::WriteSame => {
                let result = if status.is_ok() {
                    Some(WriteResponse::decode(decoder)?)
                } else {
                    None
                };
                Ok(Self::WriteSame { status, result })
            }
            OpCode::SetAttr => {
                // SETATTR carries attrsset even when a preceding attribute failed.
                Bitmap::decode(decoder)?;
                Ok(Self::StatusOnly { op, status })
            }
            OpCode::Remove => {
                if status.is_ok() {
                    skip_change_info(decoder)?;
                }
                Ok(Self::StatusOnly { op, status })
            }
            OpCode::Link => {
                if status.is_ok() {
                    skip_change_info(decoder)?;
                }
                Ok(Self::StatusOnly { op, status })
            }
            OpCode::Rename => {
                if status.is_ok() {
                    skip_change_info(decoder)?;
                    skip_change_info(decoder)?;
                }
                Ok(Self::StatusOnly { op, status })
            }
            OpCode::Create => {
                if status.is_ok() {
                    skip_change_info(decoder)?;
                    Bitmap::decode(decoder)?;
                }
                Ok(Self::StatusOnly { op, status })
            }
            OpCode::GetXattr => {
                let value = if status.is_ok() {
                    Some(decoder.read_opaque_vec(NFS4_MAX_IO)?)
                } else {
                    None
                };
                Ok(Self::GetXattr { status, value })
            }
            OpCode::SetXattr | OpCode::RemoveXattr => {
                let change = if status.is_ok() {
                    Some(XattrChange {
                        atomic: decoder.read_bool()?,
                        before: decoder.read_u64()?,
                        after: decoder.read_u64()?,
                    })
                } else {
                    None
                };
                Ok(Self::XattrChange { op, status, change })
            }
            OpCode::ListXattrs => {
                let page = if status.is_ok() {
                    let cookie = decoder.read_u64()?;
                    let count = decoder.read_u32()? as usize;
                    if count > NFS4_MAX_DIR_ENTRIES {
                        return Err(crate::xdr::Error::LengthLimitExceeded {
                            len: count,
                            max: NFS4_MAX_DIR_ENTRIES,
                        });
                    }
                    let mut names = Vec::new();
                    for _ in 0..count {
                        names.push(decoder.read_opaque_vec(NFS4_OPAQUE_LIMIT)?);
                    }
                    Some(XattrPage {
                        cookie,
                        names,
                        eof: decoder.read_bool()?,
                    })
                } else {
                    None
                };
                Ok(Self::ListXattrs { status, page })
            }
            OpCode::ReadDir => decode_readdir_result(decoder, status),
            OpCode::ReadLink => {
                let data = if status.is_ok() {
                    Some(decoder.read_path(4096)?)
                } else {
                    None
                };
                Ok(Self::ReadLink { status, data })
            }
            _ => Ok(Self::StatusOnly { op, status }),
        }
    }
}

/// A child returned by `READDIR` with its continuation cookie and selected attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Opaque position to resume enumeration after this entry.
    pub cookie: u64,
    /// Relative entry name. Use [`crate::path::to_bytes`] to recover raw bytes.
    pub name: String,
    /// Attribute subset returned for this entry.
    pub attrs: Fattr,
}

impl DirEntry {
    /// Decodes the basic attributes returned for this entry.
    ///
    /// # Errors
    ///
    /// Fails when the entry contains attributes outside the basic set or malformed XDR values.
    /// See [`Fattr::parse_basic`].
    pub fn basic_attributes(&self) -> Result<BasicAttributes> {
        self.attrs.parse_basic()
    }
}

fn decode_set_client_id_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    match status {
        Status::Ok => Ok(OperationResult::SetClientId {
            status,
            result: Some(SetClientIdResult {
                client_id: decoder.read_u64()?,
                verifier: decode_verifier(decoder)?,
            }),
            client_using: None,
        }),
        Status::ClidInUse => Ok(OperationResult::SetClientId {
            status,
            result: None,
            client_using: Some(NetAddr::decode(decoder)?),
        }),
        _ => Ok(OperationResult::SetClientId {
            status,
            result: None,
            client_using: None,
        }),
    }
}

fn decode_exchange_id_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    if !status.is_ok() {
        return Ok(OperationResult::ExchangeId {
            status,
            result: None,
        });
    }

    let result = ExchangeIdResult {
        client_id: decoder.read_u64()?,
        sequence_id: decoder.read_u32()?,
        flags: decoder.read_u32()?,
        state_protection: decode_state_protect_reply(decoder)?,
    };
    skip_server_owner(decoder)?;
    decoder.read_opaque(NFS4_OPAQUE_LIMIT)?;
    skip_impl_ids(decoder)?;
    Ok(OperationResult::ExchangeId {
        status,
        result: Some(result),
    })
}

fn decode_create_session_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    if !status.is_ok() {
        return Ok(OperationResult::CreateSession {
            status,
            result: None,
        });
    }

    let result = CreateSessionResult {
        session_id: decode_session_id(decoder)?,
        sequence_id: decoder.read_u32()?,
        flags: decoder.read_u32()?,
        fore_channel_attrs: ChannelAttrs::decode(decoder)?,
        back_channel_attrs: ChannelAttrs::decode(decoder)?,
    };
    Ok(OperationResult::CreateSession {
        status,
        result: Some(result),
    })
}

fn decode_bind_conn_to_session_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    if !status.is_ok() {
        return Ok(OperationResult::BindConnToSession {
            status,
            result: None,
        });
    }

    let session_id = decode_session_id(decoder)?;
    let raw_direction = decoder.read_u32()?;
    let direction = ChannelDirFromServer::from_u32(raw_direction).ok_or(
        crate::xdr::Error::InvalidDiscriminant {
            type_name: "channel_dir_from_server4",
            value: raw_direction as i32,
        },
    )?;
    let result = BindConnToSessionResult {
        session_id,
        direction,
        use_conn_in_rdma_mode: bool::decode(decoder)?,
    };
    Ok(OperationResult::BindConnToSession {
        status,
        result: Some(result),
    })
}

fn decode_sequence_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    let result = if status.is_ok() {
        Some(SequenceResult {
            session_id: decode_session_id(decoder)?,
            sequence_id: decoder.read_u32()?,
            slot_id: decoder.read_u32()?,
            highest_slot_id: decoder.read_u32()?,
            target_highest_slot_id: decoder.read_u32()?,
            status_flags: decoder.read_u32()?,
        })
    } else {
        None
    };
    Ok(OperationResult::Sequence { status, result })
}

fn decode_get_dir_delegation_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    let result = if status.is_ok() {
        match decoder.read_u32()? {
            GDD4_OK => Some(GetDirDelegationResult::Granted {
                cookieverf: decode_verifier(decoder)?,
                stateid: StateId::decode(decoder)?,
                notification: Bitmap::decode(decoder)?,
                child_attributes: Bitmap::decode(decoder)?,
                dir_attributes: Bitmap::decode(decoder)?,
            }),
            GDD4_UNAVAIL => Some(GetDirDelegationResult::Unavailable {
                will_signal_deleg_avail: bool::decode(decoder)?,
            }),
            value => {
                return Err(crate::xdr::Error::InvalidDiscriminant {
                    type_name: "gddrnf4_status",
                    value: value as i32,
                });
            }
        }
    } else {
        None
    };
    Ok(OperationResult::GetDirDelegation { status, result })
}

fn decode_get_device_info_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    match status {
        Status::Ok => Ok(OperationResult::GetDeviceInfo {
            status,
            result: Some(GetDeviceInfoResult {
                device_addr: DeviceAddr::decode(decoder)?,
                notification: Bitmap::decode(decoder)?,
            }),
            min_count: None,
        }),
        Status::TooSmall => Ok(OperationResult::GetDeviceInfo {
            status,
            result: None,
            min_count: Some(decoder.read_u32()?),
        }),
        _ => Ok(OperationResult::GetDeviceInfo {
            status,
            result: None,
            min_count: None,
        }),
    }
}

fn decode_get_device_list_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    let result = if status.is_ok() {
        Some(GetDeviceListResult {
            cookie: decoder.read_u64()?,
            cookieverf: decode_verifier(decoder)?,
            device_ids: decoder.read_array::<DeviceId>(NFS4_MAX_DEVICEIDS)?,
            eof: bool::decode(decoder)?,
        })
    } else {
        None
    };
    Ok(OperationResult::GetDeviceList { status, result })
}

fn decode_layout_commit_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    let result = if status.is_ok() {
        Some(LayoutCommitResult {
            new_size: decoder.read_optional::<u64>()?,
        })
    } else {
        None
    };
    Ok(OperationResult::LayoutCommit { status, result })
}

fn decode_layout_get_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    match status {
        Status::Ok => Ok(OperationResult::LayoutGet {
            status,
            result: Some(LayoutGetResult {
                return_on_close: bool::decode(decoder)?,
                stateid: StateId::decode(decoder)?,
                layouts: decoder.read_array::<Layout>(NFS4_MAX_LAYOUTS)?,
            }),
            will_signal_layout_avail: None,
        }),
        Status::LayoutTryLater => Ok(OperationResult::LayoutGet {
            status,
            result: None,
            will_signal_layout_avail: Some(bool::decode(decoder)?),
        }),
        _ => Ok(OperationResult::LayoutGet {
            status,
            result: None,
            will_signal_layout_avail: None,
        }),
    }
}

fn decode_layout_return_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    let result = if status.is_ok() {
        Some(LayoutReturnResult {
            stateid: decoder.read_optional::<StateId>()?,
        })
    } else {
        None
    };
    Ok(OperationResult::LayoutReturn { status, result })
}

fn decode_open_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    if !status.is_ok() {
        return Ok(OperationResult::Open {
            status,
            result: None,
        });
    }

    let stateid = StateId::decode(decoder)?;
    skip_change_info(decoder)?;
    let result_flags = decoder.read_u32()?;
    let attrset = Bitmap::decode(decoder)?;
    let delegation = OpenDelegation::decode(decoder)?;
    Ok(OperationResult::Open {
        status,
        result: Some(OpenResult {
            stateid,
            result_flags,
            attrset,
            delegation,
        }),
    })
}

fn skip_change_info(decoder: &mut Decoder<'_>) -> crate::xdr::Result<()> {
    decoder.read_bool()?;
    decoder.read_u64()?;
    decoder.read_u64()?;
    Ok(())
}

fn decode_readdir_result(
    decoder: &mut Decoder<'_>,
    status: Status,
) -> crate::xdr::Result<OperationResult> {
    if !status.is_ok() {
        return Ok(OperationResult::ReadDir {
            status,
            cookieverf: [0; NFS4_VERIFIER_SIZE],
            entries: Vec::new(),
            eof: false,
        });
    }

    let cookieverf = decode_verifier(decoder)?;
    let mut entries = Vec::new();
    while bool::decode(decoder)? {
        if entries.len() >= NFS4_MAX_DIR_ENTRIES {
            return Err(crate::xdr::Error::LengthLimitExceeded {
                len: entries.len() + 1,
                max: NFS4_MAX_DIR_ENTRIES,
            });
        }
        entries.push(DirEntry {
            cookie: decoder.read_u64()?,
            name: decoder.read_name(NFS4_OPAQUE_LIMIT)?,
            attrs: Fattr::decode(decoder)?,
        });
    }
    let eof = bool::decode(decoder)?;
    Ok(OperationResult::ReadDir {
        status,
        cookieverf,
        entries,
        eof,
    })
}

fn decode_state_protect_reply(decoder: &mut Decoder<'_>) -> crate::xdr::Result<StateProtection> {
    match decoder.read_u32()? {
        0 => Ok(StateProtection::None),
        1 => Ok(StateProtection::MachineCredentials(
            StateProtectOps::decode(decoder)?,
        )),
        2 => {
            let ops = StateProtectOps::decode(decoder)?;
            let hash_algorithm = decoder.read_u32()?;
            let encryption_algorithm = decoder.read_u32()?;
            let length = decoder.read_u32()?;
            let window = decoder.read_u32()?;
            let handle_count = decoder.read_u32()? as usize;
            if handle_count > NFS4_MAX_STATE_PROTECT_HANDLES {
                return Err(crate::xdr::Error::LengthLimitExceeded {
                    len: handle_count,
                    max: NFS4_MAX_STATE_PROTECT_HANDLES,
                });
            }
            let mut handles = Vec::with_capacity(handle_count);
            for _ in 0..handle_count {
                handles.push(decoder.read_opaque_vec(NFS4_OPAQUE_LIMIT)?);
            }
            Ok(StateProtection::SecretStateVerifier(SsvInfo {
                ops,
                hash_algorithm,
                encryption_algorithm,
                length,
                window,
                handles,
            }))
        }
        value => Err(crate::xdr::Error::InvalidDiscriminant {
            type_name: "state_protect_how4",
            value: value as i32,
        }),
    }
}

fn skip_server_owner(decoder: &mut Decoder<'_>) -> crate::xdr::Result<()> {
    decoder.read_u64()?;
    decoder.read_opaque(NFS4_OPAQUE_LIMIT)?;
    Ok(())
}

fn skip_impl_ids(decoder: &mut Decoder<'_>) -> crate::xdr::Result<()> {
    let count = decoder.read_u32()? as usize;
    if count > 1 {
        return Err(crate::xdr::Error::LengthLimitExceeded { len: count, max: 1 });
    }
    for _ in 0..count {
        decoder.read_opaque(NFS4_OPAQUE_LIMIT)?;
        decoder.read_opaque(NFS4_OPAQUE_LIMIT)?;
        decoder.read_i64()?;
        decoder.read_u32()?;
    }
    Ok(())
}

pub(crate) fn decode_verifier(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Verifier> {
    let bytes = decoder.read_fixed_opaque(NFS4_VERIFIER_SIZE)?;
    bytes
        .try_into()
        .map_err(|_| crate::xdr::Error::UnexpectedEof {
            needed: NFS4_VERIFIER_SIZE,
            remaining: bytes.len(),
        })
}

fn decode_session_id(decoder: &mut Decoder<'_>) -> crate::xdr::Result<SessionId> {
    let bytes = decoder.read_fixed_opaque(NFS4_SESSIONID_SIZE)?;
    bytes
        .try_into()
        .map_err(|_| crate::xdr::Error::UnexpectedEof {
            needed: NFS4_SESSIONID_SIZE,
            remaining: bytes.len(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fore_channel_default_advertises_cached_response_space() {
        let attrs = ChannelAttrs::fore_channel_default();

        assert_eq!(attrs.max_request_size, DEFAULT_SESSION_CHANNEL_SIZE);
        assert_eq!(attrs.max_response_size, DEFAULT_SESSION_CHANNEL_SIZE);
        assert_eq!(attrs.max_response_size_cached, DEFAULT_SESSION_CHANNEL_SIZE);
    }

    #[test]
    fn back_channel_default_satisfies_linux_session_minimums() {
        let attrs = ChannelAttrs::back_channel_disabled();

        assert_eq!(attrs.max_request_size, DEFAULT_SESSION_CHANNEL_SIZE);
        assert_eq!(attrs.max_response_size, DEFAULT_SESSION_CHANNEL_SIZE);
        assert_eq!(attrs.max_response_size_cached, DEFAULT_SESSION_CHANNEL_SIZE);
        assert!(attrs.max_operations > 0);
        assert!(attrs.max_requests > 0);
    }

    #[test]
    fn stable_how_reports_whether_server_commitment_satisfies_request() {
        assert!(StableHow::FileSync.satisfies(StableHow::Unstable));
        assert!(StableHow::FileSync.satisfies(StableHow::DataSync));
        assert!(StableHow::FileSync.satisfies(StableHow::FileSync));
        assert!(StableHow::DataSync.satisfies(StableHow::Unstable));
        assert!(StableHow::DataSync.satisfies(StableHow::DataSync));
        assert!(!StableHow::DataSync.satisfies(StableHow::FileSync));
        assert!(!StableHow::Unstable.satisfies(StableHow::DataSync));
    }
}
