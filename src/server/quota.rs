//! RQUOTA v1/v2 service with optional authenticated administrative updates.
//!
//! Install a read-only provider with [`super::ServerBuilder::quota`] or enable
//! [protected updates](super::ServerBuilder::writable_quota). The service checks
//! the export's client policy and squashed credentials before invoking it.
//! Non-root callers may only query their own UID or one of their groups.
//! As with NFS, restrict AUTH_SYS to trusted clients. Quota enforcement
//! remains the responsibility of the storage backend.

use super::{Credentials, RpcError, Shared};
use crate::xdr::{Decoder, Encoder};
use std::io;
use std::net::SocketAddr;

const Q_OK: u32 = 1;
const Q_NOQUOTA: u32 = 2;
const Q_EPERM: u32 = 3;

pub use crate::quota::{Quota, QuotaSubject, QuotaUpdate};

pub(super) struct Service {
    provider: Box<dyn QuotaProvider>,
    admin: Option<String>,
}
impl Service {
    pub(super) fn new(provider: impl QuotaProvider, admin: Option<String>) -> Self {
        Self {
            provider: Box::new(provider),
            admin,
        }
    }
}

/// Queries storage quotas for an authorized account on a configured export.
///
/// # Examples
///
/// ```
/// use nfs::server::quota::{Quota, QuotaProvider, QuotaSubject};
///
/// struct Accounts;
///
/// impl QuotaProvider for Accounts {
///     fn get_quota(&self, path: &str, account: QuotaSubject) -> std::io::Result<Option<Quota>> {
///         if (path, account) != ("/home", QuotaSubject::User(1000)) {
///             return Ok(None);
///         }
///         Ok(Some(Quota {
///             active: true,
///             hard_bytes: 1 << 30,
///             used_bytes: 4096,
///             ..Quota::default()
///         }))
///     }
/// }
///
/// let quota = Accounts.get_quota("/home", QuotaSubject::User(1000))?.unwrap();
/// assert_eq!(quota.used_bytes, 4096);
/// # Ok::<(), std::io::Error>(())
/// ```
pub trait QuotaProvider: Send + Sync + 'static {
    /// `export` is the absolute exported name. Return `Ok(None)` when
    /// quotas are unavailable or there is no record for this account.
    ///
    /// # Errors
    ///
    /// Return [`io::ErrorKind::PermissionDenied`] to reject a request with
    /// RQUOTA `Q_EPERM`. Other errors become RPC system errors.
    fn get_quota(&self, export: &str, account: QuotaSubject) -> io::Result<Option<Quota>>;

    /// Updates the selected fields and returns the resulting record. If
    /// `active_only`, leave absent or inactive records untouched and return
    /// `Ok(None)`. The default implementation denies all changes.
    ///
    /// # Errors
    ///
    /// Return a permission error to deny changes or an I/O error on storage failure.
    fn set_quota(
        &self,
        _export: &str,
        _account: QuotaSubject,
        _update: QuotaUpdate,
        _active_only: bool,
    ) -> io::Result<Option<Quota>> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

impl Quota {
    fn encode(self, e: &mut Encoder) {
        let max = self.hard_bytes.max(self.soft_bytes).max(self.used_bytes);
        let mut size = 1024u32;
        // rq_bsize is a positive signed int, block counters are unsigned.
        while size < 1 << 30 && max > u64::from(size) * u64::from(u32::MAX) {
            size *= 2;
        }
        e.write_u32(size);
        e.write_bool(self.active);
        for count in [
            self.hard_bytes.div_ceil(size.into()),
            self.soft_bytes.div_ceil(size.into()),
            self.used_bytes.div_ceil(size.into()),
            self.hard_files,
            self.soft_files,
            self.used_files,
            self.space_grace_seconds,
            self.file_grace_seconds,
        ] {
            e.write_u32(u32::try_from(count).unwrap_or(u32::MAX));
        }
    }
}

pub(super) fn dispatch(
    shared: &Shared,
    peer: SocketAddr,
    cred: &Credentials,
    version: u32,
    procedure: u32,
    args: &[u8],
    auth: Option<&super::security::Authenticated<'_>>,
) -> Result<Vec<u8>, RpcError> {
    let service = shared.quota.as_ref().ok_or(RpcError::SystemError)?;
    let mut d = Decoder::new(args);
    match procedure {
        0 => {
            d.finish()?;
            return Ok(Vec::new());
        }
        1 | 2 => {}
        3 | 4 if service.admin.is_some() => {}
        _ => return Err(RpcError::ProcedureUnavailable),
    }
    // Linux quota(1) conventionally omits the leading slash on NFSv4 mounts.
    let writing = matches!(procedure, 3 | 4);
    let command = if writing { d.read_u32()? } else { 0 };
    let path = d.read_string(1024)?;
    let path = format!("/{}", path.trim_matches('/'));
    let (kind, id) = match (version, writing) {
        (2, true) => {
            let id = d.read_u32()?;
            (d.read_u32()?, id)
        }
        (2, false) => (d.read_u32()?, d.read_u32()?),
        _ => (0, d.read_u32()?),
    };
    let update = if writing {
        let q = Quota {
            active: true,
            hard_bytes: u64::from(d.read_u32()?) * 1024,
            soft_bytes: u64::from(d.read_u32()?) * 1024,
            used_bytes: u64::from(d.read_u32()?) * 1024,
            hard_files: d.read_u32()?.into(),
            soft_files: d.read_u32()?.into(),
            used_files: d.read_u32()?.into(),
            space_grace_seconds: d.read_u32()?.into(),
            file_grace_seconds: d.read_u32()?.into(),
        };
        if command & 255 != kind {
            return Err(RpcError::GarbageArgs);
        }
        Some(match command >> 8 {
            0x400 => QuotaUpdate::All(q),
            0x500 => QuotaUpdate::Usage(q),
            0x700 => QuotaUpdate::Limits(q),
            _ => return Err(RpcError::GarbageArgs),
        })
    } else {
        None
    };
    d.finish()?;
    let deny = || Ok(Q_EPERM.to_be_bytes().to_vec());
    let Some(cred) = shared.export_credentials(peer, cred, &path) else {
        return deny();
    };
    let account = match kind {
        0 if cred.uid == 0 || cred.uid == id => QuotaSubject::User(id),
        1 if cred.uid == 0 || cred.gid == id || cred.groups.contains(&id) => {
            QuotaSubject::Group(id)
        }
        _ => return deny(),
    };
    if id == u32::MAX {
        return deny();
    }
    let mut e = Encoder::new();
    let response = if let Some(update) = update {
        if cred.uid != 0
            || !auth.is_some_and(|a| {
                !a.principal.is_empty()
                    && Some(a.principal) == service.admin.as_deref()
                    && matches!(
                        a.service,
                        crate::rpcsec_gss::GssService::Integrity
                            | crate::rpcsec_gss::GssService::Privacy
                    )
            })
            || shared.options.read_only
            || shared
                .view
                .as_ref()
                .is_some_and(|v| !v.mount(&path).is_ok_and(|node| !v.read_only(node)))
        {
            return deny();
        }
        service
            .provider
            .set_quota(&path, account, update, procedure == 4)
    } else {
        service.provider.get_quota(&path, account)
    };
    match response {
        Ok(Some(value)) if matches!(procedure, 1 | 3) || value.active => {
            e.write_u32(Q_OK);
            value.encode(&mut e);
        }
        Ok(_) => e.write_u32(Q_NOQUOTA),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return deny(),
        Err(_) => return Err(RpcError::SystemError),
    }
    Ok(e.into_bytes())
}

/// Linux 5.14+ filesystem quotas using `quotactl_fd` for reads and updates.
///
/// Each entry pins a local directory at configuration time. The kernel
/// reports totals for its filesystem, including usage outside that directory.
/// Querying unrelated local accounts generally requires `CAP_SYS_ADMIN`.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct LinuxQuota {
    roots: std::collections::HashMap<String, std::fs::File>,
}

#[cfg(target_os = "linux")]
impl LinuxQuota {
    /// Pins the directory backing a single named export.
    ///
    /// # Errors
    ///
    /// Returns [`Self::add_export`] errors if the name or directory is invalid.
    pub fn new(export: &str, path: impl AsRef<std::path::Path>) -> io::Result<Self> {
        let mut provider = Self::default();
        provider.add_export(export, path)?;
        Ok(provider)
    }

    /// Registers another export using a trusted local directory path.
    ///
    /// # Errors
    ///
    /// Rejects invalid or duplicate export names and propagates errors from
    /// opening the directory. The final path component cannot be a symlink.
    pub fn add_export(
        &mut self,
        export: &str,
        path: impl AsRef<std::path::Path>,
    ) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        if !export.starts_with('/')
            || export.len() > 1024
            || export
                .split('/')
                .skip(1)
                .any(|s| matches!(s, "" | "." | "..") || s.len() > 255 || s.contains('\0'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid quota export",
            ));
        }
        if self.roots.contains_key(export) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "duplicate quota export",
            ));
        }
        let dir = std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        self.roots.insert(export.to_owned(), dir);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl QuotaProvider for LinuxQuota {
    fn get_quota(&self, export: &str, account: QuotaSubject) -> io::Result<Option<Quota>> {
        use std::os::fd::AsRawFd;
        use std::time::{SystemTime, UNIX_EPOCH};

        let Some(dir) = self.roots.get(export) else {
            return Ok(None);
        };
        let (kind, id) = match account {
            QuotaSubject::User(id) => (0, id),
            QuotaSubject::Group(id) => (1, id),
        };
        let mut data = std::mem::MaybeUninit::<libc::dqblk>::zeroed();
        // SAFETY: the descriptor remains live throughout the call. Q_GETQUOTA
        // writes one Linux dqblk to a properly aligned, writable buffer.
        let result = unsafe {
            libc::syscall(
                libc::SYS_quotactl_fd,
                dir.as_raw_fd(),
                libc::QCMD(libc::Q_GETQUOTA, kind),
                id,
                data.as_mut_ptr(),
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::ESRCH | libc::EOPNOTSUPP | libc::ENOSYS) => Ok(None),
                _ => Err(error),
            };
        }
        // SAFETY: dqblk consists of integer fields, initialized to zero before
        // the successful syscall so absent optional fields also have a value.
        let data = unsafe { data.assume_init() };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Ok(Some(Quota {
            active: true,
            hard_bytes: data.dqb_bhardlimit.saturating_mul(1024),
            soft_bytes: data.dqb_bsoftlimit.saturating_mul(1024),
            used_bytes: data.dqb_curspace,
            hard_files: data.dqb_ihardlimit,
            soft_files: data.dqb_isoftlimit,
            used_files: data.dqb_curinodes,
            space_grace_seconds: data.dqb_btime.saturating_sub(now),
            file_grace_seconds: data.dqb_itime.saturating_sub(now),
        }))
    }
    fn set_quota(
        &self,
        export: &str,
        account: QuotaSubject,
        update: QuotaUpdate,
        active_only: bool,
    ) -> io::Result<Option<Quota>> {
        use std::os::fd::AsRawFd;
        use std::time::{SystemTime, UNIX_EPOCH};
        let Some(dir) = self.roots.get(export) else {
            return Ok(None);
        };
        if active_only && !self.get_quota(export, account)?.is_some_and(|q| q.active) {
            return Ok(None);
        }
        let (kind, id) = match account {
            QuotaSubject::User(id) => (0, id),
            QuotaSubject::Group(id) => (1, id),
        };
        let limits = libc::QIF_LIMITS | libc::QIF_TIMES;
        let (q, valid) = match update {
            QuotaUpdate::Limits(q) => (q, limits),
            QuotaUpdate::Usage(q) => (q, libc::QIF_USAGE),
            QuotaUpdate::All(q) => (q, limits | libc::QIF_USAGE),
        };
        if valid & limits != 0
            && (!q.hard_bytes.is_multiple_of(1024) || !q.soft_bytes.is_multiple_of(1024))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let deadline = |seconds: u64| {
            if seconds == 0 {
                0
            } else {
                now.saturating_add(seconds)
            }
        };
        // SAFETY: Linux dqblk contains only integers, with a zeroable representation.
        let mut data: libc::dqblk = unsafe { std::mem::zeroed() };
        data.dqb_valid = valid;
        data.dqb_bhardlimit = q.hard_bytes / 1024;
        data.dqb_bsoftlimit = q.soft_bytes / 1024;
        data.dqb_curspace = q.used_bytes;
        data.dqb_ihardlimit = q.hard_files;
        data.dqb_isoftlimit = q.soft_files;
        data.dqb_curinodes = q.used_files;
        data.dqb_btime = deadline(q.space_grace_seconds);
        data.dqb_itime = deadline(q.file_grace_seconds);
        // SAFETY: the file and initialized input record live through this syscall.
        let result = unsafe {
            libc::syscall(
                libc::SYS_quotactl_fd,
                dir.as_raw_fd(),
                libc::QCMD(libc::Q_SETQUOTA, kind),
                id,
                &data as *const _,
            )
        };
        if result < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ESRCH | libc::ENOSYS | libc::EOPNOTSUPP) => Ok(None),
                _ => Err(err),
            };
        }
        self.get_quota(export, account)
    }
}
