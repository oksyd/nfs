//! Linux object locators used only within the authenticated shared-storage control plane.
use super::{FsResult, NfsStatus, OpenedFile, local::map_io, opened::LocalOpened, persistent};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::Arc;

pub(super) fn identity(root: &File) -> FsResult<Vec<u8>> {
    let native = persistent::native(root).map_err(map_io)?;
    let mount = File::open(format!("/proc/self/fd/{}", root.as_raw_fd())).map_err(map_io)?;
    // Probe the exact privilege and kernel capability required by the DS.
    persistent::open_native(&mount, &native).map_err(map_io)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the complete structure on success.
    if unsafe { libc::fstatfs(root.as_raw_fd(), stat.as_mut_ptr()) } < 0 {
        return Err(map_io(std::io::Error::last_os_error()));
    }
    let stat = unsafe { stat.assume_init() };
    let fsid = unsafe {
        std::slice::from_raw_parts(
            (&stat.f_fsid as *const libc::fsid_t).cast::<u8>(),
            std::mem::size_of::<libc::fsid_t>(),
        )
    };
    Ok([b"NFSSHARE1".as_slice(), fsid, native.as_slice()].concat())
}
pub(super) fn open(
    root: &File,
    handle: &[u8],
    read: bool,
    write: bool,
) -> FsResult<Arc<dyn OpenedFile>> {
    if !read && !write {
        return Err(NfsStatus::Inval);
    }
    let mount = File::open(format!("/proc/self/fd/{}", root.as_raw_fd())).map_err(map_io)?;
    let object = persistent::open_native(&mount, handle).map_err(map_io)?;
    let meta = object.metadata().map_err(map_io)?;
    if !meta.is_file() || meta.dev() != root.metadata().map_err(map_io)?.dev() {
        return Err(NfsStatus::Xdev);
    }
    // Reopen the pinned object, never a namespace path. MDS authority comes
    // from the private control plane, not a fabricated uid=0 credential.
    let file = OpenOptions::new()
        .read(read)
        .write(write)
        .custom_flags(libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", object.as_raw_fd()))
        .map_err(map_io)?;
    Ok(Arc::new(LocalOpened {
        file,
        id: 0,
        readable: read,
        writable: write,
    }))
}
