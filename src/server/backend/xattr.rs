//! Linux maps RFC 8276 keys to the user namespace of a pinned inode.
use super::local::{map_io, proc_path};
use super::{Credentials, FsResult, NfsStatus};
use crate::v4::SetXattrOption;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

const PREFIX: &[u8] = b"user.";
const RESERVED: &[u8] = b"nfs_rs.create_verifier";
const MAX_SIZE: usize = 65_536;

fn name(key: &[u8]) -> FsResult<CString> {
    if key == RESERVED {
        return Err(NfsStatus::Access);
    }
    if key.is_empty() {
        return Err(NfsStatus::Inval);
    }
    if key.len() > 255 - PREFIX.len() {
        return Err(NfsStatus::NameTooLong);
    }
    CString::new([PREFIX, key].concat()).map_err(|_| NfsStatus::Inval)
}

fn last_error() -> NfsStatus {
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENODATA) => NfsStatus::NoEnt,
        Some(libc::E2BIG | libc::ERANGE) => NfsStatus::Fbig,
        _ => map_io(err),
    }
}

pub(super) fn supported(file: &File, metadata: &Metadata) -> bool {
    if !metadata.is_file() && !metadata.is_dir() {
        return false;
    }
    let path = proc_path(file);
    // SAFETY: the path resolves to a pinned regular file or directory and
    // the zero-size query does not dereference the output buffer.
    let size = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"user.nfs_rs.create_verifier".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    size >= 0 || io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA)
}

pub(super) fn check(
    file: &File,
    metadata: &Metadata,
    cred: &Credentials,
    write: bool,
) -> FsResult<()> {
    if !metadata.is_file() && !metadata.is_dir() {
        return Err(NfsStatus::Inval);
    }
    // Linux restricts user xattr updates on sticky directories to the owner.
    if write
        && metadata.is_dir()
        && metadata.mode() & 0o1000 != 0
        && cred.uid != 0
        && cred.uid != metadata.uid()
    {
        return Err(NfsStatus::Access);
    }
    super::acl::access(file, metadata, cred, if write { 2 } else { 4 })
}

pub(super) fn get(file: &File, key: &[u8]) -> FsResult<Vec<u8>> {
    let name = name(key)?;
    let mut buf = vec![0; MAX_SIZE];
    // SAFETY: the descriptor is open, the name terminated and the output
    // buffer is writable for the full length passed to fgetxattr.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if size < 0 {
        return Err(last_error());
    }
    buf.truncate(size as usize);
    Ok(buf)
}

pub(super) fn list(file: &File) -> FsResult<Vec<Vec<u8>>> {
    let mut buf = vec![0u8; MAX_SIZE];
    // SAFETY: flistxattr writes at most buf.len() bytes into this buffer.
    let size = unsafe { libc::flistxattr(file.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if size < 0 {
        return Err(last_error());
    }
    Ok(buf[..size as usize]
        .split(|&b| b == 0)
        .filter_map(|name| name.strip_prefix(PREFIX))
        .filter(|&key| !key.is_empty() && key != RESERVED)
        .map(<[u8]>::to_vec)
        .collect())
}

pub(super) fn set(file: &File, key: &[u8], value: &[u8], option: SetXattrOption) -> FsResult<()> {
    if value.len() > MAX_SIZE {
        return Err(NfsStatus::Fbig);
    }
    let name = name(key)?;
    let flags = match option {
        SetXattrOption::Either => 0,
        SetXattrOption::Create => libc::XATTR_CREATE,
        SetXattrOption::Replace => libc::XATTR_REPLACE,
    };
    // SAFETY: the name is NUL-terminated, the descriptor and value stay
    // alive for the syscall, and the kernel tests the condition atomically.
    if unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            flags,
        )
    } < 0
    {
        return Err(last_error());
    }
    file.sync_all().map_err(map_io)
}

pub(super) fn remove(file: &File, key: &[u8]) -> FsResult<()> {
    let name = name(key)?;
    // SAFETY: the descriptor and NUL-terminated name stay alive for the call.
    if unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr()) } < 0 {
        return Err(last_error());
    }
    file.sync_all().map_err(map_io)
}
