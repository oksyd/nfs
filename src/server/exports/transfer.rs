//! Copy a quiescent, trusted Linux export into a private staging area.
//! Never follow a data-tree symlink or open a special file for data I/O.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{
    DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, lchown, symlink,
};
use std::path::{Path, PathBuf};

pub(super) fn transfer(source: &Path, destination: &Path) -> crate::Result<()> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let name = destination.file_name().ok_or_else(invalid)?;
    let parent = destination.parent().ok_or_else(invalid)?.canonicalize()?;
    let destination = parent.join(name);
    if !fs::symlink_metadata(source)?.is_dir() {
        return Err(io::Error::from(io::ErrorKind::NotADirectory).into());
    }
    let source = source.canonicalize()?;
    let root = fs::metadata(&source)?;
    for ancestor in parent.ancestors() {
        let meta = fs::metadata(ancestor)?;
        if (meta.dev(), meta.ino()) == (root.dev(), root.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "migration destination inside source",
            )
            .into());
        }
    }
    match fs::symlink_metadata(&destination) {
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists).into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let parent_fd = directory(&parent)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let staging = parent.join(format!(".nfs-move-{:032x}", u128::from_be_bytes(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let payload = staging.join("tree");
    let run = || -> io::Result<()> {
        // A destination default ACL or umask may have removed even the
        // owner's search bit. Do not let these defaults enter the payload.
        fs::set_permissions(&staging, Permissions::from_mode(0o700))?;
        let staging_fd = directory(&staging)?;
        clear_acls(&staging_fd)?;
        copy_tree(&source, &payload, &staging_fd.metadata()?)?;
        staging_fd.sync_all()?;
        publish(&payload, &destination)?;
        staging_fd.sync_all()?;
        parent_fd.sync_all()
    };
    let result = run();
    // The wrapper stays private even if the source root has world access.
    // This path is never the published tree, including on rename failure.
    let cleanup = fs::remove_dir_all(&staging).and_then(|_| parent_fd.sync_all());
    match (result, cleanup) {
        (Err(primary), Err(cleanup)) => Err(crate::Error::cleanup(
            "remove migration staging directory",
            primary.into(),
            cleanup.into(),
        )),
        (Err(e), _) | (_, Err(e)) => Err(e.into()),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn cpath(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(Into::into)
}

fn publish(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (cpath(from)?, cpath(to)?);
    // SAFETY: both strings live through the syscall. RENAME_NOREPLACE is
    // mandatory even for an empty destination directory created mid-copy.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn pin(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
}

fn directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

fn mount(file: &File) -> io::Result<u64> {
    // st_dev cannot distinguish bind mounts of the same filesystem.
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| io::Error::other("no Linux mount ID for migration source"))
}

fn reopen(file: &File) -> io::Result<File> {
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn copy_tree(root: &Path, payload: &Path, staging: &Metadata) -> io::Result<()> {
    let root_mount = mount(&pin(root)?)?;
    let mut pending = vec![(root.to_owned(), payload.to_owned())];
    let mut directories = Vec::new();
    let mut links: HashMap<(u64, u64), (PathBuf, u64)> = HashMap::new();
    while let Some((path, target)) = pending.pop() {
        // O_PATH captures even a device node without opening its driver.
        let pinned = pin(&path)?;
        if mount(&pinned)? != root_mount {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "migration crosses a mount",
            ));
        }
        let meta = pinned.metadata()?;
        if meta.is_dir() {
            // A bind-mounted alias of a source subdirectory can escape the
            // lexical parent check. Never recurse into our own staging tree.
            if (meta.dev(), meta.ino()) == (staging.dev(), staging.ino()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "migration staging directory inside source",
                ));
            }
            fs::DirBuilder::new().mode(0o700).create(&target)?;
            fs::set_permissions(&target, Permissions::from_mode(0o700))?;
            for item in fs::read_dir(&path)? {
                let item = item?;
                pending.push((item.path(), target.join(item.file_name())));
            }
            directories.push((path, target, meta));
            continue;
        }
        if !meta.is_file() && !meta.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "migration requires directories, regular files or symlinks",
            ));
        }
        if meta.nlink() > 1 {
            let key = (meta.dev(), meta.ino());
            if let Some((previous, remaining)) = links.get_mut(&key) {
                fs::hard_link(previous, &target)?;
                *remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("hard-link count changed"))?;
                continue;
            }
            links.insert(key, (target.clone(), meta.nlink() - 1));
        }
        if meta.is_symlink() {
            symlink(fs::read_link(&path)?, &target)?;
            restore(&target, &meta, None)?;
        } else {
            let mut source = reopen(&pinned)?;
            let mut dest = OpenOptions::new()
                .mode(0o600)
                .write(true)
                .create_new(true)
                .open(&target)?;
            copy_extents(&mut source, &mut dest, meta.len())?;
            restore(&target, &meta, Some((&source, &dest)))?;
        }
    }
    if links.values().any(|(_, remaining)| *remaining != 0) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "source has hard links outside the exported directory",
        ));
    }
    // Delay directory modes, owners and timestamps until every child and
    // hard link exists. This also prevents a source default ACL from changing
    // the creation mode of other payload objects.
    for (path, target, meta) in directories.into_iter().rev() {
        let source = directory(&path)?;
        let dest = directory(&target)?;
        restore(&target, &meta, Some((&source, &dest)))?;
    }
    Ok(())
}

fn copy_extents(source: &mut File, destination: &mut File, len: u64) -> io::Result<()> {
    destination.set_len(len)?;
    let mut offset = 0;
    while offset < len {
        // SAFETY: lseek64 only changes this private regular file's cursor.
        let data = unsafe { libc::lseek64(source.as_raw_fd(), offset as i64, libc::SEEK_DATA) };
        let (start, end) = if data < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::ENXIO) => break,
                Some(libc::EINVAL | libc::EOPNOTSUPP) => (offset, len),
                _ => return Err(e),
            }
        } else {
            // SAFETY: data is a valid offset returned by SEEK_DATA above.
            let hole = unsafe { libc::lseek64(source.as_raw_fd(), data, libc::SEEK_HOLE) };
            if hole < 0 {
                return Err(io::Error::last_os_error());
            }
            (data as u64, (hole as u64).min(len))
        };
        if start < offset || start >= end {
            return Err(io::Error::other("invalid migration extent"));
        }
        source.seek(SeekFrom::Start(start))?;
        destination.seek(SeekFrom::Start(start))?;
        if io::copy(&mut source.take(end - start), destination)? != end - start {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        offset = end;
    }
    Ok(())
}

fn restore(path: &Path, meta: &Metadata, files: Option<(&File, &File)>) -> io::Result<()> {
    let current = fs::symlink_metadata(path)?;
    if (meta.uid(), meta.gid()) != (current.uid(), current.gid()) {
        lchown(path, Some(meta.uid()), Some(meta.gid()))?;
    }
    if let Some((source, dest)) = files {
        copy_xattrs(source, dest)?;
        dest.set_permissions(Permissions::from_mode(meta.mode() & 0o7777))?;
    }
    let dst = cpath(path)?;
    let times = [
        libc::timespec {
            tv_sec: meta.atime() as _,
            tv_nsec: meta.atime_nsec() as _,
        },
        libc::timespec {
            tv_sec: meta.mtime() as _,
            tv_nsec: meta.mtime_nsec() as _,
        },
    ];
    // SAFETY: the array contains exactly two timespecs. The final symlink,
    // if present, is updated without touching its target.
    if unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            dst.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let copied = fs::symlink_metadata(path)?;
    if (
        meta.uid(),
        meta.gid(),
        meta.mode(),
        meta.atime(),
        meta.atime_nsec(),
        meta.mtime(),
        meta.mtime_nsec(),
    ) != (
        copied.uid(),
        copied.gid(),
        copied.mode(),
        copied.atime(),
        copied.atime_nsec(),
        copied.mtime(),
        copied.mtime_nsec(),
    ) {
        return Err(io::Error::other("destination cannot preserve metadata"));
    }
    if let Some((_, dest)) = files {
        dest.sync_all()?;
    }
    Ok(())
}

const ACCESS: &CStr = c"system.posix_acl_access";
const DEFAULT: &CStr = c"system.posix_acl_default";

fn clear_acls(dest: &File) -> io::Result<()> {
    for name in [ACCESS, DEFAULT] {
        // SAFETY: these are constant attribute names and an open descriptor.
        if unsafe { libc::fremovexattr(dest.as_raw_fd(), name.as_ptr()) } < 0 {
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
                return Err(e);
            }
        }
    }
    Ok(())
}

fn copy_xattrs(source: &File, dest: &File) -> io::Result<()> {
    let mut names = vec![0u8; 65536];
    // SAFETY: the kernel writes at most names.len() bytes into names.
    let size =
        unsafe { libc::flistxattr(source.as_raw_fd(), names.as_mut_ptr().cast(), names.len()) };
    if size < 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(libc::EOPNOTSUPP) {
            Ok(())
        } else {
            Err(e)
        };
    }
    let mut value = Vec::new();
    for raw in names[..size as usize].split_inclusive(|b| *b == 0) {
        let name = CStr::from_bytes_with_nul(raw).map_err(|_| io::ErrorKind::InvalidData)?;
        if name != ACCESS && name != DEFAULT && !raw.starts_with(b"user.") {
            // Leave LSM labels to the destination policy. Other privileged
            // metadata (including file capabilities) cannot be dropped.
            if name == c"security.selinux" {
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported privileged xattr",
            ));
        }
        value.resize(65536, 0u8);
        // SAFETY: name is NUL-terminated. Both descriptors and the value
        // buffer remain alive for each operation.
        let n = unsafe {
            libc::fgetxattr(
                source.as_raw_fd(),
                name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        if n < 0
            || unsafe {
                libc::fsetxattr(
                    dest.as_raw_fd(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    n as usize,
                    0,
                )
            } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{Duration, UNIX_EPOCH};

    struct Tree(PathBuf);
    impl Tree {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let path = std::env::temp_dir().join(format!(
                "nfs-migration-{:032x}",
                u128::from_be_bytes(random)
            ));
            fs::create_dir(&path).unwrap();
            fs::create_dir(path.join("source")).unwrap();
            Self(path)
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn copies_tree_holes_links_modes_and_times_without_following_symlinks() -> crate::Result<()> {
        let tree = Tree::new();
        let source = tree.0.join("source");
        let dest = tree.0.join("dest");
        let sub = source.join("sub");
        fs::create_dir(&sub)?;
        fs::set_permissions(&sub, Permissions::from_mode(0o2751))?;
        let mut f = File::create(sub.join("file"))?;
        f.write_all(b"start")?;
        f.seek(SeekFrom::Start(1024 * 1024))?;
        f.write_all(b"end")?;
        f.sync_all()?;
        f.set_permissions(Permissions::from_mode(0o641))?;
        fs::hard_link(sub.join("file"), source.join("second"))?;
        fs::write(tree.0.join("outside"), b"unrelated")?;
        symlink("../outside", source.join("link"))?;
        symlink("absent", source.join("broken"))?;
        let accessed = UNIX_EPOCH + Duration::new(1_600_000_000, 111_111_111);
        let modified = UNIX_EPOCH + Duration::new(1_700_000_000, 222_222_222);
        f.set_times(
            fs::FileTimes::new()
                .set_accessed(accessed)
                .set_modified(modified),
        )?;
        transfer(&source, &dest)?;
        let copied = fs::metadata(dest.join("sub/file"))?;
        assert_eq!(copied.accessed()?, accessed);
        assert_eq!(copied.modified()?, modified);
        assert_eq!(copied.ino(), fs::metadata(dest.join("second"))?.ino());
        assert_ne!(copied.ino(), f.metadata()?.ino());
        assert_eq!(copied.mode() & 0o7777, 0o641);
        assert_eq!(
            fs::metadata(dest.join("sub"))?.mode(),
            fs::metadata(&sub)?.mode()
        );
        assert_eq!(
            fs::read(dest.join("sub/file"))?,
            fs::read(sub.join("file"))?
        );
        assert_eq!(fs::read_link(dest.join("link"))?, Path::new("../outside"));
        assert_eq!(fs::read_link(dest.join("broken"))?, Path::new("absent"));
        assert_eq!(fs::read(tree.0.join("outside"))?, b"unrelated");
        Ok(())
    }

    fn set(file: &File, name: &CStr, value: &[u8]) -> io::Result<()> {
        // SAFETY: the test owns the open file, name and live value slice.
        if unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn value(file: &File, name: &CStr) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0u8; 1024];
        // SAFETY: these buffers live through the fgetxattr call.
        let size = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                name.as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        if size < 0 {
            return Err(io::Error::last_os_error());
        }
        bytes.truncate(size as usize);
        Ok(bytes)
    }

    #[test]
    fn copies_user_xattrs_and_acl_without_leaking_parent_default_acl() -> crate::Result<()> {
        let tree = Tree::new();
        let root = tree.0.join("source");
        let dest = tree.0.join("dest");
        let source = File::create(root.join("file"))?;
        File::create(root.join("plain"))?;
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 6u16, u32::MAX),
            (2, 4, source.metadata()?.uid()),
            (4, 4, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        let key = c"user.nfs_rs.create_verifier";
        if let Err(error) = set(&source, ACCESS, &acl) {
            if error.raw_os_error() == Some(libc::EOPNOTSUPP) {
                return Ok(());
            }
            return Err(error.into());
        }
        set(&source, key, b"01234567")?;
        set(&File::open(&root)?, DEFAULT, &acl)?;
        set(&File::open(&tree.0)?, DEFAULT, &acl)?;
        transfer(&root, &dest)?;
        let target = File::open(dest.join("file"))?;
        assert_eq!(value(&target, key)?, b"01234567");
        assert_eq!(value(&target, ACCESS)?, acl);
        assert_eq!(value(&File::open(&dest)?, DEFAULT)?, acl);
        assert_eq!(
            value(&File::open(dest.join("plain"))?, ACCESS)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENODATA)
        );
        Ok(())
    }

    #[test]
    fn refuses_overwrite_nested_target_special_files_and_external_hard_links() -> crate::Result<()>
    {
        let tree = Tree::new();
        let root = tree.0.join("source");
        let dest = tree.0.join("dest");
        fs::create_dir(&dest)?;
        assert!(transfer(&root, &dest).is_err());
        assert_eq!(
            publish(&root, &dest).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        fs::remove_dir(&dest)?;
        assert!(transfer(&root, &root.join("nested")).is_err());
        symlink("missing", &dest)?;
        assert!(transfer(&root, &dest).is_err());
        fs::remove_file(&dest)?;
        let socket = std::os::unix::net::UnixListener::bind(root.join("socket"))?;
        assert!(transfer(&root, &dest).is_err());
        assert!(!dest.exists());
        drop(socket);
        fs::remove_file(root.join("socket"))?;
        fs::write(root.join("file"), b"data")?;
        fs::hard_link(root.join("file"), tree.0.join("other"))?;
        assert!(transfer(&root, &dest).is_err());
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(&tree.0)?.count(), 2);
        Ok(())
    }
}
