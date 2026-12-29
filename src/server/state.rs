//! Private, exclusively owned, crash-durable protocol state storage.

#[cfg(target_os = "linux")]
pub(super) use linux::Directory;

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::fs::{DirBuilder, File};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::path::Path;
    use std::sync::Mutex;

    pub(crate) struct Directory {
        directory: File,
        lock: File,
        writer: Mutex<()>,
    }

    fn name(value: &str) -> io::Result<CString> {
        if value.is_empty()
            || value.len() > 128
            || value == "."
            || value == ".."
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid server state filename",
            ));
        }
        CString::new(value).map_err(io::Error::other)
    }

    impl Directory {
        pub(crate) fn open(path: impl AsRef<Path>) -> io::Result<Self> {
            let path = path.as_ref();
            DirBuilder::new().recursive(true).mode(0o700).create(path)?;
            Self::open_existing(path)
        }

        pub(crate) fn open_existing(path: &Path) -> io::Result<Self> {
            let path = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
            // SAFETY: path is terminated and fd ownership is transferred below.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: this is a new, exclusively owned descriptor.
            let directory = unsafe { File::from_raw_fd(fd) };
            let metadata = directory.metadata()?;
            // SAFETY: geteuid has no preconditions.
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "server state directory must be owned by the daemon and have mode 0700",
                ));
            }
            // SAFETY: the directory is pinned, and lock is a single constant component.
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    c"lock".as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fd is a new descriptor.
            let lock = unsafe { File::from_raw_fd(fd) };
            if !lock.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "server state lock must be a regular file",
                ));
            }
            lock.try_lock().map_err(|e| match e {
                std::fs::TryLockError::WouldBlock => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "server state directory is already in use",
                ),
                std::fs::TryLockError::Error(error) => error,
            })?;
            Ok(Self {
                directory,
                lock,
                writer: Mutex::new(()),
            })
        }

        pub(crate) fn descriptor(&self) -> &File {
            &self.directory
        }

        /// Fail closed if a mount, directory, or lock inode was replaced.
        /// Reassert the exclusive flock on the original open file description.
        pub(crate) fn verify_owner(&self, path: &Path) -> io::Result<()> {
            let dir = self.directory.metadata()?;
            let public_dir = path.symlink_metadata()?;
            let lock = self.lock.metadata()?;
            let public_lock = path.join("lock").symlink_metadata()?;
            // SAFETY: geteuid has no preconditions.
            let owner = unsafe { libc::geteuid() };
            if (dir.dev(), dir.ino()) != (public_dir.dev(), public_dir.ino())
                || (lock.dev(), lock.ino()) != (public_lock.dev(), public_lock.ino())
                || dir.uid() != owner
                || dir.mode() & 0o077 != 0
                || lock.uid() != owner
                || lock.mode() & 0o077 != 0
                || lock.nlink() != 1
            {
                return Err(io::Error::other("server state ownership changed"));
            }
            // SAFETY: the locked descriptor remains open during the call.
            if unsafe { libc::flock(self.lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub(crate) fn load(&self, filename: &str, maximum: usize) -> io::Result<Option<Vec<u8>>> {
            let filename = name(filename)?;
            // SAFETY: pinned directory and validated component; never follows a symlink.
            let fd = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    filename.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let error = io::Error::last_os_error();
                return if error.kind() == io::ErrorKind::NotFound {
                    Ok(None)
                } else {
                    Err(error)
                };
            }
            // SAFETY: fd is a new descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() > maximum as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid or oversized server state file",
                ));
            }
            let mut data = Vec::new();
            file.take(maximum as u64 + 1).read_to_end(&mut data)?;
            if data.len() > maximum {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized server state file",
                ));
            }
            Ok(Some(data))
        }

        pub(crate) fn store(&self, filename: &str, data: &[u8]) -> io::Result<()> {
            let filename = name(filename)?;
            let _guard = self
                .writer
                .lock()
                .map_err(|_| io::Error::other("server state writer poisoned"))?;
            // Random names avoid collisions with files left by a crashed daemon,
            // including after PID reuse. O_EXCL still prevents overwriting them.
            let (temporary, fd) = loop {
                let mut random = [0u8; 16];
                getrandom::fill(&mut random).map_err(io::Error::other)?;
                let temporary = name(&format!(".next-{:032x}", u128::from_be_bytes(random)))?;
                // SAFETY: pinned directory, validated component and exclusive creation.
                let fd = unsafe {
                    libc::openat(
                        self.directory.as_raw_fd(),
                        temporary.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600,
                    )
                };
                if fd >= 0 {
                    break (temporary, fd);
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            };
            // SAFETY: fd is a new descriptor.
            let mut file = unsafe { File::from_raw_fd(fd) };
            let result = (|| {
                file.write_all(data)?;
                file.sync_all()?;
                // SAFETY: both paths are validated and relative to the same pinned directory.
                if unsafe {
                    libc::renameat(
                        self.directory.as_raw_fd(),
                        temporary.as_ptr(),
                        self.directory.as_raw_fd(),
                        filename.as_ptr(),
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                self.directory.sync_all()
            })();
            if result.is_err() {
                // SAFETY: private directory plus writer serialization protects this temporary name.
                unsafe {
                    libc::unlinkat(self.directory.as_raw_fd(), temporary.as_ptr(), 0);
                }
            }
            result
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn state_is_exclusive_atomic_and_survives_reopen() {
            let path = std::env::temp_dir().join(format!("nfs-state-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            let state = Directory::open(&path).unwrap();
            assert!(Directory::open(&path).is_err());
            assert!(state.load("clients", 64).unwrap().is_none());
            state.store("clients", b"first").unwrap();
            state.store("clients", b"second").unwrap();
            assert!(state.store("../escape", b"bad").is_err());
            assert!(state.load("clients", 2).is_err());
            drop(state);
            let state = Directory::open(&path).unwrap();
            assert_eq!(state.load("clients", 64).unwrap().unwrap(), b"second");
            std::os::unix::fs::symlink("clients", path.join("alias")).unwrap();
            assert!(state.load("alias", 64).is_err());
            drop(state);
            std::fs::remove_dir_all(path).unwrap();
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct Directory;
#[cfg(not(target_os = "linux"))]
impl Directory {
    pub(crate) fn open(_: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    pub(crate) fn load(&self, _: &str, _: usize) -> std::io::Result<Option<Vec<u8>>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    pub(crate) fn store(&self, _: &str, _: &[u8]) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}
