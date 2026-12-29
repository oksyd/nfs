//! Private sidecar files for NFSv4 OPENATTR. Never place them in the export.
use super::*;
use crate::server::state::Directory;
use std::path::PathBuf;

pub(super) struct Store {
    pub(super) path: PathBuf,
    directory: Directory,
    dev: u64,
}

impl LocalFileSystem {
    /// Enables NFSv4 OPENATTR for regular files and directories.
    ///
    /// The directory must already exist, have mode 0700, belong to the
    /// daemon and be dedicated to this export. Keep it outside every
    /// exported tree and back it up with the files. Named attributes are
    /// regular files in private per-object directories, independent of
    /// RFC 8276 user extended attributes. Access requires ownership of
    /// the base object or unsquashed UID 0, plus ordinary permissions on
    /// the attribute file. Only regular attributes can be created.
    ///
    /// Renames and hard links preserve the association. The server reopens
    /// the same directory after restart using the object's native handle.
    /// Handles to attribute files are volatile. Out-of-band deletions may
    /// leave orphaned directories, which are never matched by inode number
    /// alone. Keep the storage private and do not modify it while serving.
    ///
    /// ```no_run
    /// # #[cfg(target_os = "linux")]
    /// # {
    /// use nfs::server::{LocalFileSystem, Server};
    ///
    /// let fs = LocalFileSystem::new("/srv/public")?
    ///     .with_named_attributes("/srv/private/attributes")?;
    /// let server = Server::builder(fs).bind("127.0.0.1:12049")?;
    /// server.wait()?;
    /// # }
    /// # Ok::<(), nfs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Fails if the export filesystem lacks generation-aware native handles,
    /// the store is unsafe, already locked or bound to another export,
    /// or persistent handle registration is enabled.
    pub fn with_named_attributes(mut self, directory: impl AsRef<Path>) -> crate::Result<Self> {
        let path = directory.as_ref();
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe NFS named attribute store",
            )
        };
        if self.named.is_some() || !path.symlink_metadata()?.is_dir() {
            return Err(invalid().into());
        }
        let path = path.canonicalize()?;
        self.validate_shared_control_directory(&path)
            .map_err(|_| invalid())?;
        let nodes = self.nodes.get_mut().map_err(|_| invalid())?;
        if nodes.persistent.is_some() || nodes.entries.len() != 1 {
            return Err(invalid().into());
        }
        let root = &nodes.entries[&ROOT].file;
        let export = std::fs::canonicalize(format!("/proc/self/fd/{}", root.as_raw_fd()))?;
        if export.starts_with(&path) {
            return Err(invalid().into());
        }
        let dev = root.metadata()?.dev();
        let identity = super::super::persistent::native(root)?;
        let directory = Directory::open_existing(&path)?;
        directory.verify_owner(&path)?;
        match directory.load("attribute-root", 132)? {
            Some(old) if old != identity => return Err(invalid().into()),
            Some(_) => {}
            None => {
                for child in std::fs::read_dir(&path)? {
                    if child?.file_name() != "lock" {
                        return Err(invalid().into());
                    }
                }
                directory.store("attribute-root", &identity)?;
            }
        }
        self.named = Some(Store {
            path,
            directory,
            dev,
        });
        Ok(self)
    }

    pub(super) fn authorized<'a>(
        &'a self,
        ids: &[NodeId],
        cred: &Credentials,
    ) -> FsResult<MutexGuard<'a, Nodes>> {
        let nodes = self.lock_for(ids)?;
        if self.named.is_none() {
            return Ok(nodes);
        }
        for id in ids {
            if let Some(base) = nodes.entries.get(id).and_then(|node| node.named) {
                let (_, metadata) = node(&nodes, base)?;
                if cred.uid != 0 && cred.uid != metadata.uid() {
                    return Err(NfsStatus::Access);
                }
            }
        }
        Ok(nodes)
    }

    pub(super) fn attribute_directory(
        &self,
        nodes: &Nodes,
        id: NodeId,
        create: bool,
    ) -> FsResult<File> {
        let store = self.named.as_ref().ok_or(NfsStatus::NotSupported)?;
        let (object, metadata) = node(nodes, id)?;
        if object.named.is_some()
            || !(metadata.is_dir() || metadata.is_file())
            || metadata.dev() != store.dev
        {
            return Err(NfsStatus::NotSupported);
        }
        let name = storage_key(&object.file)?;
        let root = store.directory.descriptor();
        let fd = root.as_raw_fd();
        let directory = match open_child(fd, &name) {
            Err(NfsStatus::NoEnt) if create => {
                // SAFETY: the private directory is pinned and the name is one generated component.
                result(unsafe { libc::mkdirat(fd, name.as_ptr(), 0o700) })?;
                root.sync_all().map_err(map_io)?;
                open_child(fd, &name)?
            }
            other => other?,
        };
        let metadata = directory.metadata().map_err(map_io)?;
        if !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != root.metadata().map_err(map_io)?.uid()
        {
            return Err(NfsStatus::Access);
        }
        Ok(directory)
    }
}

fn storage_key(file: &File) -> FsResult<CString> {
    let handle = super::super::persistent::native(file).map_err(map_io)?;
    let mut name = String::from("attr-");
    for byte in handle {
        use std::fmt::Write;
        write!(&mut name, "{byte:02x}").map_err(|_| NfsStatus::ServerFault)?;
    }
    component(&name)
}

impl LocalFileSystem {
    // The base unlink has already committed, so cleanup cannot make it fail.
    // Keep a pinned inode until the generation-specific directory is gone.
    pub(super) fn cleanup_attributes(&self, file: &File) -> FsResult<()> {
        let Some(store) = &self.named else {
            return Ok(());
        };
        let metadata = file.metadata().map_err(map_io)?;
        if metadata.nlink() != 0
            || metadata.dev() != store.dev
            || !(metadata.is_file() || metadata.is_dir())
        {
            return Ok(());
        }
        let name = storage_key(file)?;
        let root = store.directory.descriptor();
        let dir = match open_child(root.as_raw_fd(), &name) {
            Err(NfsStatus::NoEnt) => return Ok(()),
            other => other?,
        };
        if !dir.metadata().map_err(map_io)?.is_dir() {
            return Err(NfsStatus::Access);
        }
        for entry in
            std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(map_io)?
        {
            let entry = entry.map_err(map_io)?;
            let leaf = CString::new(entry.file_name().as_bytes()).map_err(|_| NfsStatus::Inval)?;
            // SAFETY: the name comes directly from readdir and the pinned directory is private.
            result(unsafe { libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), 0) })?;
        }
        sync_dir(&dir)?;
        // SAFETY: the name is a single generated component under our locked directory.
        result(unsafe { libc::unlinkat(root.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) })?;
        root.sync_all().map_err(map_io)
    }
}
