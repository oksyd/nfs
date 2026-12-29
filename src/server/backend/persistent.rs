//! Persist generation-aware Linux handles in a private, exclusively locked directory.
use super::local::map_io;
use super::{FsResult, NfsStatus, NodeId};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"NFSRSP01";
#[repr(C)]
struct Native {
    size: u32,
    kind: i32,
    data: [u8; 128],
}

pub(super) fn native(file: &File) -> io::Result<Vec<u8>> {
    let mut handle = Native {
        size: 128,
        kind: 0,
        data: [0; 128],
    };
    let mut mount = 0;
    // SAFETY: Native has the Linux file_handle header and 128 bytes of tail storage.
    if unsafe {
        libc::name_to_handle_at(
            file.as_raw_fd(),
            c"".as_ptr(),
            (&mut handle as *mut Native).cast(),
            &mut mount,
            libc::AT_EMPTY_PATH,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if handle.size > 128 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok([
        handle.kind.to_le_bytes().as_slice(),
        &handle.data[..handle.size as usize],
    ]
    .concat())
}

pub(super) fn open_native(mount: &File, bytes: &[u8]) -> io::Result<File> {
    if bytes.len() < 5 || bytes.len() > 132 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut handle = Native {
        size: (bytes.len() - 4) as u32,
        kind: i32::from_le_bytes(bytes[..4].try_into().unwrap()),
        data: [0; 128],
    };
    handle.data[..bytes.len() - 4].copy_from_slice(&bytes[4..]);
    // SAFETY: the validated native handle is passed with sufficient aligned tail storage.
    let fd = unsafe {
        libc::open_by_handle_at(
            mount.as_raw_fd(),
            (&mut handle as *mut Native).cast(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this freshly returned descriptor is uniquely owned.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) struct Registry {
    directory: PathBuf,
    _lock: File,
    mount: File,
    namespace: [u8; 16],
    records: HashMap<NodeId, (NodeId, Vec<u8>)>,
    reverse: HashMap<Vec<u8>, NodeId>,
}

impl Registry {
    pub fn new(root: &File, directory: &Path) -> io::Result<Self> {
        let root_handle = native(root)?;
        // open_by_handle_at requires a normal mount descriptor on kernels that
        // reject O_PATH mount descriptors with EBADF. Reopen only our pinned root.
        let mount = File::open(format!("/proc/self/fd/{}", root.as_raw_fd()))?;
        // Fail at configuration time when CAP_DAC_READ_SEARCH is unavailable.
        let reopened = open_native(&mount, &root_handle)?;
        if reopened.metadata()?.ino() != root.metadata()?.ino() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        match std::fs::create_dir(directory) {
            Ok(()) => std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = std::fs::symlink_metadata(directory)?;
        // SAFETY: geteuid takes no pointers and does not alter process credentials.
        if !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "persistent state must be a private directory owned by the daemon",
            ));
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory.join("lock"))?;
        // SAFETY: flock applies only to this independently owned state lock descriptor.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let identity_path = directory.join("identity");
        let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fstatfs initializes the complete statfs structure on success.
        if unsafe { libc::fstatfs(root.as_raw_fd(), fs.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let fs = unsafe { fs.assume_init() };
        // SAFETY: f_fsid is fully initialized and read as its fixed-width byte representation.
        let fsid = unsafe {
            std::slice::from_raw_parts(
                (&fs.f_fsid as *const libc::fsid_t).cast::<u8>(),
                std::mem::size_of::<libc::fsid_t>(),
            )
        };
        let signature = [fsid, root_handle.as_slice()].concat();
        let namespace = match std::fs::read(&identity_path) {
            Ok(bytes) => {
                if bytes.len() != 24 + signature.len()
                    || &bytes[..8] != MAGIC
                    || bytes[24..] != signature
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "persistent state belongs to a different export",
                    ));
                }
                bytes[8..24].try_into().unwrap()
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut namespace = [0; 16];
                getrandom::fill(&mut namespace).map_err(io::Error::other)?;
                atomic_write(
                    directory,
                    "identity",
                    &[MAGIC.as_slice(), &namespace, &signature].concat(),
                )?;
                namespace
            }
            Err(error) => return Err(error),
        };
        let mut records = HashMap::new();
        let mut reverse = HashMap::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().and_then(|s| s.strip_prefix("node-")) else {
                continue;
            };
            if records.len() >= 65_536 || name.len() != 16 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let id = u64::from_str_radix(name, 16).map_err(|_| io::ErrorKind::InvalidData)?;
            let mut bytes = Vec::new();
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(entry.path())?
                .take(141)
                .read_to_end(&mut bytes)?;
            if bytes.len() < 13 || bytes.len() > 140 || id == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let parent = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            let handle = bytes[8..].to_vec();
            if reverse.insert(handle.clone(), id).is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            records.insert(id, (parent, handle));
        }
        let mut registry = Self {
            directory: directory.to_owned(),
            _lock: lock,
            mount,
            namespace,
            records,
            reverse,
        };
        if let Some((_, existing)) = registry.records.get(&1) {
            if existing != &root_handle {
                return Err(io::ErrorKind::InvalidData.into());
            }
        } else {
            registry.save(1, 1, root_handle)?;
        }
        Ok(registry)
    }

    fn save(&mut self, id: NodeId, parent: NodeId, bytes: Vec<u8>) -> io::Result<()> {
        atomic_write(
            &self.directory,
            &format!("node-{id:016x}"),
            &[parent.to_le_bytes().as_slice(), &bytes].concat(),
        )?;
        self.reverse.insert(bytes.clone(), id);
        self.records.insert(id, (parent, bytes));
        Ok(())
    }

    pub fn register(&mut self, file: &File, parent: NodeId) -> FsResult<NodeId> {
        if file.metadata().map_err(map_io)?.dev() != self.mount.metadata().map_err(map_io)?.dev() {
            return Err(NfsStatus::Xdev);
        }
        let bytes = native(file).map_err(map_io)?;
        if let Some(id) = self.reverse.get(&bytes).copied() {
            if id != 1 && file.metadata().map_err(map_io)?.is_dir() && self.records[&id].0 != parent
            {
                self.save(id, parent, bytes).map_err(map_io)?;
            }
            return Ok(id);
        }
        if self.records.len() >= 65_536 {
            return Err(NfsStatus::Jukebox);
        }
        let id = loop {
            let mut random = [0; 8];
            getrandom::fill(&mut random).map_err(|_| NfsStatus::ServerFault)?;
            let id = u64::from_le_bytes(random);
            if id > 1 && !self.records.contains_key(&id) {
                break id;
            }
        };
        self.save(id, parent, bytes).map_err(map_io)?;
        Ok(id)
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn handle(&self, id: NodeId) -> FsResult<Vec<u8>> {
        if !self.records.contains_key(&id) {
            return Err(NfsStatus::Stale);
        }
        Ok([MAGIC.as_slice(), &self.namespace, &id.to_be_bytes()].concat())
    }
    pub fn resolve(&self, bytes: &[u8]) -> FsResult<Option<(NodeId, NodeId, File)>> {
        if !bytes.starts_with(MAGIC) {
            return Ok(None);
        }
        if bytes.len() != 32 {
            return Err(NfsStatus::BadHandle);
        }
        if bytes[8..24] != self.namespace {
            return Err(NfsStatus::Stale);
        }
        let id = u64::from_be_bytes(bytes[24..].try_into().unwrap());
        let (parent, file) = self.open(id)?;
        Ok(Some((id, parent, file)))
    }
    pub fn open(&self, id: NodeId) -> FsResult<(NodeId, File)> {
        let (parent, native) = self.records.get(&id).ok_or(NfsStatus::Stale)?;
        let file = open_native(&self.mount, native).map_err(map_io)?;
        if file.metadata().map_err(map_io)?.nlink() == 0 {
            return Err(NfsStatus::Stale);
        }
        Ok((*parent, file))
    }
    pub fn forget(&mut self, id: NodeId) -> FsResult<()> {
        if id == 1 {
            return Err(NfsStatus::Inval);
        }
        if let Some((_, native)) = self.records.remove(&id) {
            self.reverse.remove(&native);
            match std::fs::remove_file(self.directory.join(format!("node-{id:016x}"))) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(map_io(error)),
            }
            File::open(&self.directory)
                .and_then(|file| file.sync_all())
                .map_err(map_io)?;
        }
        Ok(())
    }
}

fn atomic_write(directory: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let temporary = directory.join(format!(".{name}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(temporary, directory.join(name))?;
    File::open(directory)?.sync_all()
}
