//! Linux block-device SCSI persistent reservation client.
use super::{Initiator, LogicalUnit, as_io};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::Mutex,
};

struct Disk {
    file: File,
    vpd: Vec<u8>,
    size: u64,
    alignment: usize,
    state: Mutex<State>,
}
#[derive(Default)]
struct State {
    key: u64,
    users: usize,
    failed: bool,
}
#[repr(C)]
struct Registration {
    old_key: u64,
    new_key: u64,
    flags: u32,
    pad: u32,
}
impl Disk {
    fn change_registration(&self, old_key: u64, new_key: u64) -> io::Result<()> {
        let reg = Registration {
            old_key,
            new_key,
            flags: 0,
            pad: 0,
        };
        let code = libc::_IOW::<Registration>(u32::from(b'p'), 200);
        // SAFETY: the fd remains open and reg matches Linux pr_registration.
        match unsafe { libc::ioctl(self.file.as_raw_fd(), code, &reg) } {
            0 => Ok(()),
            -1 => Err(io::Error::last_os_error()),
            s => Err(io::Error::other(format!(
                "SCSI persistent registration failed ({s})"
            ))),
        }
    }
    fn transfer(
        &self,
        unit: &LogicalUnit,
        offset: u64,
        len: usize,
        op: impl FnOnce(&File, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("registration state poisoned"))?;
        if state.failed || state.key != unit.reservation_key || state.users == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if len == 0
            || len > 16 * 1024 * 1024
            || !offset.is_multiple_of(self.alignment as u64)
            || !len.is_multiple_of(self.alignment)
            || offset
                .checked_add(len as u64)
                .is_none_or(|end| end > self.size)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let align = self.alignment.max(4096);
        let mut buffer = vec![0u8; len + align];
        let start = buffer.as_ptr().align_offset(align);
        op(&self.file, &mut buffer[start..start + len])
    }
}
struct Guard<'a>(&'a Disk);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.users -= 1;
        if state.users == 0 {
            state.failed = self.0.change_registration(state.key, 0).is_err();
            if !state.failed {
                state.key = 0;
            }
        }
    }
}

/// Linux SCSI client for explicitly authorized whole disks. Wrap in
/// [`super::MappedStorage`] to use it as a layout storage adapter.
///
/// Use dedicated, unmounted SCSI LUs on a single initiator path. For
/// multipath configurations provide an [`Initiator`] that registers all
/// paths. The metadata server must be trusted to authorize every extent
/// on the allowlisted disks. No local devices are enumerated automatically.
/// Uses direct, synchronous I/O and the Linux persistent reservation ioctl.
#[derive(Default)]
pub struct LinuxInitiator {
    disks: Vec<Disk>,
}
impl LinuxInitiator {
    /// Adds an explicitly selected disk. Opening does not change a reservation.
    ///
    /// # Errors
    /// Rejects partitions, regular files, missing VPD identifiers, unsupported
    /// block sizes and failed device opens or capacity queries.
    pub fn add_device(&mut self, path: impl AsRef<Path>) -> io::Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_DIRECT | libc::O_SYNC | libc::O_EXCL)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_block_device() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let sys = std::path::PathBuf::from(format!(
            "/sys/dev/block/{}:{}",
            libc::major(meta.rdev()),
            libc::minor(meta.rdev())
        ));
        if sys.join("partition").try_exists()? {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let vpd = fs::read(sys.join("device/vpd_pg83"))?;
        let mut size = 0u64;
        let mut logical = 0u32;
        // SAFETY: BLKGETSIZE64 encodes sizeof(size_t) but writes a u64.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::_IOR::<usize>(0x12, 114), &mut size) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: BLKSSZGET writes a single 32-bit sector size.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::BLKSSZGET, &mut logical) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if !logical.is_power_of_two()
            || !(512..=65536).contains(&logical)
            || size == 0
            || !size.is_multiple_of(logical as u64)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.disks.push(Disk {
            file,
            vpd,
            size,
            alignment: logical as usize,
            state: Mutex::default(),
        });
        Ok(())
    }
    fn resolve(&self, unit: &LogicalUnit) -> io::Result<&Disk> {
        let mut found = None;
        for disk in &self.disks {
            if unit.matches_vpd(&disk.vpd).map_err(as_io)? && found.replace(disk).is_some() {
                return Err(io::Error::other("ambiguous SCSI LU"));
            }
        }
        found.ok_or(io::ErrorKind::NotFound.into())
    }
    /// Checks for a failed key release. Subsequent access to such a disk
    /// is disabled until its reservation can be reconciled externally.
    pub fn registration_failed(&self) -> bool {
        self.disks
            .iter()
            .any(|disk| disk.state.lock().map_or(true, |s| s.failed))
    }
}
impl Initiator for LinuxInitiator {
    fn register<'a>(&'a self, unit: &LogicalUnit) -> io::Result<Box<dyn Send + Sync + 'a>> {
        let disk = self.resolve(unit)?;
        let mut state = disk
            .state
            .lock()
            .map_err(|_| io::Error::other("registration state poisoned"))?;
        if state.failed || (state.users > 0 && state.key != unit.reservation_key) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if state.users == 0 {
            disk.change_registration(0, unit.reservation_key)?;
            state.key = unit.reservation_key;
        }
        state.users += 1;
        Ok(Box::new(Guard(disk)))
    }
    fn capacity(&self, unit: &LogicalUnit) -> io::Result<u64> {
        Ok(self.resolve(unit)?.size)
    }
    fn read_at(&self, unit: &LogicalUnit, offset: u64, output: &mut [u8]) -> io::Result<()> {
        let disk = self.resolve(unit)?;
        let align = disk.alignment as u64;
        let first = offset / align * align;
        let skip = (offset - first) as usize;
        let length = skip
            .checked_add(output.len())
            .and_then(|n| n.checked_next_multiple_of(disk.alignment))
            .ok_or(io::ErrorKind::InvalidInput)?;
        disk.transfer(unit, first, length, |file, aligned| {
            file.read_exact_at(aligned, first)?;
            output.copy_from_slice(&aligned[skip..skip + output.len()]);
            Ok(())
        })
    }
    fn write_at(&self, unit: &LogicalUnit, offset: u64, data: &[u8]) -> io::Result<()> {
        self.resolve(unit)?
            .transfer(unit, offset, data.len(), |file, aligned| {
                aligned.copy_from_slice(data);
                file.write_all_at(aligned, offset)
            })
    }
}
