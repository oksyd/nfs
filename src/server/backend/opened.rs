use super::local::{attributes, map_io};
use super::{FsResult, NfsStatus, NodeId, OpenedFile};
use crate::v4::{SeekContent, SeekResult};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};

pub(super) struct LocalOpened {
    pub file: File,
    pub id: NodeId,
    pub readable: bool,
    pub writable: bool,
}

fn range(offset: u64, length: u64) -> FsResult<()> {
    if offset
        .checked_add(length)
        .is_none_or(|end| end > i64::MAX as u64)
    {
        Err(NfsStatus::Fbig)
    } else {
        Ok(())
    }
}

impl LocalOpened {
    fn writing(&self) -> FsResult<()> {
        if !self.writable {
            return Err(NfsStatus::Access);
        }
        let mode = self.file.metadata().map_err(map_io)?.mode();
        if mode & 0o6000 != 0 {
            // SAFETY: the held descriptor is a regular file authorized at OPEN.
            if unsafe { libc::fchmod(self.file.as_raw_fd(), mode & 0o1777) } < 0 {
                return Err(map_io(io::Error::last_os_error()));
            }
        }
        Ok(())
    }
    fn fallocate(&self, offset: u64, length: u64, flags: i32) -> FsResult<()> {
        range(offset, length)?;
        if length == 0 {
            return Err(NfsStatus::Inval);
        }
        self.writing()?;
        // SAFETY: validated signed offsets and a held writable regular descriptor.
        if unsafe { libc::fallocate64(self.file.as_raw_fd(), flags, offset as _, length as _) } < 0
        {
            return Err(map_io(io::Error::last_os_error()));
        }
        self.commit()
    }
}

impl OpenedFile for LocalOpened {
    fn shared_storage_handle(&self) -> FsResult<Vec<u8>> {
        super::persistent::native(&self.file).map_err(map_io)
    }
    fn advise(
        &self,
        offset: u64,
        count: u64,
        hints: &crate::v4::Bitmap,
    ) -> FsResult<crate::v4::Bitmap> {
        range(offset, count)?;
        let mut applied = Vec::new();
        for (bit, advice) in [
            (0, libc::POSIX_FADV_NORMAL),
            (1, libc::POSIX_FADV_SEQUENTIAL),
            (3, libc::POSIX_FADV_RANDOM),
            (4, libc::POSIX_FADV_WILLNEED),
            (6, libc::POSIX_FADV_DONTNEED),
            (7, libc::POSIX_FADV_NOREUSE),
        ] {
            if hints.contains(bit) {
                // SAFETY: validated offsets and an open regular descriptor.
                let error = unsafe {
                    libc::posix_fadvise64(self.file.as_raw_fd(), offset as _, count as _, advice)
                };
                if error == 0 {
                    applied.push(bit);
                } else if error != libc::EINVAL && error != libc::EOPNOTSUPP {
                    return Err(map_io(io::Error::from_raw_os_error(error)));
                }
            }
        }
        Ok(crate::v4::Bitmap::from_known_attrs(&applied))
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn node_id(&self) -> NodeId {
        self.id
    }
    fn getattr(&self) -> FsResult<crate::v3::FileAttr> {
        Ok(attributes(&self.file.metadata().map_err(map_io)?))
    }
    fn read(&self, offset: u64, count: u32) -> FsResult<(Vec<u8>, bool)> {
        if !self.readable {
            return Err(NfsStatus::Access);
        }
        if count > 1024 * 1024 {
            return Err(NfsStatus::Inval);
        }
        range(offset, count.into())?;
        let mut data = vec![0; count as usize];
        let count = self.file.read_at(&mut data, offset).map_err(map_io)?;
        data.truncate(count);
        Ok((
            data,
            offset + count as u64 >= self.file.metadata().map_err(map_io)?.len(),
        ))
    }
    fn write(&self, offset: u64, data: &[u8]) -> FsResult<u32> {
        if data.len() > 1024 * 1024 {
            return Err(NfsStatus::Inval);
        }
        range(offset, data.len() as u64)?;
        self.writing()?;
        self.file.write_all_at(data, offset).map_err(map_io)?;
        self.commit()?;
        Ok(data.len() as u32)
    }
    fn commit(&self) -> FsResult<()> {
        self.file.sync_all().map_err(map_io)
    }
    fn set_len(&self, size: u64) -> FsResult<()> {
        range(size, 0)?;
        self.writing()?;
        self.file.set_len(size).map_err(map_io)?;
        self.commit()
    }
    fn allocate(&self, offset: u64, length: u64) -> FsResult<()> {
        self.fallocate(offset, length, 0)
    }
    fn deallocate(&self, offset: u64, length: u64) -> FsResult<()> {
        self.fallocate(
            offset,
            length,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
        )
    }
    fn seek(&self, offset: u64, content: SeekContent) -> FsResult<SeekResult> {
        if !self.readable {
            return Err(NfsStatus::Access);
        }
        range(offset, 0)?;
        let size = self.file.metadata().map_err(map_io)?.len();
        if offset >= size {
            return Err(NfsStatus::Nxio);
        }
        // SEEK changes this file description's cursor; all actual I/O is positional.
        let found = unsafe {
            libc::lseek64(
                self.file.as_raw_fd(),
                offset as _,
                if content == SeekContent::Data {
                    libc::SEEK_DATA
                } else {
                    libc::SEEK_HOLE
                },
            )
        };
        if found < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                return Ok(SeekResult {
                    eof: true,
                    offset: size,
                });
            }
            return Err(map_io(error));
        }
        Ok(SeekResult {
            eof: found as u64 >= size,
            offset: found as u64,
        })
    }
    fn copy_to(
        &self,
        target: &dyn OpenedFile,
        source_offset: u64,
        target_offset: u64,
        count: u64,
    ) -> FsResult<u64> {
        if !self.readable {
            return Err(NfsStatus::Access);
        }
        let target = target
            .as_any()
            .downcast_ref::<Self>()
            .ok_or(NfsStatus::Xdev)?;
        let size = self.file.metadata().map_err(map_io)?.len();
        let count = if count == 0 {
            size.saturating_sub(source_offset)
        } else {
            count.min(size.saturating_sub(source_offset))
        };
        range(source_offset, count)?;
        range(target_offset, count)?;
        let source_meta = self.file.metadata().map_err(map_io)?;
        let target_meta = target.file.metadata().map_err(map_io)?;
        if source_meta.dev() == target_meta.dev()
            && source_meta.ino() == target_meta.ino()
            && source_offset < target_offset.saturating_add(count)
            && target_offset < source_offset.saturating_add(count)
        {
            return Err(NfsStatus::Inval);
        }
        target.writing()?;
        let mut copied = 0u64;
        let mut buffer = vec![0; 1024 * 1024];
        while copied < count {
            let wanted = (count - copied).min(buffer.len() as u64) as usize;
            let read = self
                .file
                .read_at(&mut buffer[..wanted], source_offset + copied)
                .map_err(map_io)?;
            if read == 0 {
                break;
            }
            target
                .file
                .write_all_at(&buffer[..read], target_offset + copied)
                .map_err(map_io)?;
            copied += read as u64;
        }
        target.commit()?;
        Ok(copied)
    }
    fn clone_to(
        &self,
        target: &dyn OpenedFile,
        source_offset: u64,
        target_offset: u64,
        count: u64,
    ) -> FsResult<()> {
        if !self.readable {
            return Err(NfsStatus::Access);
        }
        let target = target
            .as_any()
            .downcast_ref::<Self>()
            .ok_or(NfsStatus::Xdev)?;
        range(source_offset, count)?;
        range(target_offset, count)?;
        target.writing()?;
        let range = libc::file_clone_range {
            src_fd: self.file.as_raw_fd().into(),
            src_offset: source_offset,
            src_length: count,
            dest_offset: target_offset,
        };
        // SAFETY: request carries the correctly laid out Linux file_clone_range.
        if unsafe { libc::ioctl(target.file.as_raw_fd(), libc::FICLONERANGE, &range) } < 0 {
            return Err(map_io(io::Error::last_os_error()));
        }
        target.commit()
    }
}
