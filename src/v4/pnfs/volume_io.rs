//! Client-side validation and synchronous I/O on registered block devices.

use super::{block, scsi};
use crate::v4::proto::*;
use crate::xdr::{Decoder, Encoder};
use crate::{Error, Result};
use block::{Extent, ExtentState};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub(crate) enum Driver {
    Block(Arc<dyn block::Storage>),
    Scsi(Arc<dyn scsi::Storage>),
}

pub(crate) enum Binding {
    Block(Arc<dyn block::Storage>, block::Device),
    Scsi(Arc<dyn scsi::Storage>, scsi::Device),
}

pub(crate) enum Direction {
    Read(u64),
    Write(Vec<u8>),
}

pub(crate) struct Transfer {
    pub driver: Driver,
    pub offset: u64,
    pub direction: Direction,
}

fn invalid() -> Error {
    Error::Protocol("invalid pNFS storage layout or metadata".into())
}

impl Transfer {
    pub fn length(&self) -> u64 {
        match &self.direction {
            Direction::Read(n) => *n,
            Direction::Write(data) => data.len() as u64,
        }
    }
    pub fn write(&self) -> bool {
        matches!(self.direction, Direction::Write(_))
    }
    pub fn mode(&self) -> LayoutIomode {
        if self.write() {
            LayoutIomode::ReadWrite
        } else {
            LayoutIomode::Read
        }
    }
    pub fn access(&self) -> u32 {
        if self.write() {
            OPEN4_SHARE_ACCESS_BOTH
        } else {
            OPEN4_SHARE_ACCESS_READ
        }
    }
    pub fn kind(&self) -> LayoutType {
        match self.driver {
            Driver::Block(_) => LayoutType::BlockVolume,
            Driver::Scsi(_) => LayoutType::Scsi,
        }
    }
    pub fn metadata(&self, handle: &FileHandle, stateid: StateId) -> Result<Vec<Operation>> {
        let mut ops = vec![Operation::PutFh(handle.clone())];
        if self.kind() == LayoutType::BlockVolume {
            let mut e = Encoder::new();
            e.write_u32(self.kind().as_u32());
            e.write_opaque(&u64::MAX.to_be_bytes(), 8)?;
            ops.push(Operation::SetAttr {
                stateid,
                attrs: Fattr {
                    attrmask: Bitmap::from_known_attrs(&[FATTR4_LAYOUT_HINT]),
                    attr_vals: e.into_bytes(),
                },
            });
        }
        ops.push(Operation::GetAttr(Bitmap::from_known_attrs(&[
            FATTR4_SIZE,
            FATTR4_LEASE_TIME,
            FATTR4_LAYOUT_BLKSIZE,
        ])));
        Ok(ops)
    }
    pub fn bind(&self, addr: &DeviceAddr) -> Result<Binding> {
        match &self.driver {
            Driver::Block(storage) => Ok(Binding::Block(
                storage.clone(),
                block::Device::decode(addr)?,
            )),
            Driver::Scsi(storage) => {
                Ok(Binding::Scsi(storage.clone(), scsi::Device::decode(addr)?))
            }
        }
    }
}

impl Binding {
    pub fn register(&self, id: DeviceId) -> Result<Box<dyn Send + Sync + '_>> {
        match self {
            Self::Block(..) => Ok(Box::new(())),
            Self::Scsi(driver, device) => Ok(driver.register(id, device)?),
        }
    }
    fn read(&self, x: &Extent, start: u64, out: &mut [u8]) -> Result<()> {
        let offset = x.storage_offset + (start - x.file_offset);
        match self {
            Self::Block(driver, device) => driver.read_at(x.device_id, device, offset, out)?,
            Self::Scsi(driver, device) => driver.read_at(x.device_id, device, offset, out)?,
        }
        Ok(())
    }
    fn write(&self, x: &Extent, start: u64, data: &[u8]) -> Result<()> {
        let offset = x.storage_offset + (start - x.file_offset);
        match self {
            Self::Block(driver, device) => driver.write_at(x.device_id, device, offset, data)?,
            Self::Scsi(driver, device) => driver.write_at(x.device_id, device, offset, data)?,
        }
        Ok(())
    }
}

pub(crate) struct Plan {
    size: u64,
    block: u32,
    pub start: u64,
    pub length: u64,
    pub count: u64,
    deadline: Instant,
    pub ids: Vec<DeviceId>,
    extents: Vec<Extent>,
    initialized: Vec<Extent>,
    completed: u64,
}

impl Plan {
    pub fn new(request: &Transfer, attrs: Fattr, now: Instant) -> Result<Self> {
        if attrs.attrmask
            != Bitmap::from_known_attrs(&[FATTR4_SIZE, FATTR4_LEASE_TIME, FATTR4_LAYOUT_BLKSIZE])
        {
            return Err(invalid());
        }
        let mut d = Decoder::new(&attrs.attr_vals);
        let size = d.read_u64()?;
        let lease = d.read_u32()?;
        let block = d.read_u32()?;
        d.finish()?;
        if !(512..=1024 * 1024).contains(&block) || !block.is_power_of_two() || lease == 0 {
            return Err(invalid());
        }
        let deadline = now
            .checked_add(Duration::from_secs(lease.into()))
            .ok_or_else(invalid)?;
        let unit = u64::from(block);
        let count = if request.write() {
            request.length()
        } else {
            request.length().min(size.saturating_sub(request.offset))
        };
        let start = if request.write() {
            request.offset / unit * unit
        } else {
            request.offset
        };
        let end = request.offset.checked_add(count).ok_or_else(invalid)?;
        let limit = if request.write() {
            end.checked_next_multiple_of(unit).ok_or_else(invalid)?
        } else {
            end
        };
        Ok(Self {
            size,
            block,
            start,
            length: limit - start,
            count,
            deadline,
            ids: Vec::new(),
            extents: Vec::new(),
            initialized: Vec::new(),
            completed: 0,
        })
    }
    pub fn validate(&mut self, request: &Transfer, layouts: &[Layout]) -> Result<()> {
        let mut cursor = self.start;
        for layout in layouts {
            if layout.content.layout_type != request.kind()
                || layout.iomode != request.mode()
                || layout.offset > cursor
                || (!self.extents.is_empty() && layout.offset != cursor)
            {
                return Err(invalid());
            }
            let xs = block::validate_layout(layout, self.block)?;
            cursor = layout
                .offset
                .checked_add(layout.length)
                .ok_or_else(invalid)?;
            for x in xs {
                if x.state != ExtentState::None && !self.ids.contains(&x.device_id) {
                    if self.ids.len() >= 64 {
                        return Err(invalid());
                    }
                    self.ids.push(x.device_id);
                }
                self.extents.push(x);
            }
        }
        if cursor < self.start + self.length {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn run(
        &mut self,
        request: &Transfer,
        bindings: &[Binding],
        check: impl Fn() -> Result<()>,
    ) -> Result<Vec<u8>> {
        let storage = |x: &Extent| -> Result<&Binding> {
            let i = self
                .ids
                .iter()
                .position(|id| *id == x.device_id)
                .ok_or_else(invalid)?;
            bindings.get(i).ok_or_else(invalid)
        };
        let ready = || {
            check()?;
            if Instant::now() >= self.deadline {
                return Err(Error::Protocol("pNFS storage lease expired".into()));
            }
            Ok(())
        };
        let stop = self.start + self.length;
        let Direction::Write(data) = &request.direction else {
            let mut out = Vec::new();
            for x in &self.extents {
                let mut pos = x.file_offset.max(self.start);
                let end = x.end().min(stop);
                while pos < end {
                    ready()?;
                    let take = (end - pos).min(1024 * 1024) as usize;
                    let old = out.len();
                    out.try_reserve(take).map_err(|_| invalid())?;
                    out.resize(old + take, 0);
                    if x.state == ExtentState::Read {
                        storage(x)?.read(x, pos, &mut out[old..])?;
                    }
                    pos += take as u64;
                }
            }
            return Ok(out);
        };
        let unit = u64::from(self.block);
        let mut buf = vec![0; self.block as usize];
        let mut sources = self
            .extents
            .iter()
            .filter(|x| x.state == ExtentState::Read)
            .peekable();
        for x in self.extents.iter().filter(|x| x.state != ExtentState::Read) {
            let mut pos = x.file_offset.max(self.start);
            let end = x.end().min(stop);
            while pos < end {
                ready()?;
                let from = request.offset.max(pos);
                let to = (request.offset + self.count).min(pos + unit);
                buf.fill(0);
                if (from != pos || to != pos + unit) && pos < self.size {
                    if x.state == ExtentState::ReadWrite {
                        storage(x)?.read(x, pos, &mut buf)?;
                    } else {
                        while let Some(src) = sources.peek().copied() {
                            if src.file_offset >= pos + unit {
                                break;
                            }
                            let start = pos.max(src.file_offset);
                            let finish = (pos + unit).min(src.end());
                            if start < finish {
                                ready()?;
                                storage(src)?.read(
                                    src,
                                    start,
                                    &mut buf[(start - pos) as usize..(finish - pos) as usize],
                                )?;
                            }
                            if src.end() > pos + unit {
                                break;
                            }
                            sources.next();
                        }
                    }
                    if self.size < pos + unit {
                        buf[(self.size - pos) as usize..].fill(0);
                    }
                }
                buf[(from - pos) as usize..(to - pos) as usize].copy_from_slice(
                    &data[(from - request.offset) as usize..(to - request.offset) as usize],
                );
                ready()?;
                storage(x)?.write(x, pos, &buf)?;
                if x.state == ExtentState::Invalid {
                    if let Some(prev) = self
                        .initialized
                        .last_mut()
                        .filter(|prev| prev.device_id == x.device_id && prev.end() == pos)
                    {
                        prev.length += unit;
                    } else {
                        self.initialized.push(Extent {
                            file_offset: pos,
                            length: unit,
                            storage_offset: 0,
                            state: ExtentState::ReadWrite,
                            ..*x
                        });
                    }
                }
                pos += unit;
                self.completed = pos - self.start;
            }
        }
        Ok(Vec::new())
    }
    pub fn commit(&self, request: &Transfer, stateid: StateId) -> Result<Option<Operation>> {
        if self.completed == 0 {
            return Ok(None);
        }
        let body = if request.kind() == LayoutType::Scsi {
            let ranges = self
                .initialized
                .iter()
                .map(|x| (x.file_offset, x.length))
                .collect::<Vec<_>>();
            scsi::encode_update(&ranges, self.block)?
        } else {
            block::encode_extents(&self.initialized)?
        };
        Ok(Some(Operation::LayoutCommit(LayoutCommitArgs {
            offset: self.start,
            length: self.completed,
            reclaim: false,
            stateid,
            last_write_offset: Some(
                (request.offset + self.count).min(self.start + self.completed) - 1,
            ),
            time_modify: None,
            layout_update: LayoutUpdate {
                layout_type: request.kind(),
                body,
            },
        })))
    }
}
