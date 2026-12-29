//! RFC 5663 block layouts and shared RFC 8154 extent encoding.
//!
//! Use the clients' read_pnfs_block_range and write_pnfs_block_at methods
//! with a trusted [Storage] adapter. The crate never probes local disks or
//! chooses a device from an untrusted signature. [Device::map] translates
//! logical ranges into physical transfers on a known set of volumes.
//!
//! Each transfer uses its own session, an OPEN, and one LAYOUTGET request.
//! A block client sends an unbounded maximum I/O time in the per-client
//! layout hint before asking for a layout. The storage service must provide
//! independent fencing. I/O stops at the next transfer boundary after a
//! recall or expiration of the negotiated lease. A short or incompatible
//! layout fails the transfer. The client reports durably initialized ranges
//! in LAYOUTCOMMIT, then returns the layout before closing the file.
//!
//! # Reading through a pre-authorized adapter
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! fn read_header(
//!     nfs: &mut nfs::v4::blocking::Client,
//!     storage: std::sync::Arc<dyn nfs::v4::pnfs::block::Storage>,
//! ) -> nfs::Result<Vec<u8>> {
//!     nfs.read_pnfs_block_range("/export/image", 0, 4096, storage)
//! }
//! ```
//!
//! # Checking a signature on a known device
//!
//! ```
//! use nfs::v4::pnfs::block::{Signature, Simple};
//! let disk = b"data-1234";
//! let simple = Simple {
//!     signatures: vec![Signature { offset: -4, contents: b"1234".to_vec() }],
//! };
//! assert!(simple.matches(disk.len() as u64, |offset, output| {
//!     let start = offset as usize;
//!     output.copy_from_slice(&disk[start..start + output.len()]);
//!     Ok(())
//! })?);
//! # Ok::<(), nfs::Error>(())
//! ```

pub use super::volume::Volume;
use super::volume::{Base, Topology};
use crate::v4::{DeviceId, Layout, LayoutIomode, LayoutType};
use crate::xdr::{Decoder, Encoder};
use crate::{Error, Result};

const MAX_EXTENTS: usize = 4096;

/// One byte string used to identify a physical volume.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signature {
    /// Byte offset from the beginning, or from the end when negative.
    pub offset: i64,
    /// Expected bytes at that offset.
    pub contents: Vec<u8>,
}

/// A physical volume described by one to sixteen signature components.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Simple {
    /// All components must match the same authorized device.
    pub signatures: Vec<Signature>,
}

/// Ordered volume list with its root at the last position.
pub type Device = Topology<Simple>;

fn bad() -> Error {
    Error::Protocol("invalid pNFS block layout, signature or range".into())
}

impl Simple {
    /// Compares every component against an already authorized volume.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid offsets, oversize signatures or I/O errors.
    pub fn matches(
        &self,
        size: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> std::io::Result<()>,
    ) -> Result<bool> {
        self.validate()?;
        for sig in &self.signatures {
            let start = if sig.offset < 0 {
                size.checked_sub(sig.offset.unsigned_abs())
                    .ok_or_else(bad)?
            } else {
                sig.offset as u64
            };
            if start
                .checked_add(sig.contents.len() as u64)
                .is_none_or(|end| end > size)
            {
                return Err(bad());
            }
            let mut bytes = vec![0; sig.contents.len()];
            read(start, &mut bytes)?;
            if sig.contents != bytes {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn validate(&self) -> Result<()> {
        if !(1..=16).contains(&self.signatures.len())
            || self.signatures.iter().any(|sig| {
                sig.contents.is_empty()
                    || sig.contents.len() > 65536
                    || (sig.offset < 0 && sig.offset.unsigned_abs() < sig.contents.len() as u64)
            })
        {
            return Err(bad());
        }
        Ok(())
    }
}

impl Base for Simple {
    const LAYOUT_TYPE: LayoutType = LayoutType::BlockVolume;
    const TAG: u32 = 0;
    fn put(&self, e: &mut Encoder) -> Result<()> {
        self.validate()?;
        e.write_u32(self.signatures.len() as u32);
        for sig in &self.signatures {
            e.write_i64(sig.offset);
            e.write_opaque(&sig.contents, 65536)?;
        }
        Ok(())
    }
    fn get(d: &mut Decoder<'_>) -> Result<Self> {
        let n = d.read_u32()?;
        if !(1..=16).contains(&n) {
            return Err(bad());
        }
        let mut signatures = Vec::with_capacity(n as usize);
        for _ in 0..n {
            signatures.push(Signature {
                offset: d.read_i64()?,
                contents: d.read_opaque_vec(65536)?,
            });
        }
        let simple = Self { signatures };
        simple.validate()?;
        Ok(simple)
    }
}

/// Storage state of one block extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u32)]
pub enum ExtentState {
    /// Initialized data accessible for reads and writes.
    ReadWrite = 0,
    /// Read-only data, including the source of a copy-on-write operation.
    Read = 1,
    /// Allocated blocks whose previous contents must never be exposed.
    Invalid = 2,
    /// An unallocated hole. Reads return zeroes.
    None = 3,
}

/// File and storage coordinates of an extent, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// GETDEVICEINFO identifier. Ignored for a hole.
    pub device_id: DeviceId,
    /// First byte in the file.
    pub file_offset: u64,
    /// Number of consecutive bytes.
    pub length: u64,
    /// First byte in the logical volume.
    pub storage_offset: u64,
    /// Permitted access and initialization state.
    pub state: ExtentState,
}

impl Extent {
    fn validate(&self) -> Result<()> {
        if self.length == 0
            || self.file_offset.checked_add(self.length).is_none()
            || !self.length.is_multiple_of(512)
            || !self.file_offset.is_multiple_of(512)
            || (self.state != ExtentState::None
                && (!self.storage_offset.is_multiple_of(512)
                    || self.storage_offset.checked_add(self.length).is_none()))
        {
            return Err(bad());
        }
        Ok(())
    }
    pub(crate) fn end(&self) -> u64 {
        self.file_offset + self.length
    }
}

/// Encodes a block or SCSI layout body, or a block commit list. Empty lists
/// are legal in LAYOUTCOMMIT. Use [validate_layout] to check mode and coverage.
///
/// # Errors
///
/// Rejects more than 4096 extents, unaligned ranges, zero lengths and overflow.
pub fn encode_extents(extents: &[Extent]) -> Result<Vec<u8>> {
    if extents.len() > MAX_EXTENTS {
        return Err(bad());
    }
    let mut e = Encoder::new();
    e.write_u32(extents.len() as u32);
    for x in extents {
        x.validate()?;
        e.write_fixed_opaque(&x.device_id);
        e.write_u64(x.file_offset);
        e.write_u64(x.length);
        e.write_u64(x.storage_offset);
        e.write_u32(x.state as u32);
    }
    Ok(e.into_bytes())
}

/// Decodes an extent array with bounded allocation and checked coordinates.
///
/// # Errors
///
/// Rejects malformed or trailing XDR, unknown states and invalid byte ranges.
pub fn decode_extents(body: &[u8]) -> Result<Vec<Extent>> {
    let mut d = Decoder::new(body);
    let n = d.read_u32()? as usize;
    if n > MAX_EXTENTS || body.len() != 4 + n * 44 {
        return Err(bad());
    }
    let mut xs = Vec::with_capacity(n);
    for _ in 0..n {
        let x = Extent {
            device_id: d.read_fixed_opaque(16)?.try_into().map_err(|_| bad())?,
            file_offset: d.read_u64()?,
            length: d.read_u64()?,
            storage_offset: d.read_u64()?,
            state: match d.read_u32()? {
                0 => ExtentState::ReadWrite,
                1 => ExtentState::Read,
                2 => ExtentState::Invalid,
                3 => ExtentState::None,
                _ => return Err(bad()),
            },
        };
        x.validate()?;
        xs.push(x);
    }
    d.finish()?;
    Ok(xs)
}

/// Checks mode, byte coverage, ordering and copy-on-write overlap for one
/// block or SCSI segment and returns its decoded extents.
///
/// # Errors
///
/// Rejects gaps, unauthorized overlaps, unaligned writable extents, or a
/// block size outside 512 bytes through 1 MiB.
pub fn validate_layout(layout: &Layout, block_size: u32) -> Result<Vec<Extent>> {
    if !matches!(
        layout.content.layout_type,
        LayoutType::BlockVolume | LayoutType::Scsi
    ) || !matches!(layout.iomode, LayoutIomode::Read | LayoutIomode::ReadWrite)
        || !block_size.is_power_of_two()
        || !(512..=1024 * 1024).contains(&block_size)
    {
        return Err(bad());
    }
    let write = layout.iomode == LayoutIomode::ReadWrite;
    let block = u64::from(block_size);
    let xs = decode_extents(&layout.content.body)?;
    if xs.is_empty() || !xs.is_sorted_by_key(|x| (x.file_offset, x.state)) {
        return Err(bad());
    }
    let mut next = layout.offset;
    let mut cow_end = next;
    for x in &xs {
        if write && x.state == ExtentState::Read {
            if x.file_offset < cow_end {
                return Err(bad());
            }
            cow_end = x.end();
            continue;
        }
        if x.file_offset != next
            || (write
                && (x.state == ExtentState::None
                    || !x.file_offset.is_multiple_of(block)
                    || !x.length.is_multiple_of(block)
                    || (x.state == ExtentState::ReadWrite && x.file_offset < cow_end)))
            || (!write && !matches!(x.state, ExtentState::Read | ExtentState::None))
        {
            return Err(bad());
        }
        next = x.end();
    }
    if next <= layout.offset || next < cow_end || next - layout.offset != layout.length {
        return Err(bad());
    }
    if write {
        let mut primary = xs
            .iter()
            .filter(|x| x.state != ExtentState::Read)
            .peekable();
        for source in xs.iter().filter(|x| x.state == ExtentState::Read) {
            while primary
                .peek()
                .is_some_and(|x| x.end() <= source.file_offset)
            {
                primary.next();
            }
            if primary
                .peek()
                .is_none_or(|x| x.state != ExtentState::Invalid)
            {
                return Err(bad());
            }
        }
    }
    Ok(xs)
}

/// Explicitly authorized logical block I/O. Validate the complete device
/// against a trusted allowlist, bounds and signatures on every binding.
/// In Tokio applications use a nonblocking adapter or a dedicated runtime
/// thread. Methods run synchronously and must complete before returning.
pub trait Storage: Send + Sync {
    /// Reads exactly the requested bytes from a verified logical volume.
    ///
    /// # Errors
    ///
    /// Fail closed on ambiguous signatures, permission errors and short I/O.
    fn read_at(
        &self,
        id: DeviceId,
        device: &Device,
        offset: u64,
        output: &mut [u8],
    ) -> std::io::Result<()>;
    /// Writes and durably flushes the complete buffer on a verified volume.
    ///
    /// # Errors
    ///
    /// Reject unauthorized ranges and report all I/O and flush failures.
    fn write_at(
        &self,
        id: DeviceId,
        device: &Device,
        offset: u64,
        data: &[u8],
    ) -> std::io::Result<()>;
}

/// One explicitly authorized physical device. Implementations must enforce
/// storage-level permissions and fencing even when a layout is malformed.
pub trait Disk: Send + Sync {
    /// Reports the stable size in bytes of a pinned volume.
    ///
    /// # Errors
    ///
    /// Fail if the device was removed or replaced.
    fn capacity(&self) -> std::io::Result<u64>;
    /// Reads a complete byte range, including unaligned signature bytes.
    ///
    /// # Errors
    ///
    /// Fail on short reads, inaccessible ranges or lost authorization.
    fn read_at(&self, offset: u64, output: &mut [u8]) -> std::io::Result<()>;
    /// Durably writes a complete byte range.
    ///
    /// # Errors
    ///
    /// Fail on short writes, inaccessible ranges or lost authorization.
    fn write_at(&self, offset: u64, data: &[u8]) -> std::io::Result<()>;
}

/// A pre-approved topology and one physical handle per simple volume.
///
/// Pair this adapter only with trusted metadata servers. It rejects any
/// GETDEVICEINFO response other than the configured topology. Device identity
/// and permissions must remain stable for the lifetime of the handles.
/// The adapter does not search for disks or use device names from the network.
pub struct MappedStorage<D> {
    expected: Device,
    disks: Vec<D>,
    sizes: Vec<u64>,
}
impl<D: Disk> MappedStorage<D> {
    /// Pins a local topology and checks all signatures against disks supplied
    /// in simple-volume order. All signature components must match.
    ///
    /// # Errors
    ///
    /// Rejects duplicate signatures, invalid mappings, missing or extra
    /// devices, mismatched signatures and I/O failures.
    pub fn new(expected: Device, disks: Vec<D>) -> Result<Self> {
        expected.encode()?;
        let mut sizes = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for volume in &expected.volumes {
            if let Volume::Base(base) = volume {
                if !seen.insert(base) {
                    return Err(bad());
                }
                let disk = disks.get(sizes.len()).ok_or_else(bad)?;
                let size = disk.capacity()?;
                if !base.matches(size, |offset, bytes| disk.read_at(offset, bytes))? {
                    return Err(bad());
                }
                sizes.push(size);
            }
        }
        if sizes.len() != disks.len() {
            return Err(bad());
        }
        let mut capacities = sizes.iter().copied();
        expected.map(0, 1, |_| capacities.next().ok_or_else(bad))?;
        Ok(Self {
            expected,
            disks,
            sizes,
        })
    }

    fn transfer(
        &self,
        device: &Device,
        mut offset: u64,
        count: usize,
        mut io: impl FnMut(&D, u64, std::ops::Range<usize>) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        if &self.expected != device {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        let mut completed = 0;
        while completed < count {
            let mut capacities = self.sizes.iter().copied();
            let piece = self
                .expected
                .map(offset, count - completed, |_| {
                    capacities.next().ok_or_else(bad)
                })
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
            let index = self
                .expected
                .volumes
                .iter()
                .filter_map(|volume| match volume {
                    Volume::Base(base) => Some(base),
                    _ => None,
                })
                .position(|base| std::ptr::eq(base, piece.base))
                .ok_or(std::io::ErrorKind::InvalidData)?;
            let next = completed + piece.count;
            io(&self.disks[index], piece.offset, completed..next)?;
            completed = next;
            offset += piece.count as u64;
        }
        Ok(())
    }
}
impl<D: Disk> Storage for MappedStorage<D> {
    fn read_at(
        &self,
        _: DeviceId,
        device: &Device,
        offset: u64,
        out: &mut [u8],
    ) -> std::io::Result<()> {
        self.transfer(device, offset, out.len(), |disk, physical, r| {
            disk.read_at(physical, &mut out[r])
        })
    }
    fn write_at(
        &self,
        _: DeviceId,
        device: &Device,
        offset: u64,
        data: &[u8],
    ) -> std::io::Result<()> {
        self.transfer(device, offset, data.len(), |disk, physical, r| {
            disk.write_at(physical, &data[r])
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4::LayoutContent;
    use ExtentState::*;

    fn extent(off: u64, state: ExtentState) -> Extent {
        Extent {
            device_id: [9; 16],
            file_offset: off,
            storage_offset: off,
            length: 512,
            state,
        }
    }
    fn layout(xs: &[Extent]) -> Layout {
        Layout {
            offset: 0,
            length: 1024,
            iomode: LayoutIomode::ReadWrite,
            content: LayoutContent {
                layout_type: LayoutType::BlockVolume,
                body: encode_extents(xs).unwrap(),
            },
        }
    }
    #[test]
    fn validates_wire_length_state_and_overflow() {
        let x = extent(0, Read);
        let encoded = encode_extents(&[x]).unwrap();
        assert_eq!(encoded.len(), 48);
        assert_eq!(decode_extents(&encoded).unwrap(), [x]);
        for n in 0..encoded.len() {
            assert!(decode_extents(&encoded[..n]).is_err());
        }
        let mut corrupt = encoded;
        corrupt[47] = 4;
        assert!(decode_extents(&corrupt).is_err());
        assert!(decode_extents(&u32::MAX.to_be_bytes()).is_err());
        for bad in [
            Extent {
                file_offset: u64::MAX - 511,
                ..x
            },
            Extent {
                storage_offset: u64::MAX - 511,
                ..x
            },
            Extent { length: 0, ..x },
            Extent { length: 1023, ..x },
        ] {
            assert!(encode_extents(&[bad]).is_err());
        }
    }
    #[test]
    fn validates_copy_on_write_coverage_and_sort_order() {
        let invalid = extent(0, Invalid);
        let source = Extent {
            length: 1024,
            ..extent(0, Read)
        };
        let second = extent(512, Invalid);
        let rw = extent(512, ReadWrite);
        assert!(validate_layout(&layout(&[source, invalid, second]), 512).is_ok());
        for bad in [
            vec![source, invalid, rw],
            vec![invalid, source, second],
            vec![invalid, second, second],
            vec![invalid],
            vec![invalid, extent(512, None)],
            vec![source],
            vec![extent(0, ReadWrite), extent(0, Read), rw],
        ] {
            assert!(validate_layout(&layout(&bad), 512).is_err(), "{bad:?}");
        }
        assert!(validate_layout(&layout(&[invalid, second]), 4096).is_err());
        let mut read = layout(&[invalid, second]);
        read.iomode = LayoutIomode::Read;
        assert!(validate_layout(&read, 512).is_err());
    }
    #[test]
    fn signatures_are_bounded_and_checked_on_the_same_volume() -> Result<()> {
        let mut simple = Simple {
            signatures: vec![
                Signature {
                    offset: 0,
                    contents: b"abc".to_vec(),
                },
                Signature {
                    offset: -2,
                    contents: b"ef".to_vec(),
                },
            ],
        };
        let device = Device {
            volumes: vec![Volume::Base(simple.clone())],
        };
        assert_eq!(Device::decode(&device.encode()?)?, device);
        assert!(simple.matches(6, |start, buf| {
            buf.copy_from_slice(&b"abcdef"[start as usize..start as usize + buf.len()]);
            Ok(())
        })?);
        assert!(!simple.matches(6, |_, _| Ok(()))?);
        simple.signatures[0].offset = i64::MIN;
        assert!(
            simple
                .matches(6, |_, _| panic!("out-of-bounds read"))
                .is_err()
        );
        simple.signatures = vec![simple.signatures[0].clone(); 17];
        assert!(
            Device {
                volumes: vec![Volume::Base(simple)]
            }
            .encode()
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn approved_disks_only_and_stripe_boundaries() -> Result<()> {
        struct DiskMock(std::sync::Mutex<[u8; 8]>);
        impl Disk for DiskMock {
            fn capacity(&self) -> std::io::Result<u64> {
                Ok(8)
            }
            fn read_at(&self, off: u64, out: &mut [u8]) -> std::io::Result<()> {
                out.copy_from_slice(
                    &self.0.lock().unwrap()[off as usize..off as usize + out.len()],
                );
                Ok(())
            }
            fn write_at(&self, off: u64, data: &[u8]) -> std::io::Result<()> {
                self.0.lock().unwrap()[off as usize..off as usize + data.len()]
                    .copy_from_slice(data);
                Ok(())
            }
        }
        let disk = |byte| DiskMock(std::sync::Mutex::new([byte; 8]));
        let base = |byte| {
            Volume::Base(Simple {
                signatures: vec![Signature {
                    offset: -1,
                    contents: vec![byte],
                }],
            })
        };
        let mut device = Device {
            volumes: vec![
                base(1),
                base(2),
                Volume::Stripe {
                    unit: 2,
                    volumes: vec![0, 1],
                },
            ],
        };
        assert!(MappedStorage::new(device.clone(), vec![disk(2), disk(1)]).is_err());
        let storage = MappedStorage::new(device.clone(), vec![disk(1), disk(2)])?;
        let mut out = [0; 6];
        storage.read_at([0; 16], &device, 1, &mut out)?;
        assert_eq!(out, [1, 2, 2, 1, 1, 2]);
        storage.write_at([0; 16], &device, 1, b"abcdef")?;
        storage.read_at([0; 16], &device, 1, &mut out)?;
        assert_eq!(&out, b"abcdef");
        device.volumes.swap(0, 1);
        assert!(storage.write_at([0; 16], &device, 1, b"wrong").is_err());
        Ok(())
    }
}
