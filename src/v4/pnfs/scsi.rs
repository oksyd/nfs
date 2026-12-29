//! SCSI pNFS layouts (RFC 8154).
//!
//! A metadata server supplies a distinct, nonzero reservation key per
//! client and prepares every logical unit for exclusive access by registered
//! initiators. Its storage provider is responsible for fencing lost clients.
//! [`MappedStorage`] maps volumes and holds client registrations for the
//! duration of I/O. Use a trusted LU allowlist and match the descriptors
//! against a device identification VPD page before registering a key.

use super::volume::{Base, Topology, Volume};
use crate::v4::{DeviceId, LayoutType};
use crate::xdr::{Decoder, Encoder};
use crate::{Error, Result};
use std::io;

const MAX_RANGES: usize = 65535;
fn invalid() -> Error {
    Error::Protocol("invalid pNFS SCSI logical unit or commit range".into())
}

/// Encoding of the logical unit designator on VPD page 83h.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[repr(u32)]
pub enum CodeSet {
    /// Opaque binary identifier.
    Binary = 1,
    /// Printable ASCII.
    Ascii = 2,
    /// UTF-8 name string.
    Utf8 = 3,
}
/// Mandatory logical unit name formats supported by the SCSI layout.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[repr(u32)]
pub enum Designator {
    /// T10 vendor identifier followed by vendor-specific bytes.
    Vendor = 1,
    /// Extended unique identifier.
    Eui64 = 2,
    /// Network Address Authority identifier.
    Naa = 3,
    /// SCSI name string.
    Name = 8,
}

/// A base volume and its client-specific persistent reservation key.
/// Debug output omits the key.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct LogicalUnit {
    /// Encoding of the device identifier.
    pub code_set: CodeSet,
    /// Interpretation of the device identifier.
    pub kind: Designator,
    /// Exact designator bytes for the addressed logical unit.
    pub identifier: Vec<u8>,
    /// Key assigned by the metadata server to this client.
    pub reservation_key: u64,
}

impl std::fmt::Debug for LogicalUnit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogicalUnit")
            .field("code_set", &self.code_set)
            .field("kind", &self.kind)
            .field("identifier", &self.identifier)
            .finish_non_exhaustive()
    }
}

impl LogicalUnit {
    fn validate(&self) -> Result<()> {
        let len = self.identifier.len();
        if self.reservation_key == 0 || !(1..=255).contains(&len) {
            return Err(invalid());
        }
        let text = match self.code_set {
            CodeSet::Ascii => self.identifier.iter().all(|&c| (32..=126).contains(&c)),
            CodeSet::Utf8 => {
                std::str::from_utf8(&self.identifier).is_ok() && !self.identifier.contains(&0)
            }
            CodeSet::Binary => false,
        };
        let valid = match self.kind {
            Designator::Eui64 => self.code_set == CodeSet::Binary && matches!(len, 8 | 12 | 16),
            Designator::Naa => self.code_set == CodeSet::Binary && matches!(len, 8 | 16),
            Designator::Vendor => len >= 8 && self.code_set == CodeSet::Ascii && text,
            Designator::Name => text,
        };
        if !valid {
            return Err(invalid());
        }
        Ok(())
    }

    /// Compares all logical-unit-associated descriptors on an INQUIRY
    /// Device Identification page, including repeated descriptor types.
    ///
    /// # Errors
    /// Rejects malformed page lengths, truncated descriptors, wrong page
    /// codes and invalid logical unit descriptions.
    pub fn matches_vpd(&self, page: &[u8]) -> Result<bool> {
        self.validate()?;
        if page.len() < 4
            || page[1] != 0x83
            || usize::from(u16::from_be_bytes([page[2], page[3]])) != page.len() - 4
        {
            return Err(invalid());
        }
        let mut bytes = &page[4..];
        let mut found = false;
        while !bytes.is_empty() {
            if bytes.len() < 4 {
                return Err(invalid());
            }
            let end = 4 + usize::from(bytes[3]);
            let value = bytes.get(4..end).ok_or_else(invalid)?;
            found |= bytes[1] & 0x30 == 0
                && bytes[1] & 15 == self.kind as u8
                && bytes[0] & 15 == self.code_set as u8
                && value == self.identifier;
            bytes = &bytes[end..];
        }
        Ok(found)
    }
}
impl Base for LogicalUnit {
    const LAYOUT_TYPE: LayoutType = LayoutType::Scsi;
    const TAG: u32 = 4;
    fn put(&self, e: &mut Encoder) -> Result<()> {
        self.validate()?;
        e.write_u32(self.code_set as u32);
        e.write_u32(self.kind as u32);
        e.write_opaque(&self.identifier, 255)?;
        e.write_u64(self.reservation_key);
        Ok(())
    }
    fn get(d: &mut Decoder<'_>) -> Result<Self> {
        let code_set = match d.read_u32()? {
            1 => CodeSet::Binary,
            2 => CodeSet::Ascii,
            3 => CodeSet::Utf8,
            _ => return Err(invalid()),
        };
        let kind = match d.read_u32()? {
            1 => Designator::Vendor,
            2 => Designator::Eui64,
            3 => Designator::Naa,
            8 => Designator::Name,
            _ => return Err(invalid()),
        };
        let unit = Self {
            code_set,
            kind,
            identifier: d.read_opaque_vec(255)?,
            reservation_key: d.read_u64()?,
        };
        unit.validate()?;
        Ok(unit)
    }
}

/// Volume hierarchy from a SCSI GETDEVICEINFO response.
pub type Device = Topology<LogicalUnit>;

/// A client-side storage driver for whole SCSI volume trees.
pub trait Storage: Send + Sync {
    /// Holds persistent reservations until the returned guard is dropped.
    ///
    /// # Errors
    /// Fail if any device or initiator cannot be registered. Roll back partial registrations.
    fn register<'a>(
        &'a self,
        id: DeviceId,
        device: &'a Device,
    ) -> io::Result<Box<dyn Send + Sync + 'a>>;
    /// Fetches bytes from an already registered volume.
    ///
    /// # Errors
    /// Return an error on an incomplete read or reservation conflict.
    fn read_at(
        &self,
        id: DeviceId,
        device: &Device,
        offset: u64,
        output: &mut [u8],
    ) -> io::Result<()>;
    /// Stores bytes on an already registered volume and waits for stable storage.
    ///
    /// # Errors
    /// Return an error on incomplete write, lost reservation or flush failure.
    fn write_at(&self, id: DeviceId, device: &Device, offset: u64, data: &[u8]) -> io::Result<()>;
}

/// SCSI adapter used by [`MappedStorage`]. Resolve only explicitly authorized
/// devices. Methods operate on physical byte offsets in a single logical unit.
pub trait Initiator: Send + Sync {
    /// Verify the VPD identifier, then register on every initiator path.
    /// The guard unregisters on last use, including early returns.
    ///
    /// # Errors
    /// Reject mismatched devices and failed registrations.
    fn register<'a>(&'a self, unit: &'a LogicalUnit) -> io::Result<Box<dyn Send + Sync + 'a>>;
    /// Returns the physical capacity in bytes.
    ///
    /// # Errors
    /// Fail if the LU is unavailable or unregistered.
    fn capacity(&self, unit: &LogicalUnit) -> io::Result<u64>;
    /// Completes a physical read.
    ///
    /// # Errors
    /// Fail on short transfer, invalid alignment or lost registration.
    fn read_at(&self, unit: &LogicalUnit, offset: u64, output: &mut [u8]) -> io::Result<()>;
    /// Completes a durable physical write.
    ///
    /// # Errors
    /// Fail on short transfer, invalid alignment, lost registration or flush failure.
    fn write_at(&self, unit: &LogicalUnit, offset: u64, data: &[u8]) -> io::Result<()>;
}
/// Maps slices, concatenated and striped volumes to an SCSI initiator.
#[derive(Debug)]
pub struct MappedStorage<I>(pub I);
fn as_io(err: Error) -> io::Error {
    match err {
        Error::Io(e) => e,
        _ => io::Error::new(io::ErrorKind::InvalidData, err),
    }
}
impl<I: Initiator> Storage for MappedStorage<I> {
    fn register<'a>(
        &'a self,
        _: DeviceId,
        device: &'a Device,
    ) -> io::Result<Box<dyn Send + Sync + 'a>> {
        device.encode().map_err(as_io)?;
        let mut seen = std::collections::HashSet::new();
        let mut guards = Vec::new();
        for volume in &device.volumes {
            if let Volume::Base(unit) = volume
                && seen.insert(unit)
            {
                guards.push(self.0.register(unit)?);
            }
        }
        Ok(Box::new(guards))
    }
    fn read_at(
        &self,
        _: DeviceId,
        device: &Device,
        mut offset: u64,
        mut output: &mut [u8],
    ) -> io::Result<()> {
        while !output.is_empty() {
            let p = device
                .map(offset, output.len(), |base| Ok(self.0.capacity(base)?))
                .map_err(as_io)?;
            let (part, rest) = output.split_at_mut(p.count);
            self.0.read_at(p.base, p.offset, part)?;
            output = rest;
            offset += p.count as u64;
        }
        Ok(())
    }
    fn write_at(
        &self,
        _: DeviceId,
        device: &Device,
        mut offset: u64,
        mut data: &[u8],
    ) -> io::Result<()> {
        while !data.is_empty() {
            let p = device
                .map(offset, data.len(), |base| Ok(self.0.capacity(base)?))
                .map_err(as_io)?;
            let (part, rest) = data.split_at(p.count);
            self.0.write_at(p.base, p.offset, part)?;
            data = rest;
            offset += p.count as u64;
        }
        Ok(())
    }
}

fn validate_update(ranges: &[(u64, u64)], block_size: u32) -> Result<()> {
    let block = u64::from(block_size);
    if block == 0 || ranges.len() > MAX_RANGES {
        return Err(invalid());
    }
    let mut end = 0;
    for &(offset, length) in ranges {
        if length == 0
            || offset < end
            || !offset.is_multiple_of(block)
            || !length.is_multiple_of(block)
        {
            return Err(invalid());
        }
        end = offset.checked_add(length).ok_or_else(invalid)?;
    }
    Ok(())
}

/// Encodes newly initialized (file offset, length) pairs for LAYOUTCOMMIT.
///
/// # Errors
/// Rejects unsorted, overlapping, empty, unaligned or overflowing ranges.
pub fn encode_update(ranges: &[(u64, u64)], block_size: u32) -> Result<Vec<u8>> {
    validate_update(ranges, block_size)?;
    let mut e = Encoder::new();
    e.write_u32(ranges.len() as u32);
    for &(offset, length) in ranges {
        e.write_u64(offset);
        e.write_u64(length);
    }
    Ok(e.into_bytes())
}
/// Validates a SCSI LAYOUTCOMMIT body. The metadata server must also check
/// that each reported range was granted as uninitialized writable storage.
///
/// # Errors
/// Rejects invalid lengths, extra bytes or malformed ranges.
pub fn decode_update(body: &[u8], block_size: u32) -> Result<Vec<(u64, u64)>> {
    let mut d = Decoder::new(body);
    let n = d.read_u32()? as usize;
    if n > MAX_RANGES || d.remaining() != n * 16 {
        return Err(invalid());
    }
    let mut ranges = Vec::with_capacity(n);
    for _ in 0..n {
        ranges.push((d.read_u64()?, d.read_u64()?));
    }
    validate_update(&ranges, block_size)?;
    Ok(ranges)
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::LinuxInitiator;

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(id: u8) -> LogicalUnit {
        LogicalUnit {
            code_set: CodeSet::Binary,
            kind: Designator::Eui64,
            identifier: vec![id; 8],
            reservation_key: 7,
        }
    }
    #[test]
    fn nested_stripes_and_bounds() -> Result<()> {
        let device = Device {
            volumes: vec![
                Volume::Base(unit(1)),
                Volume::Base(unit(2)),
                Volume::Stripe {
                    unit: 512,
                    volumes: vec![0, 1],
                },
                Volume::Slice {
                    start: 128,
                    length: 1536,
                    volume: 2,
                },
                Volume::Concat(vec![3, 0]),
            ],
        };
        let mut addr = device.encode()?;
        assert_eq!(addr.layout_type.as_u32(), 5);
        assert_eq!(Device::decode(&addr)?, device);
        let p = device.map(372, 1024, |_| Ok(1024))?;
        assert_eq!((p.base, p.offset, p.count), (&unit(1), 500, 12));
        let p = device.map(384, 1024, |_| Ok(1024))?;
        assert_eq!((p.base, p.offset, p.count), (&unit(2), 0, 512));
        let p = device.map(1536, 512, |_| Ok(1024))?;
        assert_eq!((p.base, p.offset, p.count), (&unit(1), 0, 512));
        assert!(device.map(2560, 1, |_| Ok(1024)).is_err());
        assert!(
            device
                .map(1, 1, |u| Ok(u.identifier[0] as u64 * 1024))
                .is_err()
        );
        addr.body.push(0);
        assert!(Device::decode(&addr).is_err());
        let mut broken = device;
        broken.volumes[1] = Volume::Concat(vec![2]);
        assert!(broken.encode().is_err());
        assert!(broken.map(0, 1, |_| Ok(1024)).is_err());
        Ok(())
    }
    #[test]
    fn vpd_uses_all_lu_descriptors_and_rejects_truncation() -> Result<()> {
        let mut page = vec![0, 0x83, 0, 24, 1, 2, 0, 8];
        page.extend_from_slice(&[1; 8]);
        page.extend_from_slice(&[1, 2, 0, 8]);
        page.extend_from_slice(&[2; 8]);
        assert!(unit(2).matches_vpd(&page)?);
        page[17] = 0x12;
        assert!(!unit(2).matches_vpd(&page)?);
        page[19] = 9;
        assert!(unit(1).matches_vpd(&page).is_err());
        Ok(())
    }
    #[test]
    fn updates_are_aligned_and_ordered() -> Result<()> {
        let input = [(0, 4096), (8192, 8192)];
        let encoded = encode_update(&input, 4096)?;
        assert_eq!(decode_update(&encoded, 4096)?, input);
        assert!(decode_update(&encoded[1..], 4096).is_err());
        assert!(encode_update(&[(4096, 4096), (0, 4096)], 4096).is_err());
        assert!(encode_update(&[(0, 8192), (4096, 4096)], 4096).is_err());
        assert!(encode_update(&[(0, 0)], 4096).is_err());
        assert!(encode_update(&[(1, 4096)], 4096).is_err());
        assert!(encode_update(&[(u64::MAX, 1)], 1).is_err());
        Ok(())
    }
}
