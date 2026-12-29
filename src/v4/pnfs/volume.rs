//! Validated volume trees for block and SCSI pNFS layouts.
//!
//! The final entry is the exported volume. Children always precede parents,
//! so both size computation and translation use bounded, iterative walks.

use crate::v4::{DeviceAddr, LayoutType};
use crate::xdr::{Decoder, Encoder};
use crate::{Error, Result};

const MAX_VOLUMES: usize = 4096;
const MAX_EDGES: usize = 16384;
const MAX_BODY: usize = 1024 * 1024;

/// A component of an ordered pNFS volume hierarchy.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Volume<T> {
    /// A physical device identified by the layout-specific base descriptor.
    Base(T),
    /// A byte range of an earlier volume.
    Slice {
        /// First byte in the child volume.
        start: u64,
        /// Number of consecutive bytes in this slice.
        length: u64,
        /// Index of the child volume in the device address.
        volume: u32,
    },
    /// Children laid out consecutively, in the given order.
    Concat(Vec<u32>),
    /// Equal-sized children interleaved in round-robin order.
    Stripe {
        /// Number of consecutive bytes assigned to each child.
        unit: u64,
        /// Child volume indices in stripe order.
        volumes: Vec<u32>,
    },
}

/// An ordered list of volumes returned by GETDEVICEINFO.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Topology<T> {
    /// The root is last. Every index must refer to a preceding element.
    pub volumes: Vec<Volume<T>>,
}

/// A contiguous physical transfer. Map the remaining bytes separately
/// when this ends at a slice, concatenation or stripe boundary.
#[derive(Debug)]
pub struct Piece<'a, T> {
    /// Physical device at the leaf of the mapping.
    pub base: &'a T,
    /// Byte offset in the physical device.
    pub offset: u64,
    /// Bytes available for this part of the request.
    pub count: usize,
}

#[doc(hidden)]
pub trait Base: Sized {
    const LAYOUT_TYPE: LayoutType;
    const TAG: u32;
    fn put(&self, e: &mut Encoder) -> Result<()>;
    fn get(d: &mut Decoder<'_>) -> Result<Self>;
}

fn bad() -> Error {
    Error::Protocol("invalid pNFS volume topology or storage range".into())
}
fn check_links<T>(volume: &Volume<T>, index: usize, remaining: &mut usize) -> Result<()> {
    let refs = match volume {
        Volume::Base(_) => return Ok(()),
        Volume::Slice {
            start,
            length,
            volume,
        } => {
            if *length == 0 || start.checked_add(*length).is_none() {
                return Err(bad());
            }
            std::slice::from_ref(volume)
        }
        Volume::Stripe { unit: 0, .. } => return Err(bad()),
        Volume::Stripe { volumes, .. } | Volume::Concat(volumes) => volumes.as_slice(),
    };
    *remaining = remaining.checked_sub(refs.len()).ok_or_else(bad)?;
    if refs.is_empty() || refs.iter().any(|v| *v as usize >= index) {
        return Err(bad());
    }
    Ok(())
}

impl<T: Base> Topology<T> {
    /// Decodes a bounded GETDEVICEINFO body for the selected layout type.
    ///
    /// # Errors
    /// Rejects unknown volumes, empty arrays, forward references, cycles,
    /// excessive sizes, truncated fields and trailing data.
    pub fn decode(addr: &DeviceAddr) -> Result<Self> {
        if addr.layout_type != T::LAYOUT_TYPE || addr.body.len() > MAX_BODY {
            return Err(bad());
        }
        let mut d = Decoder::new(&addr.body);
        let n = d.read_u32()? as usize;
        if !(1..=MAX_VOLUMES).contains(&n) {
            return Err(bad());
        }
        let mut volumes = Vec::with_capacity(n);
        let mut edges = MAX_EDGES;
        for i in 0..n {
            let volume = match d.read_u32()? {
                t if t == T::TAG => Volume::Base(T::get(&mut d)?),
                1 => Volume::Slice {
                    start: d.read_u64()?,
                    length: d.read_u64()?,
                    volume: d.read_u32()?,
                },
                k @ (2 | 3) => {
                    let unit = if k == 3 { Some(d.read_u64()?) } else { None };
                    let n = d.read_u32()? as usize;
                    if n > edges || n > d.remaining() / 4 {
                        return Err(bad());
                    }
                    let volumes = (0..n)
                        .map(|_| d.read_u32())
                        .collect::<crate::xdr::Result<Vec<_>>>()?;
                    if let Some(unit) = unit {
                        Volume::Stripe { unit, volumes }
                    } else {
                        Volume::Concat(volumes)
                    }
                }
                _ => return Err(bad()),
            };
            check_links(&volume, i, &mut edges)?;
            volumes.push(volume);
        }
        d.finish()?;
        Ok(Self { volumes })
    }
    /// Encodes the complete device address for a metadata server.
    ///
    /// # Errors
    /// Returns a protocol or XDR error for invalid descriptors, references,
    /// excessive lengths or too many components.
    pub fn encode(&self) -> Result<DeviceAddr> {
        if !(1..=MAX_VOLUMES).contains(&self.volumes.len()) {
            return Err(bad());
        }
        let mut e = Encoder::new();
        e.write_u32(self.volumes.len() as u32);
        let mut edges = MAX_EDGES;
        for (i, v) in self.volumes.iter().enumerate() {
            check_links(v, i, &mut edges)?;
            match v {
                Volume::Base(base) => {
                    e.write_u32(T::TAG);
                    base.put(&mut e)?;
                }
                Volume::Slice {
                    start,
                    length,
                    volume,
                } => {
                    e.write_u32(1);
                    e.write_u64(*start);
                    e.write_u64(*length);
                    e.write_u32(*volume);
                }
                Volume::Stripe { volumes, .. } | Volume::Concat(volumes) => {
                    if let Volume::Stripe { unit, .. } = v {
                        e.write_u32(3);
                        e.write_u64(*unit);
                    } else {
                        e.write_u32(2);
                    }
                    e.write_u32(volumes.len() as u32);
                    for &volume in volumes {
                        e.write_u32(volume);
                    }
                }
            }
            if e.len() > MAX_BODY {
                return Err(bad());
            }
        }
        Ok(DeviceAddr {
            layout_type: T::LAYOUT_TYPE,
            body: e.into_bytes(),
        })
    }

    /// Translates the first contiguous portion of a logical request. `size`
    /// supplies each discovered physical device's capacity in bytes.
    ///
    /// # Errors
    /// Rejects empty or out-of-range requests, inconsistent stripe capacities,
    /// bad subvolume ranges and arithmetic overflow before issuing I/O.
    pub fn map(
        &self,
        mut offset: u64,
        count: usize,
        mut size: impl FnMut(&T) -> Result<u64>,
    ) -> Result<Piece<'_, T>> {
        if count == 0 || !(1..=MAX_VOLUMES).contains(&self.volumes.len()) {
            return Err(bad());
        }
        let mut edges = MAX_EDGES;
        let mut sizes: Vec<u64> = Vec::with_capacity(self.volumes.len());
        for (index, v) in self.volumes.iter().enumerate() {
            check_links(v, index, &mut edges)?;
            let capacity = match v {
                Volume::Base(base) => size(base)?,
                Volume::Slice {
                    start,
                    length,
                    volume,
                } => {
                    if start + length > sizes[*volume as usize] {
                        return Err(bad());
                    }
                    *length
                }
                Volume::Concat(children) => children
                    .iter()
                    .try_fold(0u64, |total, &id| total.checked_add(sizes[id as usize]))
                    .ok_or_else(bad)?,
                Volume::Stripe { unit, volumes } => {
                    let len = sizes[volumes[0] as usize];
                    if !len.is_multiple_of(*unit)
                        || volumes.iter().any(|&i| sizes[i as usize] != len)
                    {
                        return Err(bad());
                    }
                    len.checked_mul(volumes.len() as u64).ok_or_else(bad)?
                }
            };
            if capacity == 0 {
                return Err(bad());
            }
            sizes.push(capacity);
        }
        let mut i = self.volumes.len() - 1;
        let mut length = count as u64;
        if offset.checked_add(length).is_none_or(|end| end > sizes[i]) {
            return Err(bad());
        }
        loop {
            length = length.min(sizes[i] - offset);
            i = match &self.volumes[i] {
                Volume::Base(base) => {
                    return Ok(Piece {
                        base,
                        offset,
                        count: length as usize,
                    });
                }
                Volume::Slice { start, volume, .. } => {
                    offset += start;
                    *volume as usize
                }
                Volume::Concat(children) => {
                    let mut found = None;
                    for &child in children {
                        let n = sizes[child as usize];
                        if offset < n {
                            found = Some(child as usize);
                            break;
                        }
                        offset -= n;
                    }
                    found.ok_or_else(bad)?
                }
                Volume::Stripe { unit, volumes } => {
                    let index = offset / unit;
                    let inner = offset % unit;
                    let width = volumes.len() as u64;
                    length = length.min(unit - inner);
                    offset = index / width * unit + inner;
                    volumes[(index % width) as usize] as usize
                }
            }
        }
    }
}
