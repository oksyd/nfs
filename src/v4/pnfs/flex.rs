//! Flexible files use sparse offsets and a distinct I/O authority and
//! version-specific filehandle at each data server.
use super::*;

const MAX_VERSIONS: usize = 32;
const MAX_MIRRORS: usize = 128;
const NO_READ_IO: u32 = 4;
const WRITE_ONE_MIRROR: u32 = 8;

/// A decoded RFC 8435 flexible file layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlexLayout {
    /// Logical bytes per stripe unit, zero for a single stripe.
    pub stripe_unit: u64,
    /// Independent copies of the file, each described by one stripe array.
    pub mirrors: Vec<Vec<FlexStripe>>,
    /// RFC 8435 layout flags, including read and mirroring restrictions.
    pub flags: u32,
    /// Requested interval between statistics reports in seconds.
    pub stats_collect_hint: u32,
}

/// One stripe in a flexible file layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlexStripe {
    /// Identifier to resolve with GETDEVICEINFO.
    pub device_id: DeviceId,
    /// Higher values indicate the metadata server prefers this mirror.
    pub efficiency: u32,
    /// Authority granted by the metadata server for data-server I/O.
    pub stateid: StateId,
    /// One handle per version in [`FlexDevice::versions`], in the same order.
    pub file_handles: Vec<FileHandle>,
    /// Synthetic owner for loosely coupled devices, ignored for tight coupling.
    pub user: Vec<u8>,
    /// Synthetic group for loosely coupled devices, ignored for tight coupling.
    pub group: Vec<u8>,
}

/// Alternative paths and NFS protocol choices for one RFC 8435 device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlexDevice {
    /// Equivalent network addresses of this data server.
    pub paths: Vec<NetAddr>,
    /// Protocol offers, in the same order as [`FlexStripe::file_handles`].
    pub versions: Vec<FlexVersion>,
}

/// NFS protocol and transfer limits advertised for one flexible file device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlexVersion {
    /// NFS major protocol version.
    pub major: u32,
    /// NFS minor protocol version.
    pub minor: u32,
    /// Maximum READ count in bytes.
    pub read_size: u32,
    /// Maximum WRITE count in bytes.
    pub write_size: u32,
    /// Whether the device shares client identity and state with the metadata server.
    pub tightly_coupled: bool,
}

impl FlexLayout {
    /// Decodes one flexible file layout returned by LAYOUTGET.
    ///
    /// # Errors
    ///
    /// Rejects other layout types, malformed XDR, inconsistent stripe widths,
    /// invalid stripe units, missing handles and excessive array lengths.
    pub fn decode(content: &LayoutContent) -> Result<Self> {
        if content.layout_type != LayoutType::FlexFiles {
            return Err(Error::nfsv4(
                "flexible file layout",
                Status::UnknownLayoutType,
            ));
        }
        let mut d = Decoder::new(&content.body);
        let stripe_unit = d.read_u64()?;
        let count = d.read_u32()? as usize;
        if !(1..=MAX_MIRRORS).contains(&count) {
            return Err(Error::Protocol("invalid Flex Files mirror count".into()));
        }
        let mut mirrors = Vec::with_capacity(count);
        let mut stripes = 0;
        for _ in 0..count {
            let width = d.read_u32()? as usize;
            if width == 0
                || width > MAX_STRIPES / count
                || (stripes != 0 && stripes != width)
                || (width == 1) != (stripe_unit == 0)
            {
                return Err(Error::Protocol("invalid Flex Files stripe geometry".into()));
            }
            stripes = width;
            let mut mirror = Vec::with_capacity(width);
            for _ in 0..width {
                let device_id = DeviceId::decode(&mut d)?;
                let efficiency = d.read_u32()?;
                let stateid = StateId::decode(&mut d)?;
                let file_handles = d.read_array::<FileHandle>(MAX_VERSIONS)?;
                if file_handles.is_empty() || file_handles.iter().any(|fh| fh.as_bytes().is_empty())
                {
                    return Err(Error::Protocol("missing Flex Files handle".into()));
                }
                mirror.push(FlexStripe {
                    device_id,
                    efficiency,
                    stateid,
                    file_handles,
                    user: d.read_opaque_vec(NFS4_OPAQUE_LIMIT)?,
                    group: d.read_opaque_vec(NFS4_OPAQUE_LIMIT)?,
                });
            }
            mirrors.push(mirror);
        }
        let layout = Self {
            stripe_unit,
            mirrors,
            flags: d.read_u32()?,
            stats_collect_hint: d.read_u32()?,
        };
        d.finish()?;
        Ok(layout)
    }

    /// Returns the preferred stripe for the start of a range and the
    /// number of contiguous bytes available before the next stripe boundary.
    ///
    /// # Errors
    ///
    /// Rejects invalid geometry, reads forbidden by the layout and writes
    /// requiring the client to replicate changes to more than one mirror.
    pub fn stripe(&self, offset: u64, length: u64, write: bool) -> Result<(&FlexStripe, u64)> {
        if write && self.mirrors.len() > 1 && self.flags & WRITE_ONE_MIRROR == 0 {
            return Err(Error::Protocol(
                "Flex Files requires client-side mirrored writes".into(),
            ));
        }
        let (stripes, size) = self.stripes(offset, length, write)?;
        Ok((stripes[0], size))
    }

    /// Selects all mirrors for one stripe unit in descending efficiency order.
    /// Reads can try each in turn. Writes must update every returned mirror.
    /// If the device handles replication only the preferred mirror is returned
    /// for a write.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent geometry, empty ranges and forbidden reads.
    pub fn stripes(
        &self,
        offset: u64,
        length: u64,
        write: bool,
    ) -> Result<(Vec<&FlexStripe>, u64)> {
        if !write && self.flags & NO_READ_IO != 0 {
            return Err(Error::nfsv4("Flex Files READ", Status::BadIoMode));
        }
        let width = self.mirrors.first().map_or(0, Vec::len);
        if length == 0
            || width == 0
            || (width == 1) != (self.stripe_unit == 0)
            || self.mirrors.iter().any(|mirror| mirror.len() != width)
        {
            return Err(Error::Protocol("invalid Flex Files stripe geometry".into()));
        }
        let (index, size) = if width == 1 {
            (0, length)
        } else {
            (
                ((offset / self.stripe_unit) % width as u64) as usize,
                length.min(self.stripe_unit - offset % self.stripe_unit),
            )
        };
        let mut stripes: Vec<_> = self.mirrors.iter().map(|mirror| &mirror[index]).collect();
        stripes.sort_by_key(|stripe| std::cmp::Reverse(stripe.efficiency));
        if write && self.flags & WRITE_ONE_MIRROR != 0 {
            stripes.truncate(1);
        }
        Ok((stripes, size))
    }
}

impl FlexDevice {
    /// Decodes an RFC 8435 GETDEVICEINFO result.
    ///
    /// # Errors
    ///
    /// Rejects a different layout type, an empty path or version array,
    /// malformed XDR or excessive array lengths.
    pub fn decode(address: &DeviceAddr) -> Result<Self> {
        if address.layout_type != LayoutType::FlexFiles {
            return Err(Error::nfsv4("Flex Files device", Status::UnknownLayoutType));
        }
        let mut d = Decoder::new(&address.body);
        let paths = d.read_array::<NetAddr>(64)?;
        let count = d.read_u32()? as usize;
        if paths.is_empty() || !(1..=MAX_VERSIONS).contains(&count) {
            return Err(Error::Protocol("invalid Flex Files device".into()));
        }
        let mut versions = Vec::with_capacity(count);
        for _ in 0..count {
            versions.push(FlexVersion {
                major: d.read_u32()?,
                minor: d.read_u32()?,
                read_size: d.read_u32()?,
                write_size: d.read_u32()?,
                tightly_coupled: d.read_bool()?,
            });
        }
        d.finish()?;
        Ok(Self { paths, versions })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn single_mirror_replication_flag_limits_writes_only() {
        let stripe = |n| FlexStripe {
            device_id: [n; 16],
            efficiency: u32::from(n),
            stateid: StateId {
                seqid: 0,
                other: [n; 12],
            },
            file_handles: vec![FileHandle::new(vec![n]).unwrap()],
            user: vec![],
            group: vec![],
        };
        let mut layout = FlexLayout {
            stripe_unit: 0,
            mirrors: vec![vec![stripe(1)], vec![stripe(2)]],
            flags: WRITE_ONE_MIRROR,
            stats_collect_hint: 0,
        };
        let (writes, count) = layout.stripes(87, 14, true).unwrap();
        assert_eq!(count, 14);
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].device_id, [2; 16]);
        assert_eq!(layout.stripes(87, 14, false).unwrap().0.len(), 2);
        layout.flags = NO_READ_IO;
        assert!(layout.stripes(87, 14, false).is_err());
        assert_eq!(layout.stripes(87, 14, true).unwrap().0.len(), 2);
    }
}
