use super::*;
use crate::v4::pnfs::{RecallState, segment_at};
use crate::v4::proto::{LayoutGetResult, LayoutIomode};
use std::collections::HashMap;

impl RecallState {
    pub(crate) fn object_errors(&self) -> bool {
        !self.recall.lock().unwrap().object_report.errors.is_empty()
    }
    pub(crate) fn object_update(&self) -> Vec<u8> {
        if self.layout_type != LayoutType::Osd2Objects {
            return Vec::new();
        }
        let state = self.recall.lock().unwrap();
        Update {
            delta: state.object_delta,
            io_error: !state.object_report.errors.is_empty(),
        }
        .encode()
    }
    fn record(&self, err: IoError) -> Result<()> {
        let mut state = self.recall.lock().unwrap();
        let report = &mut state.object_report.errors;
        if let Some(prev) = report
            .iter_mut()
            .find(|e| e.component == err.component && e.error == err.error && e.write == err.write)
        {
            let end = prev
                .offset
                .saturating_add(prev.length)
                .max(err.offset.saturating_add(err.length));
            prev.offset = prev.offset.min(err.offset);
            prev.length = end - prev.offset;
        } else {
            report.push(err);
        }
        if report.len() >= LIMIT {
            return Err(invalid("too many failed components"));
        }
        Ok(())
    }
}

struct Segment {
    start: u64,
    end: u64,
    layout: Layout,
    full_stripe: Option<usize>,
    authority: std::ops::Range<u64>,
}
pub(crate) struct Plan {
    segments: Vec<Segment>,
    devices: HashMap<DeviceId, Device>,
    pub(crate) required: Vec<DeviceId>,
}

impl Plan {
    pub(crate) fn new(
        grant: &LayoutGetResult,
        mut start: u64,
        count: u64,
        write: bool,
    ) -> Result<Self> {
        let end = start
            .checked_add(count)
            .ok_or_else(|| invalid("range overflow"))?;
        let mut segments = Vec::new();
        let mut required = Vec::new();
        let mut seen = HashSet::new();
        while start < end {
            let segment = segment_at(&grant.layouts, start, write)?;
            if !matches!(segment.iomode, LayoutIomode::Read | LayoutIomode::ReadWrite) {
                return Err(invalid("invalid I/O mode"));
            }
            let layout = Layout::decode(&segment.content)?;
            let authority = segment.offset..segment.offset.saturating_add(segment.length);
            let next = end.min(authority.end);
            let full_stripe = if write && layout.map.raid != Raid::Raid0 {
                Some(layout.validate_write(start, next)?)
            } else {
                None
            };
            for c in &layout.components {
                if c.version == Version::Missing {
                    if write {
                        return Err(invalid("cannot durably update missing replica"));
                    }
                    continue;
                }
                if c.security == KeySecurity::Ssv {
                    return Err(invalid("SSV-wrapped capability requires SSV context"));
                }
                if seen.insert(c.id.device) {
                    if required.len() >= LIMIT {
                        return Err(invalid("too many devices"));
                    }
                    required.push(c.id.device);
                }
            }
            segments.push(Segment {
                authority,
                full_stripe,
                start,
                end: next,
                layout,
            });
            start = next;
        }
        Ok(Self {
            segments,
            required,
            devices: HashMap::new(),
        })
    }
    pub(crate) fn add(&mut self, id: DeviceId, addr: &DeviceAddr) -> Result<()> {
        let device = Device::decode(addr)?;
        if device.root.id.device != id || device.root.security == KeySecurity::Ssv {
            return Err(invalid("incompatible device credentials"));
        }
        self.devices.insert(id, device);
        Ok(())
    }
    fn segment(&self, offset: u64) -> Result<&Segment> {
        let i = self.segments.partition_point(|s| s.end <= offset);
        self.segments
            .get(i)
            .filter(|s| s.start <= offset)
            .ok_or_else(|| invalid("offset outside layout"))
    }

    /// Bound each worker to one grant. Never split a parity stripe at an
    /// arbitrary NFS payload boundary. The OSD adapter owns command splitting.
    pub(crate) fn write_size(&self, offset: u64, max: usize) -> Result<usize> {
        let segment = self.segment(offset)?;
        if max == 0 {
            return Err(invalid("zero write capacity"));
        }
        let available = usize::try_from(segment.end - offset).unwrap_or(usize::MAX);
        Ok(match segment.full_stripe {
            Some(width) => available.min((max / width).max(1) * width),
            None => available.min(max),
        })
    }

    fn read_column(
        &self,
        storage: &dyn Storage,
        recall: &RecallState,
        piece: Stripe<'_>,
        out: &mut [u8],
    ) -> Result<bool> {
        for c in piece.replicas {
            recall.check()?;
            if c.version == Version::Missing {
                continue;
            }
            let device = self
                .devices
                .get(&c.id.device)
                .ok_or_else(|| invalid("missing device"))?;
            let error = match storage.read(device, c, piece.offset, out) {
                Ok(n) if n <= out.len() => {
                    out[n..].fill(0);
                    return Ok(true);
                }
                Ok(_) => ErrorCode::Io,
                Err(error) => error,
            };
            recall.record(IoError {
                component: c.id,
                offset: piece.offset,
                length: piece.length,
                write: false,
                error,
            })?;
            if matches!(error, ErrorCode::NoAccess | ErrorCode::BadCredential) {
                return Err(invalid("object read not authorized"));
            }
        }
        Ok(false)
    }

    fn reconstruct(
        &self,
        storage: &dyn Storage,
        recall: &RecallState,
        segment: &Segment,
        offset: u64,
        out: &mut [u8],
    ) -> Result<()> {
        let layout = &segment.layout;
        if layout.parity() == 0 {
            return Err(invalid("all replicas failed"));
        }
        let data_columns = layout.width() - layout.parity();
        let missing = (offset / layout.map.stripe_unit) % data_columns;
        // Reconstruct only from data authorized by this same grant. A
        // neighboring segment may use different objects or capabilities.
        let unit = layout.map.stripe_unit;
        let first = offset - missing * unit;
        let last_end = (data_columns - 1)
            .checked_mul(unit)
            .and_then(|n| first.checked_add(n))
            .and_then(|n| n.checked_add(out.len() as u64));
        if first < segment.authority.start || last_end.is_none_or(|end| end > segment.authority.end)
        {
            return Err(invalid("reconstruction outside granted byte range"));
        }
        // P is the XOR of the data columns, including for P+Q. Never guess
        // the device-specific Q coefficients after a second failure.
        out.fill(0);
        let mut part = vec![0; out.len()];
        for index in 0..=data_columns {
            if index == missing {
                continue;
            }
            let column = layout.column(offset, out.len() as u64, index)?;
            if !self.read_column(storage, recall, column, &mut part)? {
                return Err(invalid("not enough surviving columns to reconstruct data"));
            }
            xor(out, &part);
        }
        Ok(())
    }

    pub(crate) fn read(
        &self,
        storage: &dyn Storage,
        recall: &RecallState,
        mut offset: u64,
        count: usize,
    ) -> Result<Vec<u8>> {
        let mut bytes = vec![0; count];
        let mut done = 0;
        while done < count {
            let segment = self.segment(offset)?;
            let piece = segment
                .layout
                .stripe(offset, ((count - done) as u64).min(segment.end - offset))?;
            let len = piece.length as usize;
            let out = &mut bytes[done..done + len];
            if !self.read_column(storage, recall, piece, out)? {
                self.reconstruct(storage, recall, segment, offset, out)?;
            }
            done += len;
            offset += piece.length;
        }
        Ok(bytes)
    }

    pub(crate) fn write(
        &self,
        storage: &dyn Storage,
        recall: &RecallState,
        mut offset: u64,
        data: &[u8],
        written: &mut u64,
    ) -> Result<()> {
        let mut done = 0;
        while done < data.len() {
            recall.check()?;
            let segment = self.segment(offset)?;
            let layout = &segment.layout;
            let left = &data[done..];
            let length = if let Some(width) = segment.full_stripe {
                if !offset.is_multiple_of(width as u64)
                    || !left.len().is_multiple_of(width)
                    || left.len() as u64 > segment.end - offset
                {
                    return Err(invalid("partial parity write"));
                }
                let unit = layout.map.stripe_unit as usize;
                let mut parity = vec![0; unit];
                for chunk in left[..width].chunks_exact(unit) {
                    xor(&mut parity, chunk);
                }
                // Plan::new checked every group. Once started, finish the
                // entire stripe before yielding to a recall.
                recall.check()?;
                let columns = left[..width]
                    .chunks_exact(unit)
                    .chain(std::iter::once(parity.as_slice()));
                for (index, chunk) in columns.enumerate() {
                    let piece = layout.column(offset, unit as u64, index as u64)?;
                    self.write_column(storage, recall, piece, chunk)
                        .map_err(|err| {
                            if index != 0 && !err.is_outcome_unknown() {
                                Error::OutcomeUnknown(Box::new(err))
                            } else {
                                err
                            }
                        })?;
                }
                width
            } else {
                let piece = layout.stripe(offset, (left.len() as u64).min(segment.end - offset))?;
                let len = piece.length as usize;
                self.write_column(storage, recall, piece, &left[..len])?;
                len
            };
            *written += length as u64;
            done += length;
            offset += length as u64;
        }
        Ok(())
    }

    fn write_column(
        &self,
        storage: &dyn Storage,
        recall: &RecallState,
        piece: Stripe<'_>,
        data: &[u8],
    ) -> Result<()> {
        for (replica, c) in piece.replicas.iter().enumerate() {
            let device = self
                .devices
                .get(&c.id.device)
                .ok_or_else(|| invalid("missing device"))?;
            match storage.write(device, c, piece.offset, data) {
                Ok(delta) => {
                    let mut state = recall.recall.lock().unwrap();
                    state.object_delta = state
                        .object_delta
                        .zip(delta)
                        .and_then(|(prev, delta)| prev.checked_add(delta));
                }
                Err(error) => {
                    // The backend cannot determine capacity consumed by a failed command.
                    recall.recall.lock().unwrap().object_delta = None;
                    recall.record(IoError {
                        component: c.id,
                        offset: piece.offset,
                        length: piece.length,
                        write: true,
                        error,
                    })?;
                    let err = invalid(&format!("OSD write failed ({error:?})"));
                    return Err(if replica != 0 || error == ErrorCode::Unreachable {
                        Error::OutcomeUnknown(Box::new(err))
                    } else {
                        err
                    });
                }
            }
        }

        Ok(())
    }
}

fn xor(parity: &mut [u8], data: &[u8]) {
    for (p, byte) in parity.iter_mut().zip(data) {
        *p ^= *byte;
    }
}

impl Layout {
    fn validate_write(&self, start: u64, end: u64) -> Result<usize> {
        if self.map.raid == Raid::Pq {
            return Err(invalid("P+Q writes require a coordinated Q coding scheme"));
        }
        let width = self.width();
        let stripe = (width - self.parity())
            .checked_mul(self.map.stripe_unit)
            .ok_or_else(|| invalid("oversized stripe"))?;
        if !start.is_multiple_of(stripe) || !end.is_multiple_of(stripe) {
            return Err(invalid("parity write must cover aligned full stripes"));
        }
        let copies = u64::from(self.map.mirror_count) + 1;
        let depth = u64::from(self.map.group_depth.max(1));
        let groups = u64::from(self.map.count) / copies / width;
        let first = start / stripe / depth;
        let last = (end - 1) / stripe / depth;
        let first_granted = u64::from(self.first) / copies / width;
        let granted = self.components.len() as u64 / copies / width;
        // A contiguous grant covering a wrap must contain every group.
        if granted != groups
            && (first / groups != last / groups
                || first % groups < first_granted
                || last % groups >= first_granted + granted)
        {
            return Err(invalid("stripe group outside granted components"));
        }
        usize::try_from(stripe).map_err(|_| invalid("stripe too large for address space"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4::{Layout as SegmentLayout, StateId};

    fn mapping() -> Layout {
        Layout {
            map: DataMap {
                count: 12,
                stripe_unit: 4,
                group_width: 3,
                group_depth: 2,
                mirror_count: 1,
                raid: Raid::Raid5,
            },
            first: 0,
            components: (0..12)
                .map(|object| Credential {
                    id: ObjectId {
                        device: [1; 16],
                        partition: 1,
                        object,
                    },
                    version: Version::V2,
                    security: KeySecurity::Plain,
                    key: Vec::new(),
                    capability: Vec::new(),
                })
                .collect(),
        }
    }
    fn grant(layout: &Layout) -> LayoutGetResult {
        LayoutGetResult {
            return_on_close: true,
            stateid: StateId {
                seqid: 1,
                other: [1; 12],
            },
            layouts: vec![SegmentLayout {
                offset: 0,
                length: u64::MAX,
                iomode: LayoutIomode::ReadWrite,
                content: layout.encode().unwrap(),
            }],
        }
    }

    #[test]
    fn nested_replica_groups_cover_every_rotated_column() {
        let layout = mapping();
        for (offset, indices, row) in [
            (0, [0, 2, 4], 0),
            (8, [4, 0, 2], 4),
            (16, [8, 10, 6], 0),
            (24, [6, 8, 10], 4),
            (32, [4, 0, 2], 8),
        ] {
            for (column, index) in indices.into_iter().enumerate() {
                let stripe = layout.column(offset, 4, column as u64).unwrap();
                assert_eq!(stripe.replicas[0].id.object, index);
                assert_eq!(stripe.replicas[1].id.object, index + 1);
                assert_eq!(stripe.offset, row);
            }
        }
        let plan = Plan::new(&grant(&layout), 0, 40, true).unwrap();
        assert_eq!(plan.write_size(0, 3).unwrap(), 8);
        assert_eq!(plan.write_size(0, 21).unwrap(), 16);
        assert_eq!(plan.write_size(32, 64).unwrap(), 8);
    }

    #[test]
    fn reject_partial_missing_and_unsupported_parity_before_io() {
        let mut layout = mapping();
        let mut g = grant(&layout);
        g.layouts[0].length = 16;
        let mut next = g.layouts[0].clone();
        next.offset = 16;
        g.layouts.push(next);
        assert!(Plan::new(&g, 0, 31, true).is_err());
        assert!(Plan::new(&g, 1, 16, true).is_err());
        assert!(Plan::new(&g, 0, 32, true).is_ok());

        layout.components.truncate(6);
        assert!(Plan::new(&grant(&layout), 0, 16, true).is_ok());
        assert!(Plan::new(&grant(&layout), 0, 24, true).is_err());
        layout.components[4].version = Version::Missing;
        assert!(Plan::new(&grant(&layout), 0, 16, true).is_err());
        assert!(Plan::new(&grant(&layout), 0, 16, false).is_ok());
        layout.components[4].version = Version::V2;
        layout.map.raid = Raid::Pq;
        assert!(Plan::new(&grant(&layout), 0, 4, true).is_err());
        layout.map.raid = Raid::Raid4;
        layout.map.stripe_unit = u64::MAX;
        assert!(Plan::new(&grant(&layout), 0, 4, true).is_err());
    }

    struct Degraded;
    impl Storage for Degraded {
        fn read(
            &self,
            _: &Device,
            cred: &Credential,
            offset: u64,
            out: &mut [u8],
        ) -> std::result::Result<usize, ErrorCode> {
            let data = match cred.id.object {
                0 => return Err(ErrorCode::NoAccess),
                1 => [9, 2, 7, 4],
                2 => [6 ^ 9, 5 ^ 2, 4 ^ 7, 3 ^ 4],
                _ => panic!("Q must not be used without a coding agreement"),
            };
            out.copy_from_slice(&data[offset as usize..][..out.len()]);
            Ok(out.len())
        }
        fn write(
            &self,
            _: &Device,
            _: &Credential,
            _: u64,
            _: &[u8],
        ) -> std::result::Result<Option<i64>, ErrorCode> {
            panic!("read-only test")
        }
    }

    #[test]
    fn pq_single_loss_respects_grant_boundaries_and_authentication() {
        let mut l = mapping();
        l.map = DataMap {
            count: 4,
            stripe_unit: 4,
            group_width: 0,
            group_depth: 0,
            mirror_count: 0,
            raid: Raid::Pq,
        };
        l.components.truncate(4);
        l.components[0].version = Version::Missing;
        let read = |l: &Layout, length: u64| {
            let mut g = grant(l);
            g.layouts[0].length = length;
            let mut plan = Plan::new(&g, 1, 2, false)?;
            let device = Device {
                target: Target::Anonymous,
                address: None,
                lun: [0; 8],
                system_id: vec![1; 8],
                root: l.components[1].clone(),
                name: vec![],
            };
            plan.add([1; 16], &device.encode()?)?;
            let recall = RecallState::new(LayoutType::Osd2Objects);
            plan.read(&Degraded, &recall, 1, 2)
        };
        assert_eq!(read(&l, 8).unwrap(), [5, 4]);
        assert!(read(&l, 4).is_err());
        l.components[0].version = Version::V2;
        assert!(read(&l, 8).is_err());
    }
}
