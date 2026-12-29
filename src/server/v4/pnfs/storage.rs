//! Checked provider grants for non-file layout types.

use super::*;
use crate::server::layout::{self, Provider};
use crate::v4::pnfs::{block, object, scsi};
use block::ExtentState;

pub(super) struct Storage {
    pub(super) grant: Box<dyn layout::Grant>,
    extents: Vec<block::Extent>,
    block_size: u32,
    kind: LayoutType,
    objects: std::collections::HashSet<object::ObjectId>,
}

pub(super) fn device(provider: &dyn Provider, client: u64, id: [u8; 16]) -> NResult<Vec<u8>> {
    let addr = provider.device(client, id).map_err(nf)?;
    if addr.layout_type != provider.layout_type() || addr.body.len() > 4096 {
        return Err(Status::ServerFault);
    }
    match addr.layout_type {
        LayoutType::BlockVolume => {
            block::Device::decode(&addr).map_err(|_| Status::ServerFault)?;
        }
        LayoutType::Scsi => {
            scsi::Device::decode(&addr).map_err(|_| Status::ServerFault)?;
        }
        LayoutType::Osd2Objects => {
            let device = object::Device::decode(&addr).map_err(|_| Status::ServerFault)?;
            if device.root.id.device != id || device.root.security == object::KeySecurity::Ssv {
                return Err(Status::ServerFault);
            }
        }
        _ => return Err(Status::UnknownLayoutType),
    }
    Ok(addr.body)
}

impl Storage {
    pub(super) fn get(
        provider: &dyn Provider,
        req: layout::Request<'_>,
    ) -> NResult<(Layout, Self)> {
        let kind = provider.layout_type();
        if kind == LayoutType::BlockVolume && req.maximum_io_time.is_none() {
            return Err(Status::LayoutUnavailable);
        }
        let grant = provider.grant(req).map_err(nf)?;
        let result = grant.layout();
        let (start, end) = interval(result.offset, result.length)?;
        let offset = u128::from(req.offset);
        let minimum = if req.minimum == u64::MAX {
            END
        } else {
            offset + u128::from(req.minimum)
        };
        if result.content.layout_type != kind
            || result.content.body.len() > 16384
            || result.iomode
                != if req.write {
                    LayoutIomode::ReadWrite
                } else {
                    LayoutIomode::Read
                }
            || start > offset
            || offset >= end
            || end < minimum
        {
            return Err(Status::LayoutUnavailable);
        }
        let block_size = provider.block_size();
        let mut objects = std::collections::HashSet::new();
        let extents = if kind == LayoutType::Osd2Objects {
            let mapping = object::Layout::decode(&result.content).map_err(|_| Status::BadLayout)?;
            for c in mapping.components {
                if c.id.device != req.device_id || c.security == object::KeySecurity::Ssv {
                    return Err(Status::BadLayout);
                }
                objects.insert(c.id);
            }
            Vec::new()
        } else {
            let xs = block::validate_layout(&result, block_size).map_err(|_| Status::BadLayout)?;
            if xs
                .iter()
                .any(|x| x.state != ExtentState::None && x.device_id != req.device_id)
            {
                return Err(Status::BadLayout);
            }
            xs
        };
        Ok((
            result,
            Self {
                grant,
                extents,
                block_size,
                kind,
                objects,
            },
        ))
    }

    pub(super) fn report(&self, body: &[u8]) -> NResult<()> {
        if self.kind == LayoutType::Osd2Objects {
            let report = object::Report::decode(body).map_err(|_| Status::BadXdr)?;
            for item in report.errors {
                if !self.objects.contains(&item.component) {
                    return Err(Status::BadLayout);
                }
                interval(item.offset, item.length)?;
            }
        }
        self.grant.report(body).map_err(nf)
    }
    pub(super) fn commit(
        &self,
        offset: u64,
        length: u64,
        last: Option<u64>,
        body: &[u8],
    ) -> NResult<()> {
        if self.kind == LayoutType::Osd2Objects {
            object::Update::decode(body).map_err(|_| Status::BadXdr)?;
            return self.grant.commit(offset, length, last, body).map_err(nf);
        }
        let (_, end) = interval(offset, length)?;
        let block = u64::from(self.block_size);
        let mut previous = offset;
        let mut check = |start: u64, len: u64| -> NResult<()> {
            let stop = start.checked_add(len).ok_or(Status::BadLayout)?;
            if start < previous
                || u128::from(stop) > end
                || !start.is_multiple_of(block)
                || !len.is_multiple_of(block)
            {
                return Err(Status::BadLayout);
            }
            let mut pos = start;
            for x in &self.extents {
                if x.state == ExtentState::Invalid && x.file_offset <= pos && pos < x.end() {
                    pos = stop.min(x.end());
                }
                if pos == stop {
                    break;
                }
            }
            if pos != stop {
                return Err(Status::BadLayout);
            }
            previous = stop;
            Ok(())
        };
        if self.kind == LayoutType::BlockVolume {
            for x in block::decode_extents(body).map_err(|_| Status::BadXdr)? {
                if x.state != ExtentState::ReadWrite
                    || !self.extents.iter().any(|old| old.device_id == x.device_id)
                {
                    return Err(Status::BadLayout);
                }
                check(x.file_offset, x.length)?;
            }
        } else if self.kind == LayoutType::Scsi {
            for (start, len) in
                scsi::decode_update(body, self.block_size).map_err(|_| Status::BadXdr)?
            {
                check(start, len)?;
            }
        }
        self.grant.commit(offset, length, last, body).map_err(nf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NeverCommit;
    impl layout::Grant for NeverCommit {
        fn layout(&self) -> Layout {
            unreachable!()
        }
        fn commit(&self, _: u64, _: u64, _: Option<u64>, _: &[u8]) -> crate::server::FsResult<()> {
            panic!("invalid commitment reached the provider");
        }
    }

    #[test]
    fn reject_forged_and_overlapping_initialization_ranges() {
        let x = block::Extent {
            device_id: [1; 16],
            file_offset: 0,
            storage_offset: 8192,
            length: 1024,
            state: ExtentState::Invalid,
        };
        let y = block::Extent {
            state: ExtentState::ReadWrite,
            file_offset: 1024,
            ..x
        };
        let grant = Storage {
            grant: Box::new(NeverCommit),
            kind: LayoutType::BlockVolume,
            block_size: 1024,
            extents: vec![x, y],
            objects: Default::default(),
        };
        let valid = block::Extent {
            state: ExtentState::ReadWrite,
            storage_offset: 0,
            ..x
        };
        for xs in [
            vec![x],
            vec![y],
            vec![valid, valid],
            vec![block::Extent {
                device_id: [2; 16],
                ..valid
            }],
            vec![block::Extent {
                length: 512,
                ..valid
            }],
            vec![block::Extent {
                length: 2048,
                ..valid
            }],
        ] {
            assert_eq!(
                grant.commit(0, 2048, None, &block::encode_extents(&xs).unwrap()),
                Err(Status::BadLayout)
            );
        }
        assert_eq!(
            grant.commit(0, 512, None, &block::encode_extents(&[valid]).unwrap()),
            Err(Status::BadLayout)
        );
        assert_eq!(grant.commit(0, 512, None, &[0; 2]), Err(Status::BadXdr));
    }
}
