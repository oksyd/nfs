//! Shared mapping and per-device constraints for both client runtimes.
use super::*;

pub(crate) enum Device {
    File(FileDevice),
    Flex(FlexDevice),
}

pub(crate) struct Piece {
    pub device_id: DeviceId,
    pub offset: u64,
    pub length: u64,
    pub write: bool,
    mapping: Mapping,
}

enum Mapping {
    File(FileLayout),
    Flex(FlexStripe),
}

pub(crate) struct Destination<'a> {
    pub target: StripeTarget,
    pub paths: &'a [NetAddr],
    pub stateid: StateId,
    pub commit_through_mds: bool,
    pub minor: u32,
    pub fallback: bool,
}

impl Device {
    pub fn decode(addr: &DeviceAddr) -> Result<Self> {
        match addr.layout_type {
            LayoutType::NfsV4_1Files => Ok(Self::File(FileDevice::decode(addr)?)),
            LayoutType::FlexFiles => Ok(Self::Flex(FlexDevice::decode(addr)?)),
            _ => Err(Error::nfsv4("pNFS device", Status::UnknownLayoutType)),
        }
    }
}

impl Piece {
    pub fn mirrors(
        layout: &Layout,
        kind: LayoutType,
        offset: u64,
        length: u64,
        write: bool,
    ) -> Result<Vec<Self>> {
        if layout.content.layout_type != kind {
            return Err(Error::Protocol(
                "LAYOUTGET returned a different layout type".into(),
            ));
        }
        let length = if layout.length == u64::MAX {
            length
        } else {
            length.min(layout.length - (offset - layout.offset))
        };
        match kind {
            LayoutType::NfsV4_1Files => {
                let file = FileLayout::decode(&layout.content)?;
                Ok(vec![Self {
                    device_id: file.device_id,
                    offset,
                    length,
                    write,
                    mapping: Mapping::File(file),
                }])
            }
            LayoutType::FlexFiles => {
                let flex = FlexLayout::decode(&layout.content)?;
                let (stripes, length) = flex.stripes(offset, length, write)?;
                Ok(stripes
                    .into_iter()
                    .map(|stripe| Self {
                        device_id: stripe.device_id,
                        offset,
                        length,
                        write,
                        mapping: Mapping::Flex(stripe.clone()),
                    })
                    .collect())
            }
            _ => Err(Error::nfsv4("pNFS layout", Status::UnknownLayoutType)),
        }
    }

    pub fn destination<'a>(
        &self,
        device: &'a Device,
        handle: &FileHandle,
        open: StateId,
        minor: u32,
    ) -> Result<Destination<'a>> {
        match (&self.mapping, device) {
            (Mapping::File(file), Device::File(device)) => {
                let target = file.target(device, handle, self.offset, self.length)?;
                Ok(Destination {
                    paths: &device.servers[target.server_index],
                    target,
                    stateid: StateId { seqid: 0, ..open },
                    commit_through_mds: file.commit_through_mds,
                    minor,
                    fallback: minor == 2,
                })
            }
            (Mapping::Flex(stripe), Device::Flex(device)) => {
                if stripe.file_handles.len() != device.versions.len() {
                    return Err(Error::Protocol(
                        "Flex Files handle/version count mismatch".into(),
                    ));
                }
                if stripe.stateid.other == [0; 12] || stripe.stateid.other == [255; 12] {
                    return Err(Error::nfsv4("Flex Files I/O authority", Status::BadStateId));
                }
                // Loosely coupled devices need different credentials and an
                // anonymous stateid. Never use the MDS principal on such a DS.
                let (index, version) = device
                    .versions
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| {
                        v.major == 4 && v.tightly_coupled && (1..=minor).contains(&v.minor)
                    })
                    .max_by_key(|(_, v)| v.minor)
                    .ok_or_else(|| {
                        Error::nfsv4("Flex Files device", Status::MinorVersionMismatch)
                    })?;
                let limit = if self.write {
                    version.write_size
                } else {
                    version.read_size
                };
                if limit == 0 {
                    return Err(Error::Protocol(
                        "Flex Files device has zero transfer capacity".into(),
                    ));
                }
                Ok(Destination {
                    paths: &device.paths,
                    target: StripeTarget {
                        server_index: 0,
                        file_handle: stripe.file_handles[index].clone(),
                        data_offset: self.offset,
                        length: self.length.min(limit.into()),
                    },
                    stateid: stripe.stateid,
                    commit_through_mds: false,
                    minor: version.minor,
                    fallback: version.minor == 2
                        && device
                            .versions
                            .iter()
                            .any(|v| v.major == 4 && v.tightly_coupled && v.minor == 1),
                })
            }
            _ => Err(Error::Protocol(
                "GETDEVICEINFO returned a different layout type".into(),
            )),
        }
    }
}
