//! pNFS file-layout decoding and data-server I/O.
//!
//! Implements the NFSv4.1 file layout (RFC 8881 section 13), including sparse
//! and dense stripes and alternative network paths. Other layout types require
//! their own storage protocols and are not treated as file layouts.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::callback::{CallbackHandler, LayoutRecall};
use super::proto::*;
use crate::xdr::{Decode, Decoder};
use crate::{Error, Result};

const MAX_STRIPES: usize = 4096;

/// Decoded RFC 8881 file layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLayout {
    pub device_id: DeviceId,
    pub stripe_unit: u32,
    pub dense: bool,
    pub commit_through_mds: bool,
    pub first_stripe_index: u32,
    pub pattern_offset: u64,
    pub file_handles: Vec<FileHandle>,
}

/// Data server address groups; members of each group are equivalent paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDevice {
    pub stripe_indices: Vec<u32>,
    pub servers: Vec<Vec<NetAddr>>,
}

/// One contiguous piece of file I/O assigned to a data server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeTarget {
    pub server_index: usize,
    pub file_handle: FileHandle,
    pub data_offset: u64,
    /// Maximum bytes before the next stripe boundary.
    pub length: u64,
}

impl FileLayout {
    /// Validates handle cardinality and prevents dense stripes from aliasing
    /// the same component file on equivalent data-server network paths.
    pub fn validate_device(&self, device: &FileDevice) -> Result<()> {
        if device.stripe_indices.is_empty()
            || self.first_stripe_index as usize >= device.stripe_indices.len()
        {
            return Err(Error::Protocol("invalid pNFS stripe pattern".into()));
        }
        if self.dense {
            if self.file_handles.len() != device.stripe_indices.len() {
                return Err(Error::Protocol(
                    "dense pNFS layout needs one filehandle per stripe".into(),
                ));
            }
            let mut seen = std::collections::HashSet::new();
            for (stripe, server) in device.stripe_indices.iter().enumerate() {
                let paths = device
                    .servers
                    .get(*server as usize)
                    .ok_or_else(|| Error::Protocol("pNFS stripe server is missing".into()))?;
                let mut addresses = std::collections::HashSet::new();
                for path in paths {
                    if let Ok(address) = socket_address(path) {
                        addresses.insert(address);
                    }
                }
                for address in addresses {
                    if !seen.insert((&self.file_handles[stripe], address)) {
                        return Err(Error::Protocol(
                            "dense pNFS stripes alias one component file".into(),
                        ));
                    }
                }
            }
        } else if !matches!(self.file_handles.len(), 0 | 1)
            && self.file_handles.len() != device.servers.len()
        {
            return Err(Error::Protocol(
                "invalid sparse pNFS filehandle count".into(),
            ));
        }
        Ok(())
    }
    pub fn decode(content: &LayoutContent) -> Result<Self> {
        if content.layout_type != LayoutType::NfsV4_1Files {
            return Err(Error::nfsv4("file layout", Status::UnknownLayoutType));
        }
        let mut d = Decoder::new(&content.body);
        let device_id = DeviceId::decode(&mut d)?;
        let util = d.read_u32()?;
        if util & 0x3c != 0 || util & !0x3f == 0 {
            return Err(Error::Protocol(
                "invalid pNFS file-layout stripe unit/flags".into(),
            ));
        }
        let result = Self {
            device_id,
            stripe_unit: util & !0x3f,
            dense: util & 1 != 0,
            commit_through_mds: util & 2 != 0,
            first_stripe_index: d.read_u32()?,
            pattern_offset: d.read_u64()?,
            file_handles: d.read_array::<FileHandle>(MAX_STRIPES)?,
        };
        d.finish()?;
        Ok(result)
    }

    pub fn target(
        &self,
        device: &FileDevice,
        metadata_handle: &FileHandle,
        offset: u64,
        count: u64,
    ) -> Result<StripeTarget> {
        self.validate_device(device)?;
        let stripes = device.stripe_indices.len();
        if stripes == 0 || self.stripe_unit == 0 || self.first_stripe_index as usize >= stripes {
            return Err(Error::Protocol("invalid pNFS stripe pattern".into()));
        }
        let relative = offset
            .checked_sub(self.pattern_offset)
            .ok_or_else(|| Error::Protocol("pNFS offset precedes stripe pattern".into()))?;
        let unit = u64::from(self.stripe_unit);
        let stripe = relative / unit;
        let index =
            ((stripe % stripes as u64 + self.first_stripe_index as u64) % stripes as u64) as usize;
        let server_index = device.stripe_indices[index] as usize;
        if server_index >= device.servers.len() || device.servers[server_index].is_empty() {
            return Err(Error::Protocol(
                "pNFS stripe references a missing data server".into(),
            ));
        }
        let fh = if self.dense {
            if self.file_handles.len() != stripes {
                return Err(Error::Protocol(
                    "dense pNFS layout needs one filehandle per stripe".into(),
                ));
            }
            &self.file_handles[index]
        } else {
            match self.file_handles.len() {
                0 => metadata_handle,
                1 => &self.file_handles[0],
                count if count == device.servers.len() => &self.file_handles[server_index],
                _ => {
                    return Err(Error::Protocol(
                        "invalid sparse pNFS filehandle count".into(),
                    ));
                }
            }
        };
        let within = relative % unit;
        let data_offset = if self.dense {
            (stripe / stripes as u64) * unit + within
        } else {
            offset
        };
        Ok(StripeTarget {
            server_index,
            file_handle: fh.clone(),
            data_offset,
            length: count.min(unit - within),
        })
    }
}

impl FileDevice {
    pub fn decode(address: &DeviceAddr) -> Result<Self> {
        if address.layout_type != LayoutType::NfsV4_1Files {
            return Err(Error::nfsv4("file device", Status::UnknownLayoutType));
        }
        let mut d = Decoder::new(&address.body);
        let stripe_indices = d.read_array::<u32>(MAX_STRIPES)?;
        let count = d.read_u32()? as usize;
        if count == 0 || count > MAX_STRIPES || stripe_indices.is_empty() {
            return Err(Error::Protocol("invalid pNFS device count".into()));
        }
        let mut servers = Vec::with_capacity(count);
        for _ in 0..count {
            let paths = d.read_array::<NetAddr>(64)?;
            if paths.is_empty() {
                return Err(Error::Protocol(
                    "pNFS data server has no network paths".into(),
                ));
            }
            servers.push(paths);
        }
        d.finish()?;
        if stripe_indices
            .iter()
            .any(|index| *index as usize >= servers.len())
        {
            return Err(Error::Protocol("pNFS stripe index out of bounds".into()));
        }
        Ok(Self {
            stripe_indices,
            servers,
        })
    }
}

/// Converts an RFC 5665 TCP universal address into an IPv4/IPv6 socket address.
pub fn socket_address(address: &NetAddr) -> Result<SocketAddr> {
    if !matches!(address.netid.as_str(), "tcp" | "tcp6") {
        return Err(Error::Protocol(format!(
            "unsupported pNFS transport {}",
            address.netid
        )));
    }
    let (prefix, low) = address
        .addr
        .rsplit_once('.')
        .ok_or_else(|| Error::Protocol("invalid pNFS universal address".into()))?;
    let (host, high) = prefix
        .rsplit_once('.')
        .ok_or_else(|| Error::Protocol("invalid pNFS universal address".into()))?;
    let parse_byte = |value: &str| {
        value
            .parse::<u8>()
            .map_err(|_| Error::Protocol("invalid pNFS port octet".into()))
    };
    let port = u16::from(parse_byte(high)?) * 256 + u16::from(parse_byte(low)?);
    let ip = host
        .parse::<IpAddr>()
        .map_err(|_| Error::Protocol("invalid pNFS IP address".into()))?;
    if port == 0 || (address.netid == "tcp") != ip.is_ipv4() {
        return Err(Error::Protocol(
            "pNFS address family or port mismatch".into(),
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

/// Per-operation layout recall state; no layout or device cache outlives I/O.
#[derive(Default)]
pub(crate) struct RecallState {
    recalled: AtomicBool,
    recall: Mutex<Recall>,
}
#[derive(Default)]
struct Recall {
    granted: Option<(FileHandle, StateId)>,
    request: Option<LayoutRecall>,
    pending_reply: bool,
}
impl RecallState {
    pub(crate) fn register(&self, handle: &FileHandle, stateid: StateId) {
        self.recall.lock().unwrap().granted = Some((handle.clone(), stateid));
    }
    #[cfg(feature = "tokio")]
    pub(crate) fn cancel(&self) {
        self.recalled.store(true, Ordering::Release);
    }
    pub(crate) fn check(&self) -> Result<()> {
        if self.recalled.load(Ordering::Acquire) {
            Err(Error::nfsv4("pNFS layout recalled", Status::RecallConflict))
        } else {
            Ok(())
        }
    }
    pub(crate) fn commit_stateid(&self, fallback: StateId) -> Option<StateId> {
        let recall = self.recall.lock().unwrap();
        if recall.pending_reply {
            return None;
        }
        Some(match recall.request.as_ref() {
            Some(LayoutRecall::File { stateid, .. }) => *stateid,
            _ => fallback,
        })
    }
    pub(crate) fn return_args(
        &self,
        handle: &FileHandle,
        stateid: StateId,
    ) -> Option<LayoutReturnArgs> {
        let recall = self.recall.lock().unwrap();
        if recall.pending_reply {
            return None;
        }
        let layout_return = match recall.request.as_ref() {
            Some(LayoutRecall::All) => LayoutReturn::All,
            Some(LayoutRecall::Filesystem { .. }) => LayoutReturn::Fsid,
            Some(LayoutRecall::File {
                handle: recalled,
                stateid: latest,
                ..
            }) if recalled == handle => LayoutReturn::File(LayoutReturnFile {
                offset: 0,
                length: u64::MAX,
                stateid: *latest,
                body: Vec::new(),
            }),
            _ => LayoutReturn::File(LayoutReturnFile {
                offset: 0,
                length: u64::MAX,
                stateid,
                body: Vec::new(),
            }),
        };
        Some(LayoutReturnArgs {
            reclaim: false,
            layout_type: LayoutType::NfsV4_1Files,
            iomode: LayoutIomode::Any,
            layout_return,
        })
    }
}
impl CallbackHandler for RecallState {
    fn layout_recall(
        &self,
        layout_type: LayoutType,
        _iomode: LayoutIomode,
        _changed: bool,
        recall: LayoutRecall,
    ) -> Status {
        if layout_type != LayoutType::NfsV4_1Files {
            return Status::NoMatchingLayout;
        }
        let mut state = self.recall.lock().unwrap();
        let Some((handle, granted)) = state.granted.as_ref() else {
            return Status::Delay;
        };
        if let LayoutRecall::File {
            handle: recalled,
            stateid,
            ..
        } = &recall
        {
            if handle != recalled {
                return Status::NoMatchingLayout;
            }
            if granted.other != stateid.other || stateid.seqid == 0 {
                return Status::BadStateId;
            }
        }
        state.request = Some(recall);
        state.pending_reply = true;
        self.recalled.store(true, Ordering::Release);
        Status::Ok
    }
    fn reply_sent(&self) {
        self.recall.lock().unwrap().pending_reply = false;
    }
    fn recall_any(&self, _keep: u32, _types: &Bitmap) -> Status {
        self.recalled.store(true, Ordering::Release);
        Status::Ok
    }
    fn notify_device(&self, _notifications: &[(Bitmap, Vec<u8>)]) -> Status {
        self.recalled.store(true, Ordering::Release);
        Status::Ok
    }
}

pub(crate) fn segment_at(layouts: &[Layout], offset: u64, write: bool) -> Result<&Layout> {
    layouts
        .iter()
        .find(|layout| {
            layout.offset <= offset
                && (layout.length == u64::MAX || offset - layout.offset < layout.length)
                && (!write || layout.iomode == LayoutIomode::ReadWrite)
        })
        .ok_or_else(|| Error::Protocol("pNFS layout does not cover requested I/O".into()))
}

/// Component files can be shorter than the MDS logical file. RFC 8881 13.10
/// requires zero filling their short reads, including zero-length replies.
pub(crate) fn read_component(response: &CompoundResponse, count: u32) -> Result<Vec<u8>> {
    for result in &response.results {
        if let OperationResult::Read { status, data, .. } = result {
            if !status.is_ok() {
                return Err(Error::nfsv4("pNFS READ", *status));
            }
            if data.len() > count as usize {
                return Err(Error::Protocol("pNFS READ exceeded requested count".into()));
            }
            let mut data = data.clone();
            data.resize(count as usize, 0);
            return Ok(data);
        }
    }
    Err(Error::Protocol("pNFS response omitted READ".into()))
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    fn fixture(dense: bool) -> (FileLayout, FileDevice, FileHandle) {
        let handles = (0..4).map(|n| FileHandle::new(vec![n]).unwrap()).collect();
        let layout = FileLayout {
            device_id: [0; 16],
            stripe_unit: 4096,
            dense,
            commit_through_mds: false,
            first_stripe_index: 2,
            pattern_offset: 8192,
            file_handles: handles,
        };
        let address = NetAddr {
            netid: "tcp".into(),
            addr: "127.0.0.1.8.1".into(),
        };
        let device = FileDevice {
            stripe_indices: vec![2, 0, 1, 0],
            servers: vec![vec![address.clone()], vec![address.clone()], vec![address]],
        };
        (layout, device, FileHandle::new(vec![99]).unwrap())
    }
    #[test]
    fn dense_stripes_map_repeated_servers_to_distinct_handles() {
        let (layout, device, fh) = fixture(true);
        for (unit, server, handle) in [(0, 1, 2), (1, 0, 3), (2, 2, 0), (3, 0, 1), (4, 1, 2)] {
            let result = layout
                .target(&device, &fh, 8192 + unit * 4096 + 123, 9000)
                .unwrap();
            assert_eq!(result.server_index, server);
            assert_eq!(result.file_handle.as_bytes(), vec![handle]);
            assert_eq!(result.data_offset, (unit / 4) * 4096 + 123);
            assert_eq!(result.length, 4096 - 123);
        }
    }

    #[test]
    fn dense_stripes_reject_duplicate_components_on_shared_paths() {
        // Stripes 1 and 3 reference the same server group. Stripes 0 and 2
        // reference different groups that advertise the same endpoint.
        for (first, second) in [(1, 3), (0, 2)] {
            let (mut layout, device, fh) = fixture(true);
            layout.file_handles[second] = layout.file_handles[first].clone();
            assert!(matches!(
                layout.validate_device(&device),
                Err(Error::Protocol(message)) if message.contains("alias one component file")
            ));
            assert!(layout.target(&device, &fh, 8192, 1).is_err());
        }
    }

    #[test]
    fn dense_component_identity_includes_endpoint_and_deduplicates_paths() {
        let (mut layout, mut device, _) = fixture(true);
        for (index, paths) in device.servers.iter_mut().enumerate() {
            let address = NetAddr {
                netid: "tcp".into(),
                addr: format!("127.0.0.{}.8.1", index + 1),
            };
            // Duplicate equivalent paths in one group do not duplicate a stripe.
            *paths = vec![address.clone(), address];
        }
        // Equal opaque handles on disjoint servers identify different files.
        layout.file_handles[2] = layout.file_handles[0].clone();
        layout.validate_device(&device).unwrap();

        // A shared alternative path makes those two groups the same server.
        let shared_path = device.servers[2][0].clone();
        device.servers[1].push(shared_path);
        assert!(layout.validate_device(&device).is_err());
    }

    fn file_recall(handle: &FileHandle, stateid: StateId) -> LayoutRecall {
        LayoutRecall::File {
            handle: handle.clone(),
            offset: 4096,
            length: 8192,
            stateid,
        }
    }

    #[test]
    fn initial_layout_recall_delays_until_the_grant_is_registered() {
        let state = RecallState::default();
        let handle = FileHandle::new(vec![42]).unwrap();
        let granted = StateId {
            seqid: 1,
            other: [7; 12],
        };
        let recalled = StateId {
            seqid: 2,
            ..granted
        };
        assert_eq!(
            state.layout_recall(
                LayoutType::NfsV4_1Files,
                LayoutIomode::Any,
                false,
                file_recall(&handle, recalled),
            ),
            Status::Delay
        );
        state.check().unwrap();
        assert!(state.return_args(&handle, granted).is_some());

        state.register(&handle, granted);
        assert_eq!(
            state.layout_recall(
                LayoutType::NfsV4_1Files,
                LayoutIomode::Any,
                false,
                file_recall(&handle, recalled),
            ),
            Status::Ok
        );
        assert!(matches!(
            state.check(),
            Err(Error::NfsV4 {
                status: Status::RecallConflict,
                ..
            })
        ));
    }

    #[test]
    fn layout_return_waits_for_callback_reply_and_uses_callback_stateid() {
        let state = RecallState::default();
        let handle = FileHandle::new(vec![42]).unwrap();
        let granted = StateId {
            seqid: 1,
            other: [7; 12],
        };
        let recalled = StateId {
            seqid: 2,
            ..granted
        };
        state.register(&handle, granted);
        assert_eq!(
            state.layout_recall(
                LayoutType::NfsV4_1Files,
                LayoutIomode::ReadWrite,
                false,
                file_recall(&handle, recalled),
            ),
            Status::Ok
        );
        assert!(state.return_args(&handle, granted).is_none());
        assert!(state.commit_stateid(granted).is_none());

        state.reply_sent();
        assert_eq!(state.commit_stateid(granted), Some(recalled));
        let args = state.return_args(&handle, granted).unwrap();
        assert!(!args.reclaim);
        assert_eq!(args.layout_type, LayoutType::NfsV4_1Files);
        assert_eq!(args.iomode, LayoutIomode::Any);
        let LayoutReturn::File(returned) = args.layout_return else {
            panic!("file recall must produce a file layout return");
        };
        assert_eq!(returned.stateid, recalled);
        assert_eq!(returned.offset, 0);
        assert_eq!(returned.length, u64::MAX);
        assert!(returned.body.is_empty());
        assert!(state.check().is_err());
    }

    #[test]
    fn invalid_layout_recalls_do_not_replace_the_registered_grant() {
        let handle = FileHandle::new(vec![42]).unwrap();
        let other_handle = FileHandle::new(vec![43]).unwrap();
        let granted = StateId {
            seqid: 1,
            other: [7; 12],
        };
        let recalled = StateId {
            seqid: 2,
            ..granted
        };
        for (layout_type, recalled_handle, stateid, expected) in [
            (
                LayoutType::NfsV4_1Files,
                &other_handle,
                recalled,
                Status::NoMatchingLayout,
            ),
            (
                LayoutType::NfsV4_1Files,
                &handle,
                StateId {
                    other: [8; 12],
                    ..recalled
                },
                Status::BadStateId,
            ),
            (
                LayoutType::NfsV4_1Files,
                &handle,
                StateId {
                    seqid: 0,
                    ..granted
                },
                Status::BadStateId,
            ),
            (
                LayoutType::BlockVolume,
                &handle,
                recalled,
                Status::NoMatchingLayout,
            ),
        ] {
            let state = RecallState::default();
            state.register(&handle, granted);
            assert_eq!(
                state.layout_recall(
                    layout_type,
                    LayoutIomode::Any,
                    false,
                    file_recall(recalled_handle, stateid),
                ),
                expected
            );
            state.check().unwrap();
            assert_eq!(state.commit_stateid(granted), Some(granted));
            let args = state.return_args(&handle, granted).unwrap();
            let LayoutReturn::File(returned) = args.layout_return else {
                panic!("rejected recall must preserve the original file layout");
            };
            assert_eq!(returned.stateid, granted);
        }
    }

    #[test]
    fn bulk_layout_returns_wait_for_callback_reply() {
        let handle = FileHandle::new(vec![42]).unwrap();
        let granted = StateId {
            seqid: 1,
            other: [7; 12],
        };
        for (request, expected) in [
            (LayoutRecall::All, LayoutReturn::All),
            (
                LayoutRecall::Filesystem { major: 1, minor: 2 },
                LayoutReturn::Fsid,
            ),
        ] {
            let state = RecallState::default();
            state.register(&handle, granted);
            assert_eq!(
                state.layout_recall(LayoutType::NfsV4_1Files, LayoutIomode::Any, false, request,),
                Status::Ok
            );
            assert!(state.return_args(&handle, granted).is_none());
            assert!(state.commit_stateid(granted).is_none());
            state.reply_sent();
            assert_eq!(state.commit_stateid(granted), Some(granted));
            assert_eq!(
                state.return_args(&handle, granted).unwrap().layout_return,
                expected
            );
        }
    }
    #[test]
    fn sparse_layout_preserves_logical_offsets_and_handle_modes() {
        let (mut layout, device, fh) = fixture(false);
        layout.file_handles.truncate(3);
        let result = layout.target(&device, &fh, 8192, 5).unwrap();
        assert_eq!(result.data_offset, 8192);
        assert_eq!(result.file_handle.as_bytes(), vec![1]);
        layout.file_handles.clear();
        assert_eq!(
            layout.target(&device, &fh, 8192, 5).unwrap().file_handle,
            fh
        );
        assert!(layout.target(&device, &fh, 0, 5).is_err());
    }
    #[test]
    fn universal_address_supports_ipv6_and_rejects_bad_ports() {
        assert_eq!(
            socket_address(&NetAddr {
                netid: "tcp6".into(),
                addr: "::1.8.1".into()
            })
            .unwrap(),
            "[::1]:2049".parse().unwrap()
        );
        assert!(
            socket_address(&NetAddr {
                netid: "tcp".into(),
                addr: "127.0.0.1.256.0".into()
            })
            .is_err()
        );
    }
}

#[cfg(all(test, any(feature = "blocking", feature = "tokio")))]
pub(crate) mod tests;
