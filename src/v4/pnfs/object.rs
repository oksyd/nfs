//! [RFC 5664](https://www.rfc-editor.org/rfc/rfc5664) object layouts.
//!
//! The metadata channel supplies object capabilities and SCSI discovery hints.
//! Use RPCSEC_GSS privacy or equivalent transport protection. A trusted
//! [`Storage`] implementation selects and verifies the OSD, authenticates its
//! commands and handles durable I/O. No device or network path is opened
//! automatically. The high-level clients reject SSV-wrapped keys, which need
//! a separate SSV context.
//!
//! Use `read_pnfs_object_range` and `write_pnfs_object_at` for a complete
//! transfer. RAID 4, RAID 5 and P+Q can reconstruct one unavailable data
//! column from the surviving data and XOR parity, after exhausting its mirrors.
//! RAID 4 and RAID 5 writes require complete, aligned data stripes. The
//! metadata server must serialize conflicting grants and fence failed clients.
//! Updates to separate objects are not atomic. A failed write can leave an
//! inconsistent stripe requiring server-side repair. P+Q writes and double
//! failures require an implementation-specific Q coding scheme and are refused.

use super::{Decode, Decoder, DeviceAddr, DeviceId, Error, LayoutContent, LayoutType, Result};
pub use crate::v4::proto::NetAddr;
use crate::xdr::{self, Encode, Encoder};
use std::collections::HashSet;

const LIMIT: usize = 4096;
const FIELD: usize = 65536;

fn invalid(message: &str) -> Error {
    Error::Protocol(format!("pNFS object layout: {message}"))
}
macro_rules! code {
    ($(#[$desc:meta])* $name:ident { $($(#[$detail:meta])* $variant:ident=$n:literal),+ $(,)? })=>{
        $(#[$desc])*
        #[derive(Debug,Clone,Copy,PartialEq,Eq)]
        #[repr(u32)]
        pub enum $name { $($(#[$detail])* $variant=$n),+ }
        impl Encode for $name {
            fn encode(&self,e:&mut Encoder)->xdr::Result<()> {e.write_u32(*self as u32);Ok(())}
        }
        impl Decode for $name {
            fn decode(d:&mut Decoder<'_>)->xdr::Result<Self>{
                match d.read_u32()?{
                    $($n=>Ok(Self::$variant),)+
                    v=>Err(xdr::Error::InvalidDiscriminant{type_name:stringify!($name),value:v as i32}),
                }
            }
        }
    }
}
code! {
    /// SCSI object command set for a component.
    Version {
        /// Unavailable component.
        Missing=0,
        /// First generation OSD.
        V1=1,
        /// Second generation OSD.
        V2=2,
    }
}
code! {
    /// Protection applied to the capability key.
    KeySecurity {
        /// Protected externally, for example by RPCSEC_GSS privacy.
        Plain=0,
        /// Wrapped by the SSV GSS context.
        Ssv=1,
    }
}
code! {
    /// Distribution of data and parity within a stripe.
    Raid {
        /// Data only.
        Raid0=1,
        /// Last column stores parity.
        Raid4=2,
        /// Rotating parity.
        Raid5=3,
        /// Final two columns hold P and Q.
        Pq=4,
    }
}
code! {
    /// RFC 5664 error reported to the metadata server.
    ErrorCode {
        /// Device rejected an operation or returned corrupt data.
        Io=1,
        /// Object missing.
        NotFound=2,
        /// Insufficient device capacity.
        NoSpace=3,
        /// Invalid capability.
        BadCredential=4,
        /// Capability lacks the requested access.
        NoAccess=5,
        /// Communication failed and completion is uncertain.
        Unreachable=6,
        /// Local resources exhausted before dispatch.
        Resource=7,
    }
}

/// An object within a partition on one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectId {
    /// Identifier for GETDEVICEINFO.
    pub device: DeviceId,
    /// OSD partition number.
    pub partition: u64,
    /// OSD object number within the partition.
    pub object: u64,
}
impl Encode for ObjectId {
    fn encode(&self, e: &mut Encoder) -> xdr::Result<()> {
        e.write_fixed_opaque(&self.device);
        e.write_u64(self.partition);
        e.write_u64(self.object);
        Ok(())
    }
}
impl Decode for ObjectId {
    fn decode(d: &mut Decoder<'_>) -> xdr::Result<Self> {
        Ok(Self {
            device: d.read_fixed_opaque(16)?.try_into().unwrap(),
            partition: d.read_u64()?,
            object: d.read_u64()?,
        })
    }
}

/// Credentials to present to one OSD. Debug output omits both secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    /// Authorized object.
    pub id: ObjectId,
    /// Supported command set or missing marker.
    pub version: Version,
    /// Key wrapping mode.
    pub security: KeySecurity,
    /// Secret capability key or SSV token.
    pub key: Vec<u8>,
    /// Opaque OSD capability.
    pub capability: Vec<u8>,
}
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id)
            .field("version", &self.version)
            .field("security", &self.security)
            .finish_non_exhaustive()
    }
}
impl Encode for Credential {
    fn encode(&self, e: &mut Encoder) -> xdr::Result<()> {
        self.id.encode(e)?;
        self.version.encode(e)?;
        self.security.encode(e)?;
        e.write_opaque(&self.key, FIELD)?;
        e.write_opaque(&self.capability, FIELD)
    }
}
impl Decode for Credential {
    fn decode(d: &mut Decoder<'_>) -> xdr::Result<Self> {
        Ok(Self {
            id: ObjectId::decode(d)?,
            version: Version::decode(d)?,
            security: KeySecurity::decode(d)?,
            key: d.read_opaque_vec(FIELD)?,
            capability: d.read_opaque_vec(FIELD)?,
        })
    }
}

/// SCSI target identity supplied for discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Identify the OSD solely by its system ID.
    Anonymous,
    /// iSCSI name.
    Name(String),
    /// Binary SCSI VPD page 83 identifier.
    DeviceId(Vec<u8>),
}

/// Object device address returned by GETDEVICEINFO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// SCSI identifier.
    pub target: Target,
    /// Optional discovery hint.
    pub address: Option<NetAddr>,
    /// SAM-3 logical unit number.
    pub lun: [u8; 8],
    /// Required unique OSD system identifier.
    pub system_id: Vec<u8>,
    /// Credentials for verifying the root object.
    pub root: Credential,
    /// Optional OSD name.
    pub name: Vec<u8>,
}
impl Device {
    /// Encodes the device address for GETDEVICEINFO.
    ///
    /// # Errors
    ///
    /// Rejects missing system identifiers and oversized fields.
    pub fn encode(&self) -> Result<DeviceAddr> {
        if self.system_id.is_empty() {
            return Err(invalid("missing system ID"));
        }
        let mut e = Encoder::new();
        match &self.target {
            Target::Anonymous => e.write_u32(1),
            Target::Name(value) => {
                e.write_u32(2);
                e.write_string(value, FIELD)?;
            }
            Target::DeviceId(value) => {
                e.write_u32(3);
                e.write_opaque(value, FIELD)?;
            }
        }
        e.write_optional(self.address.as_ref())?;
        e.write_fixed_opaque(&self.lun);
        e.write_opaque(&self.system_id, FIELD)?;
        self.root.encode(&mut e)?;
        e.write_opaque(&self.name, FIELD)?;
        Ok(DeviceAddr {
            layout_type: LayoutType::Osd2Objects,
            body: e.into_bytes(),
        })
    }

    /// Decodes the device address.
    ///
    /// # Errors
    ///
    /// Rejects another layout type, invalid discriminants, a missing system
    /// identifier or malformed XDR.
    pub fn decode(addr: &DeviceAddr) -> Result<Self> {
        if addr.layout_type != LayoutType::Osd2Objects {
            return Err(invalid("wrong device type"));
        }
        let mut d = Decoder::new(&addr.body);
        let target = match d.read_u32()? {
            1 => Target::Anonymous,
            2 => Target::Name(d.read_string(FIELD)?),
            3 => Target::DeviceId(d.read_opaque_vec(FIELD)?),
            _ => return Err(invalid("unknown target")),
        };
        let result = Self {
            target,
            address: d.read_optional()?,
            lun: d.read_fixed_opaque(8)?.try_into().unwrap(),
            system_id: d.read_opaque_vec(FIELD)?,
            root: Credential::decode(&mut d)?,
            name: d.read_opaque_vec(FIELD)?,
        };
        d.finish()?;
        if result.system_id.is_empty() {
            return Err(invalid("missing system ID"));
        }
        Ok(result)
    }
}

/// Stripe geometry of a complete object array.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataMap {
    /// Total number of components including all mirrors and parity.
    pub count: u32,
    /// Bytes per stripe unit.
    pub stripe_unit: u64,
    /// Columns per group excluding mirrors. Zero disables nesting.
    pub group_width: u32,
    /// Number of stripes per group before advancing to the next group.
    pub group_depth: u32,
    /// Additional copies for every column.
    pub mirror_count: u32,
    /// Parity scheme.
    pub raid: Raid,
}

/// Decoded LAYOUTGET content. Components may cover a subrange of the full array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// Geometry of the file.
    pub map: DataMap,
    /// Absolute position of the first returned component.
    pub first: u32,
    /// Credentials ordered by stripe column, then replica.
    pub components: Vec<Credential>,
}

/// One contiguous data range and its adjacent mirrors.
#[derive(Debug, Clone, Copy)]
pub struct Stripe<'a> {
    /// Component credentials for this range including all replicas.
    pub replicas: &'a [Credential],
    /// Offset in each component.
    pub offset: u64,
    /// Bytes left in the stripe unit, bounded by the requested count.
    pub length: u64,
}

impl Layout {
    fn validate(&self) -> Result<()> {
        let m = self.map;
        let copies = u64::from(m.mirror_count) + 1;
        let columns = u64::from(m.count) / copies;
        let group = copies * u64::from(m.group_width.max(1));
        if m.stripe_unit == 0
            || columns == 0
            || !u64::from(m.count).is_multiple_of(group)
            || self.components.is_empty()
            || self.components.len() > LIMIT
            || !u64::from(self.first).is_multiple_of(group)
            || !(self.components.len() as u64).is_multiple_of(group)
            || u64::from(self.first) + self.components.len() as u64 > u64::from(m.count)
            || (m.group_width == 0) != (m.group_depth == 0)
            || self.width() <= self.parity()
        {
            return Err(invalid("invalid stripe geometry"));
        }
        let mut seen = HashSet::new();
        if self.components.iter().any(|c| !seen.insert(c.id)) {
            return Err(invalid("duplicate object"));
        }
        Ok(())
    }
    fn width(&self) -> u64 {
        if self.map.group_width == 0 {
            u64::from(self.map.count) / (u64::from(self.map.mirror_count) + 1)
        } else {
            u64::from(self.map.group_width)
        }
    }
    fn parity(&self) -> u64 {
        match self.map.raid {
            Raid::Raid0 => 0,
            Raid::Raid4 | Raid::Raid5 => 1,
            Raid::Pq => 2,
        }
    }

    /// Encodes LAYOUTGET content.
    ///
    /// # Errors
    ///
    /// Rejects invalid geometry, duplicate objects and oversized capability fields.
    pub fn encode(&self) -> Result<LayoutContent> {
        self.validate()?;
        let mut e = Encoder::new();
        let m = self.map;
        e.write_u32(m.count);
        e.write_u64(m.stripe_unit);
        e.write_u32(m.group_width);
        e.write_u32(m.group_depth);
        e.write_u32(m.mirror_count);
        m.raid.encode(&mut e)?;
        e.write_u32(self.first);
        e.write_array(&self.components, LIMIT)?;
        Ok(LayoutContent {
            layout_type: LayoutType::Osd2Objects,
            body: e.into_bytes(),
        })
    }
    /// Parses LAYOUTGET content.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent arrays, duplicate object identifiers, invalid geometry
    /// and malformed or trailing wire data.
    pub fn decode(content: &LayoutContent) -> Result<Self> {
        if content.layout_type != LayoutType::Osd2Objects {
            return Err(invalid("wrong layout type"));
        }
        let mut d = Decoder::new(&content.body);
        let map = DataMap {
            count: d.read_u32()?,
            stripe_unit: d.read_u64()?,
            group_width: d.read_u32()?,
            group_depth: d.read_u32()?,
            mirror_count: d.read_u32()?,
            raid: Raid::decode(&mut d)?,
        };
        let layout = Self {
            map,
            first: d.read_u32()?,
            components: d.read_array(LIMIT)?,
        };
        d.finish()?;
        layout.validate()?;
        Ok(layout)
    }

    /// Maps an absolute file offset into the data column and its mirrors.
    /// Supports nested groups, fixed and rotating parity and P+Q.
    ///
    /// # Errors
    ///
    /// Rejects a zero length, invalid geometry, or a component outside the grant.
    pub fn target(&self, offset: u64, length: u64) -> Result<Stripe<'_>> {
        self.validate()?;
        self.stripe(offset, length)
    }

    fn stripe(&self, offset: u64, length: u64) -> Result<Stripe<'_>> {
        if length == 0 {
            return Err(invalid("zero length"));
        }
        let column = (offset / self.map.stripe_unit) % (self.width() - self.parity());
        self.column(offset, length, column)
    }

    // Column indices are logical, including parity after the data columns.
    // Rotate data and parity together, within the current stripe group.
    fn column(&self, offset: u64, length: u64, column: u64) -> Result<Stripe<'_>> {
        let m = self.map;
        let width = self.width();
        let copies = u64::from(m.mirror_count) + 1;
        let groups = u64::from(m.count) / copies / width;
        let depth = u64::from(m.group_depth.max(1));
        // Work in units to avoid overflowing a full stripe's byte count.
        let unit = offset / m.stripe_unit;
        let stripe = unit / (width - self.parity());
        let group = stripe / depth % groups;
        let row = stripe / depth / groups * depth + stripe % depth;
        let column = if m.raid == Raid::Raid5 {
            (column + width - stripe % width) % width
        } else {
            column
        };
        let base = (group * width + column) * copies;
        let start = base
            .checked_sub(u64::from(self.first))
            .ok_or_else(|| invalid("column before grant"))? as usize;
        let replicas = self
            .components
            .get(start..start.saturating_add(copies as usize))
            .ok_or_else(|| invalid("column outside grant"))?;
        let within = offset % m.stripe_unit;
        Ok(Stripe {
            replicas,
            offset: row * m.stripe_unit + within,
            length: length.min(m.stripe_unit - within),
        })
    }
}

/// Optional creation-time geometry hints (RFC 5664 §9).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Hint {
    /// Maximum number of objects.
    pub max_components: Option<u32>,
    /// Preferred bytes per stripe unit.
    pub stripe_unit: Option<u64>,
    /// Preferred nested group width.
    pub group_width: Option<u32>,
    /// Preferred nested group depth.
    pub group_depth: Option<u32>,
    /// Additional copies.
    pub mirror_count: Option<u32>,
    /// Preferred parity scheme.
    pub raid: Option<Raid>,
}
impl Hint {
    /// Encodes the layout-specific body of a LAYOUT_HINT attribute.
    ///
    /// # Errors
    ///
    /// Propagates XDR encoding failures.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new();
        e.write_optional(self.max_components.as_ref())?;
        e.write_optional(self.stripe_unit.as_ref())?;
        e.write_optional(self.group_width.as_ref())?;
        e.write_optional(self.group_depth.as_ref())?;
        e.write_optional(self.mirror_count.as_ref())?;
        e.write_optional(self.raid.as_ref())?;
        Ok(e.into_bytes())
    }
    /// Parses the layout-specific hint.
    ///
    /// # Errors
    ///
    /// Rejects unknown RAID algorithms and malformed or trailing XDR.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(input);
        let result = Self {
            max_components: d.read_optional()?,
            stripe_unit: d.read_optional()?,
            group_width: d.read_optional()?,
            group_depth: d.read_optional()?,
            mirror_count: d.read_optional()?,
            raid: d.read_optional()?,
        };
        d.finish()?;
        Ok(result)
    }
}

/// Capacity change and write error flag in LAYOUTCOMMIT.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Update {
    /// Signed capacity change in bytes, or unknown.
    pub delta: Option<i64>,
    /// True if a failed write must be reported in LAYOUTRETURN.
    pub io_error: bool,
}
impl Update {
    /// Encodes the object-specific LAYOUTCOMMIT body.
    pub fn encode(self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.write_bool(self.delta.is_some());
        if let Some(delta) = self.delta {
            e.write_i64(delta);
        }
        e.write_bool(self.io_error);
        e.into_bytes()
    }
    /// Parses an object-specific LAYOUTCOMMIT body.
    ///
    /// # Errors
    ///
    /// Rejects invalid booleans and malformed or trailing XDR.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(input);
        let result = Self {
            delta: d.read_optional()?,
            io_error: d.read_bool()?,
        };
        d.finish()?;
        Ok(result)
    }
}

/// Failed component operation reported at LAYOUTRETURN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoError {
    /// Object that failed.
    pub component: ObjectId,
    /// Component-relative start byte.
    pub offset: u64,
    /// Number of bytes affected.
    pub length: u64,
    /// Whether the failed command could have modified storage.
    pub write: bool,
    /// OSD failure category.
    pub error: ErrorCode,
}
impl Encode for IoError {
    fn encode(&self, e: &mut Encoder) -> xdr::Result<()> {
        self.component.encode(e)?;
        e.write_u64(self.offset);
        e.write_u64(self.length);
        e.write_bool(self.write);
        self.error.encode(e)
    }
}
impl Decode for IoError {
    fn decode(d: &mut Decoder<'_>) -> xdr::Result<Self> {
        Ok(Self {
            component: ObjectId::decode(d)?,
            offset: d.read_u64()?,
            length: d.read_u64()?,
            write: d.read_bool()?,
            error: ErrorCode::decode(d)?,
        })
    }
}

/// LAYOUTRETURN body, empty when there were no device failures.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// Errors in component coordinates.
    pub errors: Vec<IoError>,
}
impl Report {
    /// Encodes the report, including the mandatory array count.
    ///
    /// # Errors
    ///
    /// Rejects more than 4096 entries.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new();
        e.write_array(&self.errors, LIMIT)?;
        Ok(e.into_bytes())
    }
    /// Parses the error report.
    ///
    /// # Errors
    ///
    /// Rejects excessive counts, unknown error codes and malformed XDR.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(input);
        let errors = d.read_array(LIMIT)?;
        d.finish()?;
        Ok(Self { errors })
    }
}

/// Trusted adapter for OSD commands. Both clients run these methods outside the
/// network I/O loop. Tokio uses blocking workers. Always verify the system ID,
/// OSD name (if present), capability and transport identity before issuing I/O.
/// Treat the target address as an untrusted hint. Bound all device timeouts.
pub trait Storage: Send + Sync + 'static {
    /// Reads up to the end of the buffer or the component EOF. Short reads
    /// within the logical file are zero-filled by the client.
    ///
    /// # Errors
    ///
    /// Return the applicable OSD failure code for inclusion in LAYOUTRETURN.
    fn read(
        &self,
        device: &Device,
        credential: &Credential,
        offset: u64,
        data: &mut [u8],
    ) -> std::result::Result<usize, ErrorCode>;
    /// Durably writes all bytes and returns the capacity delta if known.
    ///
    /// # Errors
    ///
    /// A partial or uncertain write must return an error. The client will not
    /// automatically repeat it on another path.
    fn write(
        &self,
        device: &Device,
        credential: &Credential,
        offset: u64,
        data: &[u8],
    ) -> std::result::Result<Option<i64>, ErrorCode>;
}

#[cfg(any(feature = "blocking", feature = "tokio"))]
mod transfer;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub(crate) use transfer::Plan;

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(index: u64) -> Credential {
        Credential {
            id: ObjectId {
                device: [9; 16],
                partition: 42,
                object: index,
            },
            version: Version::V2,
            security: KeySecurity::Plain,
            key: b"secret".to_vec(),
            capability: b"capability".to_vec(),
        }
    }
    fn mapping(count: u32, raid: Raid) -> Layout {
        Layout {
            map: DataMap {
                count,
                stripe_unit: 1,
                group_width: 0,
                group_depth: 0,
                mirror_count: 0,
                raid,
            },
            first: 0,
            components: (0..count).map(|i| credential(i.into())).collect(),
        }
    }
    #[test]
    fn nested_group_mapping_and_partial_component_arrays() {
        // RFC 5664 §5.3.2, using 1 MiB units.
        let mb = 1 << 20;
        let mut l = mapping(100, Raid::Raid0);
        l.map.stripe_unit = mb;
        l.map.group_width = 10;
        l.map.group_depth = 50;
        let s = l.target(27 * mb, mb).unwrap();
        assert_eq!((s.replicas[0].id.object, s.offset), (7, 2 * mb));
        l.first = 40;
        l.components = l.components[40..50].to_vec();
        assert!(l.target(0, 10).is_err());
        let s = l.target(7232 * mb + 100, mb).unwrap();
        assert_eq!(
            (s.replicas[0].id.object, s.offset, s.length),
            (42, 73 * mb + 100, mb - 100)
        );
        assert_eq!(Layout::decode(&l.encode().unwrap()).unwrap(), l);
    }

    #[test]
    fn fixed_rotating_and_double_parity_skip_redundancy_columns() {
        for (raid, columns) in [
            (Raid::Raid4, vec![0, 1, 2, 0, 1, 2]),
            (Raid::Raid5, vec![0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3]),
            (Raid::Pq, vec![0, 1, 0, 1, 0, 1]),
        ] {
            let layout = mapping(4, raid);
            for (i, expected) in columns.into_iter().enumerate() {
                let s = layout.target(i as u64, 40).unwrap();
                assert_eq!(s.replicas[0].id.object, expected);
                assert_eq!(s.offset, i as u64 / if raid == Raid::Pq { 2 } else { 3 });
            }
        }
    }

    #[test]
    fn rejects_corrupt_layouts_and_invalid_geometry_without_overflow() {
        let mut l = mapping(2, Raid::Raid0);
        let mut wire = l.encode().unwrap();
        wire.body.push(0);
        assert!(Layout::decode(&wire).is_err());
        wire.body.truncate(36);
        wire.body[32..].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Layout::decode(&wire).is_err());
        l.map.stripe_unit = u64::MAX;
        assert_eq!(l.target(u64::MAX, 1).unwrap().replicas[0].id.object, 1);
        l.map.mirror_count = u32::MAX;
        assert!(l.target(0, 1).is_err());
        l.map.mirror_count = 0;
        l.map.group_width = u32::MAX;
        assert!(l.encode().is_err());
        l.map.group_width = 0;
        l.components[1] = l.components[0].clone();
        assert!(l.encode().is_err());
    }

    #[test]
    fn device_and_hint_round_trip_and_redaction() {
        let hint = Hint {
            max_components: Some(5),
            stripe_unit: Some(8192),
            mirror_count: Some(1),
            raid: Some(Raid::Pq),
            ..Hint::default()
        };
        assert_eq!(Hint::decode(&hint.encode().unwrap()).unwrap(), hint);
        for target in [
            Target::Anonymous,
            Target::Name("iqn.2026-01.org.example:disk".into()),
            Target::DeviceId(vec![5, 7, 3]),
        ] {
            let dev = Device {
                target,
                address: Some(NetAddr {
                    netid: "tcp".into(),
                    addr: "127.0.0.1.12.188".into(),
                }),
                lun: [1; 8],
                system_id: vec![1; 20],
                root: credential(0),
                name: b"disk".to_vec(),
            };
            let wire = dev.encode().unwrap();
            assert_eq!(Device::decode(&wire).unwrap(), dev);
            assert!(!format!("{dev:?}").contains("capability"));
            assert!(!format!("{dev:?}").contains("[115, 101, 99"));
        }
    }

    #[test]
    fn report_and_signed_delta_use_xdr_presence_and_length() {
        let update = Update {
            delta: Some(-5),
            io_error: true,
        };
        let wire = update.encode();
        assert_eq!(wire.len(), 16);
        assert_eq!(Update::decode(&wire).unwrap(), update);
        assert_eq!(Update::default().encode(), [0; 8]);
        assert_eq!(Report::default().encode().unwrap(), [0; 4]);
        let report = Report {
            errors: vec![IoError {
                component: credential(2).id,
                offset: 13,
                length: 12,
                write: true,
                error: ErrorCode::NoSpace,
            }],
        };
        let mut wire = report.encode().unwrap();
        assert_eq!(wire.len(), 60);
        assert_eq!(Report::decode(&wire).unwrap(), report);
        wire[59] = 8;
        assert!(Report::decode(&wire).is_err());
    }
}
