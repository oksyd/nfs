//! Native NFSv4 ACLs. A missing component means "leave unchanged", while
//! an explicitly empty ACL replaces all ACEs of that component.
use super::{FsResult, NfsStatus};
use crate::v4::NfsAce;

/// Per-object NFSv4 ACL capabilities. Advertise only ACE types that the
/// backend can actually enforce, including audit delivery and alarm handling.
/// Permissions must also be enforced on NFSv3 operations and retained opens.
///
/// # Examples
///
/// A backend that can initialize discretionary ACLs during creation can
/// return these capabilities from `FileSystem::acl_capabilities`.
///
/// ```
/// use nfs::server::AclCapabilities;
///
/// let capabilities = AclCapabilities {
///     ace_types: AclCapabilities::ALLOW | AclCapabilities::DENY,
///     create: true,
///     ..AclCapabilities::default()
/// };
/// assert_eq!(capabilities.ace_types & AclCapabilities::AUDIT, 0);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AclCapabilities {
    /// Bitwise union of ALLOW, DENY, AUDIT and ALARM (FATTR4_ACLSUPPORT).
    pub ace_types: u32,
    /// Supports ACL4 flags and ACE4_INHERITED_ACE on DACL and SACL.
    pub automatic_inheritance: bool,
    /// Can apply these ACLs during CREATE and OPEN, before publication.
    pub create: bool,
    /// Can store and enforce ACLs on symbolic links without following them.
    pub symlinks: bool,
}
impl AclCapabilities {
    /// The backend grants access according to ALLOW entries.
    pub const ALLOW: u32 = 1;
    /// The backend rejects access according to DENY entries.
    pub const DENY: u32 = 2;
    /// The backend records matching access attempts in an audit log.
    pub const AUDIT: u32 = 4;
    /// The backend sends alarms for matching access attempts.
    pub const ALARM: u32 = 8;
    pub(crate) fn supports(self, attr: u32, minor: u32) -> bool {
        match attr {
            12 => self.ace_types & 15 != 0,
            58 => minor != 0 && self.ace_types & 3 != 0,
            59 => minor != 0 && self.ace_types & 12 != 0,
            _ => false,
        }
    }
}

pub use crate::v4::{AclAttributes, NfsAcl};

impl AclAttributes {
    pub(crate) fn legacy(&self) -> FsResult<Option<&[NfsAce]>> {
        if self.sacl.is_some()
            || self.dacl.as_ref().is_some_and(|acl| {
                acl.flags != 0
                    || acl
                        .entries
                        .iter()
                        .any(|a| a.ace_type > 1 || a.flag & 0x80 != 0)
            })
        {
            return Err(NfsStatus::NotSupported);
        }
        Ok(self.dacl.as_ref().map(|acl| acl.entries.as_slice()))
    }
    pub(crate) fn requested(&self) -> bool {
        self.dacl.is_some() || self.sacl.is_some()
    }
}
