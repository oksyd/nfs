//! POSIX access and default ACLs over the Linux/Solaris NFSACL v3 program.
//!
//! Clients offer get_posix_acl and set_posix_acl on paths relative to the
//! mount. The extension is optional. It uses RPC program 100227, version 3,
//! on the NFS port when that port is pinned. Otherwise the client consults
//! rpcbind. Use the builder's acl_port method for a separate endpoint.
//! RDMA clients discover NFSACL over TCP unless acl_port is set.
//!
//! A directory's default ACL controls inheritance. The access ACL controls
//! the object itself. The effective permission of each named user, named
//! group and owning group is restricted by the mask. A mask may retain
//! permissions that are currently hidden, so preserve it during edits.
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! fn add_reader(client: &mut nfs::v3::blocking::Client) -> nfs::Result<()> {
//!     let mut lists = client.get_posix_acl("/report")?;
//!     let mask = lists.access.mask.unwrap_or(lists.access.group);
//!     lists.access.users.insert(1001, 4);
//!     lists.access.mask = Some(mask | 4);
//!     client.set_posix_acl("/report", &lists)
//! }
//! ```

use crate::{Error, Result};
use std::collections::BTreeMap;

/// RPC program number for NFSACL.
pub const NFS_ACL_PROGRAM: u32 = 100227;
/// Protocol version used alongside NFSv3.
pub const NFS_ACL_VERSION: u32 = 3;
/// Maximum wire entries per list.
pub const MAX_ENTRIES: usize = 1024;

/// POSIX entries in canonical form. Each permission uses three low bits
/// (read = 4, write = 2 and execute or search = 1). User and group keys
/// are numeric identifiers. All ones is reserved.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PosixAcl {
    /// Permissions granted directly to the owner.
    pub owner: u8,
    /// Named users, subject to the mask.
    pub users: BTreeMap<u32, u8>,
    /// Owning group's permissions before masking.
    pub group: u8,
    /// Named groups, subject to the mask.
    pub groups: BTreeMap<u32, u8>,
    /// Class mask. Required for any named user or group. Like Linux, the
    /// decoder removes a redundant mask equal to group on a minimal ACL.
    pub mask: Option<u8>,
    /// Permissions for callers not matching an earlier class.
    pub other: u8,
}
/// Access ACL and optional directory inheritance ACL.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PosixAcls {
    /// Explicit access ACL or a minimal ACL derived from the mode bits.
    pub access: PosixAcl,
    /// Default ACL on a directory. None removes inheritance during replacement.
    pub default_acl: Option<PosixAcl>,
}

impl PosixAcl {
    /// Builds a minimal ACL from a Unix mode. Ignores special and type bits.
    pub fn from_mode(mode: u32) -> Self {
        Self {
            owner: ((mode >> 6) & 7) as u8,
            group: ((mode >> 3) & 7) as u8,
            other: (mode & 7) as u8,
            ..Self::default()
        }
    }
    /// Checks permission values, named IDs, class mask and wire limits.
    ///
    /// # Errors
    ///
    /// Rejects invalid IDs, unrepresentable permission bits, missing masks
    /// and ACLs that exceed the protocol limit.
    pub fn validate(&self) -> Result<()> {
        let named = self.users.len() + self.groups.len();
        if self.owner > 7
            || self.group > 7
            || self.other > 7
            || self.mask.is_some_and(|p| p > 7)
            || (named > 0 && self.mask.is_none())
            || named + 4 > MAX_ENTRIES
            || self
                .users
                .iter()
                .chain(&self.groups)
                .any(|(&id, &perm)| id == u32::MAX || perm > 7)
        {
            return Err(invalid());
        }
        Ok(())
    }
    #[cfg(any(feature = "blocking", feature = "tokio", feature = "server", test))]
    pub(crate) fn entries(&self) -> impl Iterator<Item = (u16, u32, u8)> + '_ {
        [(1, u32::MAX, self.owner)]
            .into_iter()
            .chain(self.users.iter().map(|(&id, &p)| (2, id, p)))
            .chain([(4, u32::MAX, self.group)])
            .chain(self.groups.iter().map(|(&id, &p)| (8, id, p)))
            .chain(self.mask.map(|p| (16, u32::MAX, p)))
            .chain([(32, u32::MAX, self.other)])
    }
    #[cfg(any(feature = "blocking", feature = "tokio", feature = "server", test))]
    pub(crate) fn from_entries(entries: impl IntoIterator<Item = (u16, u32, u8)>) -> Result<Self> {
        let mut value = Self::default();
        let mut seen = 0u16;
        for (tag, id, p) in entries {
            if !matches!(tag, 2 | 8) {
                if seen & tag != 0 {
                    return Err(invalid());
                }
                seen |= tag;
            }
            match tag {
                1 => value.owner = p,
                2 if value.users.insert(id, p).is_none() => {}
                4 => value.group = p,
                8 if value.groups.insert(id, p).is_none() => {}
                16 => value.mask = Some(p),
                32 => value.other = p,
                _ => return Err(invalid()),
            }
        }
        if seen & 37 != 37 {
            return Err(invalid());
        }
        value.validate()?;
        Ok(value)
    }
}

fn invalid() -> Error {
    Error::Protocol("invalid NFSACL POSIX entries, flags or counts".into())
}

#[cfg(any(feature = "blocking", feature = "tokio", feature = "server", test))]
pub(crate) mod wire;
