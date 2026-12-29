//! The NFSv4 file owner namespace is independent of RPC authentication.
use super::{ServerBuilder, ServerOptions};
use crate::v4::{NFS4_OPAQUE_LIMIT, Status};
use crate::{Error, Result};
use std::collections::HashMap;
use std::sync::Arc;

/// Static NFSv4 owner and ACL principal translations for all exports.
///
/// User and group tables are independent. Each entry pairs one local UID
/// or GID with an exact, case-sensitive `name@domain` spelling. The same
/// account number or name can appear in both tables. Configure the same
/// values on servers sharing storage or serving as failover peers.
///
/// IDs without entries still use decimal strings. Once an ID is mapped,
/// the server requires the named spelling on writes, as recommended by
/// RFC 8881 section 5.9. An unknown name returns `NFS4ERR_BADOWNER`.
/// The mapping does not grant permissions or change the authenticated
/// RPC identity, squash policy, or Kerberos principal mapping.
///
/// ```
/// use nfs::server::IdMap;
///
/// let mut ids = IdMap::new();
/// ids.insert_user(1001, "alice@example.org")?;
/// ids.insert_group(1001, "editors@example.org")?;
/// assert!(ids.insert_user(2000, "alice@example.org").is_err());
/// # Ok::<(), nfs::Error>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct IdMap {
    users: Names,
    groups: Names,
}

#[derive(Clone, Debug, Default)]
struct Names {
    by_id: HashMap<u32, Arc<str>>,
    by_name: HashMap<Arc<str>, u32>,
}

impl Names {
    fn insert(&mut self, id: u32, name: &str) -> Result<()> {
        if id == u32::MAX || !valid_principal(name) {
            return Err(Error::Protocol("invalid NFSv4 owner mapping".into()));
        }
        if self.by_id.contains_key(&id) || self.by_name.contains_key(name) {
            return Err(Error::Protocol("duplicate NFSv4 owner mapping".into()));
        }
        let name: Arc<str> = name.into();
        self.by_id.insert(id, Arc::clone(&name));
        self.by_name.insert(name, id);
        Ok(())
    }
}

fn valid_principal(name: &str) -> bool {
    let Some((local, domain)) = name.split_once('@') else {
        return false;
    };
    name.len() <= NFS4_OPAQUE_LIMIT
        && !local.is_empty()
        && !local
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl IdMap {
    /// Creates empty user and group tables. Install them with
    /// [`ServerBuilder::id_map`] after adding entries.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a user name with an ASCII DNS domain.
    ///
    /// # Errors
    ///
    /// Rejects duplicate names or UIDs, `u32::MAX`, malformed names and
    /// names longer than 1024 bytes. An error leaves the table unchanged.
    pub fn insert_user(&mut self, uid: u32, name: &str) -> Result<()> {
        self.users.insert(uid, name)
    }

    /// Registers a group name with an ASCII DNS domain.
    ///
    /// # Errors
    ///
    /// Rejects duplicate names or GIDs, `u32::MAX`, malformed names and
    /// names longer than 1024 bytes. An error leaves the table unchanged.
    pub fn insert_group(&mut self, gid: u32, name: &str) -> Result<()> {
        self.groups.insert(gid, name)
    }

    fn names(&self, group: bool) -> &Names {
        if group { &self.groups } else { &self.users }
    }
}

impl ServerBuilder {
    /// Installs [`IdMap`] for NFSv4 owners, groups and named ACL entries.
    ///
    /// The default uses decimal UID/GID attributes and passes ACL principals
    /// directly to the backend. With a map installed, the backend receives
    /// decimal IDs for named ACL entries. Special principals such as
    /// `OWNER@`, `GROUP@` and `EVERYONE@` keep their protocol spellings.
    pub fn id_map(mut self, map: IdMap) -> Self {
        self.options.id_map = Some(Arc::new(map));
        self
    }
}

fn decimal(name: &str) -> Option<u32> {
    if (name.len() > 1 && name.starts_with('0')) || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse::<u32>().ok().filter(|&id| id != u32::MAX)
}

impl ServerOptions {
    pub(super) fn owner_name(&self, id: u32, group: bool) -> String {
        self.id_map
            .as_ref()
            .and_then(|map| map.names(group).by_id.get(&id))
            .map_or_else(|| id.to_string(), |name| name.to_string())
    }

    pub(super) fn owner_id(&self, name: &str, group: bool) -> std::result::Result<u32, Status> {
        let Some(map) = &self.id_map else {
            return decimal(name).ok_or(Status::BadOwner);
        };
        let names = map.names(group);
        names
            .by_name
            .get(name)
            .copied()
            .or_else(|| decimal(name).filter(|id| !names.by_id.contains_key(id)))
            .ok_or(Status::BadOwner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_or_invalid_owners_never_replace_a_mapping() {
        let mut ids = IdMap::new();
        for invalid in [
            "",
            "42",
            "OWNER@",
            "@example",
            "a@x@y",
            "b@x..y",
            "a@-x",
            "x\0@example",
            "a b@x",
        ] {
            assert!(ids.insert_user(7, invalid).is_err(), "{invalid:?}");
        }
        assert!(ids.insert_user(u32::MAX, "bob@org").is_err());
        assert!(
            ids.insert_user(7, &format!("{}@org", "a".repeat(1021)))
                .is_err()
        );
        ids.insert_user(7, "bob@org").unwrap();
        ids.insert_group(7, "bob@org").unwrap();
        assert!(ids.insert_user(7, "alice@org").is_err());
        assert!(ids.insert_user(8, "bob@org").is_err());
        assert_eq!(&*ids.users.by_id[&7], "bob@org");
        assert_eq!(ids.users.by_name["bob@org"], 7);
        assert!(!ids.users.by_id.contains_key(&8));
        for invalid in ["+0", "00", "001", "-1", "4294967295", "4294967296", "0@x"] {
            assert_eq!(decimal(invalid), None);
        }
    }
}
