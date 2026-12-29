//! Linux POSIX ACL authorization and canonical NFSv4 ACL translation.
use super::local::{map_io, proc_path};
use super::{Credentials, FsResult, NfsStatus};
use crate::v4::NfsAce;
use std::ffi::CStr;
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;

const ACCESS: &CStr = c"system.posix_acl_access";
const DEFAULT: &CStr = c"system.posix_acl_default";
const OWNER: u16 = 1;
const USER: u16 = 2;
const GROUP: u16 = 4;
const NAMED_GROUP: u16 = 8;
const MASK: u16 = 16;
const OTHER: u16 = 32;
const BASE: u32 = 0x0012_0080; // read attributes, read ACL, synchronize
const OWNER_CONTROL: u32 = 0x000c_0100; // write attributes, ACL, owner

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    tag: u16,
    permissions: u16,
    id: u32,
}

fn load(file: &File, name: &CStr) -> FsResult<Option<Vec<Entry>>> {
    let path = proc_path(file);
    let mut bytes = vec![0; 64 * 1024];
    // SAFETY: pinned inode path, valid attribute name and output buffer.
    let size = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if size < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENODATA | libc::EOPNOTSUPP) => Ok(None),
            _ => Err(map_io(error)),
        };
    }
    bytes.truncate(size as usize);
    if bytes.len() < 4 || bytes[..4] != 2u32.to_le_bytes() || !(bytes.len() - 4).is_multiple_of(8) {
        return Err(NfsStatus::Io);
    }
    let entries: Vec<_> = bytes[4..]
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| Entry {
            tag: u16::from_le_bytes(b[..2].try_into().unwrap()),
            permissions: u16::from_le_bytes(b[2..4].try_into().unwrap()),
            id: u32::from_le_bytes(b[4..8].try_into().unwrap()),
        })
        .collect();
    validate(&entries)?;
    Ok(Some(entries))
}

fn validate(entries: &[Entry]) -> FsResult<()> {
    if entries.len() < 3 || entries.len() > 1024 {
        return Err(NfsStatus::Inval);
    }
    let mut seen = std::collections::HashSet::new();
    for entry in entries {
        if entry.permissions > 7
            || ![OWNER, USER, GROUP, NAMED_GROUP, MASK, OTHER].contains(&entry.tag)
            || !seen.insert((entry.tag, entry.id))
            || ([USER, NAMED_GROUP].contains(&entry.tag) == (entry.id == u32::MAX))
        {
            return Err(NfsStatus::Inval);
        }
    }
    for tag in [OWNER, GROUP, OTHER] {
        if entries.iter().filter(|e| e.tag == tag).count() != 1 {
            return Err(NfsStatus::Inval);
        }
    }
    let masks = entries.iter().filter(|e| e.tag == MASK).count();
    if masks > 1
        || (entries
            .iter()
            .any(|e| e.tag == USER || e.tag == NAMED_GROUP)
            && masks != 1)
    {
        return Err(NfsStatus::Inval);
    }
    Ok(())
}

fn store(file: &File, name: &CStr, entries: &[Entry]) -> FsResult<()> {
    validate(entries)?;
    let mut bytes = 2u32.to_le_bytes().to_vec();
    for entry in entries {
        bytes.extend(entry.tag.to_le_bytes());
        bytes.extend(entry.permissions.to_le_bytes());
        bytes.extend(entry.id.to_le_bytes());
    }
    let path = proc_path(file);
    // SAFETY: all input buffers remain alive and refer to the pinned inode.
    if unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
        )
    } < 0
    {
        return Err(map_io(io::Error::last_os_error()));
    }
    Ok(())
}

fn basic(metadata: &Metadata) -> Vec<Entry> {
    [
        (OWNER, (metadata.mode() >> 6) & 7),
        (GROUP, (metadata.mode() >> 3) & 7),
        (OTHER, metadata.mode() & 7),
    ]
    .into_iter()
    .map(|(tag, permissions)| Entry {
        tag,
        permissions: permissions as u16,
        id: u32::MAX,
    })
    .collect()
}

pub(super) fn access(
    file: &File,
    metadata: &Metadata,
    cred: &Credentials,
    requested: u32,
) -> FsResult<()> {
    if requested & !7 != 0 {
        return Err(NfsStatus::Inval);
    }
    if cred.uid == 0 && (requested & 1 == 0 || metadata.is_dir() || metadata.mode() & 0o111 != 0) {
        return Ok(());
    }
    let entries = if metadata.is_symlink() {
        basic(metadata)
    } else {
        load(file, ACCESS)?.unwrap_or_else(|| basic(metadata))
    };
    evaluate(&entries, metadata.uid(), metadata.gid(), cred, requested)
}

fn evaluate(
    entries: &[Entry],
    owner_uid: u32,
    owner_gid: u32,
    cred: &Credentials,
    requested: u32,
) -> FsResult<()> {
    let mask = entries
        .iter()
        .find(|e| e.tag == MASK)
        .map_or(7, |e| e.permissions);
    let owner = entries.iter().find(|e| e.tag == OWNER).unwrap().permissions;
    let allowed = if cred.uid == owner_uid {
        owner
    } else if let Some(entry) = entries.iter().find(|e| e.tag == USER && e.id == cred.uid) {
        entry.permissions & mask
    } else {
        let mut matched = false;

        for entry in entries {
            let group = if entry.tag == GROUP {
                Some(owner_gid)
            } else if entry.tag == NAMED_GROUP {
                Some(entry.id)
            } else {
                None
            };
            if group.is_some_and(|id| cred.gid == id || cred.groups.contains(&id)) {
                matched = true;
                if u32::from(entry.permissions & mask) & requested == requested {
                    return Ok(());
                }
            }
        }
        if matched {
            return Err(NfsStatus::Access);
        } else {
            entries.iter().find(|e| e.tag == OTHER).unwrap().permissions
        }
    };
    if u32::from(allowed) & requested == requested {
        Ok(())
    } else {
        Err(NfsStatus::Access)
    }
}

fn rights(bits: u16, directory: bool) -> u32 {
    (if bits & 4 != 0 { 1 } else { 0 })
        | (if bits & 2 != 0 {
            6 | if directory { 64 } else { 0 }
        } else {
            0
        })
        | (if bits & 1 != 0 { 32 } else { 0 })
}

fn encode(entries: &[Entry], directory: bool, inheritance: u32) -> Vec<NfsAce> {
    let mask = entries
        .iter()
        .find(|e| e.tag == MASK)
        .map_or(7, |e| e.permissions);
    let all = rights(7, directory);
    let mut users = Vec::new();
    let mut groups = Vec::new();
    let mut everyone = None;
    for entry in entries {
        if entry.tag == MASK {
            continue;
        }
        let (who, flag, permissions) = match entry.tag {
            OWNER => ("OWNER@".to_owned(), 0, entry.permissions),
            USER => (entry.id.to_string(), 0, entry.permissions & mask),
            GROUP => ("GROUP@".to_owned(), 64, entry.permissions & mask),
            NAMED_GROUP => (entry.id.to_string(), 64, entry.permissions & mask),
            OTHER => ("EVERYONE@".to_owned(), 0, entry.permissions),
            _ => unreachable!(),
        };
        let allowed = rights(permissions, directory);
        let control = if entry.tag == OWNER { OWNER_CONTROL } else { 0 };
        let allow = NfsAce {
            ace_type: 0,
            flag: flag | inheritance,
            access_mask: allowed | BASE | control,
            who: who.clone(),
        };
        let deny = NfsAce {
            ace_type: 1,
            flag: flag | inheritance,
            access_mask: all & !allowed,
            who,
        };
        if entry.tag == OTHER {
            everyone = Some(allow);
        } else if entry.tag == GROUP || entry.tag == NAMED_GROUP {
            groups.push((allow, deny));
        } else {
            users.push(allow);
            if deny.access_mask != 0 {
                users.push(deny);
            }
        }
    }
    for (allow, _) in &groups {
        users.push(allow.clone());
    }
    for (_, deny) in groups {
        if deny.access_mask != 0 {
            users.push(deny);
        }
    }
    users.extend(everyone);
    users
}

fn posix(entries: &[Entry]) -> FsResult<crate::v3::PosixAcl> {
    crate::v3::PosixAcl::from_entries(entries.iter().map(|e| (e.tag, e.id, e.permissions as u8)))
        .map_err(|_| NfsStatus::NotSupported)
}

pub(super) fn get_posix(file: &File, metadata: &Metadata) -> FsResult<crate::v3::PosixAcls> {
    if metadata.is_symlink() {
        return Err(NfsStatus::NotSupported);
    }
    let access = posix(&load(file, ACCESS)?.unwrap_or_else(|| basic(metadata)))?;
    let default_acl = if metadata.is_dir() {
        load(file, DEFAULT)?.as_deref().map(posix).transpose()?
    } else {
        None
    };
    Ok(crate::v3::PosixAcls {
        access,
        default_acl,
    })
}

pub(super) fn set_posix(
    file: &File,
    metadata: &Metadata,
    access: Option<Option<&crate::v3::PosixAcl>>,
    default: Option<Option<&crate::v3::PosixAcl>>,
    cred: &Credentials,
) -> FsResult<()> {
    if cred.uid != 0 && cred.uid != metadata.uid() {
        return Err(NfsStatus::Perm);
    }
    if metadata.is_symlink() {
        return Err(NfsStatus::NotSupported);
    }
    if !metadata.is_dir() && default.is_some_and(|acl| acl.is_some()) {
        return Err(NfsStatus::Inval);
    }
    let convert = |acl: &crate::v3::PosixAcl| -> FsResult<Vec<Entry>> {
        acl.validate().map_err(|_| NfsStatus::Inval)?;
        Ok(acl
            .entries()
            .map(|(tag, id, p)| Entry {
                tag,
                id,
                permissions: u16::from(p),
            })
            .collect())
    };
    let new_access = access
        .map(|acl| acl.map(convert).unwrap_or_else(|| Ok(basic(metadata))))
        .transpose()?;
    let new_default = default
        .map(|acl| acl.map(convert).transpose())
        .transpose()?;
    match (new_access, new_default) {
        (Some(access), Some(default)) => Prepared {
            access,
            default,
            directory: metadata.is_dir(),
        }
        .install(file),
        (Some(access), None) => store(file, ACCESS, &access),
        (None, Some(default)) if metadata.is_dir() => store_default(file, default.as_deref()),
        (None, Some(None)) => Ok(()),
        _ => Err(NfsStatus::Inval),
    }
}

pub(super) fn get(file: &File, metadata: &Metadata) -> FsResult<Vec<NfsAce>> {
    if metadata.is_symlink() {
        return Err(NfsStatus::NotSupported);
    }
    let entries = load(file, ACCESS)?.unwrap_or_else(|| basic(metadata));
    let mut acl = encode(&entries, metadata.is_dir(), 0);
    if metadata.is_dir()
        && let Some(default) = load(file, DEFAULT)?
    {
        acl.extend(encode(&default, true, 0x0b));
    }
    Ok(acl)
}

// For a single permission bit, only the first matching ALLOW or DENY
// matters. An absent decision means implicit deny after all ACEs.
#[derive(Clone, Copy, Debug)]
struct Decision {
    index: usize,
    allowed: bool,
}
impl Decision {
    const DENY: Self = Self {
        index: usize::MAX,
        allowed: false,
    };

    fn before(self, other: Self) -> Self {
        if self.index < other.index {
            self
        } else {
            other
        }
    }
}

const PERMISSIONS: [u32; 5] = [1, 2, 4, 32, 64];
type Decisions = [Decision; PERMISSIONS.len()];

fn principal(ace: &NfsAce) -> FsResult<(u16, u32)> {
    let group = ace.flag & 64 != 0;
    Ok(match ace.who.as_str() {
        "OWNER@" if !group => (OWNER, u32::MAX),
        "GROUP@" => (GROUP, u32::MAX),
        "EVERYONE@" if !group => (OTHER, u32::MAX),
        value => {
            let id = value.parse::<u32>().map_err(|_| NfsStatus::Inval)?;
            if id == u32::MAX {
                return Err(NfsStatus::Inval);
            }
            (if group { NAMED_GROUP } else { USER }, id)
        }
    })
}

fn decode(aces: &[NfsAce], directory: bool) -> FsResult<Vec<Entry>> {
    let mut principals = std::collections::BTreeMap::new();
    for tag in [OWNER, GROUP, OTHER] {
        principals.insert((tag, u32::MAX), [Decision::DENY; PERMISSIONS.len()]);
    }
    let known = rights(7, directory) | BASE | OWNER_CONTROL;
    for (index, ace) in aces.iter().enumerate() {
        if ace.ace_type > 1 || ace.flag & !0xcb != 0 || ace.access_mask & !known != 0 {
            return Err(NfsStatus::NotSupported);
        }
        let key = principal(ace)?;
        // POSIX cannot enforce denials of metadata reads, or transfer the
        // owner's power to change permissions to another principal.
        if (ace.ace_type == 1 && ace.access_mask & (BASE | OWNER_CONTROL) != 0)
            || (key.0 != OWNER && ace.access_mask & OWNER_CONTROL != 0)
        {
            return Err(NfsStatus::NotSupported);
        }
        let bits = principals
            .entry(key)
            .or_insert([Decision::DENY; PERMISSIONS.len()]);
        for (i, bit) in PERMISSIONS.iter().enumerate() {
            if ace.access_mask & bit != 0 && bits[i].index == usize::MAX {
                bits[i] = Decision {
                    index,
                    allowed: ace.ace_type == 0,
                };
            }
        }
    }
    let everyone = principals[&(OTHER, u32::MAX)];
    let mut first_allow = [Decision::DENY; PERMISSIONS.len()];
    let mut first_deny = [Decision::DENY; PERMISSIONS.len()];
    let mut named_user_deny = [Decision::DENY; PERMISSIONS.len()];
    for (&(tag, _), bits) in &principals {
        for (i, &decision) in bits.iter().enumerate() {
            if matches!(tag, GROUP | NAMED_GROUP) {
                let first = if decision.allowed {
                    &mut first_allow
                } else {
                    &mut first_deny
                };
                first[i] = first[i].before(decision);
            } else if tag == USER && !decision.allowed {
                named_user_deny[i] = named_user_deny[i].before(decision);
            }
        }
    }
    let mut entries = Vec::new();
    for ((tag, id), bits) in principals {
        let effective: Decisions = std::array::from_fn(|i| bits[i].before(everyone[i]));
        for (i, decision) in effective.iter().enumerate() {
            // POSIX gives users precedence over groups. Group permissions
            // are combined for a single bit, independent of group order.
            // Reject order-dependent grants that POSIX would broaden.
            if decision.allowed
                && ((tag != OTHER && first_deny[i].index < decision.index)
                    || (tag == OWNER && named_user_deny[i].index < decision.index))
            {
                return Err(NfsStatus::NotSupported);
            }
            if !decision.allowed
                && matches!(tag, OWNER | USER)
                && first_allow[i].index < decision.index
            {
                return Err(NfsStatus::NotSupported);
            }
        }
        let [read, write, append, execute, delete] = effective.map(|d| d.allowed);
        if write != append || (directory && write != delete) {
            return Err(NfsStatus::NotSupported);
        }
        let permissions = (u16::from(read) << 2) | (u16::from(write) << 1) | u16::from(execute);
        entries.push(Entry {
            tag,
            id,
            permissions,
        });
    }
    if entries.iter().any(|e| matches!(e.tag, USER | NAMED_GROUP)) {
        let mask = entries
            .iter()
            .filter(|e| matches!(e.tag, USER | GROUP | NAMED_GROUP))
            .fold(0, |bits, e| bits | e.permissions);
        entries.insert(
            entries.len() - 1,
            Entry {
                tag: MASK,
                id: u32::MAX,
                permissions: mask,
            },
        );
    }
    validate(&entries)?;
    Ok(entries)
}

pub(super) struct Prepared {
    access: Vec<Entry>,
    directory: bool,
    default: Option<Vec<Entry>>,
}

pub(super) fn prepare(aces: &[NfsAce], directory: bool) -> FsResult<Prepared> {
    if aces.len() > 1024 {
        return Err(NfsStatus::NotSupported);
    }
    let mut access = Vec::new();
    let mut default = Vec::new();
    for ace in aces {
        match ace.flag & 0x0b {
            0 => access.push(ace.clone()),
            3 | 0x0b if directory => {
                // An effective inheritable ACE contributes to both ACLs.
                if ace.flag & 8 == 0 {
                    access.push(ace.clone());
                }
                default.push(ace.clone());
            }
            _ => return Err(NfsStatus::NotSupported),
        }
    }
    let access = decode(&access, directory)?;
    let default = if default.is_empty() {
        None
    } else {
        Some(decode(&default, true)?)
    };
    // Ensure later GETATTR can actually represent the stored result.
    let mut encoded = encode(&access, directory, 0);
    if let Some(default) = &default {
        encoded.extend(encode(default, true, 0x0b));
    }
    let payload: usize = encoded
        .iter()
        .map(|ace| 16 + ace.who.len().next_multiple_of(4))
        .sum();
    if encoded.len() > 1024 || payload + 8 > 16 * 1024 {
        return Err(NfsStatus::NotSupported);
    }
    Ok(Prepared {
        access,
        default,
        directory,
    })
}

fn store_default(file: &File, default: Option<&[Entry]>) -> FsResult<()> {
    if let Some(default) = default {
        return store(file, DEFAULT, default);
    }
    let path = proc_path(file);
    // SAFETY: pinned inode and fixed NUL-terminated attribute name.
    if unsafe { libc::removexattr(path.as_ptr(), DEFAULT.as_ptr()) } < 0 {
        let error = io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
            return Err(map_io(error));
        }
    }
    Ok(())
}

impl Prepared {
    pub(super) fn install(&self, file: &File) -> FsResult<()> {
        if !self.directory {
            return store(file, ACCESS, &self.access);
        }
        let old = load(file, DEFAULT)?;
        if old != self.default {
            store_default(file, self.default.as_deref())?;
        }
        if let Err(error) = store(file, ACCESS, &self.access) {
            if old != self.default {
                store_default(file, old.as_deref())?;
            }
            return Err(error);
        }
        Ok(())
    }
}

pub(super) fn set(
    file: &File,
    metadata: &Metadata,
    aces: &[NfsAce],
    cred: &Credentials,
) -> FsResult<()> {
    if cred.uid != 0 && cred.uid != metadata.uid() {
        return Err(NfsStatus::Perm);
    }
    if metadata.is_symlink() {
        return Err(NfsStatus::NotSupported);
    }
    prepare(aces, metadata.is_dir())?.install(file)
}

pub(super) fn inherit(parent: &File, child: &File, mode: u32, directory: bool) -> FsResult<()> {
    let Some(default) = load(parent, DEFAULT)? else {
        return Ok(());
    };
    let mut access = default.clone();
    let masked = access.iter().any(|e| e.tag == MASK);
    for entry in &mut access {
        let bits = match entry.tag {
            OWNER => Some((mode >> 6) & 7),
            MASK => Some((mode >> 3) & 7),
            GROUP if !masked => Some((mode >> 3) & 7),
            OTHER => Some(mode & 7),
            _ => None,
        };
        if let Some(bits) = bits {
            entry.permissions &= bits as u16;
        }
    }
    store(child, ACCESS, &access)?;
    if directory {
        store(child, DEFAULT, &default)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn entries() -> Vec<Entry> {
        [
            (OWNER, 6, u32::MAX),
            (USER, 7, 1001),
            (GROUP, 4, u32::MAX),
            (NAMED_GROUP, 2, 2001),
            (MASK, 6, u32::MAX),
            (OTHER, 1, u32::MAX),
        ]
        .into_iter()
        .map(|(tag, permissions, id)| Entry {
            tag,
            permissions,
            id,
        })
        .collect()
    }

    #[test]
    fn ordered_aces_and_combined_directory_inheritance() {
        let ace = |ace_type, flag, access_mask, who: &str| NfsAce {
            ace_type,
            flag,
            access_mask,
            who: who.to_owned(),
        };
        let acl = vec![
            ace(0, 3, 1, "OWNER@"),
            ace(0, 3, 6 | 64, "OWNER@"),
            ace(0, 3, 32, "OWNER@"),
            ace(1, 3, 1 | 32, "1234"),
            ace(0, 3 | 64, 1 | 32, "GROUP@"),
            ace(0, 3, 1, "EVERYONE@"),
        ];
        let prepared = prepare(&acl, true).unwrap();
        assert_eq!(prepared.default.as_ref().unwrap(), &prepared.access);
        let user = |uid, gid| Credentials {
            uid,
            gid,
            groups: vec![],
        };
        assert_eq!(evaluate(&prepared.access, 1, 2, &user(1, 3), 7), Ok(()));
        assert_eq!(
            evaluate(&prepared.access, 1, 2, &user(1234, 2), 4),
            Err(NfsStatus::Access)
        );
        assert_eq!(evaluate(&prepared.access, 1, 2, &user(100, 2), 5), Ok(()));
        assert_eq!(evaluate(&prepared.access, 1, 2, &user(100, 3), 4), Ok(()));
        assert_eq!(prepare(&acl, false).err(), Some(NfsStatus::NotSupported));
        for denied in [
            vec![ace(1, 64, 1, "123"), ace(0, 64, 1, "456")],
            vec![ace(0, 0, 2, "OWNER@")],
            vec![ace(0, 0, 6, "EVERYONE@")],
            vec![ace(1, 0, BASE, "EVERYONE@")],
            vec![ace(0, 0, OWNER_CONTROL, "13")],
            vec![ace(0, 1, 1, "OWNER@")],
            vec![ace(2, 0, 1, "OWNER@")],
        ] {
            assert_eq!(prepare(&denied, true).err(), Some(NfsStatus::NotSupported));
        }
    }

    #[test]
    fn translated_single_bit_acl_never_broadens_access() {
        // Exercise every three-entry ordering, including repeated principals,
        // user/group overlap and a named user who is also the owner.
        let aces: Vec<_> = [
            ("OWNER@", 0),
            ("GROUP@", 64),
            ("EVERYONE@", 0),
            ("12", 0),
            ("21", 64),
        ]
        .into_iter()
        .flat_map(|(who, flag)| {
            (0..=1).map(move |ace_type| NfsAce {
                ace_type,
                flag,
                access_mask: 1,
                who: who.into(),
            })
        })
        .collect();
        for i in 0..aces.len().pow(3) {
            let sequence: Vec<_> = (0..3)
                .map(|j| aces[(i / aces.len().pow(j)) % aces.len()].clone())
                .collect();
            let Ok(entries) = decode(&sequence, false) else {
                continue;
            };
            for owner in [10, 12] {
                for uid in [10, 11, 12] {
                    for groups in [vec![], vec![20], vec![21], vec![20, 21]] {
                        let cred = Credentials {
                            uid,
                            gid: 22,
                            groups,
                        };
                        let granted = sequence
                            .iter()
                            .find(|ace| match ace.who.as_str() {
                                "OWNER@" => uid == owner,
                                "GROUP@" => cred.groups.contains(&20),
                                "EVERYONE@" => true,
                                "12" => uid == 12,
                                "21" => cred.groups.contains(&21),
                                _ => unreachable!(),
                            })
                            .is_some_and(|ace| ace.ace_type == 0);
                        assert!(
                            granted || evaluate(&entries, owner, 20, &cred, 4).is_err(),
                            "{sequence:?} {cred:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn posix_acl_named_user_mask_and_matching_groups() {
        let entries = entries();
        let user = |uid, gid, groups| Credentials { uid, gid, groups };
        assert_eq!(
            evaluate(&entries, 1000, 2000, &user(1000, 99, vec![]), 6),
            Ok(())
        );
        assert_eq!(
            evaluate(&entries, 1000, 2000, &user(1000, 99, vec![]), 1),
            Err(NfsStatus::Access)
        );
        assert_eq!(
            evaluate(&entries, 1000, 2000, &user(1001, 99, vec![]), 6),
            Ok(())
        );
        assert_eq!(
            evaluate(&entries, 1000, 2000, &user(1001, 99, vec![]), 1),
            Err(NfsStatus::Access)
        );
        assert_eq!(
            evaluate(&entries, 1000, 2000, &user(1002, 2000, vec![2001]), 6),
            Err(NfsStatus::Access)
        );
        assert_eq!(
            evaluate(&entries, 1000, 2000, &user(1002, 2000, vec![]), 2),
            Err(NfsStatus::Access)
        );
        assert_eq!(
            evaluate(&entries, 1000, 2000, &user(1002, 2000, vec![]), 1),
            Err(NfsStatus::Access)
        );
        assert_eq!(
            evaluate(&entries, 1000, 2000, &user(1002, 99, vec![]), 1),
            Ok(())
        );
    }

    #[test]
    fn nfs_acl_roundtrip_preserves_effective_permissions_and_rejects_broadening() {
        for directory in [false, true] {
            let initial = entries();
            let encoded = encode(&initial, directory, 0);
            let decoded = decode(&encoded, directory).unwrap();
            for uid in [1000, 1001, 1002] {
                for gid in [2000, 2001, 99] {
                    for bits in 0..8 {
                        let cred = Credentials {
                            uid,
                            gid,
                            groups: vec![2001],
                        };
                        assert_eq!(
                            evaluate(&initial, 1000, 2000, &cred, bits),
                            evaluate(&decoded, 1000, 2000, &cred, bits)
                        );
                    }
                }
            }
            let mut reordered = encoded.clone();
            reordered.reverse();
            assert_eq!(decode(&reordered, directory), Err(NfsStatus::NotSupported));
            let mut unsupported = encoded;
            unsupported[0].access_mask |= 0x10000;
            assert_eq!(
                decode(&unsupported, directory),
                Err(NfsStatus::NotSupported)
            );
        }
    }

    #[test]
    fn real_posix_xattrs_roundtrip_chmod_mask_and_default_inheritance() {
        let path = std::env::temp_dir().join(format!(
            "nfs-acl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let directory = File::open(&path).unwrap();
        let file = File::create(path.join("file")).unwrap();
        let metadata = file.metadata().unwrap();
        let cred = Credentials {
            uid: metadata.uid(),
            gid: metadata.gid(),
            groups: vec![],
        };
        // Use a mapped numeric identity even inside a one-ID user namespace.
        let entries = vec![
            Entry {
                tag: OWNER,
                permissions: 6,
                id: u32::MAX,
            },
            Entry {
                tag: USER,
                permissions: 7,
                id: cred.uid,
            },
            Entry {
                tag: GROUP,
                permissions: 4,
                id: u32::MAX,
            },
            Entry {
                tag: MASK,
                permissions: 6,
                id: u32::MAX,
            },
            Entry {
                tag: OTHER,
                permissions: 0,
                id: u32::MAX,
            },
        ];
        let encoded = encode(&entries, false, 0);
        set(&file, &metadata, &encoded, &cred).unwrap();
        assert_eq!(get(&file, &file.metadata().unwrap()).unwrap(), encoded);
        std::fs::set_permissions(path.join("file"), std::fs::Permissions::from_mode(0o640))
            .unwrap();
        let changed = load(&file, ACCESS).unwrap().unwrap();
        assert_eq!(
            changed.iter().find(|e| e.tag == MASK).unwrap().permissions,
            4
        );
        store(&directory, DEFAULT, &entries).unwrap();
        let child = File::create(path.join("child")).unwrap();
        inherit(&directory, &child, 0o640, false).unwrap();
        let inherited = load(&child, ACCESS).unwrap().unwrap();
        assert_eq!(
            inherited
                .iter()
                .find(|e| e.tag == USER)
                .unwrap()
                .permissions,
            7
        );
        assert_eq!(
            inherited
                .iter()
                .find(|e| e.tag == MASK)
                .unwrap()
                .permissions,
            4
        );
        let backend = super::super::LocalFileSystem::new(&path).unwrap();
        use super::super::FileSystem;
        let id = backend
            .create(
                backend.root(),
                "created",
                super::super::CreateKind::File,
                &crate::v3::SetAttr::mode(0o640),
                super::super::CreateMode::Guarded,
                &cred,
            )
            .unwrap();
        assert_eq!(backend.getattr(id, &cred).unwrap().mode & 0o777, 0o640);
        let created = File::open(path.join("created")).unwrap();
        assert!(
            load(&created, ACCESS)
                .unwrap()
                .unwrap()
                .iter()
                .any(|e| e.tag == USER && e.id == cred.uid)
        );
    }
}
