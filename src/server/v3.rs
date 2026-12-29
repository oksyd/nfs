//! NFSv3 and MOUNT v3 dispatch over the shared RPC transport.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;

use super::backend::{CreateKind, CreateMode};
use super::{Credentials, RpcError, Shared};
use crate::v3::proto::*;
use crate::xdr::{Decode, Decoder, Encode, Encoder};

type FsResult<T> = Result<T, NfsStatus>;
pub(super) mod acl;

/// Extract a name from the already validated argument when one is present.
/// RENAME records the source name. READ and WRITE carry file handles only.
pub(super) fn audit_name(procedure: u32, args: &[u8]) -> Option<String> {
    if !matches!(procedure, NFSPROC3_LOOKUP | NFSPROC3_CREATE..=NFSPROC3_LINK) {
        return None;
    }
    let mut d = Decoder::new(args);
    d.read_opaque(NFS3_FHSIZE).ok()?;
    if procedure == NFSPROC3_LINK {
        d.read_opaque(NFS3_FHSIZE).ok()?;
    }
    d.read_name(MAX_NAME_BYTES).ok()
}

pub(super) fn dispatch(
    shared: &Shared,
    cred: &Credentials,
    procedure: u32,
    args: &[u8],
) -> Result<Vec<u8>, RpcError> {
    let Ok(_delegation_guard) = super::v4::v3_guard(shared, procedure) else {
        // Every failure arm still carries its required WCC/post-op attributes.
        // Unavailable attributes are represented by their false discriminant.
        let flags = match procedure {
            1 => 0,
            2 | 7..=13 | 21 => 2,
            14 => 4,
            15 => 3,
            _ => 1,
        };
        let mut reply = Encoder::new();
        reply.write_u32(NfsStatus::Jukebox.as_u32());
        for _ in 0..flags {
            reply.write_bool(false);
        }
        return Ok(reply.into_bytes());
    };
    let mut d = Decoder::new(args);
    let mut e = Encoder::new();
    match procedure {
        NFSPROC3_NULL => d.finish()?,
        NFSPROC3_GETATTR => {
            let id = node(shared, &mut d)?;
            d.finish()?;
            let result = id.and_then(|id| shared.fs.getattr(id, cred));
            status(&mut e, &result);
            if let Ok(attr) = result {
                attributes(&mut e, &attr)?;
            }
        }
        NFSPROC3_SETATTR => {
            let id = node(shared, &mut d)?;
            let attr = set_attributes(&mut d)?;
            let guard = if d.read_bool()? {
                Some(NfsTime::decode(&mut d)?)
            } else {
                None
            };
            d.finish()?;
            let before = optional_attributes(shared, &id, cred);
            let result = writable(shared)
                .and(id)
                .and_then(|id| shared.fs.setattr(id, &attr, guard, cred));
            status(&mut e, &result);
            wcc(
                &mut e,
                before.as_ref(),
                optional_attributes(shared, &id, cred).as_ref(),
            )?;
        }
        NFSPROC3_LOOKUP => {
            let dir = node(shared, &mut d)?;
            let name = d.read_name(MAX_NAME_BYTES)?;
            d.finish()?;
            let result = dir.and_then(|dir| shared.fs.lookup(dir, &name, cred));
            status(&mut e, &result);
            if let Ok(id) = result {
                e.write_opaque(
                    &shared.handle(id).map_err(|_| RpcError::SystemError)?,
                    NFS3_FHSIZE,
                )?;
                post_attributes(&mut e, shared.fs.getattr(id, cred).ok().as_ref())?;
            }
            post_attributes(&mut e, optional_attributes(shared, &dir, cred).as_ref())?;
        }
        NFSPROC3_ACCESS => {
            let id = node(shared, &mut d)?;
            let requested = d.read_u32()?;
            d.finish()?;
            let result = id.and_then(|id| shared.fs.getattr(id, cred));
            status(&mut e, &result);
            post_attributes(&mut e, result.as_ref().ok())?;
            if let Ok(attr) = result {
                let id = id.expect("successful getattr requires a valid handle");
                e.write_u32(access_with(&attr, requested, shared.readonly(id), |bits| {
                    shared.fs.check_access(id, cred, bits).is_ok()
                }));
            }
        }
        NFSPROC3_READLINK => {
            let id = node(shared, &mut d)?;
            d.finish()?;
            let result = id.and_then(|id| shared.fs.readlink(id, cred));
            status(&mut e, &result);
            post_attributes(&mut e, optional_attributes(shared, &id, cred).as_ref())?;
            if let Ok(target) = result {
                e.write_path(&target, MAX_PATH_BYTES)?;
            }
        }
        NFSPROC3_READ => {
            let id = node(shared, &mut d)?;
            let offset = d.read_u64()?;
            let count = d.read_u32()?.min(shared.options.max_io_size);
            d.finish()?;
            let result = id
                .and_then(|id| shared.fs.read(id, offset, count, cred))
                .and_then(|(data, eof)| {
                    if data.len() > count as usize {
                        Err(NfsStatus::ServerFault)
                    } else {
                        Ok((data, eof))
                    }
                });
            status(&mut e, &result);
            post_attributes(&mut e, optional_attributes(shared, &id, cred).as_ref())?;
            if let Ok((data, eof)) = result {
                shared.io(false, data.len());
                e.write_u32(data.len() as u32);
                e.write_bool(eof);
                e.write_opaque(&data, MAX_IO_BYTES)?;
            }
        }
        NFSPROC3_WRITE => {
            let id = node(shared, &mut d)?;
            let offset = d.read_u64()?;
            let count = d.read_u32()?;
            let _requested_stability = StableHow::decode(&mut d)?;
            let data = d.read_opaque(MAX_IO_BYTES)?;
            d.finish()?;
            let before = optional_attributes(shared, &id, cred);
            let result = (|| {
                writable(shared)?;
                let id = id?;
                if count as usize != data.len() || count > shared.options.max_io_size {
                    return Err(NfsStatus::Inval);
                }
                let written = shared.fs.write(id, offset, data, cred)?;
                if written > count {
                    return Err(NfsStatus::ServerFault);
                }
                Ok(written)
            })();
            status(&mut e, &result);
            wcc(
                &mut e,
                before.as_ref(),
                optional_attributes(shared, &id, cred).as_ref(),
            )?;
            if let Ok(count) = result {
                shared.io(true, count as usize);
                e.write_u32(count);
                // FileSystem::write promises persistence before it returns.
                StableHow::FileSync.encode(&mut e)?;
                e.write_fixed_opaque(&shared.verifier);
            }
        }
        NFSPROC3_CREATE | NFSPROC3_MKDIR | NFSPROC3_SYMLINK | NFSPROC3_MKNOD => {
            let dir = node(shared, &mut d)?;
            let name = d.read_name(MAX_NAME_BYTES)?;
            let (kind, attr, mode) = match procedure {
                NFSPROC3_CREATE => match d.read_u32()? {
                    0 => (
                        Some(CreateKind::File),
                        set_attributes(&mut d)?,
                        CreateMode::Unchecked,
                    ),
                    1 => (
                        Some(CreateKind::File),
                        set_attributes(&mut d)?,
                        CreateMode::Guarded,
                    ),
                    2 => (
                        Some(CreateKind::File),
                        SetAttr::default(),
                        CreateMode::Exclusive(d.read_fixed_opaque(8)?.try_into().unwrap()),
                    ),
                    _ => return Err(RpcError::GarbageArgs),
                },
                NFSPROC3_MKDIR => (
                    Some(CreateKind::Directory),
                    set_attributes(&mut d)?,
                    CreateMode::Guarded,
                ),
                NFSPROC3_SYMLINK => {
                    let attr = set_attributes(&mut d)?;
                    let target = d.read_path(MAX_PATH_BYTES)?;
                    (Some(CreateKind::Symlink(target)), attr, CreateMode::Guarded)
                }
                _ => {
                    let kind = FileType::decode(&mut d)?;
                    let attr = match kind {
                        FileType::CharacterDevice
                        | FileType::BlockDevice
                        | FileType::Socket
                        | FileType::Fifo => set_attributes(&mut d)?,
                        _ => SetAttr::default(),
                    };
                    let kind = match kind {
                        FileType::CharacterDevice | FileType::BlockDevice => {
                            let spec = SpecData::decode(&mut d)?;
                            let (major, minor) = (spec.specdata1, spec.specdata2);
                            Some(if kind == FileType::BlockDevice {
                                CreateKind::BlockDevice { major, minor }
                            } else {
                                CreateKind::CharacterDevice { major, minor }
                            })
                        }
                        FileType::Socket => Some(CreateKind::Socket),
                        FileType::Fifo => Some(CreateKind::Fifo),
                        _ => None,
                    };
                    (kind, attr, CreateMode::Guarded)
                }
            };
            d.finish()?;
            let before = optional_attributes(shared, &dir, cred);
            let result = (|| {
                writable(shared)?;
                let dir = dir?;
                let kind = kind.ok_or(NfsStatus::BadType)?;
                shared.fs.create(dir, &name, kind, &attr, mode, cred)
            })();
            status(&mut e, &result);
            if let Ok(id) = result {
                e.write_bool(true);
                e.write_opaque(
                    &shared.handle(id).map_err(|_| RpcError::SystemError)?,
                    NFS3_FHSIZE,
                )?;
                post_attributes(&mut e, shared.fs.getattr(id, cred).ok().as_ref())?;
            }
            wcc(
                &mut e,
                before.as_ref(),
                optional_attributes(shared, &dir, cred).as_ref(),
            )?;
        }
        NFSPROC3_REMOVE | NFSPROC3_RMDIR => {
            let dir = node(shared, &mut d)?;
            let name = d.read_name(MAX_NAME_BYTES)?;
            d.finish()?;
            let before = optional_attributes(shared, &dir, cred);
            let result = writable(shared).and(dir).and_then(|dir| {
                shared
                    .fs
                    .remove(dir, &name, procedure == NFSPROC3_RMDIR, cred)
            });
            status(&mut e, &result);
            wcc(
                &mut e,
                before.as_ref(),
                optional_attributes(shared, &dir, cred).as_ref(),
            )?;
        }
        NFSPROC3_RENAME => {
            let from = node(shared, &mut d)?;
            let name = d.read_name(MAX_NAME_BYTES)?;
            let to = node(shared, &mut d)?;
            let new_name = d.read_name(MAX_NAME_BYTES)?;
            d.finish()?;
            let before_from = optional_attributes(shared, &from, cred);
            let before_to = optional_attributes(shared, &to, cred);
            let result = (|| {
                writable(shared)?;
                shared.fs.rename(from?, &name, to?, &new_name, cred)
            })();
            status(&mut e, &result);
            wcc(
                &mut e,
                before_from.as_ref(),
                optional_attributes(shared, &from, cred).as_ref(),
            )?;
            wcc(
                &mut e,
                before_to.as_ref(),
                optional_attributes(shared, &to, cred).as_ref(),
            )?;
        }
        NFSPROC3_LINK => {
            let id = node(shared, &mut d)?;
            let dir = node(shared, &mut d)?;
            let name = d.read_name(MAX_NAME_BYTES)?;
            d.finish()?;
            let before = optional_attributes(shared, &dir, cred);
            let result = (|| {
                writable(shared)?;
                shared.fs.link(id?, dir?, &name, cred)
            })();
            status(&mut e, &result);
            post_attributes(&mut e, optional_attributes(shared, &id, cred).as_ref())?;
            wcc(
                &mut e,
                before.as_ref(),
                optional_attributes(shared, &dir, cred).as_ref(),
            )?;
        }
        NFSPROC3_READDIR | NFSPROC3_READDIRPLUS => {
            let dir = node(shared, &mut d)?;
            let cookie = d.read_u64()?;
            let verifier: [u8; 8] = d.read_fixed_opaque(8)?.try_into().unwrap();
            let dircount = d.read_u32()?;
            let plus = procedure == NFSPROC3_READDIRPLUS;
            let maxcount = if plus { d.read_u32()? } else { dircount };
            d.finish()?;
            let result = dir.and_then(|dir| {
                readdir(
                    shared, cred, dir, cookie, verifier, dircount, maxcount, plus,
                )
            });
            match result {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    e.write_u32(error.as_u32());
                    post_attributes(&mut e, optional_attributes(shared, &dir, cred).as_ref())?;
                }
            }
        }
        NFSPROC3_FSSTAT => {
            let id = node(shared, &mut d)?;
            d.finish()?;
            let result = id.and_then(|id| shared.fs.fsstat(id, cred));
            status(&mut e, &result);
            post_attributes(&mut e, optional_attributes(shared, &id, cred).as_ref())?;
            if let Ok(stat) = result {
                for value in [
                    stat.total_bytes,
                    stat.free_bytes,
                    stat.available_bytes,
                    stat.total_files,
                    stat.free_files,
                    stat.available_files,
                ] {
                    e.write_u64(value);
                }
                e.write_u32(stat.invariant_seconds);
            }
        }
        NFSPROC3_FSINFO => {
            let id = node(shared, &mut d)?;
            d.finish()?;
            let result = id.and_then(|id| shared.fs.getattr(id, cred));
            status(&mut e, &result);
            post_attributes(&mut e, result.as_ref().ok())?;
            if result.is_ok() {
                let maximum = shared.options.max_io_size;
                for value in [maximum, maximum, 1, maximum, maximum, 1, maximum] {
                    e.write_u32(value);
                }
                e.write_u64(i64::MAX as u64);
                NfsTime {
                    seconds: 0,
                    nseconds: 1,
                }
                .encode(&mut e)?;
                e.write_u32(FSF3_LINK | FSF3_SYMLINK | FSF3_CANSETTIME);
            }
        }
        NFSPROC3_PATHCONF => {
            let id = node(shared, &mut d)?;
            d.finish()?;
            let result = id.and_then(|id| shared.fs.getattr(id, cred));
            status(&mut e, &result);
            post_attributes(&mut e, result.as_ref().ok())?;
            if result.is_ok() {
                e.write_u32(32_000);
                e.write_u32(255);
                for value in [true, true, false, true] {
                    e.write_bool(value);
                }
            }
        }
        NFSPROC3_COMMIT => {
            let id = node(shared, &mut d)?;
            let _offset = d.read_u64()?;
            let _count = d.read_u32()?;
            d.finish()?;
            let before = optional_attributes(shared, &id, cred);
            let result = id.and_then(|id| shared.fs.commit(id, cred));
            status(&mut e, &result);
            wcc(
                &mut e,
                before.as_ref(),
                optional_attributes(shared, &id, cred).as_ref(),
            )?;
            if result.is_ok() {
                e.write_fixed_opaque(&shared.verifier);
            }
        }
        _ => return Err(RpcError::ProcedureUnavailable),
    }
    Ok(e.into_bytes())
}

pub(super) fn mount(
    shared: &Shared,
    peer: SocketAddr,
    cred: &Credentials,
    procedure: u32,
    args: &[u8],
    legacy: bool,
) -> Result<Vec<u8>, RpcError> {
    let mut d = Decoder::new(args);
    let mut e = Encoder::new();
    match procedure {
        0 => d.finish()?,
        1 => {
            let path = d.read_string(1024)?;
            d.finish()?;
            let path = normalized_export(&path);
            let root = if let Some(view) = &shared.view {
                view.mount(path)
            } else if path == normalized_export(&shared.options.export_path) {
                Ok(shared.fs.root())
            } else {
                Err(NfsStatus::NoEnt)
            };
            let result = root.and_then(|id| {
                if !shared.fs.getattr(id, cred)?.is_dir() {
                    return Err(NfsStatus::NotDir);
                }
                let handle = if legacy {
                    super::v2::handle(shared, id)?.to_vec()
                } else {
                    shared.handle(id)?
                };
                if !shared.management.mount(peer.ip(), path) {
                    return Err(NfsStatus::ServerFault);
                }
                Ok(handle)
            });
            let mount_status = match &result {
                Ok(_) => 0,
                Err(NfsStatus::NoEnt) => 2,
                Err(NfsStatus::NotDir) => 20,
                Err(NfsStatus::Perm) => 1,
                Err(NfsStatus::Access) => 13,
                Err(NfsStatus::NameTooLong) => 63,
                Err(NfsStatus::Inval) => 22,
                Err(NfsStatus::ServerFault) => 10006,
                Err(_) => 5,
            };
            e.write_u32(mount_status);
            if let Ok(handle) = result {
                if legacy {
                    e.write_fixed_opaque(&handle);
                    return Ok(e.into_bytes());
                }
                e.write_opaque(&handle, NFS3_FHSIZE)?;
                let flavors = shared
                    .view
                    .as_ref()
                    .and_then(|v| v.mount_flavors(path))
                    .map(<[u32]>::to_vec)
                    .unwrap_or_else(|| {
                        shared.security.as_ref().map_or_else(
                            || vec![crate::rpc::AUTH_SYS],
                            |security| security.auth_flavors(),
                        )
                    });
                e.write_u32(flavors.len() as u32);
                for flavor in flavors {
                    e.write_u32(flavor);
                }
            }
        }
        2 => {
            d.finish()?;
            for entry in shared.management.mounts() {
                if shared.export_credentials(peer, cred, &entry.path).is_some() {
                    e.write_bool(true);
                    e.write_string(&entry.ip.to_string(), 255)?;
                    e.write_string(&entry.path, 1024)?;
                }
            }
            e.write_bool(false);
        }
        3 => {
            let path = d.read_string(1024)?;
            d.finish()?;
            shared
                .management
                .unmount(peer.ip(), Some(normalized_export(&path)));
        }
        4 => {
            d.finish()?;
            shared.management.unmount(peer.ip(), None);
        }
        5 => {
            d.finish()?;
            if let Some(view) = &shared.view {
                for (path, clients) in view.list() {
                    e.write_bool(true);
                    e.write_string(path, 1024)?;
                    for client in clients {
                        e.write_bool(true);
                        e.write_string(client, 255)?;
                    }
                    e.write_bool(false);
                }
            } else {
                e.write_bool(true);
                e.write_string(&shared.options.export_path, 1024)?;
                e.write_bool(false);
            }
            e.write_bool(false);
        }
        _ => return Err(RpcError::ProcedureUnavailable),
    }
    Ok(e.into_bytes())
}

fn normalized_export(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() && path.starts_with('/') {
        "/"
    } else {
        trimmed
    }
}

fn node(shared: &Shared, d: &mut Decoder<'_>) -> Result<FsResult<u64>, RpcError> {
    Ok(shared.node(d.read_opaque(NFS3_FHSIZE)?))
}

fn writable(shared: &Shared) -> FsResult<()> {
    if shared.options.read_only {
        Err(NfsStatus::ReadOnlyFs)
    } else {
        Ok(())
    }
}

fn optional_attributes(
    shared: &Shared,
    id: &FsResult<u64>,
    cred: &Credentials,
) -> Option<FileAttr> {
    id.as_ref()
        .ok()
        .and_then(|id| shared.fs.getattr(*id, cred).ok())
}

fn status<T>(e: &mut Encoder, result: &FsResult<T>) {
    e.write_u32(
        result
            .as_ref()
            .err()
            .copied()
            .unwrap_or(NfsStatus::Ok)
            .as_u32(),
    );
}

pub(super) fn attributes(e: &mut Encoder, attr: &FileAttr) -> crate::xdr::Result<()> {
    attr.file_type.encode(e)?;
    for value in [attr.mode, attr.nlink, attr.uid, attr.gid] {
        e.write_u32(value);
    }
    e.write_u64(attr.size);
    e.write_u64(attr.used);
    attr.rdev.encode(e)?;
    e.write_u64(attr.fsid);
    e.write_u64(attr.fileid);
    attr.atime.encode(e)?;
    attr.mtime.encode(e)?;
    attr.ctime.encode(e)
}

fn post_attributes(e: &mut Encoder, attr: Option<&FileAttr>) -> crate::xdr::Result<()> {
    e.write_bool(attr.is_some());
    if let Some(attr) = attr {
        attributes(e, attr)?;
    }
    Ok(())
}

fn wcc(
    e: &mut Encoder,
    before: Option<&FileAttr>,
    after: Option<&FileAttr>,
) -> crate::xdr::Result<()> {
    e.write_bool(before.is_some());
    if let Some(attr) = before {
        e.write_u64(attr.size);
        attr.mtime.encode(e)?;
        attr.ctime.encode(e)?;
    }
    post_attributes(e, after)
}

pub(super) fn set_attributes(d: &mut Decoder<'_>) -> crate::xdr::Result<SetAttr> {
    Ok(SetAttr {
        mode: optional_u32(d)?,
        uid: optional_u32(d)?,
        gid: optional_u32(d)?,
        size: if d.read_bool()? {
            Some(d.read_u64()?)
        } else {
            None
        },
        atime: set_time(d)?,
        mtime: set_time(d)?,
    })
}

fn optional_u32(d: &mut Decoder<'_>) -> crate::xdr::Result<Option<u32>> {
    if d.read_bool()? {
        Ok(Some(d.read_u32()?))
    } else {
        Ok(None)
    }
}

fn set_time(d: &mut Decoder<'_>) -> crate::xdr::Result<SetTime> {
    match d.read_i32()? {
        0 => Ok(SetTime::DontChange),
        1 => Ok(SetTime::ServerTime),
        2 => Ok(SetTime::ClientTime(NfsTime::decode(d)?)),
        value => Err(crate::xdr::Error::InvalidDiscriminant {
            type_name: "time_how",
            value,
        }),
    }
}

fn access_with(
    attr: &FileAttr,
    requested: u32,
    read_only: bool,
    check: impl Fn(u32) -> bool,
) -> u32 {
    let mut allowed = 0;
    for (flag, bits, applicable, mutation) in [
        (ACCESS3_READ, 4, true, false),
        (ACCESS3_LOOKUP, 1, attr.is_dir(), false),
        (
            ACCESS3_MODIFY,
            if attr.is_dir() { 3 } else { 2 },
            true,
            true,
        ),
        (
            ACCESS3_EXTEND,
            if attr.is_dir() { 3 } else { 2 },
            true,
            true,
        ),
        (ACCESS3_DELETE, 3, attr.is_dir(), true),
        (ACCESS3_EXECUTE, 1, !attr.is_dir(), false),
    ] {
        if requested & flag != 0 && applicable && !(mutation && read_only) && check(bits) {
            allowed |= flag;
        }
    }
    allowed
}

#[cfg(test)]
fn access(attr: &FileAttr, cred: &Credentials, requested: u32, read_only: bool) -> u32 {
    let mode = if cred.uid == attr.uid {
        (attr.mode >> 6) & 7
    } else if cred.gid == attr.gid || cred.groups.contains(&attr.gid) {
        (attr.mode >> 3) & 7
    } else {
        attr.mode & 7
    };
    access_with(attr, requested, read_only, |bits| {
        if cred.uid == 0 {
            bits & 1 == 0 || attr.is_dir() || attr.mode & 0o111 != 0
        } else {
            mode & bits == bits
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn readdir(
    shared: &Shared,
    cred: &Credentials,
    dir: u64,
    cookie: u64,
    verifier: [u8; 8],
    dircount: u32,
    maxcount: u32,
    plus: bool,
) -> FsResult<Vec<u8>> {
    let mut entries = shared.fs.readdir(dir, cred)?;
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    let mut hash = DefaultHasher::new();
    shared.verifier.hash(&mut hash);
    dir.hash(&mut hash);
    for entry in &entries {
        entry.id.hash(&mut hash);
        entry.name.hash(&mut hash);
    }
    let current_verifier = hash.finish().to_be_bytes();
    if cookie != 0 && verifier != current_verifier {
        return Err(NfsStatus::BadCookie);
    }
    let start = usize::try_from(cookie).map_err(|_| NfsStatus::BadCookie)?;
    if start > entries.len() {
        return Err(NfsStatus::BadCookie);
    }
    let mut e = Encoder::new();
    e.write_u32(0);
    post_attributes(&mut e, shared.fs.getattr(dir, cred).ok().as_ref())
        .map_err(|_| NfsStatus::ServerFault)?;
    e.write_fixed_opaque(&current_verifier);
    let maximum = maxcount.min(shared.options.max_io_size) as usize;
    if e.as_slice().len() - 4 + 8 > maximum {
        return Err(NfsStatus::TooSmall);
    }
    let mut dir_size = 8usize;
    let mut returned = 0usize;
    for (index, entry) in entries.iter().enumerate().skip(start) {
        let entry_attr = shared.fs.getattr(entry.id, cred)?;
        let mut item = Encoder::new();
        item.write_bool(true);
        item.write_u64(entry_attr.fileid);
        item.write_name(&entry.name, MAX_NAME_BYTES)
            .map_err(|_| NfsStatus::ServerFault)?;
        item.write_u64((index + 1) as u64);
        let next_dir_size = dir_size + item.as_slice().len();
        if plus {
            post_attributes(&mut item, Some(&entry_attr)).map_err(|_| NfsStatus::ServerFault)?;
            item.write_bool(true);
            item.write_opaque(&shared.handle(entry.id)?, NFS3_FHSIZE)
                .map_err(|_| NfsStatus::ServerFault)?;
        }
        if e.as_slice().len() - 4 + item.as_slice().len() + 8 > maximum
            || (plus && next_dir_size > dircount as usize)
        {
            if returned == 0 {
                return Err(NfsStatus::TooSmall);
            }
            break;
        }
        // Entries are already XDR-aligned; fixed opaque writes exactly these bytes.
        e.write_fixed_opaque(item.as_slice());
        dir_size = next_dir_size;
        returned += 1;
    }
    e.write_bool(false);
    e.write_bool(start + returned == entries.len());
    Ok(e.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(mode: u32, file_type: FileType) -> FileAttr {
        FileAttr {
            file_type,
            mode,
            nlink: 1,
            uid: 10,
            gid: 20,
            size: 0,
            used: 0,
            rdev: SpecData {
                specdata1: 0,
                specdata2: 0,
            },
            fsid: 1,
            fileid: 2,
            atime: NfsTime {
                seconds: 1,
                nseconds: 2,
            },
            mtime: NfsTime {
                seconds: 3,
                nseconds: 4,
            },
            ctime: NfsTime {
                seconds: 5,
                nseconds: 6,
            },
        }
    }

    #[test]
    fn server_attributes_decode_as_existing_client_attributes() {
        let original = attr(0o764, FileType::Regular);
        let mut e = Encoder::new();
        attributes(&mut e, &original).unwrap();
        let mut d = Decoder::new(e.as_slice());
        assert_eq!(FileAttr::decode(&mut d).unwrap(), original);
        d.finish().unwrap();
    }

    #[test]
    fn setattr_decoder_preserves_all_client_fields() {
        let original = SetAttr {
            mode: Some(0o640),
            uid: Some(77),
            gid: Some(88),
            size: Some(1u64 << 40),
            atime: SetTime::ServerTime,
            mtime: SetTime::ClientTime(NfsTime {
                seconds: 123,
                nseconds: 456,
            }),
        };
        let bytes = crate::xdr::to_bytes(&original).unwrap();
        let mut d = Decoder::new(&bytes);
        assert_eq!(set_attributes(&mut d).unwrap(), original);
        d.finish().unwrap();
    }

    #[test]
    fn access_distinguishes_owner_group_directory_and_read_only() {
        let owner = Credentials {
            uid: 10,
            gid: 99,
            groups: vec![],
        };
        let group = Credentials {
            uid: 11,
            gid: 99,
            groups: vec![20],
        };
        let other = Credentials {
            uid: 12,
            gid: 99,
            groups: vec![],
        };
        let file = attr(0o640, FileType::Regular);
        assert_eq!(
            access(&file, &owner, 63, false),
            ACCESS3_READ | ACCESS3_MODIFY | ACCESS3_EXTEND
        );
        assert_eq!(access(&file, &group, 63, false), ACCESS3_READ);
        assert_eq!(access(&file, &other, 63, false), 0);
        assert_eq!(access(&file, &owner, 63, true), ACCESS3_READ);
        let dir = attr(0o730, FileType::Directory);
        assert_eq!(
            access(&dir, &group, 63, false),
            ACCESS3_LOOKUP | ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE
        );
    }

    #[cfg(target_os = "linux")]
    mod filesystem {
        use super::*;
        use crate::server::{LocalFileSystem, Server};
        use std::path::PathBuf;
        use std::sync::Mutex;

        struct Fixture {
            path: PathBuf,
            shared: Shared,
            cred: Credentials,
        }

        impl Fixture {
            fn new() -> Self {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                let path = std::env::temp_dir().join(format!(
                    "nfs-server-v3-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ));
                std::fs::create_dir(&path).unwrap();
                let builder = Server::builder(LocalFileSystem::new(&path).unwrap());
                let auth = crate::AuthSys::current();
                let verifier = [17; 8];
                Self {
                    path,
                    shared: Shared {
                        exports: None,
                        view: None,
                        quota: None,
                        failover: None,
                        management: Default::default(),
                        replay: Default::default(),
                        copy: builder.copy,
                        distributed: None,
                        fs: builder.fs,
                        options: builder.options,
                        verifier,
                        handles: Mutex::new(crate::server::Handles::default()).into(),
                        v4: Mutex::new(crate::server::v4::State::new(verifier)).into(),
                        recovery: None,
                        security: None,
                        locks: Mutex::new(crate::server::locks::Manager::default()).into(),
                        nlm: Mutex::new(
                            crate::server::nlm::State::new(verifier, None, "localhost".into())
                                .unwrap(),
                        )
                        .into(),
                        callbacks: std::sync::Arc::new(crate::server::callback::Registry::default()),
                        pnfs_address: None,
                        rpcbind_address: None,
                        address: "127.0.0.1:0".parse().unwrap(),
                    },
                    cred: Credentials {
                        uid: auth.uid,
                        gid: auth.gid,
                        groups: auth.gids,
                    },
                }
            }

            fn node(&self, name: &str) -> u64 {
                self.shared
                    .fs
                    .lookup(self.shared.fs.root(), name, &self.cred)
                    .unwrap()
            }

            fn write_args(&self, count: u32) -> Encoder {
                let mut e = Encoder::new();
                e.write_opaque(&self.shared.handle(self.node("file")).unwrap(), NFS3_FHSIZE)
                    .unwrap();
                e.write_u64(0);
                e.write_u32(count);
                StableHow::FileSync.encode(&mut e).unwrap();
                e.write_opaque(b"new", MAX_IO_BYTES).unwrap();
                e
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }

        #[test]
        fn malformed_write_never_reaches_filesystem() {
            let fixture = Fixture::new();
            std::fs::write(fixture.path.join("file"), b"old").unwrap();
            let mut e = fixture.write_args(3);
            e.write_u32(123); // forbidden trailing arguments
            assert!(matches!(
                dispatch(&fixture.shared, &fixture.cred, NFSPROC3_WRITE, e.as_slice()),
                Err(RpcError::GarbageArgs)
            ));
            assert_eq!(std::fs::read(fixture.path.join("file")).unwrap(), b"old");
        }

        #[test]
        fn invalid_write_count_returns_wcc_without_mutation() {
            let fixture = Fixture::new();
            std::fs::write(fixture.path.join("file"), b"old").unwrap();
            let e = fixture.write_args(4);
            let bytes =
                dispatch(&fixture.shared, &fixture.cred, NFSPROC3_WRITE, e.as_slice()).unwrap();
            let mut d = Decoder::new(&bytes);
            assert_eq!(d.read_u32().unwrap(), NfsStatus::Inval.as_u32());
            let wcc = WccData::decode(&mut d).unwrap();
            d.finish().unwrap();
            assert_eq!(wcc.before.unwrap().size, 3);
            assert_eq!(wcc.after.unwrap().size, 3);
            assert_eq!(std::fs::read(fixture.path.join("file")).unwrap(), b"old");
        }

        #[test]
        fn readonly_create_returns_complete_failure_union() {
            let mut fixture = Fixture::new();
            fixture.shared.options.read_only = true;
            let mut e = Encoder::new();
            e.write_opaque(
                &fixture.shared.handle(fixture.shared.fs.root()).unwrap(),
                NFS3_FHSIZE,
            )
            .unwrap();
            e.write_string("new", MAX_NAME_BYTES).unwrap();
            e.write_u32(1);
            SetAttr::mode(0o600).encode(&mut e).unwrap();
            let bytes = dispatch(
                &fixture.shared,
                &fixture.cred,
                NFSPROC3_CREATE,
                e.as_slice(),
            )
            .unwrap();
            let mut d = Decoder::new(&bytes);
            assert_eq!(d.read_u32().unwrap(), NfsStatus::ReadOnlyFs.as_u32());
            WccData::decode(&mut d).unwrap();
            d.finish().unwrap();
            assert!(!fixture.path.join("new").exists());
        }

        #[test]
        fn directory_pages_respect_wire_limits_and_reject_changed_snapshot() {
            let fixture = Fixture::new();
            for name in ["a", "b", "c"] {
                std::fs::write(fixture.path.join(name), name).unwrap();
            }
            let root = fixture.shared.fs.root();
            let bytes = readdir(
                &fixture.shared,
                &fixture.cred,
                root,
                0,
                [0; 8],
                4096,
                256,
                true,
            )
            .unwrap();
            assert!(bytes.len() <= 256 + 4); // NFS status is outside READDIRPLUS3resok.
            let mut d = Decoder::new(&bytes);
            assert_eq!(d.read_u32().unwrap(), 0);
            decode_post_op_attr(&mut d).unwrap();
            let verifier: [u8; 8] = d.read_fixed_opaque(8).unwrap().try_into().unwrap();
            let entries = decode_dir_entries(&mut d, true).unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, "a");
            assert_eq!(
                entries[0].fileid,
                entries[0].attributes.as_ref().unwrap().fileid
            );
            assert!(!d.read_bool().unwrap());
            d.finish().unwrap();
            let continuation = entries[0].cookie;
            let next = readdir(
                &fixture.shared,
                &fixture.cred,
                root,
                continuation,
                verifier,
                4096,
                256,
                true,
            )
            .unwrap();
            let mut d = Decoder::new(&next);
            assert_eq!(d.read_u32().unwrap(), 0);
            decode_post_op_attr(&mut d).unwrap();
            d.read_fixed_opaque(8).unwrap();
            assert_eq!(decode_dir_entries(&mut d, true).unwrap()[0].name, "b");
            std::fs::write(fixture.path.join("d"), b"d").unwrap();
            assert_eq!(
                readdir(
                    &fixture.shared,
                    &fixture.cred,
                    root,
                    continuation,
                    verifier,
                    4096,
                    256,
                    true
                ),
                Err(NfsStatus::BadCookie)
            );
            assert_eq!(
                readdir(
                    &fixture.shared,
                    &fixture.cred,
                    root,
                    0,
                    [0; 8],
                    4096,
                    100,
                    true
                ),
                Err(NfsStatus::TooSmall)
            );
        }
    }
}
