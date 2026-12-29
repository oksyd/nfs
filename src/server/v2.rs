//! NFSv2 (RFC 1094). Fixed-size handles use the server's volatile token
//! registry. Neither a padded native handle nor a truncated one is accepted.
use super::{CreateKind, CreateMode, Credentials, FsResult, RpcError, ServerBuilder, Shared};
use crate::v3::{FileAttr, FileType, NfsStatus as S, NfsTime, SetAttr, SetTime};
use crate::xdr::{Decoder, Encoder};

const MAX: u32 = 8192;

impl ServerBuilder {
    /// Enables legacy NFSv2 and MOUNT v1 on the NFS listener, including
    /// UDP when configured. Disabled by default. Handles expire on restart,
    /// even with a persistent v3/v4 backend. Each transfer is limited to
    /// 8192 bytes and file lengths are limited to 32 bits.
    pub fn nfsv2(mut self, enabled: bool) -> Self {
        self.options.nfsv2 = enabled;
        self
    }
}

pub(super) fn handle(shared: &Shared, id: u64) -> FsResult<[u8; 32]> {
    let mut h = [0; 32];
    h[..8].copy_from_slice(b"NFS2FH01");
    h[8..].copy_from_slice(&shared.volatile_handle(id)?);
    Ok(h)
}
fn node(s: &Shared, h: &[u8]) -> FsResult<u64> {
    if &h[..8] != b"NFS2FH01" {
        return Err(S::Stale);
    }
    s.volatile_node(&h[8..])
}

fn time(d: &mut Decoder<'_>) -> Result<SetTime, RpcError> {
    let seconds = d.read_u32()?;
    let micros = d.read_u32()?;
    Ok(match (seconds, micros) {
        (u32::MAX, u32::MAX) => SetTime::DontChange,
        (_, 1_000_000) => SetTime::ServerTime,
        (_, 0..1_000_000) => SetTime::ClientTime(NfsTime {
            seconds,
            nseconds: micros * 1000,
        }),
        _ => return Err(RpcError::GarbageArgs),
    })
}
fn attrs(d: &mut Decoder<'_>) -> Result<SetAttr, RpcError> {
    let field = |v: u32| (v != u32::MAX).then_some(v);
    Ok(SetAttr {
        mode: field(d.read_u32()?).map(|v| v & 0o7777),
        uid: field(d.read_u32()?),
        gid: field(d.read_u32()?),
        size: field(d.read_u32()?).map(u64::from),
        atime: time(d)?,
        mtime: time(d)?,
    })
}
fn attr(e: &mut Encoder, a: &FileAttr) -> FsResult<()> {
    let (kind, bits) = match a.file_type {
        FileType::Regular => (1, 0o100000),
        FileType::Directory => (2, 0o040000),
        FileType::BlockDevice => (3, 0o060000),
        FileType::CharacterDevice => (4, 0o020000),
        FileType::Symlink => (5, 0o120000),
        FileType::Socket => (6, 0o140000),
        FileType::Fifo => (4, 0o010000),
    };
    let rdev = if a.file_type == FileType::Fifo {
        u32::MAX
    } else {
        (a.rdev.specdata1 << 8) | (a.rdev.specdata2 & 255)
    };
    for n in [
        kind,
        bits | (a.mode & 0o7777),
        a.nlink,
        a.uid,
        a.gid,
        u32::try_from(a.size).map_err(|_| S::Fbig)?,
        4096,
        rdev,
        a.used.div_ceil(512).min(u32::MAX.into()) as u32,
        a.fsid as u32,
        a.fileid as u32,
    ] {
        e.write_u32(n);
    }
    for t in [a.atime, a.mtime, a.ctime] {
        e.write_u32(t.seconds);
        e.write_u32(t.nseconds / 1000);
    }
    Ok(())
}

fn listing(
    s: &Shared,
    cred: &Credentials,
    id: u64,
    start: u32,
    limit: u32,
    e: &mut Encoder,
) -> FsResult<()> {
    let mut entries = s.fs.readdir(id, cred)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let start = start as usize;
    if start > entries.len() || limit < 8 {
        return Err(S::Io);
    }
    let mut eof = true;
    for (index, entry) in entries.iter().enumerate().skip(start) {
        let count = crate::path::name_bytes(&entry.name)
            .map_err(|_| S::Io)?
            .len();
        if e.len() + 16 + count.next_multiple_of(4) + 8 > limit as usize {
            if start == index {
                return Err(S::Io);
            }
            eof = false;
            break;
        }
        let a = s.fs.getattr(entry.id, cred)?;
        e.write_bool(true);
        e.write_u32(a.fileid as u32);
        e.write_name(&entry.name, 255).map_err(|_| S::Io)?;
        e.write_u32(u32::try_from(index + 1).map_err(|_| S::Io)?);
    }
    e.write_bool(false);
    e.write_bool(eof);
    Ok(())
}

pub(super) fn dispatch(
    s: &Shared,
    cred: &Credentials,
    op: u32,
    args: &[u8],
) -> Result<Vec<u8>, RpcError> {
    let mut d = Decoder::new(args);
    if matches!(op, 0 | 3 | 7) {
        d.finish()?;
        return Ok(Vec::new());
    }
    if op > 17 {
        return Err(RpcError::ProcedureUnavailable);
    }
    let max = MAX.min(s.options.max_io_size);
    let h = d.read_fixed_opaque(32)?;
    let name = if matches!(op,4|9..=11|13..=15) {
        d.read_name(255)?
    } else {
        String::new()
    };
    let target = if matches!(op, 11 | 12) {
        Some((d.read_fixed_opaque(32)?, d.read_name(255)?))
    } else {
        None
    };
    let link = if op == 13 {
        d.read_path(1024)?
    } else {
        String::new()
    };
    let set = if matches!(op, 2 | 9 | 13 | 14) {
        attrs(&mut d)?
    } else {
        SetAttr::default()
    };
    if op == 8 {
        d.read_u32()?;
    }
    let offset = if matches!(op, 6 | 8 | 16) {
        d.read_u32()?
    } else {
        0
    };
    let count = if matches!(op, 6 | 8 | 16) {
        d.read_u32()?
    } else {
        0
    };
    if op == 6 {
        d.read_u32()?;
    }
    let data = if op == 8 {
        d.read_opaque(MAX as usize)?
    } else {
        &[]
    };
    d.finish()?;
    let mut e = Encoder::new();
    let result = (|| -> FsResult<()> {
        let _guard = super::v4::v3_guard(s, op).map_err(|_| S::Io)?;
        let id = node(s, h)?;
        let fs = &s.fs;
        if matches!(op, 2 | 8..=15) && s.readonly(id) {
            return Err(S::ReadOnlyFs);
        }
        if op != 4 && matches!(name.as_str(), "." | "..") {
            return Err(S::Access);
        }
        match op {
            1 => attr(&mut e, &fs.getattr(id, cred)?)?,
            2 => {
                fs.setattr(id, &set, None, cred)?;
                attr(&mut e, &fs.getattr(id, cred)?)?;
            }
            4 | 9 | 14 => {
                let child = match op {
                    4 => fs.lookup(id, &name, cred)?,
                    9 => fs.create(
                        id,
                        &name,
                        CreateKind::File,
                        &set,
                        CreateMode::Unchecked,
                        cred,
                    )?,
                    _ => fs.create(
                        id,
                        &name,
                        CreateKind::Directory,
                        &set,
                        CreateMode::Guarded,
                        cred,
                    )?,
                };
                e.write_fixed_opaque(&handle(s, child)?);
                attr(&mut e, &fs.getattr(child, cred)?)?;
            }
            5 => e
                .write_path(&fs.readlink(id, cred)?, 1024)
                .map_err(|_| S::NameTooLong)?,
            6 => {
                let request = count.min(max);
                let (bytes, _) = fs.read(id, offset.into(), request, cred)?;
                if bytes.len() > request as usize {
                    return Err(S::Io);
                }
                attr(&mut e, &fs.getattr(id, cred)?)?;
                e.write_opaque(&bytes, MAX as usize).map_err(|_| S::Io)?;
                s.io(false, bytes.len());
            }
            8 => {
                if data.len() > max as usize || offset.checked_add(data.len() as u32).is_none() {
                    return Err(S::Fbig);
                }
                let written = fs.write(id, offset.into(), data, cred)?;
                if written as usize != data.len() {
                    return Err(S::Io);
                }
                s.io(true, data.len());
                attr(&mut e, &fs.getattr(id, cred)?)?;
            }
            10 | 15 => fs.remove(id, &name, op == 15, cred)?,
            11 | 12 => {
                let (dir, new_name) = target.ok_or(S::Io)?;
                if matches!(new_name.as_str(), "." | "..") {
                    return Err(S::Access);
                }
                let to = node(s, dir)?;
                if s.readonly(to) {
                    return Err(S::ReadOnlyFs);
                }
                if op == 11 {
                    fs.rename(id, &name, to, &new_name, cred)?;
                } else {
                    fs.link(id, to, &new_name, cred)?;
                }
            }
            13 => {
                fs.create(
                    id,
                    &name,
                    CreateKind::Symlink(link),
                    &set,
                    CreateMode::Guarded,
                    cred,
                )?;
            }
            16 => listing(s, cred, id, offset, count.min(MAX), &mut e)?,
            17 => {
                let stat = fs.fsstat(id, cred)?;
                e.write_u32(max);
                e.write_u32(4096);
                for n in [stat.total_bytes, stat.free_bytes, stat.available_bytes] {
                    e.write_u32((n / 4096).min(u32::MAX.into()) as u32);
                }
            }
            _ => return Err(S::Io),
        }
        Ok(())
    })();
    let mut reply = Encoder::new();
    match result {
        Ok(()) => {
            reply.write_u32(0);
            reply.write_fixed_opaque(e.as_slice());
        }
        Err(status) => reply.write_u32(match status {
            S::BadHandle | S::Stale => 70,
            S::Perm
            | S::NoEnt
            | S::Io
            | S::Nxio
            | S::Access
            | S::Exist
            | S::Nodev
            | S::NotDir
            | S::IsDir
            | S::Fbig
            | S::NoSpc
            | S::ReadOnlyFs
            | S::NameTooLong
            | S::NotEmpty
            | S::Dquot => status.as_u32(),
            _ => 5,
        }),
    }
    Ok(reply.into_bytes())
}
