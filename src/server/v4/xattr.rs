//! RFC 8276 user attributes. All operations execute against the metadata backend.
use super::*;
use crate::v4::{
    ACCESS4_XALIST, ACCESS4_XAREAD, ACCESS4_XAWRITE, NFS4_OPAQUE_LIMIT, SetXattrOption,
};

const VALUE_LIMIT: usize = 65_536;
const PAGE_LIMIT: usize = 65_536;
pub(super) const ACCESS_MASK: u32 = ACCESS4_XALIST | ACCESS4_XAREAD | ACCESS4_XAWRITE;

pub(super) enum Args {
    Get(Vec<u8>),
    Set(u32, Vec<u8>, Vec<u8>),
    List(u64, u32),
    Remove(Vec<u8>),
}

pub(super) fn parse(code: u32, d: &mut Decoder<'_>) -> Result<Args, RpcError> {
    let limit = crate::server::MAX_RECORD_SIZE;
    Ok(match code {
        72 => Args::Get(d.read_opaque_vec(limit)?),
        73 => Args::Set(
            d.read_u32()?,
            d.read_opaque_vec(limit)?,
            d.read_opaque_vec(limit)?,
        ),
        74 => Args::List(d.read_u64()?, d.read_u32()?),
        75 => Args::Remove(d.read_opaque_vec(limit)?),
        _ => return Err(RpcError::GarbageArgs),
    })
}

pub(super) fn reply_budget(args: &Args) -> usize {
    match args {
        Args::Get(_) => VALUE_LIMIT + 12,
        Args::List(_, max_count) => PAGE_LIMIT.min(*max_count as usize) + 8,
        Args::Remove(_) | Args::Set(..) => 28,
    }
}

pub(super) fn access(
    shared: &Shared,
    cred: &Credentials,
    context: &Context,
    requested: u32,
) -> NResult<(u32, u32)> {
    let requested = requested & ACCESS_MASK;
    if context.minor_version < 2 || requested == 0 {
        return Ok((0, 0));
    }
    let Node::Real(id) = context.node()? else {
        return Ok((0, 0));
    };
    if !shared.fs.supports_xattrs(id, cred).map_err(nf)? {
        return Ok((0, 0));
    }
    let mut allowed = 0;
    if requested & (ACCESS4_XAREAD | ACCESS4_XALIST) != 0
        && shared.fs.check_xattr_access(id, cred, false).is_ok()
    {
        allowed |= ACCESS4_XAREAD | ACCESS4_XALIST;
    }
    if requested & ACCESS4_XAWRITE != 0
        && !shared.readonly(id)
        && shared.fs.check_xattr_access(id, cred, true).is_ok()
    {
        allowed |= ACCESS4_XAWRITE;
    }
    Ok((requested, requested & allowed))
}

fn valid_key(name: &[u8]) -> NResult<()> {
    if name.is_empty() || name.contains(&0) {
        return Err(Status::Inval);
    }
    if name.len() > NFS4_OPAQUE_LIMIT {
        return Err(Status::NameTooLong);
    }
    Ok(())
}

fn status(error: NfsStatus) -> Status {
    match error {
        NfsStatus::NoEnt => Status::NoXattr,
        NfsStatus::Fbig => Status::XattrTooBig,
        other => nf(other),
    }
}

pub(super) fn execute(
    shared: &Shared,
    cred: &Credentials,
    context: &Context,
    args: &Args,
    e: &mut Encoder,
) -> NResult<()> {
    let node = context.node()?;
    let Node::Real(id) = node else {
        return Err(Status::NotSupported);
    };
    let attr = attributes(shared, cred, node)?;
    if !attr.is_file() && !attr.is_dir() {
        return Err(Status::WrongType);
    }
    if !shared.fs.supports_xattrs(id, cred).map_err(nf)? {
        return Err(Status::NotSupported);
    }
    let write = matches!(args, Args::Set(..) | Args::Remove(_));
    if write {
        writable(shared, context)?;
    }
    shared.fs.check_xattr_access(id, cred, write).map_err(nf)?;
    match args {
        Args::Get(key) => {
            valid_key(key)?;
            let bytes = shared.fs.get_xattr(id, key, cred).map_err(status)?;
            if bytes.len() > VALUE_LIMIT {
                return Err(Status::RepTooBig);
            }
            enc(e.write_opaque(&bytes, VALUE_LIMIT))?;
        }
        Args::List(cookie, max_count) => {
            let names = shared.fs.list_xattrs(id, cred).map_err(status)?;
            list(names, *cookie, *max_count, e)?;
        }
        Args::Set(raw, key, value) => {
            valid_key(key)?;
            let option = match raw {
                0 => SetXattrOption::Either,
                1 => SetXattrOption::Create,
                2 => SetXattrOption::Replace,
                _ => return Err(Status::Inval),
            };
            if value.len() > VALUE_LIMIT {
                return Err(Status::XattrTooBig);
            }
            shared
                .fs
                .set_xattr(id, key, value, option, cred)
                .map_err(status)?;
        }
        Args::Remove(key) => {
            valid_key(key)?;
            shared.fs.remove_xattr(id, key, cred).map_err(status)?;
        }
    }
    if write {
        change_info(e, change(&attr), change_of(shared, cred, node)?);
    }
    Ok(())
}

fn list(mut names: Vec<Vec<u8>>, cookie: u64, max_count: u32, e: &mut Encoder) -> NResult<()> {
    names.sort_unstable();
    let start = usize::try_from(cookie).map_err(|_| Status::Inval)?;
    if start > names.len() {
        return Err(Status::Inval);
    }
    // LISTXATTRS4resok contains an eight-byte cookie, a count and an EOF flag.
    let budget = PAGE_LIMIT.min(max_count as usize);
    let mut size = 16;
    let mut end = start;
    for key in &names[start..] {
        valid_key(key)?;
        size += 4 + key.len().next_multiple_of(4);
        if size > budget {
            break;
        }
        end += 1;
    }
    if budget < 16 || (start == end && end < names.len()) {
        return Err(Status::TooSmall);
    }
    e.write_u64(end as u64);
    e.write_u32((end - start) as u32);
    for key in &names[start..end] {
        enc(e.write_opaque(key, NFS4_OPAQUE_LIMIT))?;
    }
    e.write_bool(end == names.len());
    Ok(())
}
