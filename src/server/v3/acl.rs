//! NFSACL v3 over the authenticated RPC peer and current export view.

use super::*;
use crate::v3::acl::wire::{ACCESS, DEFAULT, FLAGS, get, put};

pub(in crate::server) fn dispatch(
    shared: &Shared,
    cred: &Credentials,
    procedure: u32,
    args: &[u8],
) -> Result<Vec<u8>, RpcError> {
    let mut d = Decoder::new(args);
    match procedure {
        0 => {
            d.finish()?;
            return Ok(Vec::new());
        }
        1 | 2 => {}
        _ => return Err(RpcError::ProcedureUnavailable),
    }
    let id = node(shared, &mut d)?;
    let mask = d.read_u32()?;
    let mut e = Encoder::new();
    let Ok(_guard) = crate::server::v4::v3_guard(shared, procedure) else {
        e.write_u32(NfsStatus::Jukebox.as_u32());
        e.write_bool(false);
        return Ok(e.into_bytes());
    };
    let result = (|| {
        if mask & !FLAGS != 0 {
            return Err(NfsStatus::Inval);
        }
        let id = id?;
        if procedure == 1 {
            d.finish().map_err(|_| NfsStatus::Inval)?;
            let acls = shared.fs.get_posix_acl(id, cred)?;
            acls.access
                .validate()
                .map_err(|_| NfsStatus::NotSupported)?;
            if let Some(default) = &acls.default_acl {
                default.validate().map_err(|_| NfsStatus::NotSupported)?;
            }
            Ok(Some(acls))
        } else {
            if mask & (ACCESS | DEFAULT) == 0 {
                return Err(NfsStatus::Inval);
            }
            let access = get(&mut d, mask, ACCESS).map_err(|_| NfsStatus::Inval)?;
            let default = get(&mut d, mask, DEFAULT).map_err(|_| NfsStatus::Inval)?;
            d.finish().map_err(|_| NfsStatus::Inval)?;
            writable(shared)?;
            shared.fs.set_posix_acl(
                id,
                (mask & ACCESS != 0).then_some(access.as_ref()),
                (mask & DEFAULT != 0).then_some(default.as_ref()),
                cred,
            )?;
            Ok(None)
        }
    })();
    let attr = optional_attributes(shared, &id, cred);
    let result = match (result, &attr) {
        (Ok(Some(_)), None) => Err(NfsStatus::Stale),
        (other, _) => other,
    };
    status(&mut e, &result);
    post_attributes(&mut e, attr.as_ref())?;
    if let (Ok(Some(acls)), Some(attr)) = (result, attr) {
        e.write_u32(mask);
        put(&mut e, Some(&acls.access), &attr, mask, ACCESS);
        put(&mut e, acls.default_acl.as_ref(), &attr, mask, DEFAULT);
    }
    Ok(e.into_bytes())
}
