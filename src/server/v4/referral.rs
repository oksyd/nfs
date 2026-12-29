//! NFSv4 location information for absent filesystems (RFC 8881 §11.4).
use super::*;

fn pathname(e: &mut Encoder, path: &str) -> NResult<()> {
    let parts = path.split('/').filter(|s| !s.is_empty());
    e.write_u32(parts.clone().count() as u32);
    for part in parts {
        enc(e.write_string(part, 255))?;
    }
    Ok(())
}

pub(super) fn moved(shared: &Shared, node: Node) -> bool {
    matches!(node,Node::Real(id) if shared.view.as_ref().is_some_and(|v|v.referral(id).is_some()))
}

pub(super) fn attrs(shared: &Shared, node: Node, requested: &Bitmap) -> NResult<Option<Fattr>> {
    let (Some(view), Node::Real(id)) = (&shared.view, node) else {
        return Ok(None);
    };
    let Some((path, location)) = view.referral(id) else {
        return Ok(None);
    };
    if !requested.contains(24) && !requested.contains(67) && !requested.contains(61) {
        return Err(Status::Moved);
    }
    let mut include = Vec::new();
    let mut e = Encoder::new();
    let fsid = view.fsid(id).map_err(nf)?;
    for attr in bitmap_attrs(requested) {
        match attr {
            8 => {
                e.write_u64(fsid);
                e.write_u64(0);
            }
            24 => {
                pathname(&mut e, path)?;
                e.write_u32(1);
                e.write_u32(1);
                enc(e.write_string(&location.server, 255))?;
                pathname(&mut e, &location.root)?;
            }
            55 if view.parent(id).map_err(nf)?.is_some() => e.write_u64(fsid),
            _ => continue,
        }
        include.push(attr);
    }
    Ok(Some(Fattr {
        attrmask: Bitmap::from_known_attrs(&include),
        attr_vals: e.into_bytes(),
    }))
}
