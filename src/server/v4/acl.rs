//! NFSv4 ACL XDR, capability advertisement and split ACL rules (RFC 8881 §6).
use super::*;
use crate::v4::NfsAce;

pub(super) const ATTRS: [u32; 3] = [12, 58, 59];
const INHERITED: u32 = 0x80;
const MAX_ENTRIES: usize = 1024;

fn valid_ace(ace: &NfsAce, attr: u32, types: u32, directory: bool, inherit: bool) -> bool {
    if ace.ace_type > 3 || types & (1 << ace.ace_type) == 0 || ace.who.is_empty() {
        return false;
    }
    let audit = ace.ace_type >= 2;
    !(attr == 58 && audit
        || attr == 59 && !audit
        || !audit && ace.flag & 0x30 != 0
        || ace.flag & !0xff != 0
        || ace.flag & INHERITED != 0 && (attr == 12 || !inherit)
        || ace.flag & 0x0f != 0 && !directory
        || ace.flag & 0x0c != 0 && ace.flag & 3 == 0
        || ace.access_mask & !0x001f_01ff != 0)
}

pub(super) fn decode(
    d: &mut Decoder<'_>,
    id: u32,
    caps: AclCapabilities,
    directory: bool,
    acl: &mut AclAttributes,
) -> NResult<()> {
    let flags = if id == 12 {
        // A legacy writer does not know about automatic inheritance.
        if caps.automatic_inheritance {
            NfsAcl::PROTECTED
        } else {
            0
        }
    } else {
        d.read_u32().map_err(|_| Status::BadXdr)?
    };
    if flags & !7 != 0 {
        return Err(Status::AttrNotSupp);
    }
    if flags != 0 && !caps.automatic_inheritance {
        return Err(Status::NotSupported);
    }
    let entries = d
        .read_array::<NfsAce>(MAX_ENTRIES)
        .map_err(|_| Status::BadXdr)?;
    if !entries.iter().all(|ace| {
        valid_ace(
            ace,
            id,
            caps.ace_types,
            directory,
            caps.automatic_inheritance,
        )
    }) {
        return Err(Status::AttrNotSupp);
    }
    match id {
        12 => {
            let (access, audit) = entries.into_iter().partition(|ace| ace.ace_type < 2);
            if caps.ace_types & 3 != 0 {
                acl.dacl = Some(NfsAcl {
                    flags,
                    entries: access,
                });
            }
            if caps.ace_types & 12 != 0 {
                acl.sacl = Some(NfsAcl {
                    flags,
                    entries: audit,
                });
            }
        }
        58 => acl.dacl = Some(NfsAcl { flags, entries }),
        59 => acl.sacl = Some(NfsAcl { flags, entries }),
        _ => unreachable!(),
    }
    Ok(())
}

pub(super) fn snapshot(
    shared: &Shared,
    cred: &Credentials,
    node: Node,
    attrs: &[u32],
    caps: AclCapabilities,
    directory: bool,
) -> NResult<AclAttributes> {
    let dacl = attrs.contains(&58) || (attrs.contains(&12) && caps.ace_types & 3 != 0);
    let sacl = attrs.contains(&59) || (attrs.contains(&12) && caps.ace_types & 12 != 0);
    if !dacl && !sacl {
        return Ok(AclAttributes::default());
    }
    let Node::Real(id) = node else {
        return Err(Status::AttrNotSupp);
    };
    let mut result = shared
        .fs
        .get_acl_attributes(id, dacl, sacl, cred)
        .map_err(nf)?;
    for (requested, attr, component) in [(dacl, 58, &result.dacl), (sacl, 59, &result.sacl)] {
        if requested {
            let part = component.as_ref().ok_or(Status::ServerFault)?;
            if part.entries.len() > MAX_ENTRIES {
                return Err(Status::Resource);
            }
            if part.flags & !7 != 0
                || part.flags != 0 && !caps.automatic_inheritance
                || !part.entries.iter().all(|ace| {
                    valid_ace(
                        ace,
                        attr,
                        caps.ace_types,
                        directory,
                        caps.automatic_inheritance,
                    )
                })
            {
                return Err(Status::ServerFault);
            }
        } else if component.is_some() {
            // Do not expose an unrequested or unsupported component.
            return Err(Status::ServerFault);
        }
    }
    translate(shared, &mut result, |name, group| {
        let id = name.parse::<u32>().map_err(|_| Status::ServerFault)?;
        if id == u32::MAX {
            return Err(Status::ServerFault);
        }
        Ok(shared.options.owner_name(id, group))
    })?;
    Ok(result)
}

pub(super) fn to_backend(shared: &Shared, attrs: &mut AclAttributes) -> NResult<()> {
    translate(shared, attrs, |name, group| {
        Ok(shared.options.owner_id(name, group)?.to_string())
    })
}

fn translate(
    shared: &Shared,
    attrs: &mut AclAttributes,
    map: impl Fn(&str, bool) -> NResult<String>,
) -> NResult<()> {
    if shared.options.id_map.is_none() {
        return Ok(());
    }
    for part in [&mut attrs.dacl, &mut attrs.sacl].into_iter().flatten() {
        for ace in &mut part.entries {
            // RFC 8881 §6.2.1.5 special identifiers have no domain part.
            if !matches!(
                ace.who.as_str(),
                "OWNER@"
                    | "GROUP@"
                    | "EVERYONE@"
                    | "INTERACTIVE@"
                    | "NETWORK@"
                    | "DIALUP@"
                    | "BATCH@"
                    | "ANONYMOUS@"
                    | "AUTHENTICATED@"
                    | "SERVICE@"
            ) {
                ace.who = map(&ace.who, ace.flag & 0x40 != 0)?;
            }
        }
    }
    Ok(())
}

pub(super) fn encode(values: &mut Encoder, id: u32, acl: &AclAttributes) -> NResult<()> {
    let parts = match id {
        12 => [acl.dacl.as_ref(), acl.sacl.as_ref()],
        58 => [acl.dacl.as_ref(), None],
        59 => [acl.sacl.as_ref(), None],
        _ => unreachable!(),
    };
    if id != 12 {
        values.write_u32(parts[0].ok_or(Status::ServerFault)?.flags);
    }
    let count: usize = parts.iter().flatten().map(|part| part.entries.len()).sum();
    if count > MAX_ENTRIES {
        return Err(Status::Resource);
    }
    values.write_u32(count as u32);
    for ace in parts.into_iter().flatten().flat_map(|part| &part.entries) {
        values.write_u32(ace.ace_type);
        values.write_u32(if id == 12 {
            ace.flag & !INHERITED
        } else {
            ace.flag
        });
        values.write_u32(ace.access_mask);
        enc(values.write_string(&ace.who, 1024))?;
        if values.as_slice().len() > MAX_ATTRIBUTE_BYTES {
            return Err(Status::Resource);
        }
    }
    Ok(())
}
