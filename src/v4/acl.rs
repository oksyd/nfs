//! NFSv4 ACL attributes and split discretionary/system ACLs (RFC 8881 §6).
use super::{
    Bitmap, FATTR4_ACL, FATTR4_DACL, FATTR4_SACL, Fattr, NFS4_OPAQUE_LIMIT, NfsAce, Status,
};
use crate::xdr::{Decoder, Encode, Encoder};
use crate::{Error, Result};

const MAX_ENTRIES: usize = 1024;

/// The flags and ordered ACEs of one NFSv4.1 discretionary or system ACL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NfsAcl {
    /// Bitwise combination of [`Self::AUTO_INHERIT`], [`Self::PROTECTED`]
    /// and [`Self::DEFAULTED`]. Use zero for an ACL with no inheritance flags.
    pub flags: u32,
    /// Access control entries in evaluation order. The server accepts up to
    /// 1024 entries per wire attribute, including combined legacy ACLs.
    pub entries: Vec<NfsAce>,
}
impl NfsAcl {
    /// Marks the ACL as participating in automatic inheritance.
    pub const AUTO_INHERIT: u32 = 1;
    /// Protects the ACL from changes inherited from its parent.
    pub const PROTECTED: u32 = 2;
    /// Indicates that the ACL came from a defaulting mechanism.
    pub const DEFAULTED: u32 = 4;
}

/// A consistent snapshot or atomic update of the two ACL components.
/// On update, `None` leaves a component unchanged. An empty [`NfsAcl`]
/// removes all entries in that component.
/// The legacy ACL attribute is mapped to their union, with the inherited ACE
/// flag cleared on reads. A legacy write replaces every supported component.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclAttributes {
    /// ALLOW and DENY entries, in evaluation order.
    pub dacl: Option<NfsAcl>,
    /// AUDIT and ALARM entries, in evaluation order.
    pub sacl: Option<NfsAcl>,
}

impl NfsAce {
    /// Allow the selected operations.
    pub const ALLOW: u32 = 0;
    /// Deny the selected operations.
    pub const DENY: u32 = 1;
    /// Record matching attempts in the audit log.
    pub const AUDIT: u32 = 2;
    /// Generate an alarm for matching attempts.
    pub const ALARM: u32 = 3;
    /// Interpret a named principal as a group.
    pub const IDENTIFIER_GROUP: u32 = 0x40;
    /// Mark an entry inherited from the parent in a DACL or SACL.
    pub const INHERITED: u32 = 0x80;
}

impl Encode for NfsAce {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.ace_type);
        encoder.write_u32(self.flag);
        encoder.write_u32(self.access_mask);
        encoder.write_string(&self.who, NFS4_OPAQUE_LIMIT)
    }
}

fn validate(entries: &[NfsAce], attr: u32, flags: u32) -> Result<()> {
    if flags & !7 != 0 {
        return Err(Error::Protocol("invalid NFSv4 ACL flags".into()));
    }
    for ace in entries {
        let audit = matches!(ace.ace_type, NfsAce::AUDIT | NfsAce::ALARM);
        if ace.ace_type > NfsAce::ALARM
            || (attr == FATTR4_DACL && audit)
            || (attr == FATTR4_SACL && !audit)
            || (attr == FATTR4_ACL && ace.flag & NfsAce::INHERITED != 0)
            || (!audit && ace.flag & 0x30 != 0)
            || ace.flag & !0xff != 0
            || ace.who.is_empty()
            || ace.who.contains('\0')
        {
            return Err(Error::Protocol(format!(
                "invalid ACE for NFSv4 attribute {attr}"
            )));
        }
    }
    Ok(())
}

// Trailing zero bitmap words are allowed. Extra attributes cannot be skipped
// because the individual values in fattr4 have no independent lengths.
fn check_mask(mask: &Bitmap, ids: &[u32]) -> Result<()> {
    let expected = Bitmap::from_known_attrs(ids);
    if mask
        .words()
        .iter()
        .enumerate()
        .any(|(i, word)| word & !expected.words().get(i).copied().unwrap_or(0) != 0)
    {
        return Err(Error::Protocol(
            "unexpected NFSv4 ACL response attributes".into(),
        ));
    }
    if ids.iter().any(|&id| !mask.contains(id)) {
        return Err(Error::nfsv4("GETATTR", Status::AttrNotSupp));
    }
    Ok(())
}

fn read_component(decoder: &mut Decoder<'_>, id: u32) -> Result<NfsAcl> {
    let flags = if id == FATTR4_ACL {
        0
    } else {
        decoder.read_u32()?
    };
    let entries = decoder.read_array::<NfsAce>(MAX_ENTRIES)?;
    validate(&entries, id, flags)?;
    Ok(NfsAcl { flags, entries })
}

pub(super) fn encode_components(dacl: Option<&NfsAcl>, sacl: Option<&NfsAcl>) -> Result<Fattr> {
    let mut ids = Vec::new();
    let mut encoder = Encoder::new();
    for (id, value) in [(FATTR4_DACL, dacl), (FATTR4_SACL, sacl)] {
        if let Some(acl) = value {
            ids.push(id);
            validate(&acl.entries, id, acl.flags)?;
            encoder.write_u32(acl.flags);
            encoder.write_array(&acl.entries, MAX_ENTRIES)?;
        }
    }
    Ok(Fattr {
        attrmask: Bitmap::from_known_attrs(&ids),
        attr_vals: encoder.into_bytes(),
    })
}

impl Fattr {
    /// Encodes an ordered legacy ACL for SETATTR, OPEN or CREATE.
    /// This format carries no inheritance flags on the ACL itself.
    ///
    /// # Errors
    ///
    /// Rejects invalid entry types or flags, invalid principals, and lists
    /// with more than 1024 entries.
    ///
    /// ```
    /// use nfs::v4::{Fattr, NfsAce};
    ///
    /// let acl = [NfsAce {
    ///     ace_type: NfsAce::ALLOW,
    ///     flag: 0,
    ///     access_mask: 1,
    ///     who: "OWNER@".into(),
    /// }];
    /// assert_eq!(Fattr::from_acl(&acl)?.parse_acl()?, acl);
    /// # Ok::<(), nfs::Error>(())
    /// ```
    pub fn from_acl(entries: &[NfsAce]) -> Result<Self> {
        validate(entries, FATTR4_ACL, 0)?;
        let mut encoder = Encoder::new();
        encoder.write_array(entries, MAX_ENTRIES)?;
        Ok(Self {
            attrmask: Bitmap::from_known_attrs(&[FATTR4_ACL]),
            attr_vals: encoder.into_bytes(),
        })
    }

    /// Decodes the legacy ACL attribute, preserving the order of all entries.
    ///
    /// # Errors
    ///
    /// Rejects a missing ACL, extra attributes or malformed values.
    pub fn parse_acl(&self) -> Result<Vec<NfsAce>> {
        Ok(self.parse_acl_component(FATTR4_ACL)?.entries)
    }

    /// Encodes the supplied NFSv4.1 or later ACL components in attribute order.
    /// A missing component leaves it untouched. An empty list clears it.
    ///
    /// # Errors
    ///
    /// Rejects incompatible entry types, invalid flags or principals, and
    /// lists with more than 1024 entries per component.
    pub fn from_acl_attributes(attrs: &AclAttributes) -> Result<Self> {
        encode_components(attrs.dacl.as_ref(), attrs.sacl.as_ref())
    }

    pub(super) fn parse_acl_component(&self, attr: u32) -> Result<NfsAcl> {
        check_mask(&self.attrmask, &[attr])?;
        let mut decoder = Decoder::new(&self.attr_vals);
        let result = read_component(&mut decoder, attr)?;
        decoder.finish()?;
        Ok(result)
    }

    /// Decodes one or both NFSv4.1 or later split ACL attributes.
    ///
    /// # Errors
    ///
    /// Rejects an empty attribute set, other attributes or malformed values.
    pub fn parse_acl_attributes(&self) -> Result<AclAttributes> {
        let dacl = self.attrmask.contains(FATTR4_DACL);
        let sacl = self.attrmask.contains(FATTR4_SACL);
        self.parse_acl_parts(match (dacl, sacl) {
            (true, true) => &[FATTR4_DACL, FATTR4_SACL],
            (true, false) => &[FATTR4_DACL],
            (false, true) => &[FATTR4_SACL],
            (false, false) => return Err(Error::nfsv4("GETATTR", Status::AttrNotSupp)),
        })
    }

    pub(super) fn parse_acl_parts(&self, requested: &[u32]) -> Result<AclAttributes> {
        check_mask(&self.attrmask, requested)?;
        let mut decoder = Decoder::new(&self.attr_vals);
        let mut attrs = AclAttributes::default();
        if requested.contains(&FATTR4_DACL) {
            attrs.dacl = Some(read_component(&mut decoder, FATTR4_DACL)?);
        }
        if requested.contains(&FATTR4_SACL) {
            attrs.sacl = Some(read_component(&mut decoder, FATTR4_SACL)?);
        }
        decoder.finish()?;
        Ok(attrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> NfsAce {
        NfsAce {
            ace_type: NfsAce::ALLOW,
            flag: 0,
            access_mask: 1,
            who: "alice@org".into(),
        }
    }

    #[test]
    fn strict_acl_attribute_decoding() {
        let encoded = Fattr::from_acl(&[entry()]).unwrap();
        for len in 0..encoded.attr_vals.len() {
            let mut truncated = encoded.clone();
            truncated.attr_vals.truncate(len);
            assert!(truncated.parse_acl().is_err());
        }
        let mut malformed = encoded.clone();
        malformed.attr_vals.extend_from_slice(&[0; 4]);
        assert!(malformed.parse_acl().is_err());
        let mut malformed = encoded;
        malformed.attrmask = Bitmap::from_known_attrs(&[FATTR4_ACL, FATTR4_DACL]);
        assert!(malformed.parse_acl().is_err());
        assert!(Fattr::empty().parse_acl().is_err());
        assert!(Fattr::empty().parse_acl_attributes().is_err());
        assert!(
            Fattr::from_acl(&[])
                .unwrap()
                .parse_acl()
                .unwrap()
                .is_empty()
        );

        let update = AclAttributes {
            dacl: None,
            sacl: Some(NfsAcl::default()),
        };
        let attrs = Fattr::from_acl_attributes(&update).unwrap();
        assert_eq!(attrs.parse_acl_attributes().unwrap(), update);
        assert!(matches!(
            attrs.parse_acl_parts(&[FATTR4_DACL, FATTR4_SACL]),
            Err(Error::NfsV4 {
                status: Status::AttrNotSupp,
                ..
            })
        ));
    }

    #[test]
    fn reject_unrepresentable_and_mismatched_entries() {
        assert!(Fattr::from_acl(&vec![entry(); MAX_ENTRIES + 1]).is_err());
        let mut bad = entry();
        bad.who = "a".repeat(NFS4_OPAQUE_LIMIT + 1);
        assert!(Fattr::from_acl(&[bad]).is_err());
        let mut dacl = NfsAcl {
            flags: 0,
            entries: vec![entry()],
        };
        assert!(encode_components(None, Some(&dacl)).is_err());
        dacl.entries[0].flag = NfsAce::INHERITED;
        assert!(Fattr::from_acl(&dacl.entries).is_err());
        assert!(encode_components(Some(&dacl), None).is_ok());
        dacl.flags = 8;
        assert!(encode_components(Some(&dacl), None).is_err());
        dacl.flags = 0;
        dacl.entries[0].ace_type = NfsAce::AUDIT;
        assert!(encode_components(Some(&dacl), None).is_err());
    }
}
