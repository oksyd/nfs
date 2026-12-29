//! NFSACL v3 has two counts per list. GETACL can request counts alone.
use super::*;
use crate::v3::FileAttr;
use crate::xdr::{Decoder, Encoder};

pub(crate) const ACCESS: u32 = 1;
pub(crate) const DEFAULT: u32 = 4;
#[cfg(any(feature = "blocking", feature = "tokio", feature = "server"))]
pub(crate) const FLAGS: u32 = 15;
const DEFAULT_TAG: u32 = 0x1000;

pub(crate) fn put(e: &mut Encoder, acl: Option<&PosixAcl>, attr: &FileAttr, mask: u32, flag: u32) {
    let count = if mask & (flag | flag << 1) == 0 {
        0
    } else {
        acl.map_or(0, |a| 4 + (a.users.len() + a.groups.len()) as u32)
    };
    e.write_u32(count);
    if count == 0 || mask & flag == 0 {
        e.write_u32(0);
        return;
    }
    e.write_u32(count);
    let mut a = acl.unwrap().clone();
    // Solaris requires a mask even for a three-entry mode ACL.
    a.mask.get_or_insert(a.group);
    for (tag, id, p) in a.entries() {
        e.write_u32(u32::from(tag) | if flag == DEFAULT { DEFAULT_TAG } else { 0 });
        e.write_u32(match tag {
            1 => attr.uid,
            4 => attr.gid,
            2 | 8 => id,
            _ => 0,
        });
        e.write_u32(u32::from(p));
    }
}

pub(crate) fn get(d: &mut Decoder<'_>, mask: u32, flag: u32) -> Result<Option<PosixAcl>> {
    let count = d.read_u32()?;
    let n = d.read_u32()?;
    if count > MAX_ENTRIES as u32
        || n != if mask & flag != 0 { count } else { 0 }
        || (mask & (flag | flag << 1) == 0 && count != 0)
    {
        return Err(invalid());
    }
    if n == 0 {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let raw = d.read_u32()?;
        let id = d.read_u32()?;
        let perms = d.read_u32()?;
        let tag = raw & !DEFAULT_TAG;
        if (raw & DEFAULT_TAG != 0) != (flag == DEFAULT) || tag > 32 || perms > 7 {
            return Err(invalid());
        }
        entries.push((tag as u16, id, perms as u8));
    }
    let mut list = PosixAcl::from_entries(entries)?;
    if list.mask == Some(list.group) && list.users.is_empty() && list.groups.is_empty() {
        list.mask = None;
    }
    Ok(Some(list))
}

#[cfg(any(feature = "blocking", feature = "tokio"))]
mod client {
    use super::*;
    use crate::v3::FileHandle;
    use crate::v3::proto::{decode_post_op_attr, require_ok};
    use crate::xdr::Encode;

    pub(crate) struct Call<'a> {
        pub handle: &'a FileHandle,
        pub attr: &'a FileAttr,
        pub update: Option<&'a PosixAcls>,
    }
    impl Call<'_> {
        pub fn procedure(&self) -> u32 {
            if self.update.is_some() { 2 } else { 1 }
        }
        fn mask(&self) -> u32 {
            let flags = if self.attr.is_dir() {
                ACCESS | DEFAULT
            } else {
                ACCESS
            };
            if self.update.is_some() {
                flags
            } else {
                flags | flags << 1
            }
        }
        pub fn validate(&self) -> Result<()> {
            if let Some(update) = self.update {
                update.access.validate()?;
                if let Some(default) = &update.default_acl {
                    if !self.attr.is_dir() {
                        return Err(invalid());
                    }
                    default.validate()?;
                }
            }
            Ok(())
        }
        pub fn reply(&self, payload: &[u8]) -> Result<Option<PosixAcls>> {
            let mut d = Decoder::new(payload);
            require_ok(
                &mut d,
                if self.update.is_some() {
                    "SETACL"
                } else {
                    "GETACL"
                },
            )?;
            decode_post_op_attr(&mut d)?;
            if self.update.is_some() {
                d.finish()?;
                return Ok(None);
            }
            let mask = d.read_u32()?;
            if mask & !FLAGS != 0 || mask & self.mask() != self.mask() {
                return Err(invalid());
            }
            let access = get(&mut d, mask, ACCESS)?.ok_or_else(invalid)?;
            let default_acl = get(&mut d, mask, DEFAULT)?;
            d.finish()?;
            if !self.attr.is_dir() && default_acl.is_some() {
                return Err(invalid());
            }
            Ok(Some(PosixAcls {
                access,
                default_acl,
            }))
        }
    }
    impl Encode for Call<'_> {
        fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
            self.handle.encode(e)?;
            e.write_u32(self.mask());
            if let Some(update) = self.update {
                put(e, Some(&update.access), self.attr, self.mask(), ACCESS);
                put(
                    e,
                    update.default_acl.as_ref(),
                    self.attr,
                    self.mask(),
                    DEFAULT,
                );
            }
            Ok(())
        }
    }
}
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub(crate) use client::Call;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v3::FileType;
    use crate::xdr::Decode;

    #[test]
    fn count_only_and_minimal_solaris_mask() -> Result<()> {
        let mut attributes = [0u8; 84];
        attributes[3] = 1;
        let mut attr = FileAttr::decode(&mut Decoder::new(&attributes))?;
        assert_eq!(attr.file_type, FileType::Regular);
        attr.uid = 57;
        attr.gid = 95;
        let acl = PosixAcl::from_mode(0o754);
        let mut e = Encoder::new();
        put(&mut e, Some(&acl), &attr, 2, ACCESS);
        assert_eq!(e.as_slice(), [0, 0, 0, 4, 0, 0, 0, 0]);
        put(&mut e, Some(&acl), &attr, DEFAULT, DEFAULT);
        let mut d = Decoder::new(e.as_slice());
        assert_eq!(get(&mut d, 2, ACCESS)?, None);
        assert_eq!(get(&mut d, DEFAULT, DEFAULT)?, Some(acl));
        d.finish()?;
        let words: Vec<_> = e.as_slice()[8..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_be_bytes(*b))
            .collect();
        assert_eq!(
            words,
            [
                4, 4, 0x1001, 57, 7, 0x1004, 95, 5, 0x1010, 0, 5, 0x1020, 0, 4
            ]
        );
        Ok(())
    }
    #[test]
    fn rejects_duplicates_missing_masks_bad_tags_and_counts() {
        for words in [
            vec![1025, 1025],
            vec![3, 4],
            vec![3, 3, 1, 0, 7, 1, 0, 6, 32, 0, 1],
            vec![3, 3, 1, 0, 7, 4, 0, 8, 32, 0, 1],
            vec![3, 3, 1, 0, 7, 4, 0, 4, 0x1020, 0, 1],
            vec![4, 4, 1, 0, 7, 2, 1, 4, 4, 0, 4, 32, 0, 1],
        ] {
            let bytes = words
                .into_iter()
                .flat_map(u32::to_be_bytes)
                .collect::<Vec<_>>();
            assert!(get(&mut Decoder::new(&bytes), ACCESS, ACCESS).is_err());
        }
    }
}
