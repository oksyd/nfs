//! Durable client eligibility for NFSv4 restart reclaim (RFC 8881, 8.4).
//! A pending-reclaim marker is committed before serving a restarted instance.
//! A second crash before RECLAIM_COMPLETE therefore never resurrects unsafe
//! locks. Clients whose lease expired are removed durably before reuse.
use super::{Client, LEASE, MAX_CLIENTS, NResult, Status};
use crate::server::security::MAX_PRINCIPAL;
use crate::server::state::Directory;
use crate::xdr::{Decoder, Encoder};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const FILE: &str = "v4-recovery.xdr";
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Key {
    minor_version: u32,
    owner: Vec<u8>,
    uid: u32,
    principal: Option<String>,
    machine_mechanism: Option<Vec<u8>>,
    uses_ssv: bool,
    verifier: [u8; 8],
}
impl From<&Client> for Key {
    fn from(client: &Client) -> Self {
        Self {
            minor_version: u32::from(client.minor_version != 0),
            owner: client.owner.clone(),
            uid: client.uid,
            principal: client.principal.clone(),
            machine_mechanism: client.machine_mechanism.clone(),
            uses_ssv: client.uses_ssv(),
            verifier: client.verifier,
        }
    }
}
#[derive(Default)]
pub(super) struct Recovery {
    records: HashMap<Key, bool>,
    eligible: HashSet<Key>,
    revoked: HashSet<Key>,
    grace: Option<Instant>,
}
impl Recovery {
    pub fn grace_ended(&self) -> bool {
        self.grace
            .is_some_and(|deadline| Instant::now() >= deadline)
    }
    pub fn restore(directory: Option<&Directory>) -> crate::Result<Self> {
        let Some(directory) = directory else {
            return Ok(Self::default());
        };
        let Some(bytes) = directory.load(FILE, MAX_CLIENTS * (3072 + MAX_PRINCIPAL))? else {
            return Ok(Self::default());
        };
        let mut d = Decoder::new(&bytes);
        let magic = d.read_fixed_opaque(8)?;
        if !matches!(magic, b"NFS4REC1" | b"NFS4REC2" | b"NFS4REC3" | b"NFS4REC4") {
            return Err(crate::Error::Protocol(
                "invalid NFSv4 recovery state header".into(),
            ));
        }
        let count = d.read_u32()? as usize;
        if count > MAX_CLIENTS {
            return Err(crate::Error::Protocol(
                "too many NFSv4 recovery records".into(),
            ));
        }
        let mut records = HashMap::new();
        let mut eligible = HashSet::new();
        for _ in 0..count {
            let minor_version = if magic != b"NFS4REC1" {
                d.read_u32()?
            } else {
                1
            };
            if minor_version > 1 {
                return Err(crate::Error::Protocol(
                    "invalid NFSv4 recovery protocol class".into(),
                ));
            }
            let owner = d.read_opaque_vec(1024)?;
            let uid = d.read_u32()?;
            // Legacy records have no authenticated name. Never allow an
            // unrelated GSS principal to claim them by matching a local uid.
            let principal = if matches!(magic, b"NFS4REC3" | b"NFS4REC4") && d.read_bool()? {
                let name = d.read_string(MAX_PRINCIPAL)?;
                if name.is_empty() {
                    return Err(crate::Error::Protocol("empty recovery principal".into()));
                }
                Some(name)
            } else {
                None
            };
            let machine_mechanism = if magic == b"NFS4REC4" && d.read_bool()? {
                let oid = d.read_opaque_vec(1024)?;
                if oid.is_empty() || principal.is_none() || minor_version == 0 {
                    return Err(crate::Error::Protocol(
                        "invalid recovery machine credential".into(),
                    ));
                }
                Some(oid)
            } else {
                None
            };
            let uses_ssv = machine_mechanism.is_some() && d.read_bool()?;
            let mut verifier = [0; 8];
            verifier.copy_from_slice(d.read_fixed_opaque(8)?);
            let pending = d.read_bool()?;
            let key = Key {
                minor_version,
                owner,
                uid,
                principal,
                machine_mechanism,
                uses_ssv,
                verifier,
            };
            if !pending {
                eligible.insert(key.clone());
                records.insert(key, true);
            }
        }
        d.finish()?;
        let grace = if eligible.is_empty() {
            None
        } else {
            Some(Instant::now() + Duration::from_secs(LEASE.into()))
        };
        let value = Self {
            records,
            eligible,
            revoked: HashSet::new(),
            grace,
        };
        value.persist(directory, &value.records)?;
        Ok(value)
    }
    fn persist(&self, directory: &Directory, records: &HashMap<Key, bool>) -> crate::Result<()> {
        let mut e = Encoder::new();
        e.write_fixed_opaque(b"NFS4REC4");
        e.write_u32(records.len() as u32);
        for (key, pending) in records {
            e.write_u32(key.minor_version);
            e.write_opaque(&key.owner, 1024)?;
            e.write_u32(key.uid);
            e.write_bool(key.principal.is_some());
            if let Some(principal) = &key.principal {
                e.write_string(principal, MAX_PRINCIPAL)?;
            }
            e.write_bool(key.machine_mechanism.is_some());
            if let Some(oid) = &key.machine_mechanism {
                e.write_opaque(oid, 1024)?;
                e.write_bool(key.uses_ssv);
            }
            e.write_fixed_opaque(&key.verifier);
            e.write_bool(*pending);
        }
        directory.store(FILE, e.as_slice())?;
        Ok(())
    }
    pub fn expire(&mut self, directory: Option<&Directory>) -> NResult<()> {
        if self
            .grace
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            let keys: Vec<_> = self.eligible.iter().cloned().collect();
            self.forget(directory, &keys)?;
            self.grace = None;
        }
        Ok(())
    }
    pub fn in_grace(&self) -> bool {
        !self.eligible.is_empty() && self.grace.is_some_and(|deadline| Instant::now() < deadline)
    }
    pub fn check_reclaim(&self, client: &Client) -> NResult<()> {
        if !self.in_grace() || client.reclaimed {
            return Err(Status::NoGrace);
        }
        if !self.eligible.contains(&Key::from(client)) {
            return Err(Status::ReclaimBad);
        }
        Ok(())
    }
    pub fn grant(&mut self, directory: Option<&Directory>, client: &Client) -> NResult<()> {
        let Some(directory) = directory else {
            return Ok(());
        };
        let key = Key::from(client);
        if self.records.contains_key(&key) {
            return Ok(());
        }
        if self.records.len() >= MAX_CLIENTS {
            return Err(Status::Resource);
        }
        let mut next = self.records.clone();
        next.insert(key, false);
        self.persist(directory, &next).map_err(|_| Status::Io)?;
        self.records = next;
        Ok(())
    }
    pub fn revoke(&mut self, directory: Option<&Directory>, client: &Client) -> NResult<()> {
        let key = Key::from(client);
        if self.revoked.contains(&key) {
            return Ok(());
        }
        let mut next = self.records.clone();
        if let Some(pending) = next.get_mut(&key) {
            *pending = true;
        }
        if let Some(directory) = directory {
            self.persist(directory, &next).map_err(|_| Status::Io)?;
        }
        self.records = next;
        self.eligible.remove(&key);
        self.revoked.insert(key);
        Ok(())
    }
    pub fn complete(&mut self, directory: Option<&Directory>, key: Key) -> NResult<()> {
        let mut next = self.records.clone();
        if let Some(pending) = next.get_mut(&key)
            && !self.revoked.contains(&key)
        {
            *pending = false;
        }
        if let Some(directory) = directory {
            self.persist(directory, &next).map_err(|_| Status::Io)?;
        }
        self.records = next;
        self.eligible.remove(&key);
        Ok(())
    }
    pub fn forget(&mut self, directory: Option<&Directory>, keys: &[Key]) -> NResult<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut next = self.records.clone();
        for key in keys {
            next.remove(key);
        }
        if let Some(directory) = directory {
            self.persist(directory, &next).map_err(|_| Status::Io)?;
        }
        self.records = next;
        for key in keys {
            self.eligible.remove(key);
            self.revoked.remove(key);
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn client() -> Client {
        Client {
            minor_version: 1,
            owner: b"recovery-client".to_vec(),
            uid: 41,
            principal: None,
            service: None,
            machine_mechanism: None,
            #[cfg(feature = "ssv")]
            ssv: None,
            verifier: [5; 8],
            create_sequence: 0,
            create_identity: None,
            create_request: vec![],
            create_reply: vec![],
            renewed: Instant::now(),
            reclaimed: false,
        }
    }
    fn directory() -> (std::path::PathBuf, Directory) {
        let path = std::env::temp_dir().join(format!(
            "nfs-v4-recovery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let directory = Directory::open(&path).unwrap();
        (path, directory)
    }
    #[test]
    fn reclaim_after_restart_must_match_the_authenticated_principal() {
        let (path, directory) = directory();
        let mut original = client();
        original.principal = Some("first@EXAMPLE".into());
        let mut recovery = Recovery::default();
        recovery.grant(Some(&directory), &original).unwrap();
        let restored = Recovery::restore(Some(&directory)).unwrap();
        assert_eq!(restored.check_reclaim(&original), Ok(()));
        assert_eq!(restored.check_reclaim(&client()), Err(Status::ReclaimBad));
        let mut other = original.clone();
        other.principal = Some("second@EXAMPLE".into());
        assert_eq!(restored.check_reclaim(&other), Err(Status::ReclaimBad));
        for version in [1, 2] {
            let mut e = Encoder::new();
            e.write_fixed_opaque(if version == 1 {
                b"NFS4REC1"
            } else {
                b"NFS4REC2"
            });
            e.write_u32(1);
            if version == 2 {
                e.write_u32(1);
            }
            e.write_opaque(&original.owner, 1024).unwrap();
            e.write_u32(original.uid);
            e.write_fixed_opaque(&original.verifier);
            e.write_bool(false);
            directory.store(FILE, e.as_slice()).unwrap();
            let migrated = Recovery::restore(Some(&directory)).unwrap();
            assert_eq!(migrated.check_reclaim(&client()), Ok(()));
            assert_eq!(migrated.check_reclaim(&original), Err(Status::ReclaimBad));
        }
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn machine_credential_reclaim_requires_the_original_mechanism() {
        let (path, directory) = directory();
        let mut original = client();
        original.principal = Some("host@EXAMPLE".into());
        original.machine_mechanism = Some(vec![1, 2, 3]);
        let mut recovery = Recovery::default();
        recovery.grant(Some(&directory), &original).unwrap();
        let restored = Recovery::restore(Some(&directory)).unwrap();
        assert_eq!(restored.check_reclaim(&original), Ok(()));
        original.machine_mechanism = Some(vec![1, 2, 4]);
        assert_eq!(restored.check_reclaim(&original), Err(Status::ReclaimBad));
        original.machine_mechanism = None;
        assert_eq!(restored.check_reclaim(&original), Err(Status::ReclaimBad));
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn minor_zero_reclaim_is_independent_of_session_clients_with_same_identity() {
        let (path, directory) = directory();
        let session = client();
        let mut zero = session.clone();
        zero.minor_version = 0;
        assert_ne!(Key::from(&session), Key::from(&zero));
        let mut recovery = Recovery::default();
        recovery.grant(Some(&directory), &session).unwrap();
        recovery.grant(Some(&directory), &zero).unwrap();
        let mut recovery = Recovery::restore(Some(&directory)).unwrap();
        recovery
            .complete(Some(&directory), Key::from(&session))
            .unwrap();
        assert!(recovery.in_grace());
        assert_eq!(recovery.check_reclaim(&zero), Ok(()));
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn completed_client_can_reclaim_once_and_double_crash_is_fenced() {
        let (path, directory) = directory();
        let client = client();
        let mut first = Recovery::restore(Some(&directory)).unwrap();
        assert!(!first.in_grace());
        first.grant(Some(&directory), &client).unwrap();
        let second = Recovery::restore(Some(&directory)).unwrap();
        assert!(second.in_grace());
        assert_eq!(second.check_reclaim(&client), Ok(()));
        let third = Recovery::restore(Some(&directory)).unwrap();
        assert!(!third.in_grace());
        assert_eq!(third.check_reclaim(&client), Err(Status::NoGrace));
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn reclaim_complete_persists_and_expired_client_never_reclaims() {
        let (path, directory) = directory();
        let client = client();
        let key = Key::from(&client);
        let mut first = Recovery::restore(Some(&directory)).unwrap();
        first.grant(Some(&directory), &client).unwrap();
        let mut second = Recovery::restore(Some(&directory)).unwrap();
        second.complete(Some(&directory), key.clone()).unwrap();
        let mut third = Recovery::restore(Some(&directory)).unwrap();
        assert_eq!(third.check_reclaim(&client), Ok(()));
        third.forget(Some(&directory), &[key]).unwrap();
        assert!(!Recovery::restore(Some(&directory)).unwrap().in_grace());
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn grace_expiry_drops_unreclaimed_records_and_corruption_fails_closed() {
        let (path, directory) = directory();
        let client = client();
        let mut first = Recovery::restore(Some(&directory)).unwrap();
        first.grant(Some(&directory), &client).unwrap();
        let mut second = Recovery::restore(Some(&directory)).unwrap();
        second.grace = Some(Instant::now() - Duration::from_secs(1));
        second.expire(Some(&directory)).unwrap();
        assert!(second.records.is_empty());
        directory.store(FILE, b"garbage").unwrap();
        assert!(Recovery::restore(Some(&directory)).is_err());
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn revoked_client_cannot_regain_reclaim_eligibility_with_new_open_or_completion() {
        let (path, directory) = directory();
        let client = client();
        let mut recovery = Recovery::restore(Some(&directory)).unwrap();
        recovery.grant(Some(&directory), &client).unwrap();
        recovery.revoke(Some(&directory), &client).unwrap();
        recovery.grant(Some(&directory), &client).unwrap();
        recovery
            .complete(Some(&directory), Key::from(&client))
            .unwrap();
        assert!(!Recovery::restore(Some(&directory)).unwrap().in_grace());
        drop(directory);
        std::fs::remove_dir_all(path).unwrap();
    }
}
