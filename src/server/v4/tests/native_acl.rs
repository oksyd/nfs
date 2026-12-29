//! A test backend observing the native ACL boundary. Local storage supplies
//! file handles only. The mock does not implement a production audit engine.
use super::*;
use crate::server::{
    ClientRule, DirectoryEntry, Export, ExportPolicy, FileSystem, FsResult, NodeId,
};
use crate::v3::FsStat;
use p::Operation as Op;

struct Mock {
    fs: Arc<dyn FileSystem>,
    records: Mutex<HashMap<NodeId, AclAttributes>>,
}
impl FileSystem for Mock {
    fn acl_capabilities(&self, _: NodeId, _: &Credentials) -> FsResult<AclCapabilities> {
        Ok(AclCapabilities {
            ace_types: 15,
            automatic_inheritance: true,
            create: true,
            symlinks: false,
        })
    }
    fn supports_exclusive_create(&self) -> bool {
        true
    }
    fn get_acl_attributes(
        &self,
        id: NodeId,
        dacl: bool,
        sacl: bool,
        cred: &Credentials,
    ) -> FsResult<AclAttributes> {
        if sacl && cred.uid != 0 {
            return Err(NfsStatus::Access);
        }
        let mut records = self.records.lock().unwrap();
        let old = records.entry(id).or_default();
        Ok(AclAttributes {
            dacl: dacl.then(|| old.dacl.clone().unwrap_or_default()),
            sacl: sacl.then(|| old.sacl.clone().unwrap_or_default()),
        })
    }
    fn set_acl_attributes(
        &self,
        id: NodeId,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<()> {
        if acl.sacl.is_some() && cred.uid != 0 {
            return Err(NfsStatus::Access);
        }
        let mut records = self.records.lock().unwrap();
        let old = records.entry(id).or_default();
        if acl.dacl.is_some() {
            old.dacl.clone_from(&acl.dacl);
        }
        if acl.sacl.is_some() {
            old.sacl.clone_from(&acl.sacl);
        }
        Ok(())
    }
    fn create_with_acl_attributes(
        &self,
        dir: NodeId,
        name: &str,
        kind: CreateKind,
        attrs: &SetAttr,
        mode: CreateMode,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<NodeId> {
        let child = self.fs.create(dir, name, kind, attrs, mode, cred)?;
        self.records.lock().unwrap().insert(child, acl.clone());
        Ok(child)
    }
    fn create_open_with_acl_attributes(
        &self,
        dir: NodeId,
        name: &str,
        attrs: &SetAttr,
        mode: CreateMode,
        read: bool,
        write: bool,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<(NodeId, Arc<dyn OpenedFile>)> {
        let (child, file) = self
            .fs
            .create_open(dir, name, attrs, mode, read, write, cred)?;
        self.records
            .lock()
            .unwrap()
            .entry(child)
            .or_insert_with(|| acl.clone());
        Ok((child, file))
    }
    fn root(&self) -> NodeId {
        self.fs.root()
    }
    fn getattr(&self, id: NodeId, c: &Credentials) -> FsResult<FileAttr> {
        self.fs.getattr(id, c)
    }
    fn lookup(&self, id: NodeId, name: &str, c: &Credentials) -> FsResult<NodeId> {
        self.fs.lookup(id, name, c)
    }
    fn setattr(
        &self,
        id: NodeId,
        a: &SetAttr,
        g: Option<NfsTime>,
        c: &Credentials,
    ) -> FsResult<()> {
        self.fs.setattr(id, a, g, c)
    }
    fn readdir(&self, id: NodeId, c: &Credentials) -> FsResult<Vec<DirectoryEntry>> {
        self.fs.readdir(id, c)
    }
    fn fsstat(&self, id: NodeId, c: &Credentials) -> FsResult<FsStat> {
        self.fs.fsstat(id, c)
    }
    fn readlink(&self, id: NodeId, c: &Credentials) -> FsResult<String> {
        self.fs.readlink(id, c)
    }
    fn create(
        &self,
        dir: NodeId,
        name: &str,
        kind: CreateKind,
        attrs: &SetAttr,
        mode: CreateMode,
        cred: &Credentials,
    ) -> FsResult<NodeId> {
        self.fs.create(dir, name, kind, attrs, mode, cred)
    }
    fn read(
        &self,
        id: NodeId,
        offset: u64,
        count: u32,
        c: &Credentials,
    ) -> FsResult<(Vec<u8>, bool)> {
        self.fs.read(id, offset, count, c)
    }
    fn write(&self, id: NodeId, offset: u64, data: &[u8], c: &Credentials) -> FsResult<u32> {
        self.fs.write(id, offset, data, c)
    }
    fn commit(&self, id: NodeId, c: &Credentials) -> FsResult<()> {
        self.fs.commit(id, c)
    }
    fn remove(&self, id: NodeId, name: &str, dir: bool, c: &Credentials) -> FsResult<()> {
        self.fs.remove(id, name, dir, c)
    }
    fn rename(
        &self,
        id: NodeId,
        name: &str,
        to: NodeId,
        new: &str,
        c: &Credentials,
    ) -> FsResult<()> {
        self.fs.rename(id, name, to, new, c)
    }
    fn link(&self, id: NodeId, dir: NodeId, name: &str, c: &Credentials) -> FsResult<()> {
        self.fs.link(id, dir, name, c)
    }
}

fn fixture() -> Fixture {
    let mut fixture = Fixture::new();
    let rule = ClientRule::new(
        "*",
        ExportPolicy {
            read_only: false,
            require_reserved_port: false,
            root_squash: false,
            ..ExportPolicy::default()
        },
    )
    .unwrap();
    let native = Mock {
        fs: fixture.shared.fs.clone(),
        records: Mutex::default(),
    };
    let exports = vec![
        Export::new("/native", native, vec![rule.clone()]),
        Export::with_shared_filesystem("/posix", fixture.shared.fs.clone(), vec![rule]),
    ];
    let registry = crate::server::exports::Registry::new(exports, None).unwrap();
    fixture.shared.exports = Some(Arc::new(registry));
    fixture.shared = fixture
        .shared
        .for_peer("127.0.0.1:903".parse().unwrap(), Some(1));
    fixture
}

type Component<'a> = (u32, u32, &'a [(u32, u32)]);

fn acl(parts: &[Component<'_>]) -> Fattr {
    let mut values = Encoder::new();
    let mut ids = Vec::new();
    for (attr, flags, entries) in parts {
        ids.push(*attr);
        if *attr != 12 {
            values.write_u32(*flags);
        }
        values.write_u32(entries.len() as u32);
        for (ty, flag) in *entries {
            values.write_u32(*ty);
            values.write_u32(*flag);
            values.write_u32(1);
            values.write_string("who@example.test", 1024).unwrap();
        }
    }
    Fattr {
        attrmask: Bitmap::from_known_attrs(&ids),
        attr_vals: values.into_bytes(),
    }
}

fn attrs(reply: &p::CompoundResponse) -> &Fattr {
    assert_eq!(reply.status, Status::Ok, "{reply:?}");
    let Some(p::OperationResult::GetAttr {
        attrs: Some(result),
        ..
    }) = reply.results.last()
    else {
        panic!("{reply:?}")
    };
    result
}
fn get(ids: &[u32]) -> Op {
    Op::GetAttr(Bitmap::from_known_attrs(ids))
}
fn set(attrs: Fattr) -> Op {
    Op::SetAttr {
        stateid: StateId::anonymous(),
        attrs,
    }
}

#[test]
fn native_acl_capabilities_and_creation_are_scoped_to_the_export() {
    let f = fixture();
    let native = || Op::Lookup("native".into());
    for (sequence, export, mask) in [(1, "native", 15), (2, "posix", 3)] {
        let reply = f.call(
            sequence,
            vec![Op::PutRootFh, Op::Lookup(export.into()), get(&[0, 13, 75])],
        );
        let mut d = Decoder::new(&attrs(&reply).attr_vals);
        let supported = Bitmap::decode(&mut d).unwrap();
        assert_eq!(d.read_u32().unwrap(), mask);
        let exclusive = Bitmap::decode(&mut d).unwrap();
        for attrs in [supported, exclusive] {
            assert!(attrs.contains(12) && attrs.contains(58));
            assert_eq!(attrs.contains(59), mask == 15);
        }
        d.finish().unwrap();
    }
    let both = acl(&[
        (58, 3, &[(0, 0x80), (1, 0x40)]),
        (59, 5, &[(2, 0x90), (3, 0x20)]),
    ]);
    let create = Op::Create(p::CreateArgs {
        kind: p::CreateKind::Directory,
        name: "created".into(),
        attrs: both.clone(),
    });
    let reply = f.call(3, vec![Op::PutRootFh, native(), create, get(&[58, 59])]);
    assert_eq!(attrs(&reply), &both);
    let open = Op::Open(p::OpenArgs {
        seqid: 0,
        share_access: 3,
        share_deny: 0,
        owner: p::OpenOwner {
            client_id: 0,
            owner: b"native".to_vec(),
        },
        openhow: p::OpenHow::Guarded(both.clone()),
        claim: p::OpenClaim::Null("opened".into()),
    });
    let reply = f.call(4, vec![Op::PutRootFh, native(), open, get(&[58, 59])]);
    assert_eq!(attrs(&reply), &both);
    let expected = acl(&[(12, 0, &[(0, 0), (1, 0x40), (2, 0x10), (3, 0x20)])]);
    let reply = v40_call(
        &f,
        vec![
            Op::PutRootFh,
            native(),
            Op::Lookup("opened".into()),
            get(&[12, 58, 59]),
        ],
    );
    assert_eq!(attrs(&reply), &expected);
}

#[test]
fn native_acl_updates_keep_omitted_components_and_reject_unsupported_aces() {
    let mut f = fixture();
    let native = || Op::Lookup("native".into());
    let both = acl(&[(58, 2, &[(0, 0)]), (59, 2, &[(2, 0x30)])]);
    let legacy = acl(&[(12, 0, &[(0, 0), (2, 0x30)])]);
    let result = f.call(
        1,
        vec![Op::PutRootFh, native(), set(legacy), get(&[58, 59])],
    );
    assert_eq!(attrs(&result), &both);
    let audit = acl(&[(59, 4, &[(3, 0x10)])]);
    let result = f.call(2, vec![Op::PutRootFh, native(), set(audit), get(&[58, 59])]);
    assert_eq!(
        attrs(&result),
        &acl(&[(58, 2, &[(0, 0)]), (59, 4, &[(3, 0x10)])])
    );
    for (index, (export, invalid)) in [
        ("native", acl(&[(12, 0, &[]), (59, 0, &[])])),
        ("native", acl(&[(58, 0, &[(2, 16)])])),
        ("native", acl(&[(59, 0, &[(1, 0)])])),
        ("native", acl(&[(12, 0, &[(1, 0x80)])])),
        ("native", acl(&[(58, 8, &[])])),
        ("native", acl(&[(58, 0, &[(0, 0x10)])])),
        ("posix", acl(&[(12, 0, &[(3, 16)])])),
        ("posix", acl(&[(59, 0, &[])])),
    ]
    .into_iter()
    .enumerate()
    {
        let reply = f.call(
            index as u32 + 3,
            vec![Op::PutRootFh, Op::Lookup(export.into()), set(invalid)],
        );
        assert_eq!(reply.status, Status::AttrNotSupp);
    }
    f.cred.uid = 1001;
    assert_eq!(
        f.call(11, vec![Op::PutRootFh, native(), get(&[12])]).status,
        Status::Access
    );
    assert_eq!(
        f.call(12, vec![Op::PutRootFh, native(), get(&[58])]).status,
        Status::Ok
    );
    assert_eq!(
        f.call(13, vec![Op::PutRootFh, native(), set(both)]).status,
        Status::Access
    );
}

#[cfg(any(feature = "blocking", feature = "tokio"))]
mod mapped_clients {
    use super::*;
    use crate::server::IdMap;
    use crate::v4::NfsAce;
    use crate::{AuthSys, Error, Result};
    use std::os::unix::fs::MetadataExt;

    const PATH: &str = "/export/file";
    const USER: &str = "alice@example.test";
    const GROUP: &str = "team@example.test";

    fn start() -> Result<(Fixture, Server, Arc<Mock>)> {
        let f = Fixture::new();
        let metadata = std::fs::metadata(f.path.join("file"))?;
        let mut ids = IdMap::new();
        ids.insert_user(metadata.uid(), USER)?;
        ids.insert_group(metadata.gid(), GROUP)?;
        let backend = Arc::new(Mock {
            fs: f.shared.fs.clone(),
            records: Mutex::default(),
        });
        let server = Server::with_shared_filesystem(backend.clone())
            .id_map(ids)
            .root_squash(false)
            .bind("127.0.0.1:0")?;
        Ok((f, server, backend))
    }

    fn components() -> AclAttributes {
        let entry = |who: &str, ace_type, flag| NfsAce {
            ace_type,
            flag,
            access_mask: 1,
            who: who.into(),
        };
        AclAttributes {
            dacl: Some(NfsAcl {
                flags: NfsAcl::PROTECTED,
                entries: vec![
                    entry(USER, NfsAce::ALLOW, NfsAce::INHERITED),
                    entry(GROUP, NfsAce::DENY, NfsAce::IDENTIFIER_GROUP),
                    entry("OWNER@", NfsAce::ALLOW, 0),
                    entry("12345", NfsAce::ALLOW, 0),
                ],
            }),
            sacl: Some(NfsAcl {
                flags: NfsAcl::AUTO_INHERIT,
                entries: vec![entry(USER, NfsAce::AUDIT, 0x10)],
            }),
        }
    }

    #[cfg(feature = "blocking")]
    #[test]
    fn named_owners_and_mapped_acls_roundtrip_over_tcp() -> Result<()> {
        let (f, server, backend) = start()?;
        let metadata = std::fs::metadata(f.path.join("file"))?;
        let mut client = crate::v4::blocking::Client::builder("127.0.0.1")
            .port(server.local_addr().port())
            .initial_path("/export")
            .auth_sys(AuthSys::new("localhost", 0, 0, vec![]))
            .timeout(Some(Duration::from_secs(5)))
            .connect()?;
        let attrs = client.getattr(PATH)?;
        assert_eq!(attrs.owner.as_deref(), Some(USER));
        assert_eq!(attrs.owner_group.as_deref(), Some(GROUP));
        client.set_ownership(PATH, USER, GROUP)?;
        for name in [GROUP, "alice@other.test", &metadata.uid().to_string()] {
            assert!(matches!(
                client.set_owner(PATH, name),
                Err(Error::NfsV4 {
                    status: Status::BadOwner,
                    ..
                })
            ));
        }
        assert!(matches!(
            client.set_owner_group(PATH, USER),
            Err(Error::NfsV4 {
                status: Status::BadOwner,
                ..
            })
        ));
        let acl = components();
        client.set_acl_attributes(PATH, &acl)?;
        assert_eq!(client.get_acl_attributes(PATH)?, acl);
        {
            let records = backend.records.lock().unwrap();
            let entries = &records
                .values()
                .next()
                .unwrap()
                .dacl
                .as_ref()
                .unwrap()
                .entries;
            assert_eq!(entries[0].who, metadata.uid().to_string());
            assert_eq!(entries[1].who, metadata.gid().to_string());
            assert_eq!(entries[2].who, "OWNER@");
            assert_eq!(entries[3].who, "12345");
        }
        let mut invalid = acl.dacl.clone().unwrap();
        invalid.entries[0].who = "unknown@example.test".into();
        assert!(matches!(
            client.set_dacl(PATH, &invalid),
            Err(Error::NfsV4 {
                status: Status::BadOwner,
                ..
            })
        ));
        assert_eq!(client.get_dacl(PATH)?, acl.dacl.unwrap());
        client.set_dacl(PATH, &NfsAcl::default())?;
        assert_eq!(client.get_sacl(PATH)?, acl.sacl.unwrap());
        client.set_sacl(PATH, &NfsAcl::default())?;
        assert!(client.get_acl(PATH)?.is_empty());
        client.shutdown()?;
        server.shutdown()
    }

    #[cfg(feature = "blocking")]
    #[test]
    fn legacy_acl_on_minor_zero_keeps_ace_order_and_rejects_split_acls() -> Result<()> {
        let (_f, server, _) = start()?;
        let mut client = crate::v4::blocking::Client::builder("127.0.0.1")
            .port(server.local_addr().port())
            .max_minor_version(0)
            .initial_path("/export")
            .auth_sys(AuthSys::new("localhost", 0, 0, vec![]))
            .timeout(Some(Duration::from_secs(5)))
            .connect()?;
        let mut entries = components().dacl.unwrap().entries;
        entries[0].flag = 0;
        client.set_acl(PATH, &entries)?;
        assert_eq!(client.get_acl(PATH)?, entries);
        assert!(client.get_dacl(PATH).is_err());
        assert!(client.set_sacl(PATH, &NfsAcl::default()).is_err());
        client.shutdown()?;
        server.shutdown()
    }

    #[cfg(feature = "tokio")]
    #[::tokio::test(flavor = "current_thread")]
    async fn async_legacy_and_split_acls_respect_component_privileges() -> Result<()> {
        let (_f, server, _) = start()?;
        let builder = || {
            crate::v4::tokio::Client::builder("127.0.0.1")
                .port(server.local_addr().port())
                .initial_path("/export")
                .timeout(Some(Duration::from_secs(5)))
        };
        let mut client = builder()
            .auth_sys(AuthSys::new("localhost", 0, 0, vec![]))
            .connect()
            .await?;
        let attrs = components();
        client.set_acl_attributes(PATH, &attrs).await?;
        assert_eq!(client.get_acl_attributes(PATH).await?, attrs);
        let mut unprivileged = builder()
            .auth_sys(AuthSys::new("localhost", 123, 123, vec![]))
            .connect()
            .await?;
        assert_eq!(unprivileged.get_dacl(PATH).await?, attrs.dacl.unwrap());
        assert!(matches!(
            unprivileged.get_sacl(PATH).await,
            Err(Error::NfsV4 {
                status: Status::Access,
                ..
            })
        ));
        unprivileged.shutdown().await?;
        client.set_sacl(PATH, &NfsAcl::default()).await?;
        assert_eq!(client.get_sacl(PATH).await?, NfsAcl::default());
        let legacy = client.get_acl(PATH).await?;
        assert_eq!(legacy[0].flag, 0);
        client.set_dacl(PATH, &NfsAcl::default()).await?;
        client.set_acl(PATH, &legacy).await?;
        assert_eq!(client.get_acl(PATH).await?, legacy);
        client.shutdown().await?;
        server.shutdown()
    }
}
