use super::*;

// Zero is reserved for synthetic namespace metadata, never a real file.
impl FileSystem for View {
    fn root(&self) -> NodeId {
        0
    }
    fn named_attr_kind(&self, id: NodeId, cred: &Credentials) -> FsResult<Option<NamedAttrKind>> {
        if id == 0 {
            return Ok(None);
        }
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.named_attr_kind(n, &c)
    }
    fn open_attr(&self, id: NodeId, create: bool, cred: &Credentials) -> FsResult<NodeId> {
        let (f, key, n, c) = self.resolve(id, cred, create)?;
        self.encode(key, f.open_attr(n, create, &c)?)
    }
    fn has_named_attributes(&self, id: NodeId, cred: &Credentials) -> FsResult<bool> {
        if id == 0 {
            return Ok(false);
        }
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.has_named_attributes(n, &c)
    }
    fn supports_xattrs(&self, id: NodeId, cred: &Credentials) -> FsResult<bool> {
        if id == 0 {
            return Ok(false);
        }
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.supports_xattrs(n, &c)
    }
    fn check_xattr_access(&self, id: NodeId, cred: &Credentials, write: bool) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, write)?;
        f.check_xattr_access(n, &c, write)
    }
    fn get_xattr(&self, id: NodeId, key: &[u8], cred: &Credentials) -> FsResult<Vec<u8>> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.get_xattr(n, key, &c)
    }
    fn list_xattrs(&self, id: NodeId, cred: &Credentials) -> FsResult<Vec<Vec<u8>>> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.list_xattrs(n, &c)
    }
    fn set_xattr(
        &self,
        id: NodeId,
        key: &[u8],
        value: &[u8],
        option: crate::v4::SetXattrOption,
        cred: &Credentials,
    ) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.set_xattr(n, key, value, option, &c)
    }
    fn remove_xattr(&self, id: NodeId, key: &[u8], cred: &Credentials) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.remove_xattr(n, key, &c)
    }
    fn supports_acl(&self) -> bool {
        self.table.exports.values().all(|e| e.fs.supports_acl())
    }
    fn supports_create_acl(&self) -> bool {
        self.table
            .exports
            .values()
            .all(|e| e.fs.supports_create_acl())
    }
    fn supports_exclusive_create(&self) -> bool {
        self.table
            .exports
            .values()
            .all(|e| e.fs.supports_exclusive_create())
    }
    fn persistent_handle(&self, id: NodeId) -> FsResult<Option<Vec<u8>>> {
        self.durable_handle(id)
    }
    fn resolve_persistent_handle(&self, bytes: &[u8]) -> FsResult<Option<NodeId>> {
        self.durable_node(bytes)
    }
    fn validate_shared_control_directory(&self, path: &std::path::Path) -> FsResult<()> {
        self.validate_control(path)
    }
    fn shared_storage_identity(&self) -> FsResult<Vec<u8>> {
        self.storage_identity()
    }
    fn open_shared_handle(
        &self,
        handle: &[u8],
        read: bool,
        write: bool,
    ) -> FsResult<Arc<dyn OpenedFile>> {
        self.open_grant(handle, read, write)
    }
    fn getattr(&self, id: NodeId, cred: &Credentials) -> FsResult<FileAttr> {
        if id == 0 {
            let time = NfsTime {
                seconds: self.table.generation as u32,
                nseconds: 0,
            };
            return Ok(FileAttr {
                file_type: crate::v3::FileType::Directory,
                mode: 0o555,
                nlink: 2,
                uid: 0,
                gid: 0,
                size: 0,
                used: 0,
                rdev: crate::v3::proto::SpecData {
                    specdata1: 0,
                    specdata2: 0,
                },
                fsid: u64::MAX,
                fileid: u64::MAX,
                atime: time,
                mtime: time,
                ctime: time,
            });
        }
        let (f, key, n, c) = self.resolve(id, cred, false)?;
        let mut attr = f.getattr(n, &c)?;
        attr.fsid = u64::from(key);
        Ok(attr)
    }
    fn fsstat(&self, id: NodeId, cred: &Credentials) -> FsResult<FsStat> {
        if id == 0 {
            return Ok(FsStat {
                object_attributes: None,
                total_bytes: 0,
                free_bytes: 0,
                available_bytes: 0,
                total_files: 0,
                free_files: 0,
                available_files: 0,
                invariant_seconds: 0,
            });
        }
        let (f, k, n, c) = self.resolve(id, cred, false)?;
        let mut stat = f.fsstat(n, &c)?;
        if let Some(attr) = &mut stat.object_attributes {
            attr.fsid = u64::from(k);
        }
        Ok(stat)
    }
    fn lookup(&self, id: NodeId, name: &str, cred: &Credentials) -> FsResult<NodeId> {
        let (f, key, n, c) = self.resolve(id, cred, false)?;
        self.encode(key, f.lookup(n, name, &c)?)
    }
    fn readdir(&self, id: NodeId, cred: &Credentials) -> FsResult<Vec<DirectoryEntry>> {
        let (f, key, n, c) = self.resolve(id, cred, false)?;
        let mut entries = f.readdir(n, &c)?;
        for entry in &mut entries {
            entry.id = self.encode(key, entry.id)?;
        }
        Ok(entries)
    }
    fn clone_block_size(&self, id: NodeId, cred: &Credentials) -> FsResult<u64> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.clone_block_size(n, &c)
    }
    fn supports_posix_acl(&self) -> bool {
        // Discovery may run on a different source port and before the
        // client negotiates security. Enforce the rule at handle resolution.
        self.table
            .exports
            .values()
            .any(|entry| entry.referral.is_none() && entry.fs.supports_posix_acl())
    }
    fn get_posix_acl(&self, id: NodeId, cred: &Credentials) -> FsResult<crate::v3::PosixAcls> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.get_posix_acl(n, &c)
    }
    fn set_posix_acl(
        &self,
        id: NodeId,
        access: Option<Option<&crate::v3::PosixAcl>>,
        default: Option<Option<&crate::v3::PosixAcl>>,
        cred: &Credentials,
    ) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.set_posix_acl(n, access, default, &c)
    }
    fn get_acl(&self, id: NodeId, cred: &Credentials) -> FsResult<Vec<NfsAce>> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.get_acl(n, &c)
    }
    fn supports_exclusive_create_on(&self, id: NodeId, cred: &Credentials) -> FsResult<bool> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.supports_exclusive_create_on(n, &c)
    }
    fn acl_capabilities(&self, id: NodeId, cred: &Credentials) -> FsResult<AclCapabilities> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.acl_capabilities(n, &c)
    }
    fn get_acl_attributes(
        &self,
        id: NodeId,
        dacl: bool,
        sacl: bool,
        cred: &Credentials,
    ) -> FsResult<AclAttributes> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.get_acl_attributes(n, dacl, sacl, &c)
    }
    fn set_acl_attributes(
        &self,
        id: NodeId,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.set_acl_attributes(n, acl, &c)
    }
    fn create_with_acl_attributes(
        &self,
        id: NodeId,
        name: &str,
        kind: CreateKind,
        attrs: &SetAttr,
        mode: CreateMode,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<NodeId> {
        let (f, key, n, c) = self.resolve(id, cred, true)?;
        self.encode(
            key,
            f.create_with_acl_attributes(n, name, kind, attrs, mode, acl, &c)?,
        )
    }
    fn create_open_with_acl_attributes(
        &self,
        id: NodeId,
        name: &str,
        attrs: &SetAttr,
        mode: CreateMode,
        read: bool,
        write: bool,
        acl: &AclAttributes,
        cred: &Credentials,
    ) -> FsResult<(NodeId, Arc<dyn OpenedFile>)> {
        let (f, key, n, c) = self.resolve(id, cred, true)?;
        let (child, file) =
            f.create_open_with_acl_attributes(n, name, attrs, mode, read, write, acl, &c)?;
        Ok((self.encode(key, child)?, file))
    }
    fn set_acl(&self, id: NodeId, acl: &[NfsAce], cred: &Credentials) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.set_acl(n, acl, &c)
    }
    fn check_access(&self, id: NodeId, cred: &Credentials, bits: u32) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, bits & 2 != 0)?;
        f.check_access(n, &c, bits)
    }
    fn open(
        &self,
        id: NodeId,
        read: bool,
        write: bool,
        cred: &Credentials,
    ) -> FsResult<Arc<dyn OpenedFile>> {
        let (f, _, n, c) = self.resolve(id, cred, write)?;
        f.open(n, read, write, &c)
    }
    fn read(
        &self,
        id: NodeId,
        offset: u64,
        count: u32,
        cred: &Credentials,
    ) -> FsResult<(Vec<u8>, bool)> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.read(n, offset, count, &c)
    }
    fn readlink(&self, id: NodeId, cred: &Credentials) -> FsResult<String> {
        let (f, _, n, c) = self.resolve(id, cred, false)?;
        f.readlink(n, &c)
    }
    fn write(&self, id: NodeId, offset: u64, data: &[u8], cred: &Credentials) -> FsResult<u32> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.write(n, offset, data, &c)
    }
    fn commit(&self, id: NodeId, cred: &Credentials) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.commit(n, &c)
    }
    fn setattr(
        &self,
        id: NodeId,
        attrs: &SetAttr,
        guard: Option<NfsTime>,
        cred: &Credentials,
    ) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.setattr(n, attrs, guard, &c)
    }
    fn remove(&self, id: NodeId, name: &str, directory: bool, cred: &Credentials) -> FsResult<()> {
        let (f, _, n, c) = self.resolve(id, cred, true)?;
        f.remove(n, name, directory, &c)
    }
    fn create(
        &self,
        id: NodeId,
        name: &str,
        kind: CreateKind,
        attrs: &SetAttr,
        mode: CreateMode,
        cred: &Credentials,
    ) -> FsResult<NodeId> {
        self.create_with_acl(id, name, kind, attrs, mode, None, cred)
    }
    fn create_with_acl(
        &self,
        id: NodeId,
        name: &str,
        kind: CreateKind,
        attrs: &SetAttr,
        mode: CreateMode,
        acl: Option<&[NfsAce]>,
        cred: &Credentials,
    ) -> FsResult<NodeId> {
        let (f, key, n, c) = self.resolve(id, cred, true)?;
        self.encode(key, f.create_with_acl(n, name, kind, attrs, mode, acl, &c)?)
    }
    fn create_open_with_acl(
        &self,
        id: NodeId,
        name: &str,
        attrs: &SetAttr,
        mode: CreateMode,
        read: bool,
        write: bool,
        acl: Option<&[NfsAce]>,
        cred: &Credentials,
    ) -> FsResult<(NodeId, Arc<dyn OpenedFile>)> {
        let (f, key, n, c) = self.resolve(id, cred, true)?;
        let (child, file) = f.create_open_with_acl(n, name, attrs, mode, read, write, acl, &c)?;
        Ok((self.encode(key, child)?, file))
    }
    fn rename(
        &self,
        from: NodeId,
        name: &str,
        to: NodeId,
        new_name: &str,
        cred: &Credentials,
    ) -> FsResult<()> {
        let (f, key, n, c) = self.resolve(from, cred, true)?;
        let (other, d) = self.object(to)?;
        if key != other {
            return Err(Status::Xdev);
        }
        f.rename(n, name, d, new_name, &c)
    }
    fn link(&self, id: NodeId, dir: NodeId, name: &str, cred: &Credentials) -> FsResult<()> {
        let (f, key, n, c) = self.resolve(id, cred, true)?;
        let (other, d) = self.object(dir)?;
        if key != other {
            return Err(Status::Xdev);
        }
        f.link(n, d, name, &c)
    }
}
