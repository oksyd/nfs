//! Pinned, per-export identities for durable handles and shared storage.
//!
//! Node numbers (especially the wide-ID reverse map) are process local. Only
//! an opaque per-root token and the backend's generation-aware locator travel
//! on the wire. Resolution always runs under the current peer's export view.

use super::*;
use crate::xdr::{Decoder, Encoder};
use std::path::Path;

const FILE: &str = "export-roots.xdr";
const MAGIC: &[u8; 8] = b"NFSEXPT1";
const MAX_MANIFEST: usize = 300 * 1024;
const TOKEN: usize = 16;
const MAX_INNER: usize = 64 - TOKEN;

pub(in crate::server) fn persistent_root(fs: &dyn FileSystem) -> Result<Vec<u8>> {
    let id = fs.root();
    let handle = fs
        .persistent_handle(id)
        .ok()
        .flatten()
        .filter(|h| !h.is_empty() && h.len() <= 64)
        .ok_or_else(|| Error::Protocol("recovery requires persistent file handles".into()))?;
    if fs.resolve_persistent_handle(&handle) != Ok(Some(id)) {
        return Err(Error::Protocol("cannot recover the export root".into()));
    }
    Ok(handle)
}

impl Table {
    fn validate_directory(&self, directory: &Path) -> FsResult<()> {
        for export in self.exports.values() {
            export.fs.validate_shared_control_directory(directory)?;
        }
        Ok(())
    }

    pub(super) fn check_registry_paths(&self) -> Result<()> {
        for export in self.exports.values() {
            if let Some(path) = export.fs.handle_registry_path().map_err(|_| {
                Error::Protocol("unable to validate persistent handle registry".into())
            })? {
                self.validate_directory(&path).map_err(|_| {
                    Error::Protocol("handle registries must be outside every export".into())
                })?;
            }
        }
        Ok(())
    }

    // Sorted paths make both fsids and the grant routing keys deterministic.
    // Never accept a different storage root at the same path on restart.
    fn manifest(&self) -> Result<Vec<u8>> {
        let mut seen = std::collections::HashSet::new();
        let mut e = Encoder::new();
        e.write_fixed_opaque(MAGIC);
        e.write_u32(self.paths.len() as u32);
        for (path, key) in &self.paths {
            let fs = &self.exports[key].fs;
            let root = persistent_root(fs.as_ref())?;
            if !seen.insert(root.clone()) {
                return Err(Error::Protocol(
                    "duplicate persistent export identity".into(),
                ));
            }
            e.write_string(path, 1024)?;
            e.write_opaque(&root, MAX_INNER)?;
        }
        Ok(e.into_bytes())
    }

    fn restore(
        &self,
        dir: &state::Directory,
        initialize: bool,
    ) -> Result<BTreeMap<Key, [u8; TOKEN]>> {
        let expected = self.manifest()?;
        let invalid = || Error::Protocol("missing or mismatched durable export table".into());
        let bytes = match dir.load(FILE, MAX_MANIFEST)? {
            Some(bytes) => bytes,
            None if initialize => {
                let mut bytes = expected.clone();
                let start = bytes.len();
                bytes.resize(start + TOKEN * self.paths.len(), 0);
                getrandom::fill(&mut bytes[start..]).map_err(io::Error::other)?;
                dir.store(FILE, &bytes)?;
                bytes
            }
            None => return Err(invalid()),
        };
        let suffix = bytes
            .strip_prefix(expected.as_slice())
            .ok_or_else(invalid)?;
        let (chunks, extra) = suffix.as_chunks::<TOKEN>();
        if !extra.is_empty() || chunks.len() != self.paths.len() {
            return Err(invalid());
        }
        let mut seen = std::collections::HashSet::new();
        let mut tokens = BTreeMap::new();
        for (&key, &token) in self.paths.values().zip(chunks) {
            if !seen.insert(token) {
                return Err(invalid());
            }
            tokens.insert(key, token);
        }
        Ok(tokens)
    }
}

#[cfg(target_os = "linux")]
pub(in crate::server) fn prepare_failover(
    exports: &[Export],
    state: &Path,
    dir: &state::Directory,
    initialize: bool,
) -> Result<Vec<u8>> {
    let table = Table::build(exports.to_vec(), None)?;
    table
        .validate_directory(state)
        .map_err(|_| Error::Protocol("failover state must be outside every export".into()))?;
    let tokens = table.restore(dir, initialize)?;
    // Only the compact token list is compared on every request. The manifest
    // already verifies the complete path / backend mapping before activation.
    let mut signature = Encoder::new();
    signature.write_u32(0); // empty paths are invalid for single-export HA
    signature.write_fixed_opaque(MAGIC);
    for k in table.paths.values() {
        signature.write_fixed_opaque(&tokens[k]);
    }
    Ok(signature.into_bytes())
}

impl Registry {
    pub(in crate::server) fn configure_recovery(
        registry: Option<&mut Self>,
        directory: &state::Directory,
        state_path: Option<&Path>,
    ) -> Result<()> {
        let Some(registry) = registry else {
            if directory.load(FILE, MAX_MANIFEST)?.is_some() {
                return Err(Error::Protocol(
                    "recovery directory belongs to an export table".into(),
                ));
            }
            return Ok(());
        };
        let table = registry.snapshot();
        if let Some(path) = state_path {
            table.validate_directory(path).map_err(|_| {
                Error::Protocol("recovery state must be outside every export".into())
            })?;
        }
        registry.tokens = table.restore(
            directory,
            directory.load("v4-server-identity", 16)?.is_none(),
        )?;
        Ok(())
    }

    pub(in crate::server) fn shared_storage(
        self: &Arc<Self>,
        peer: SocketAddr,
    ) -> Arc<dyn FileSystem> {
        Arc::new(View {
            registry: self.clone(),
            table: self.snapshot(),
            peer,
            flavor: None,
        })
    }
}

impl View {
    pub(super) fn durable_handle(&self, id: NodeId) -> FsResult<Option<Vec<u8>>> {
        if self.registry.tokens.is_empty() || id == 0 {
            return Ok(None);
        }
        let (key, local) = self.object(id)?;
        let token = self.registry.tokens.get(&key).ok_or(Status::Stale)?;
        let inner = self.table.exports[&key]
            .fs
            .persistent_handle(local)?
            .filter(|h| !h.is_empty() && h.len() <= MAX_INNER)
            .ok_or(Status::BadHandle)?;
        Ok(Some([token.as_slice(), &inner].concat()))
    }

    pub(super) fn durable_node(&self, bytes: &[u8]) -> FsResult<Option<NodeId>> {
        if self.registry.tokens.is_empty() {
            return Ok(None);
        }
        if !(TOKEN + 1..=64).contains(&bytes.len()) {
            return Err(Status::BadHandle);
        }
        let (prefix, handle) = bytes.split_at(TOKEN);
        let key = self
            .registry
            .tokens
            .iter()
            .find_map(|(&k, t)| (t == prefix).then_some(k))
            .ok_or(Status::Stale)?;
        self.rule(key)?;
        let local = self.table.exports[&key]
            .fs
            .resolve_persistent_handle(handle)?
            .ok_or(Status::BadHandle)?;
        self.encode(key, local).map(Some)
    }

    pub(super) fn validate_control(&self, path: &Path) -> FsResult<()> {
        self.table.validate_directory(path)
    }

    // Bind each native locator to its own root. Copying a table-wide manifest
    // into every I/O grant would scale with the number of unrelated exports.
    pub(super) fn storage_identity(&self) -> FsResult<Vec<u8>> {
        let mut identities = std::collections::HashSet::new();
        for export in self.table.exports.values() {
            let identity = export.fs.shared_storage_identity()?;
            if identity.is_empty() || identity.len() > 1024 || !identities.insert(identity) {
                return Err(Status::Inval);
            }
        }
        Ok(b"NFSXSHR1".to_vec())
    }

    pub(super) fn open_grant(
        &self,
        handle: &[u8],
        read: bool,
        write: bool,
    ) -> FsResult<Arc<dyn OpenedFile>> {
        let mut d = Decoder::new(handle);
        let key = d.read_u32().map_err(|_| Status::BadHandle)?;
        let export = self.table.exports.get(&key).ok_or(Status::Stale)?;
        let path = d.read_string(1024).map_err(|_| Status::BadHandle)?;
        let identity = d.read_opaque(1024).map_err(|_| Status::BadHandle)?;
        let inner = d.read_opaque(1024).map_err(|_| Status::BadHandle)?;
        d.finish().map_err(|_| Status::BadHandle)?;
        if export.path != path || export.fs.shared_storage_identity()? != identity {
            return Err(Status::Xdev);
        }
        export.fs.open_shared_handle(inner, read, write)
    }

    pub(in crate::server) fn grant_handle(&self, node: NodeId, handle: &[u8]) -> FsResult<Vec<u8>> {
        let (key, _) = self.object(node)?;
        let export = &self.table.exports[&key];
        let mut e = Encoder::new();
        e.write_u32(key);
        e.write_string(&export.path, 1024)
            .map_err(|_| Status::Inval)?;
        e.write_opaque(&export.fs.shared_storage_identity()?, 1024)
            .map_err(|_| Status::Inval)?;
        e.write_opaque(handle, 1024).map_err(|_| Status::Inval)?;
        Ok(e.into_bytes())
    }

    pub(in crate::server) fn grant_node(&self, handle: &[u8], id: NodeId) -> FsResult<NodeId> {
        let key = Decoder::new(handle)
            .read_u32()
            .map_err(|_| Status::BadHandle)?;
        self.encode(key, id)
    }

    pub(in crate::server) fn grant_local(&self, node: NodeId) -> FsResult<NodeId> {
        self.object(node).map(|(_, local)| local)
    }
}
