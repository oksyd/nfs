//! Publication, local storage cutover and NFSv4 referrals.
use super::*;

impl Registry {
    // Called with the dispatch barrier held. No request can still acquire
    // an old handle as we free the retired root's slots.
    fn publish(&self, shared: &Shared, table: Table) {
        let mut guard = self.table.write().unwrap_or_else(|e| e.into_inner());
        if guard.exports.keys().any(|k| !table.exports.contains_key(k)) {
            let mut handles = shared.handles.lock().unwrap_or_else(|e| e.into_inner());
            let Handles { by_node, by_token } = &mut *handles;
            by_node.retain(|&node, token| {
                let keep = self
                    .identity(node)
                    .is_ok_and(|(k, _)| table.exports.contains_key(&k));
                if !keep {
                    by_token.remove(token);
                }
                keep
            });
            let mut objects = self.objects.lock().unwrap_or_else(|e| e.into_inner());
            objects
                .nodes
                .retain(|(k, _), _| table.exports.contains_key(k));
            objects
                .by_id
                .retain(|_, (k, _)| table.exports.contains_key(k));
        }
        for mount in shared.management.mounts() {
            if guard.paths.get(&mount.path) != table.paths.get(&mount.path)
                || table
                    .paths
                    .get(&mount.path)
                    .is_some_and(|k| table.exports[k].referral.is_some())
            {
                shared.management.unmount(mount.ip, Some(&mount.path));
            }
        }
        self.generation.store(table.generation, Ordering::Release);
        *guard = Arc::new(table);
    }
    fn drain(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.dispatch.write().unwrap_or_else(|e| e.into_inner())
    }
}

impl Server {
    pub(super) fn registry(&self) -> Result<&Registry> {
        self.shared.exports.as_deref().ok_or_else(|| {
            Error::Protocol("use Server::from_exports for live export management".into())
        })
    }
    /// The caller holds the update mutex. Drain calls before checking active
    /// state so a new OPEN cannot race the check and table publication.
    fn publish_checked(&self, reg: &Registry, next: Table) -> Result<()> {
        next.validate_security(self.shared.security.as_deref())?;
        let _drain = reg.drain();
        let old = reg.snapshot();
        let changed: std::collections::HashSet<Key> = old
            .exports
            .iter()
            .filter_map(|(key, e)| {
                next.exports
                    .get(key)
                    .is_none_or(|new| {
                        e.rules != new.rules || e.frozen != new.frozen || e.referral != new.referral
                    })
                    .then_some(*key)
            })
            .collect();
        if (self.shared.recovery.is_some() || self.shared.distributed.is_some())
            && old.paths != next.paths
        {
            return Err(Error::Protocol(
                "recovery and distributed pNFS pin the export paths and backends".into(),
            ));
        }
        if self.shared.quota.is_some() && old.paths != next.paths {
            return Err(Error::Protocol(
                "replace the quota provider before changing export roots".into(),
            ));
        }
        let affected = |node: u64| {
            reg.identity(node)
                .map_or(true, |(k, _)| changed.contains(&k))
        };
        if !changed.is_empty()
            && (!v4::can_reload(&self.shared, affected)
                || !self.shared.nlm.lock().is_ok_and(|nlm| !nlm.busy(affected)))
        {
            return Err(Error::Protocol("export busy, drain OPEN, locks, layouts, COPY and delegation recalls before retrying".into()));
        }
        reg.publish(&self.shared, next);
        Ok(())
    }
    pub(super) fn replace_table(&self, reg: &Registry, exports: Vec<Export>) -> Result<()> {
        let next = Table::build(exports, Some(&reg.snapshot()))?;
        self.publish_checked(reg, next)
    }
    /// Mark an existing, drained export as moved to another server.
    /// The administrator must first provision the destination data and policy.
    /// Existing NFSv4 handles receive MOVED and may request FS_LOCATIONS.
    /// NFSv3 has no referral mechanism. Reload the export table to undo this.
    ///
    /// # Errors
    ///
    /// Rejects an unknown export, invalid referral or busy export. Requires
    /// a server created through [`Self::from_exports`].
    pub fn redirect_export(&self, path: &str, server: &str, root: &str) -> Result<()> {
        let reg = self.registry()?;
        let _serial = reg.lock_update()?;
        let mut next = reg.snapshot().as_ref().clone();
        let key = *next
            .paths
            .get(path)
            .ok_or_else(|| Error::InvalidPath(path.into()))?;
        next.exports.get_mut(&key).unwrap().referral = Some(Referral::new(server, root)?);
        next.generation += 1;
        self.publish_checked(reg, next)
    }

    /// Move a local export loaded by [`Export::parse`] to a new directory on
    /// this host. Other exports stay online. The moving export must have no
    /// active OPEN, layout or lock. It returns retryable errors during copy.
    /// Do not modify either tree externally during this operation.
    ///
    /// The old directory is preserved. Update the persistent configuration
    /// before restarting. Clients must reacquire handles at the new root.
    ///
    /// # Errors
    ///
    /// The destination must be an unused absolute path outside all exports.
    /// Fails for busy roots, fixed quota or recovery mappings, or errors
    /// copying and publishing the tree. On failure the old export remains
    /// selected. Inspect the destination before retrying as a late sync
    /// failure can leave the copied directory in place.
    #[cfg(target_os = "linux")]
    pub fn migrate_local_export(
        &self,
        path: &str,
        destination: impl AsRef<std::path::Path>,
    ) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let reg = self.registry()?;
        let _serial = reg.lock_update()?;
        let old = reg.snapshot();
        let key = *old
            .paths
            .get(path)
            .ok_or_else(|| Error::InvalidPath(path.into()))?;
        let export = &old.exports[&key];
        let source = export.local_path().ok_or_else(|| {
            Error::Protocol("migration requires a configured Linux directory".into())
        })?;
        if export.referral.is_some()
            || self.shared.quota.is_some()
            || self.shared.recovery.is_some()
            || self.shared.distributed.is_some()
        {
            return Err(Error::Protocol(
                "migration requires a local export without fixed quota or recovery mappings".into(),
            ));
        }
        let dest = destination.as_ref();
        let invalid = || Error::InvalidPath(dest.to_string_lossy().into_owned());
        if !dest.is_absolute() {
            return Err(invalid());
        }
        let parent = dest.parent().ok_or_else(invalid)?.canonicalize()?;
        let dest = parent.join(dest.file_name().ok_or_else(invalid)?);
        for entry in old.exports.values() {
            let local = entry.local_path().ok_or_else(|| {
                Error::Protocol("unknown backend boundary in local migration".into())
            })?;
            let m = local.metadata()?;
            for ancestor in parent.ancestors() {
                let a = ancestor.metadata()?;
                if (m.dev(), m.ino()) == (a.dev(), a.ino()) {
                    return Err(invalid());
                }
            }
        }
        let mut frozen = old.as_ref().clone();
        frozen.generation += 1;
        frozen.exports.get_mut(&key).unwrap().frozen = true;
        self.publish_checked(reg, frozen)?;
        let result = (|| {
            let attr = export
                .fs
                .getattr(
                    export.fs.root(),
                    &Credentials {
                        uid: 65534,
                        gid: 65534,
                        groups: vec![],
                    },
                )
                .map_err(|_| invalid())?;
            let m = source.metadata()?;
            if (m.dev(), m.ino()) != (attr.fsid, attr.fileid) {
                return Err(Error::InvalidPath(source.display().to_string()));
            }
            transfer::transfer(source, &dest)?;
            let mut exports: Vec<_> = old.exports.values().cloned().collect();
            let replacement = exports.iter_mut().find(|e| e.path == path).unwrap();
            replacement.fs = Arc::new(LocalFileSystem::new(&dest)?);
            replacement.local = Some(dest.clone());
            Table::build(exports, Some(&old))
        })();
        let _drain = reg.drain();
        let (mut next, result) = match result {
            Ok(next) => (next, Ok(())),
            Err(error) => (old.as_ref().clone(), Err(error)),
        };
        next.generation = old.generation + 2;
        reg.publish(&self.shared, next);
        result
    }
}
