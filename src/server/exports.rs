//! Per-RPC export snapshots. Only globally unique object numbers enter the
//! server's lock and state tables. Backends see their own node numbers.
use super::*;
use crate::v3::{FileAttr, FsStat, NfsStatus as Status, NfsTime, SetAttr};
use crate::v4::NfsAce;
use std::collections::BTreeMap;
use std::sync::RwLock;
mod config;
mod migration;
pub(super) mod recovery;
mod router;
#[cfg(target_os = "linux")]
mod transfer;

/// Unix identity and access policy. Defaults to read-only, reserved ports,
/// and root squashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportPolicy {
    /// Denies filesystem changes through this export. Enabled by default.
    pub read_only: bool,
    /// Requires a client source port below 1024. Enabled by default.
    pub require_reserved_port: bool,
    /// Maps UID 0 and each occurrence of GID 0 to the anonymous IDs.
    pub root_squash: bool,
    /// Maps every caller to the anonymous IDs and clears supplementary
    /// groups. Takes precedence over [`Self::root_squash`].
    pub all_squash: bool,
    /// User ID for squashed identities, defaulting to 65534.
    pub anonuid: u32,
    /// Group ID for squashed identities, defaulting to 65534.
    pub anongid: u32,
}
impl Default for ExportPolicy {
    fn default() -> Self {
        Self {
            read_only: true,
            require_reserved_port: true,
            root_squash: true,
            all_squash: false,
            anonuid: 65534,
            anongid: 65534,
        }
    }
}
impl ExportPolicy {
    pub(super) fn map(self, cred: &Credentials) -> Credentials {
        let mut result = cred.clone();
        self.map_in_place(&mut result);
        result
    }
    pub(super) fn map_in_place(self, result: &mut Credentials) {
        if self.all_squash {
            result.uid = self.anonuid;
            result.gid = self.anongid;
            result.groups.clear();
        } else if self.root_squash {
            if result.uid == 0 {
                result.uid = self.anonuid;
            }
            if result.gid == 0 {
                result.gid = self.anongid;
            }
            for gid in &mut result.groups {
                if *gid == 0 {
                    *gid = self.anongid;
                }
            }
        }
    }
}

/// Associates a client address selector with an [`ExportPolicy`].
///
/// Selectors accept an IP address, CIDR network, dotted IPv4 wildcard such
/// as `192.0.2.*`, or `*` for all clients. More matching address bits win.
/// The first rule wins a tie. If the selected rule rejects the source port
/// or security flavor, the server rejects the call without trying other rules.
///
/// Parse `selector(options)` to customize the policy. Use `ro` or `rw` for
/// access, `secure` or `insecure` for the port requirement, `root_squash` or
/// `no_root_squash` for root, and `all_squash` or `no_all_squash` for everyone.
/// Set anonymous IDs with `anonuid=` and `anongid=`. The `sec=` option lists
/// allowed flavors in order using `sys`, `krb5`, `krb5i`, or `krb5p`.
///
/// ```
/// use nfs::server::ClientRule;
///
/// let rule: ClientRule = "192.0.2.0/24(rw,secure,root_squash,sec=krb5p:krb5i)".parse()?;
/// assert!(!rule.policy().read_only);
/// assert!(rule.policy().require_reserved_port);
/// assert_eq!(rule.selector(), "192.0.2.0/24");
/// # Ok::<(), nfs::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientRule {
    selector: String,
    network: Option<(IpAddr, u128)>,
    policy: ExportPolicy,
    // RPC security pseudo-flavors in the administrator's preferred order.
    // An empty list inherits the listener's configured services.
    flavors: Vec<u32>,
}
impl ClientRule {
    /// Creates a rule inheriting the listener's RPC security flavors.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] for an invalid selector or an anonymous
    /// UID or GID equal to `u32::MAX`. Hostnames are unsupported.
    pub fn new(selector: &str, policy: ExportPolicy) -> Result<Self> {
        let invalid = || Error::Protocol(format!("invalid client selector {selector:?}"));
        if policy.anonuid == u32::MAX || policy.anongid == u32::MAX {
            return Err(Error::Protocol("invalid anonymous UID/GID".into()));
        }
        let network = if selector == "*" {
            None
        } else if selector.contains('*') {
            let mut parts = selector.split('.');
            let mut octets = [0u8; 4];
            let mut mask = 0u128;
            for octet in &mut octets {
                mask <<= 8;
                let field = parts.next().ok_or_else(invalid)?;
                if field != "*" {
                    *octet = field.parse::<u8>().map_err(|_| invalid())?;
                    mask |= 255;
                }
            }
            if parts.next().is_some() {
                return Err(invalid());
            }
            Some((IpAddr::from(octets), mask))
        } else {
            let (ip, prefix) = selector
                .split_once('/')
                .map_or((selector, None), |(ip, prefix)| (ip, Some(prefix)));
            let ip: IpAddr = ip.parse().map_err(|_| invalid())?;
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = prefix
                .map_or(Ok(bits), str::parse::<u32>)
                .map_err(|_| invalid())?;
            if prefix > bits {
                return Err(invalid());
            }
            let mask = if prefix == 0 {
                0
            } else {
                (u128::MAX >> (128 - prefix)) << (bits - prefix)
            };
            Some((ip, mask))
        };
        Ok(Self {
            selector: selector.to_owned(),
            network,
            policy,
            flavors: Vec::new(),
        })
    }
    /// Returns the original address selector without its policy options.
    pub fn selector(&self) -> &str {
        &self.selector
    }
    /// Returns the access restrictions and identity mapping for matching clients.
    pub fn policy(&self) -> ExportPolicy {
        self.policy
    }
    /// RPC security pseudo-flavors. An empty list inherits the server policy.
    pub fn security_flavors(&self) -> &[u32] {
        &self.flavors
    }
    fn allows(&self, flavor: u32) -> bool {
        self.flavors.is_empty() || self.flavors.contains(&flavor)
    }
    fn score(&self, addr: IpAddr) -> Option<u32> {
        let Some((ip, mask)) = self.network else {
            return Some(0);
        };
        let diff = match (ip, addr.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => u128::from(u32::from(a) ^ u32::from(b)),
            (IpAddr::V6(a), IpAddr::V6(b)) => u128::from(a) ^ u128::from(b),
            _ => return None,
        };
        (diff & mask == 0).then_some(1 + mask.count_ones())
    }
}
/// A filesystem mounted at an absolute NFS path with its own rules.
#[derive(Clone)]
pub struct Export {
    path: String,
    fs: Arc<dyn FileSystem>,
    rules: Vec<ClientRule>,
    referral: Option<Referral>,
    frozen: bool,
    #[cfg(target_os = "linux")]
    local: Option<PathBuf>,
}
impl Export {
    /// Associates a backend with an absolute NFS path and 1 to 256 client rules.
    /// The server validates paths and rules when binding or reloading.
    pub fn new(path: impl Into<String>, fs: impl FileSystem, rules: Vec<ClientRule>) -> Self {
        Self::with_shared_filesystem(path, Arc::new(fs), rules)
    }
    /// Creates an export from an existing backend. Reuse the same `Arc` and
    /// path when reloading to preserve handles. Each backend may appear only
    /// once in a given table.
    pub fn with_shared_filesystem(
        path: impl Into<String>,
        fs: Arc<dyn FileSystem>,
        rules: Vec<ClientRule>,
    ) -> Self {
        Self {
            path: path.into(),
            fs,
            rules,
            referral: None,
            frozen: false,
            #[cfg(target_os = "linux")]
            local: None,
        }
    }
    /// Returns the absolute path presented to NFS clients.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// Returns client rules in their configured order.
    pub fn rules(&self) -> &[ClientRule] {
        &self.rules
    }
    /// Replaces the rules while retaining the backend and path. To publish
    /// the change, pass the updated table to [`Server::reload_exports`].
    pub fn with_rules(mut self, rules: Vec<ClientRule>) -> Self {
        self.rules = rules;
        self
    }
    fn rule(&self, peer: SocketAddr) -> Option<&ClientRule> {
        self.rules
            .iter()
            .rev()
            .filter_map(|r| Some((r.score(peer.ip())?, r)))
            .max_by_key(|(s, _)| *s)
            .map(|(_, r)| r)
            .filter(|r| !r.policy.require_reserved_port || peer.port() < 1024)
    }
}
impl Server {
    /// Builds a server with 1 to 256 disjoint export roots. Configure identity
    /// mapping in each [`ClientRule`]. With durable recovery or distributed
    /// pNFS, the set of paths and their backing roots is fixed. Access rules
    /// may still be updated after draining active state. All candidates must
    /// use the same set of roots. Configuration order does not matter.
    ///
    /// Durable tables require independently recoverable backends with distinct
    /// persistent root handles. Backend handles must fit in 48 bytes, leaving
    /// 16 bytes for an opaque export identifier. Use one private handle
    /// directory per backend, outside every exported directory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] when the table is empty.
    /// [`ServerBuilder::bind`] validates the remaining configuration.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # #[cfg(target_os = "linux")]
    /// # {
    /// use nfs::server::{Export, Server};
    ///
    /// let exports = Export::parse(
    ///     "/public=/srv/public 192.0.2.0/24(ro,secure)\n/private=/srv/private 192.0.2.1(rw,secure)",
    /// )?;
    /// let server = Server::from_exports(exports.clone())?.bind("192.0.2.2:2049")?;
    /// let mut updated = exports;
    /// updated[1] = updated[1].clone().with_rules(vec!["192.0.2.1(ro,secure)".parse()?]);
    /// server.reload_exports(updated)?;
    /// server.shutdown()?;
    /// # }
    /// # Ok::<(), nfs::Error>(())
    /// ```
    pub fn from_exports(exports: Vec<Export>) -> Result<ServerBuilder> {
        let first = exports
            .first()
            .ok_or_else(|| Error::Protocol("empty exports".into()))?;
        let mut builder = Self::with_shared_filesystem(first.fs.clone()).export_path(&first.path);
        builder.exports = Some(exports);
        Ok(builder)
    }
    /// Replaces the entire export table. Already dispatched calls finish on
    /// their snapshot. Use [`Export::with_rules`] on a clone of an existing
    /// export to preserve handles while changing access rules.
    ///
    /// # Errors
    ///
    /// Fails if the server was started without an export table, the new
    /// configuration is invalid, or a change conflicts with active state.
    /// Drain opens, locks, layouts, copy tasks and delegation recalls before
    /// changing affected exports. A quota provider pins the set of roots.
    /// Failed validation preserves the previous table.
    pub fn reload_exports(&self, exports: Vec<Export>) -> Result<()> {
        let registry = self.registry()?;
        let _serial = registry.lock_update()?;
        self.replace_table(registry, exports)
    }
}
type Key = u32;
#[derive(Default)]
struct Objects {
    next: u32,
    nodes: HashMap<(Key, NodeId), NodeId>,
    by_id: HashMap<NodeId, (Key, NodeId)>,
}
pub(super) struct Registry {
    table: RwLock<Arc<Table>>,
    update: Mutex<()>,
    pub(super) dispatch: RwLock<()>,
    generation: std::sync::atomic::AtomicU64,
    objects: Mutex<Objects>,
    tokens: BTreeMap<Key, [u8; 16]>,
}
impl Registry {
    pub fn new(
        mut exports: Vec<Export>,
        security: Option<&security::SecurityState>,
    ) -> Result<Self> {
        exports.sort_by(|a, b| a.path.cmp(&b.path));
        let table = Table::build(exports, None)?;
        table.validate_security(security)?;
        Ok(Self {
            update: Mutex::new(()),
            dispatch: RwLock::new(()),
            table: RwLock::new(Arc::new(table)),
            objects: Mutex::default(),
            tokens: BTreeMap::new(),
            generation: 1.into(),
        })
    }
    /// The listener and monitor do not have a caller identity. Do not pin
    /// a real backend here, including after its export has been retired.
    pub(super) fn unscoped(self: &Arc<Self>, peer: SocketAddr) -> Arc<dyn FileSystem> {
        Arc::new(View {
            registry: self.clone(),
            table: Arc::new(Table::default()),
            peer,
            flavor: None,
        })
    }

    // Export keys start at 1 and are never recycled. Local backends generally
    // allocate small node numbers. Encode those directly so file churn needs
    // no mapping table. Reserve key zero for backends with wider identifiers.
    fn encode(&self, key: Key, local: NodeId) -> FsResult<NodeId> {
        if u32::try_from(local).is_ok() {
            return Ok((u64::from(key) << 32) | local);
        }
        let mut objects = self.objects.lock().map_err(|_| Status::ServerFault)?;
        if let Some(id) = objects.nodes.get(&(key, local)) {
            return Ok(*id);
        }
        if objects.nodes.len() >= 262144 {
            return Err(Status::NoSpc);
        }
        objects.next = objects.next.checked_add(1).ok_or(Status::NoSpc)?;
        let id = u64::from(objects.next);
        objects.nodes.insert((key, local), id);
        objects.by_id.insert(id, (key, local));
        Ok(id)
    }
    fn identity(&self, id: NodeId) -> FsResult<(Key, NodeId)> {
        let key = (id >> 32) as Key;
        if key != 0 {
            return Ok((key, id & u64::from(u32::MAX)));
        }
        self.objects
            .lock()
            .map_err(|_| Status::ServerFault)?
            .by_id
            .get(&id)
            .copied()
            .ok_or(Status::Stale)
    }

    fn lock_update(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.update
            .try_lock()
            .map_err(|_| Error::Protocol("another export update is in progress".into()))
    }
    fn snapshot(&self) -> Arc<Table> {
        self.table.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
#[derive(Clone, Default)]
struct Table {
    generation: u64,
    last_key: Key,
    exports: BTreeMap<Key, Export>,
    paths: BTreeMap<String, Key>,
    parents: BTreeMap<String, usize>,
    directories: BTreeMap<usize, String>,
    next_dir: usize,
}
impl Table {
    fn validate_security(&self, security: Option<&security::SecurityState>) -> Result<()> {
        let available = security.map_or_else(|| vec![crate::rpc::AUTH_SYS], |s| s.auth_flavors());
        for export in self.exports.values() {
            for rule in &export.rules {
                if rule.flavors.iter().any(|f| !available.contains(f)) {
                    return Err(Error::Protocol(format!(
                        "security mode for {} on {} is disabled on this server",
                        rule.selector, export.path
                    )));
                }
            }
        }
        Ok(())
    }

    fn build(exports: Vec<Export>, previous: Option<&Self>) -> Result<Self> {
        if !(1..=256).contains(&exports.len()) {
            return Err(Error::Protocol("expected 1 to 256 exports".into()));
        }
        let mut table = Self {
            generation: previous.map_or(1, |t| t.generation + 1),
            last_key: previous.map_or(0, |t| t.last_key),
            next_dir: previous.map_or(1, |t| t.next_dir),
            exports: BTreeMap::new(),
            paths: BTreeMap::new(),
            directories: BTreeMap::from([(0, String::new())]),
            parents: BTreeMap::from([(String::new(), 0)]),
        };
        #[cfg(target_os = "linux")]
        config::check_roots(&exports)?;
        for export in exports {
            let path = &export.path;
            if !path.starts_with('/')
                || path.len() > 1024
                || path
                    .split('/')
                    .skip(1)
                    .any(|c| matches!(c, "" | "." | "..") || c.contains('\0') || c.len() > 255)
                || table.paths.contains_key(path)
                || table.parents.contains_key(path)
            {
                return Err(Error::InvalidPath(path.clone()));
            }
            if !(1..=256).contains(&export.rules.len()) {
                return Err(Error::Protocol(
                    "expected 1 to 256 client rules per export".into(),
                ));
            }
            for (end, _) in path.match_indices('/').skip(1) {
                let part = &path[..end];
                if table.paths.contains_key(part) {
                    return Err(Error::InvalidPath(path.clone()));
                }
                if !table.parents.contains_key(part) {
                    let id = previous
                        .and_then(|t| t.parents.get(part))
                        .copied()
                        .unwrap_or_else(|| {
                            let n = table.next_dir;
                            table.next_dir += 1;
                            n
                        });
                    table.parents.insert(part.to_string(), id);
                    table.directories.insert(id, part.to_string());
                }
            }
            let key = if let Some((old_key, old)) =
                previous.and_then(|t| t.paths.get(path).map(|k| (*k, &t.exports[k])))
                && Arc::ptr_eq(&old.fs, &export.fs)
            {
                old_key
            } else {
                table.last_key = table
                    .last_key
                    .checked_add(1)
                    .ok_or_else(|| Error::Protocol("export id limit".into()))?;
                table.last_key
            };
            if table
                .exports
                .values()
                .any(|other| Arc::ptr_eq(&other.fs, &export.fs))
            {
                return Err(Error::Protocol(
                    "duplicate filesystem in export table".into(),
                ));
            }
            table.paths.insert(path.clone(), key);
            table.exports.insert(key, export);
        }
        table.check_registry_paths()?;
        Ok(table)
    }
}

/// Reauthorize even when the client already has a file handle or an OPEN.
pub(super) struct View {
    registry: Arc<Registry>,
    table: Arc<Table>,
    peer: SocketAddr,
    // MOUNT negotiates flavors before the client establishes NFS credentials.
    flavor: Option<u32>,
}
impl View {
    fn rule(&self, key: Key) -> FsResult<&ClientRule> {
        let entry = self.table.exports.get(&key).ok_or(Status::Stale)?;
        if entry.frozen {
            return Err(Status::Jukebox);
        }
        entry
            .rule(self.peer)
            .filter(|r| self.flavor.is_none_or(|f| r.allows(f)))
            .ok_or(Status::Access)
    }
    fn encode(&self, key: Key, local: NodeId) -> FsResult<NodeId> {
        self.rule(key)?;
        self.registry.encode(key, local)
    }
    fn object(&self, id: NodeId) -> FsResult<(Key, NodeId)> {
        let (key, local) = self.registry.identity(id)?;
        self.rule(key)?;
        Ok((key, local))
    }
    fn resolve(
        &self,
        id: NodeId,
        cred: &Credentials,
        write: bool,
    ) -> FsResult<(&dyn FileSystem, Key, NodeId, Credentials)> {
        let (key, local) = self.object(id)?;
        let rule = self.rule(key)?;
        if self.table.exports[&key].referral.is_some() {
            return Err(Status::Stale);
        }
        if write && rule.policy.read_only {
            return Err(Status::ReadOnlyFs);
        }
        Ok((
            &*self.table.exports[&key].fs,
            key,
            local,
            rule.policy.map(cred),
        ))
    }
    fn export_root(&self, key: Key) -> FsResult<NodeId> {
        self.encode(key, self.table.exports[&key].fs.root())
    }
    pub fn mount_flavors(&self, path: &str) -> Option<&[u32]> {
        let rule = self
            .table
            .exports
            .get(self.table.paths.get(path)?)?
            .rule(self.peer)?;
        Some(rule.security_flavors()).filter(|list| !list.is_empty())
    }
    pub fn node_flavors(&self, id: NodeId) -> FsResult<&[u32]> {
        let key = self.object(id)?.0;
        Ok(self.rule(key)?.security_flavors())
    }
    /// SECINFO may query a child before selecting its required service.
    pub fn child_flavors(&self, dir: usize, name: &str) -> FsResult<Option<&[u32]>> {
        let base = self.table.directories.get(&dir).ok_or(Status::Stale)?;
        let Some(key) = self.table.paths.get(&format!("{base}/{name}")) else {
            return Ok(None);
        };
        let export = &self.table.exports[key];
        if export.frozen {
            return Err(Status::Jukebox);
        }
        Ok(Some(
            export
                .rule(self.peer)
                .ok_or(Status::Access)?
                .security_flavors(),
        ))
    }
    pub fn wrong_security(&self, list: &[u32]) -> bool {
        !list.is_empty() && self.flavor.is_some_and(|f| !list.contains(&f))
    }
    pub fn mount(&self, path: &str) -> FsResult<NodeId> {
        let key = *self.table.paths.get(path).ok_or(Status::NoEnt)?;
        if self.table.exports[&key].referral.is_some() {
            return Err(Status::NoEnt);
        }
        self.export_root(key)
    }
    pub fn read_only(&self, id: NodeId) -> bool {
        !self
            .object(id)
            .and_then(|(k, _)| self.rule(k))
            .is_ok_and(|r| !r.policy.read_only)
    }
    pub fn referral(&self, id: NodeId) -> Option<(&str, &Referral)> {
        let e = self.table.exports.get(&self.object(id).ok()?.0)?;
        Some((&e.path, e.referral.as_ref()?))
    }
    pub fn fsid(&self, id: NodeId) -> FsResult<u64> {
        self.object(id).map(|(key, _)| u64::from(key))
    }
    pub fn list(&self) -> impl Iterator<Item = (&str, Vec<&str>)> {
        self.table
            .paths
            .iter()
            .filter(|(_, k)| self.rule(**k).is_ok() && self.table.exports[k].referral.is_none())
            .map(|(path, k)| {
                let rules = &self.table.exports[k].rules;
                let clients = if rules.iter().any(|r| r.selector == "*") {
                    vec![]
                } else {
                    rules.iter().map(|r| r.selector.as_str()).collect()
                };
                (path.as_str(), clients)
            })
    }
    pub fn parent(&self, id: NodeId) -> FsResult<Option<usize>> {
        let (key, local) = self.object(id)?;
        let e = &self.table.exports[&key];
        if e.fs.root() != local {
            return Ok(None);
        }
        let prefix = e.path.rsplit_once('/').unwrap().0;
        Ok(Some(self.table.parents[prefix]))
    }
    pub fn ancestor(&self, dir: usize) -> FsResult<usize> {
        let path = self.table.directories.get(&dir).ok_or(Status::Stale)?;
        let prefix = path.rsplit_once('/').ok_or(Status::NoEnt)?.0;
        Ok(self.table.parents[prefix])
    }
    pub fn valid_dir(&self, dir: usize) -> bool {
        self.table.directories.contains_key(&dir)
    }
    pub fn children(&self, dir: usize) -> FsResult<Vec<String>> {
        let path = self.table.directories.get(&dir).ok_or(Status::Stale)?;
        let mut names = std::collections::BTreeSet::new();
        for (p, k) in &self.table.paths {
            if self.rule(*k).is_ok()
                && let Some(rest) = p.strip_prefix(path).and_then(|s| s.strip_prefix('/'))
            {
                names.insert(rest.split('/').next().unwrap().to_owned());
            }
        }
        Ok(names.into_iter().collect())
    }
    pub fn lookup_dir(&self, dir: usize, name: &str) -> FsResult<(Option<NodeId>, usize)> {
        let base = self.table.directories.get(&dir).ok_or(Status::Stale)?;
        let path = format!("{base}/{name}");
        if let Some(&key) = self.table.paths.get(&path) {
            return Ok((Some(self.export_root(key)?), 0));
        }
        let child = *self.table.parents.get(&path).ok_or(Status::NoEnt)?;
        if self.children(child)?.is_empty() {
            return Err(Status::Access);
        }
        Ok((None, child))
    }
}
impl Shared {
    pub(super) fn generation(&self) -> u64 {
        if let Some(view) = &self.view {
            return view.table.generation;
        }
        self.exports
            .as_ref()
            .map_or(0, |r| r.generation.load(Ordering::Acquire))
    }

    pub(super) fn for_peer(&self, peer: SocketAddr, flavor: Option<u32>) -> Self {
        let mut scope = self.clone();
        if let Some(registry) = &self.exports {
            let view = Arc::new(View {
                registry: registry.clone(),
                table: registry.snapshot(),
                peer,
                flavor,
            });
            scope.fs = view.clone();
            scope.view = Some(view);
        }
        scope
    }
    pub(super) fn export_credentials(
        &self,
        _peer: SocketAddr,
        cred: &Credentials,
        path: &str,
    ) -> Option<Credentials> {
        match &self.view {
            Some(view) => {
                let key = *view.table.paths.get(path)?;
                if view.table.exports[&key].referral.is_some() {
                    return None;
                }
                Some(view.rule(key).ok()?.policy.map(cred))
            }
            None => (path == self.options.export_path).then(|| cred.clone()),
        }
    }
    pub(super) fn readonly(&self, id: NodeId) -> bool {
        self.options.read_only || self.view.as_ref().is_some_and(|v| v.read_only(id))
    }
    pub(super) fn check_node(&self, id: NodeId) -> FsResult<NodeId> {
        if let Some(v) = &self.view {
            v.object(id)?;
        }
        Ok(id)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Referral {
    pub server: String,
    pub root: String,
}
impl Referral {
    fn new(server: &str, root: &str) -> Result<Self> {
        if server.is_empty()
            || server.len() > 255
            || !server
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:-_".contains(&b))
            || !root.starts_with('/')
            || root.len() > 1024
            || root.contains('\0')
            || root != "/"
                && root
                    .split('/')
                    .skip(1)
                    .any(|s| matches!(s, "" | "." | "..") || s.len() > 255)
        {
            return Err(Error::Protocol("invalid NFSv4 referral target".into()));
        }
        Ok(Self {
            server: server.into(),
            root: root.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(target_os = "linux")]
    fn retired_exports_release_backends_and_handles_without_reusing_ids() -> Result<()> {
        let peer: SocketAddr = "127.0.0.1:4040".parse().unwrap();
        let rules = || vec!["*(ro,insecure)".parse().unwrap()];
        let backend = Arc::new(LocalFileSystem::new(std::env::temp_dir())?);
        let weak = Arc::downgrade(&backend);
        let export = Export::with_shared_filesystem("/old", backend, rules());
        let server = Server::from_exports(vec![export])?.bind("127.0.0.1:0")?;
        let reg = server.registry()?;
        let (handle, wide, first) = {
            let ctx = server.shared.for_peer(peer, Some(1));
            let root = ctx.view.as_ref().unwrap().mount("/old").unwrap();
            let first = reg.identity(root).unwrap().0;
            for local in [0, 1, u32::MAX as u64, u32::MAX as u64 + 1, u64::MAX] {
                let id = reg.encode(first, local).unwrap();
                assert_eq!(reg.identity(id), Ok((first, local)));
                assert_eq!(reg.encode(first, local), Ok(id));
            }
            (
                ctx.handle(root).unwrap(),
                reg.encode(first, u64::MAX).unwrap(),
                first,
            )
        };
        assert!(weak.upgrade().is_some());
        let replacement = || -> Result<Export> {
            Ok(Export::new(
                "/new",
                LocalFileSystem::new(std::env::temp_dir())?,
                rules(),
            ))
        };
        server.reload_exports(vec![replacement()?])?;
        assert!(weak.upgrade().is_none());
        assert!(server.shared.handles.lock().unwrap().by_token.is_empty());
        assert_eq!(reg.identity(wide), Err(Status::Stale));
        let ctx = server.shared.for_peer(peer, Some(1));
        let key = reg.snapshot().paths["/new"];
        assert_ne!(first, key);
        assert_ne!(reg.encode(key, u64::MAX).unwrap(), wide);
        assert_eq!(ctx.node(&handle), Err(Status::Stale));
        drop(ctx);
        server.shutdown()?;
        let restarted = Server::from_exports(vec![replacement()?])?.bind("127.0.0.1:0")?;
        assert_eq!(
            restarted.shared.for_peer(peer, Some(1)).node(&handle),
            Err(Status::Stale)
        );
        restarted.shutdown()
    }
    #[test]
    fn squash_maps_privileged_groups_and_drops_supplementary_groups() {
        let c = Credentials {
            uid: 0,
            gid: 0,
            groups: vec![0, 42],
        };
        let mut policy = ExportPolicy {
            anonuid: 21,
            anongid: 22,
            ..Default::default()
        };
        assert_eq!(
            policy.map(&c),
            Credentials {
                uid: 21,
                gid: 22,
                groups: vec![22, 42]
            }
        );
        policy.all_squash = true;
        assert_eq!(
            policy.map(&Credentials {
                uid: 7,
                gid: 8,
                ..c
            }),
            Credentials {
                uid: 21,
                gid: 22,
                groups: vec![]
            }
        );
    }
    #[test]
    fn ipv6_prefix_and_mapped_ipv4() {
        let ipv6 = "2001:db8:8000::/33".parse::<ClientRule>().unwrap();
        assert_eq!(ipv6.score("2001:db8:ffff::1".parse().unwrap()), Some(34));
        assert_eq!(ipv6.score("2001:db8:7fff::1".parse().unwrap()), None);
        let wildcard = "192.168.*.*".parse::<ClientRule>().unwrap();
        assert_eq!(
            wildcard.score("::ffff:192.168.1.2".parse().unwrap()),
            Some(17)
        );
        assert_eq!(wildcard.score("2001:db8::2".parse().unwrap()), None);
    }
}
