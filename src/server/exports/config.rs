use super::*;

impl std::str::FromStr for ClientRule {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        let (selector, options) = if let Some((host, tail)) = text.split_once('(') {
            (
                host,
                tail.strip_suffix(')')
                    .ok_or_else(|| Error::Protocol(format!("unterminated options in {text:?}")))?,
            )
        } else {
            (text, "")
        };
        let mut p = ExportPolicy::default();
        let mut flavors = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for option in options.split(',').filter(|_| !options.is_empty()) {
            let bad = || Error::Protocol(format!("invalid export option {option:?}"));
            let key = match option {
                "rw" | "ro" => {
                    p.read_only = option == "ro";
                    "access"
                }
                "secure" | "insecure" => {
                    p.require_reserved_port = option == "secure";
                    "port"
                }
                "root_squash" | "no_root_squash" => {
                    p.root_squash = option == "root_squash";
                    "root"
                }
                "all_squash" | "no_all_squash" => {
                    p.all_squash = option == "all_squash";
                    "squash"
                }
                _ if option.starts_with("sec=") => {
                    for name in option[4..].split(':') {
                        let flavor = match name {
                            "sys" => crate::rpc::AUTH_SYS,
                            "krb5" => 390003,
                            "krb5i" => 390004,
                            "krb5p" => 390005,
                            _ => return Err(bad()),
                        };
                        if flavors.contains(&flavor) {
                            return Err(bad());
                        }
                        flavors.push(flavor);
                    }
                    "sec"
                }
                // Stable writes are mandatory. This server does not coalesce
                // writes, expose nested exports or use subtree file handles.
                "sync" | "hide" | "no_subtree_check" => option,
                "wdelay" | "no_wdelay" => "delay",
                _ if option.starts_with("anonuid=") => {
                    p.anonuid = option[8..].parse().map_err(|_| bad())?;
                    "anonuid"
                }
                _ if option.starts_with("anongid=") => {
                    p.anongid = option[8..].parse().map_err(|_| bad())?;
                    "anongid"
                }
                _ => return Err(bad()),
            };
            if !seen.insert(key) {
                return Err(Error::Protocol(format!(
                    "duplicate or conflicting option {option:?}"
                )));
            }
        }
        let mut rule = Self::new(selector, p)?;
        rule.flavors = flavors;
        Ok(rule)
    }
}

#[cfg(target_os = "linux")]
impl Export {
    /// Loads Linux directory exports from up to 1 MiB of text. Each line has
    /// an absolute path followed by whitespace-separated [`ClientRule`] values.
    /// Use `/alias=/local/directory` for a different client-visible name.
    /// A `#` starts a comment. No shell expansion or DNS lookup takes place.
    ///
    /// # Errors
    ///
    /// Returns an error if a directory cannot be opened, a rule is invalid,
    /// or the table contains overlapping roots or invalid paths. The table
    /// must contain 1 to 256 exports with 1 to 256 rules per export.
    pub fn parse(text: &str) -> Result<Vec<Self>> {
        Self::parse_with(text, None)
    }
    /// Canonical directory backing an entry loaded from an exports file.
    pub fn local_path(&self) -> Option<&std::path::Path> {
        self.local.as_deref()
    }
    fn parse_with(text: &str, previous: Option<&Table>) -> Result<Vec<Self>> {
        let mut exports: Vec<Self> = Vec::new();
        if text.len() > 1024 * 1024 {
            return Err(Error::Protocol("exports file exceeds 1 MiB".into()));
        }
        for (index, line) in text.lines().enumerate() {
            let mut fields = line.split('#').next().unwrap().split_whitespace();
            let Some(spec) = fields.next() else {
                continue;
            };
            let (path, dir) = spec.split_once('=').unwrap_or((spec, spec));
            if !dir.starts_with('/') || dir.contains('=') || exports.len() >= 256 {
                return Err(Error::InvalidPath(spec.into()));
            }
            let rules = fields
                .take(257)
                .map(|s| s.parse::<ClientRule>())
                .collect::<Result<Vec<_>>>()
                .map_err(|e| Error::Protocol(format!("exports line {}: {e}", index + 1)))?;
            let local = std::fs::canonicalize(dir)?;
            let same = previous
                .and_then(|t| t.paths.get(path).map(|k| &t.exports[k]))
                .filter(|e| e.local.as_ref() == Some(&local));
            let fs: Arc<dyn FileSystem> = if let Some(old) = same {
                use std::os::unix::fs::MetadataExt;
                let m = std::fs::metadata(&local)?;
                let c = Credentials {
                    uid: 65534,
                    gid: 65534,
                    groups: vec![],
                };
                let attr = old
                    .fs
                    .getattr(old.fs.root(), &c)
                    .map_err(|_| Error::InvalidPath(path.into()))?;
                if (m.dev(), m.ino()) == (attr.fsid, attr.fileid) {
                    old.fs.clone()
                } else {
                    Arc::new(LocalFileSystem::new(&local)?)
                }
            } else {
                Arc::new(LocalFileSystem::new(&local)?)
            };
            let mut export = Self::with_shared_filesystem(path, fs, rules);
            export.local = Some(local);
            exports.push(export);
        }
        Table::build(exports.clone(), previous)?;
        Ok(exports)
    }
}
#[cfg(target_os = "linux")]
impl Server {
    /// Parses [`Export::parse`] syntax and validates the entire table before
    /// replacing it. Reuses pinned backends for unchanged paths and roots.
    ///
    /// # Errors
    ///
    /// Returns parsing or [`Self::reload_exports`] errors without publishing
    /// the invalid table.
    pub fn reload_exports_text(&self, text: &str) -> Result<()> {
        self.reload_exports_checked(text, |_| Ok(()))
    }
    /// Applies local path checks to the same pinned roots that will be published.
    /// The callback runs under the update lock and must not re-enter the
    /// server's export management methods.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::reload_exports_text`] failures and any error from
    /// `validate`. No partial table is published.
    pub fn reload_exports_checked(
        &self,
        text: &str,
        mut validate: impl FnMut(&Export) -> Result<()>,
    ) -> Result<()> {
        let registry = self.registry()?;
        let _serial = registry.lock_update()?;
        let previous = registry.snapshot();
        let exports = Export::parse_with(text, Some(&previous))?;
        for entry in &exports {
            validate(entry)?;
        }
        self.replace_table(registry, exports)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn check_roots(exports: &[Export]) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mut roots = std::collections::HashSet::new();
    let mut parents = std::collections::HashSet::new();
    for path in exports.iter().filter_map(Export::local_path) {
        let metadata = path.metadata()?;
        let id = (metadata.dev(), metadata.ino());
        if parents.contains(&id) || !roots.insert(id) {
            return Err(Error::Protocol(
                "overlapping local export directories".into(),
            ));
        }
        for parent in path.ancestors().skip(1) {
            let metadata = parent.metadata()?;
            let id = (metadata.dev(), metadata.ino());
            if roots.contains(&id) {
                return Err(Error::Protocol(
                    "overlapping local export directories".into(),
                ));
            }
            parents.insert(id);
        }
    }
    Ok(())
}
