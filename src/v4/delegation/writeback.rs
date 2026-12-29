//! Bounded write-back for explicitly acquired write delegations.
use super::*;
use crate::v4::client::{response_commit, response_write};
use crate::xdr::Encoder;

const CACHE_LIMIT: usize = 8 * 1024 * 1024;
const MAX_EXTENTS: usize = 4096;

#[derive(Debug)]
pub(super) struct Cache {
    size: u64,
    change: u64,
    limit: NfsSpaceLimit,
    write_size: usize,
    bytes: usize,
    blocks: u64,
    pending: Vec<(u64, Vec<u8>)>,
}

/// Explicit NFSv4.1+ write delegation. Writes are buffered in memory until
/// [`Self::flush`], return, recall or client shutdown. Until then, ordinary
/// reads on the same client may still see old bytes. Do not mix these writes
/// with other I/O to the file by this client. A crash can lose pending data.
/// Always check the result of flush or return before assuming persistence.
///
/// The worker retains the grant after the token is dropped. Keep a token to
/// observe failure or return it explicitly with [`Self::return_now`].
#[derive(Debug, Clone)]
pub struct WriteDelegation(ManagedDelegation);
impl WriteDelegation {
    /// Whether the grant can still accept writes.
    pub fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
    /// Whether the server acknowledged return after flushing.
    pub fn is_returned(&self) -> bool {
        self.0.is_returned()
    }
    /// True if the grant or control path was lost. Reconcile remote contents.
    pub fn is_lost(&self) -> bool {
        self.0.is_lost()
    }
    /// Queues an overwrite or extension without sending an RPC. Writes are
    /// applied in queue order. A single batch holds up to 8 MiB or 4096 writes.
    ///
    /// # Errors
    ///
    /// Rejects recalled grants, offset overflow, writes exceeding the server's
    /// space limit or a full batch. Flush before retrying a full batch.
    pub fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<()> {
        let mut guard = self
            .0
            .grant
            .cache
            .lock()
            .map_err(|_| Error::Protocol("write cache poisoned".into()))?;
        if !self.is_valid() {
            return Err(Error::Protocol(
                "write delegation is no longer valid".into(),
            ));
        }
        let c = guard
            .as_mut()
            .ok_or_else(|| Error::Protocol("missing write delegation".into()))?;
        if bytes.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| Error::Protocol("delegated write overflows".into()))?;
        if bytes.len() > CACHE_LIMIT - c.bytes || c.pending.len() >= MAX_EXTENTS {
            return Err(Error::Protocol(
                "delegation cache full, flush pending writes".into(),
            ));
        }
        match c.limit {
            NfsSpaceLimit::Size(size) if end <= size => {}
            NfsSpaceLimit::Blocks {
                num_blocks,
                bytes_per_block,
            } if bytes_per_block > 0 => {
                let unit = u64::from(bytes_per_block);
                let blocks = (end - 1) / unit - offset / unit + 1;
                if blocks > u64::from(num_blocks).saturating_sub(c.blocks) {
                    return Err(Error::Protocol("delegation block limit exceeded".into()));
                }
                c.blocks += blocks;
            }
            _ => return Err(Error::Protocol("delegation size limit exceeded".into())),
        }
        c.size = c.size.max(end);
        c.change = c.change.wrapping_add(1);
        c.bytes += bytes.len();
        c.pending.push((offset, bytes.to_vec()));
        Ok(())
    }

    /// Waits for stable storage while keeping the grant. This blocks the
    /// calling thread. Tokio callers can use `spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Returns an error on lost state, timeout, failed WRITE or COMMIT, or
    /// changed verifier. A timed-out operation can still finish on the server.
    pub fn flush(&self) -> Result<()> {
        if !self.is_valid() {
            return Err(Error::Protocol(
                "write delegation is no longer valid".into(),
            ));
        }
        let (tx, rx) = mpsc::channel();
        self.0
            .commands
            .send(Command::Flush(self.0.grant.clone(), tx))
            .map_err(|_| Error::Protocol("delegation worker stopped".into()))?;
        rx.recv_timeout(self.0.timeout.saturating_mul(3))
            .map_err(|_| Error::Protocol("delegation flush timed out".into()))?
    }

    /// Flushes all pending writes and returns the delegation. This blocks
    /// the calling thread. Tokio callers can use `spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Propagates write-back, state loss and delegation return errors.
    pub fn return_now(&self) -> Result<()> {
        self.0.return_now()
    }
}
impl Runtime {
    pub(crate) fn manage_write(
        &self,
        handle: &FileHandle,
        delegation: OpenDelegation,
        attrs: Result<BasicAttributes>,
        write_size: u32,
    ) -> Result<Option<WriteDelegation>> {
        let write = match delegation {
            OpenDelegation::Write(write) => write,
            OpenDelegation::Read(read) => {
                self.registry.recall(handle, read.stateid, false);
                return Ok(None);
            }
            _ => return Ok(None),
        };
        let grant = self.registry.grant(handle, write.stateid);
        if write.recall {
            self.registry.recall(handle, write.stateid, false);
            return Ok(None);
        }
        let token = self.registry.token(grant.clone());
        let mut guard = grant
            .cache
            .lock()
            .map_err(|_| Error::Protocol("write cache poisoned".into()))?;
        if !token.is_valid() {
            return Ok(None);
        }
        if guard.is_none() {
            let attrs = attrs.inspect_err(|_| {
                self.registry.recall(handle, write.stateid, false);
            })?;
            let (Some(size), Some(change)) = (attrs.size, attrs.change) else {
                drop(guard);
                self.registry.recall(handle, write.stateid, false);
                return Err(Error::Protocol(
                    "write delegation requires SIZE and CHANGE".into(),
                ));
            };
            *guard = Some(Cache {
                size,
                change,
                limit: write.space_limit,
                write_size: write_size as usize,
                bytes: 0,
                blocks: 0,
                pending: Vec::new(),
            });
        }
        Ok(Some(WriteDelegation(token)))
    }
}
impl Registry {
    pub(super) fn cached_attributes(
        &self,
        handle: &FileHandle,
        requested: &Bitmap,
    ) -> std::result::Result<Fattr, Status> {
        for g in self.snapshot() {
            if g.handle != *handle || g.status.load(Ordering::Acquire) != ACTIVE {
                continue;
            }
            let guard = g.cache.lock().map_err(|_| Status::ServerFault)?;
            let Some(cache) = guard.as_ref() else {
                continue;
            };
            let attrmask = Bitmap::from_supported_attrs(requested, &[FATTR4_CHANGE, FATTR4_SIZE])
                .map_err(|_| Status::ServerFault)?;
            let mut values = Encoder::new();
            if attrmask.contains(FATTR4_CHANGE) {
                values.write_u64(cache.change);
            }
            if attrmask.contains(FATTR4_SIZE) {
                values.write_u64(cache.size);
            }
            return Ok(Fattr {
                attrmask,
                attr_vals: values.into_bytes(),
            });
        }
        Err(Status::BadHandle)
    }
}

impl Control {
    pub(super) fn flush_grant(&mut self, g: &Grant) -> Result<()> {
        if g.status.load(Ordering::Acquire) != ACTIVE {
            return Err(Error::Protocol("delegation is no longer active".into()));
        }
        let (pending, limit) = {
            let mut guard = g
                .cache
                .lock()
                .map_err(|_| Error::Protocol("write cache poisoned".into()))?;
            let Some(cache) = guard.as_mut() else {
                return Ok(());
            };
            cache.bytes = 0;
            (
                std::mem::take(&mut cache.pending),
                cache.write_size.min(self.write_limit),
            )
        };
        for (mut offset, bytes) in pending {
            let mut rest = bytes.as_slice();
            while !rest.is_empty() {
                if limit == 0 || g.status.load(Ordering::Acquire) != ACTIVE {
                    return Err(Error::Protocol("cannot flush delegated data".into()));
                }
                let n = rest.len().min(limit);
                let reply = self.call(vec![
                    Operation::PutFh(g.handle.clone()),
                    Operation::Write {
                        stateid: g.stateid,
                        offset,
                        stable: StableHow::FileSync,
                        data: rest[..n].to_vec(),
                    },
                ])?;
                let result = response_write(&reply, n as u32)?;
                if result.committed != StableHow::FileSync {
                    let commit = self.call(vec![
                        Operation::PutFh(g.handle.clone()),
                        Operation::Commit {
                            offset,
                            count: result.count,
                        },
                    ])?;
                    if response_commit(&commit)?.verifier != result.verifier {
                        return Err(Error::Protocol("delegated WRITE verifier changed".into()));
                    }
                }
                rest = &rest[result.count as usize..];
                offset += u64::from(result.count);
            }
        }
        Ok(())
    }
}
