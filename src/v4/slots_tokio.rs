use super::*;
use crate::v4::slots;

impl ClientBuilder {
    /// Requests 1 to 32 forechannel slots. The default is one.
    /// [`Client::read_range_parallel`] can use the extra slots on NFSv4.1
    /// and later. The server may grant fewer slots or reduce its limit later.
    pub fn session_slots(mut self, count: u32) -> Self {
        self.session_slots = count;
        self
    }
}
impl Client {
    /// Current upper bound on simultaneous range reads, including the main
    /// connection. NFSv4.0 always reports one.
    pub fn session_slots(&self) -> usize {
        self.read_slots.count()
    }

    /// Reads consecutive chunks on separate TCP connections bound to one
    /// NFSv4 session and assembles the bytes in file order. Short reads
    /// resume at the first missing byte. A single slot uses [`Self::read_range`].
    /// The operation does not provide an atomic snapshot of a changing file.
    ///
    /// # Errors
    ///
    /// Returns errors for invalid ranges, failed OPEN, BIND_CONN_TO_SESSION,
    /// SEQUENCE, READ, or CLOSE. An interrupted batch forces session recovery
    /// before another request so an uncertain slot is never reused.
    pub async fn read_range_parallel(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
    ) -> Result<Vec<u8>> {
        offset
            .checked_add(count)
            .ok_or_else(|| Error::Protocol("parallel read range overflows".into()))?;
        if self.session_slots() == 1 || count <= u64::from(self.read_size) {
            return self.read_range(path, offset, count).await;
        }
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let result = self.parallel_opened(&opened, offset, count).await;
        let close = self.close(opened).await;
        finish_with_close(result, close)
    }

    async fn parallel_opened(
        &mut self,
        opened: &OpenedFile,
        mut offset: u64,
        mut remaining: u64,
    ) -> Result<Vec<u8>> {
        validate_session_compound_operation_count(2, self.max_operations)?;
        let minor = self.minor_version;
        let peer = self.rpc.peer_addr()?;
        let width = (remaining
            .div_ceil(self.read_size.into())
            .min(self.session_slots() as u64)) as usize;
        let mut extra = Vec::new();
        for _ in 1..width {
            let rpc = RpcClient::connect_with_reserved_port(
                peer,
                self.builder.rpc_auth(),
                self.builder.timeout,
                self.builder.reserved_port,
            )
            .await?;
            #[cfg(feature = "tokio-tls")]
            let rpc = rpc
                .secure(self.builder.tls.as_ref(), NFS4_PROGRAM, NFS4_VERSION)
                .await?;
            let mut rpc = rpc;
            #[cfg(feature = "ssv")]
            if let Some(state) = &self.builder.ssv {
                rpc.ssv = Some(state.session());
            }
            if let Some(observer) = &self.builder.connection_observer {
                observer.notify(rpc.local_addr()?, rpc.peer_addr()?);
            }
            rpc.set_max_record_size(max_record_size_for_payloads(&[self.read_size]))?;
            let response = raw_compound_with_rpc(
                &mut rpc,
                "bind-read-slot",
                minor,
                slots::bind(self.session_id),
            )
            .await?;
            slots::verify(self.session_id, &response)?;
            extra.push(rpc);
        }
        let mut out = Vec::new();
        while remaining > 0 {
            self.locks.ensure_valid()?;
            let reads = self.read_slots.plan(
                self.session_id,
                self.sequence_id,
                (&opened.handle, opened.stateid),
                offset,
                remaining.min(width as u64 * u64::from(self.read_size)),
                self.read_size,
            );
            self.recovery_pending = true;
            let mut pending: Vec<_> = std::iter::once(&mut self.rpc)
                .chain(extra.iter_mut())
                .zip(&reads)
                .map(|(rpc, read)| {
                    Box::pin(raw_compound_with_rpc(rpc, "read-slot", minor, read.ops()))
                })
                .collect();
            let mut completed: Vec<_> = std::iter::repeat_with(|| None)
                .take(pending.len())
                .collect();
            let replies = std::future::poll_fn(|cx| {
                let mut done = true;
                for (task, reply) in pending.iter_mut().zip(&mut completed) {
                    if reply.is_none() {
                        match std::future::Future::poll(task.as_mut(), cx) {
                            std::task::Poll::Ready(result) => *reply = Some(result),
                            std::task::Poll::Pending => done = false,
                        }
                    }
                }
                if done {
                    std::task::Poll::Ready(completed.iter_mut().filter_map(Option::take).collect())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            drop(pending);
            let batch = self
                .read_slots
                .collect(&mut self.sequence_id, &reads, replies)?;
            self.recovery_pending = false;
            if batch.revoked {
                self.check_revoked_locks().await?;
                self.locks.ensure_valid()?;
            }
            advance_offset(&mut offset, batch.data.len(), "parallel READ")?;
            remaining -= batch.data.len() as u64;
            out.extend_from_slice(&batch.data);
            if batch.eof {
                break;
            }
        }
        for rpc in &mut extra {
            rpc.destroy_gss_context().await?;
        }
        Ok(out)
    }
}
