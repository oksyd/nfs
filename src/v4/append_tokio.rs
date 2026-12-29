use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

#[derive(Default)]
struct Cancellation {
    cancelled: AtomicBool,
    waker: Mutex<Option<Waker>>,
}
impl Cancellation {
    fn check(&self) -> Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            Err(Error::Io(std::io::ErrorKind::Interrupted.into()))
        } else {
            Ok(())
        }
    }
    async fn wait(&self) {
        std::future::poll_fn(|context| {
            let mut waker = self.waker.lock().unwrap_or_else(|error| error.into_inner());
            if self.cancelled.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                *waker = Some(context.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}
struct CancelOnDrop(Arc<Cancellation>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let wake = {
            let mut waker = self
                .0
                .waker
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            self.0.cancelled.store(true, Ordering::Release);
            waker.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

impl Client {
    /// Appends bytes under an exclusive whole-file NFS lock.
    ///
    /// All cooperating appenders must use the same locking convention. This
    /// does not prevent writers that ignore advisory locks from interfering.
    /// Contention is bounded by the retry policy; failures can leave a partial
    /// append. Cancelling the future stops further chunks and queues lock cleanup
    /// after the current RPC finishes; already submitted writes can complete.
    ///
    /// # Errors
    ///
    /// Fails if the file does not exist or the lock cannot be obtained within the
    /// retry budget. A write or unlock failure may leave appended bytes visible.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(client: &mut nfs::v4::tokio::Client) -> nfs::Result<()> {
    /// let record = b"completed\n";
    /// let written = client.append_locked("/export/events.log", record).await?;
    /// assert_eq!(written, record.len() as u64);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn append_locked(&mut self, path: &str, data: &[u8]) -> Result<u64> {
        self.append_from_reader_locked(path, std::io::Cursor::new(data.to_vec()))
            .await
    }

    /// Streams an append while holding a whole-file lock and renewing its lease.
    ///
    /// Takes ownership of the reader so an independent worker can always unlock
    /// after this future is cancelled, including while the reader is pending.
    /// No pending network RPC is cancelled internally. Cleanup requires the
    /// Tokio runtime to remain running. An error may leave a partial append.
    ///
    /// # Errors
    ///
    /// Reader, lock, write and cleanup failures propagate. Inspect the file before
    /// retrying because an error can follow a successful write.
    pub async fn append_from_reader_locked<R>(&mut self, path: &str, reader: R) -> Result<u64>
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        self.locks.ensure_valid()?;
        let mut builder = self
            .builder
            .clone()
            .managed_delegations(false)
            .automatic_lease_renewal(true);
        builder.owner_id = default_owner_id(&builder.host);
        builder.open_owner = default_open_owner(&builder.host);
        builder.callback = None;
        builder.max_minor_version = self.minor_version;
        builder.timeout = Some(builder.timeout.unwrap_or(Duration::from_secs(30)));
        let path = path.to_owned();
        let cancelled = Arc::new(Cancellation::default());
        let cancel = CancelOnDrop(cancelled.clone());
        let task = ::tokio::spawn(async move {
            cancelled.check()?;
            let mut worker = Self::connect_with_builder(builder).await?;
            let result = worker.append_locked_reader(&path, reader, &cancelled).await;
            let shutdown = if worker.minor_version == 0 {
                // Minor zero has no DESTROY_CLIENTID; released client state
                // expires with its lease after the connection is closed.
                worker.shutdown().await
            } else {
                worker.destroy_client_id().await
            };
            finish_with_close(result, shutdown)
        });
        let result = task.await.map_err(|error| {
            Error::OutcomeUnknown(Box::new(Error::Protocol(format!(
                "locked append worker failed: {error}"
            ))))
        })?;
        drop(cancel);
        result
    }

    async fn append_locked_reader<R: AsyncRead + Unpin>(
        &mut self,
        path: &str,
        mut reader: R,
        cancelled: &Cancellation,
    ) -> Result<u64> {
        let mut retry = 0;
        let lock = loop {
            cancelled.check()?;
            match self.write_lock(path, 0, u64::MAX).await {
                Ok(lock) => break lock,
                Err(Error::NfsV4 {
                    status: Status::Denied,
                    ..
                }) if self.retry_policy.delay_for_retry(retry).is_some() => {
                    let delay = self.retry_policy.delay_for_retry(retry).unwrap();
                    retry += 1;
                    ::tokio::select! { _ = cancelled.wait() => { cancelled.check()?; }, _ = ::tokio::time::sleep(delay) => {} }
                }
                Err(error) => return Err(error),
            }
        };
        let result = async {
            cancelled.check()?;
            let state = self.locks.get(&lock)?;
            let response = self
                .compound(vec![
                    Operation::PutFh(state.handle),
                    Operation::GetAttr(Bitmap::from_known_attrs(&[FATTR4_SIZE])),
                ])
                .await?;
            let mut offset = response_getattr(&response)?
                .parse_basic()?
                .size
                .ok_or_else(|| {
                    Error::Protocol("NFSv4 size attribute is required for locked append".into())
                })?;
            let state = self.locks.get(&lock)?;
            let opened = OpenedFile {
                handle: state.handle,
                stateid: state.lock_stateid,
            };
            let mut buffer = vec![0; self.write_size as usize];
            let mut written = 0;
            loop {
                cancelled.check()?;
                let count = ::tokio::select! {
                    _ = cancelled.wait() => { cancelled.check()?; 0 },
                    read = reader.read(&mut buffer) => read?,
                };
                if count == 0 {
                    return Ok(written);
                }
                cancelled.check()?;
                self.write_opened_at(&opened, offset, &buffer[..count])
                    .await?;
                advance_offset(&mut offset, count, "NFSv4 locked append")?;
                advance_offset(&mut written, count, "NFSv4 locked append total")?;
            }
        }
        .await;
        let unlock = self.unlock(lock).await;
        finish_with_close(result, unlock)
    }
}
