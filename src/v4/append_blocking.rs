use super::*;

impl Client {
    /// Appends bytes while holding an exclusive lock over the entire file.
    ///
    /// Coordinates with other clients using the same NFS byte-range locking
    /// convention; writers that ignore advisory locks can still interfere.
    /// The existing file is opened once, its size is read under the lock, and
    /// WRITE uses the lock stateid. Errors can leave a partially appended record.
    /// Lock contention is bounded by the configured retry policy.
    ///
    /// # Errors
    ///
    /// Fails if the file does not exist or the lock cannot be obtained within the
    /// retry budget. A write or unlock failure may leave appended bytes visible.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(client: &mut nfs::v4::blocking::Client) -> nfs::Result<()> {
    /// let record = b"completed\n";
    /// let written = client.append_locked("/export/events.log", record)?;
    /// assert_eq!(written, record.len() as u64);
    /// # Ok(())
    /// # }
    /// ```
    pub fn append_locked(&mut self, path: &str, data: &[u8]) -> Result<u64> {
        self.append_from_reader_locked(path, &mut std::io::Cursor::new(data))
    }

    /// Streams an append under a whole-file lock, with automatic lease renewal.
    ///
    /// Uses an isolated client identity so cleanup cannot affect this client's
    /// existing locks. The reader can block; its lock lease is renewed by an
    /// independent connection. Partial writes are not rolled back on failure.
    ///
    /// # Errors
    ///
    /// Reader, lock, write and cleanup failures propagate. Inspect the file before
    /// retrying because an error can follow a successful write.
    pub fn append_from_reader_locked<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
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
        let mut worker = Self::connect_with_builder(builder)?;
        let result = worker.append_locked_reader(path, reader);
        let shutdown = if worker.minor_version == 0 {
            // Minor zero has no DESTROY_CLIENTID; released client state
            // expires with its lease after the connection is closed.
            worker.shutdown()
        } else {
            worker.destroy_client_id()
        };
        finish_with_close(result, shutdown)
    }

    fn append_locked_reader<R: Read + ?Sized>(
        &mut self,
        path: &str,
        reader: &mut R,
    ) -> Result<u64> {
        let mut retry = 0;
        let lock = loop {
            match self.write_lock(path, 0, u64::MAX) {
                Ok(lock) => break lock,
                Err(Error::NfsV4 {
                    status: Status::Denied,
                    ..
                }) if self.retry_policy.delay_for_retry(retry).is_some() => {
                    let delay = self.retry_policy.delay_for_retry(retry).unwrap();
                    retry += 1;
                    std::thread::sleep(delay);
                }
                Err(error) => return Err(error),
            }
        };
        let result = (|| {
            let state = self.locks.get(&lock)?;
            let response = self.compound(vec![
                Operation::PutFh(state.handle),
                Operation::GetAttr(Bitmap::from_known_attrs(&[FATTR4_SIZE])),
            ])?;
            let offset = response_getattr(&response)?
                .parse_basic()?
                .size
                .ok_or_else(|| {
                    Error::Protocol("NFSv4 size attribute is required for locked append".into())
                })?;
            // GETATTR may have safely recovered the session and refreshed the
            // tracked lock state. Read the current stateid after that request.
            let state = self.locks.get(&lock)?;
            let opened = OpenedFile {
                handle: state.handle,
                stateid: state.lock_stateid,
            };
            self.write_opened_from_reader_at(&opened, offset, reader)
        })();
        let unlock = self.unlock(lock);
        finish_with_close(result, unlock)
    }
}
