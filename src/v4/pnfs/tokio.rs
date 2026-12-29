#[path = "volume_async.rs"]
mod volumes;
use super::*;
use crate::v4::callback::{CALLBACK_PROGRAM, CallbackServer};
use crate::v4::pnfs::object;
use crate::v4::pnfs::{Device, Piece, RecallState, segment_at, socket_address};
use std::collections::HashMap;
use std::sync::Arc;

impl Client {
    /// Reads a range directly from pNFS file-layout data servers.
    ///
    /// Uses a short-lived client identity, OPEN and layout, and a dedicated
    /// callback connection. Layouts are returned before CLOSE. Server support
    /// for the NFSv4.1 file layout and a callback channel is required.
    ///
    /// # Cancellation
    ///
    /// Dropping the future signals a running worker to stop at an I/O boundary.
    /// An in-flight RPC can still complete. Keep the runtime alive during cleanup.
    ///
    /// # Errors
    ///
    /// A nonempty read fails on range overflow, unsupported layouts, a recall
    /// during transfer or a data-server error. There is no automatic fallback.
    /// Use [`Self::read_range`] for ordinary NFS I/O.
    pub async fn read_pnfs_range(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
    ) -> Result<Vec<u8>> {
        self.read_pnfs_range_with_layout(path, offset, count, LayoutType::NfsV4_1Files)
            .await
    }

    /// Uses the selected pNFS file layout for this transfer. See
    /// [`crate::v4::pnfs`] for supported Flex Files devices and mirroring.
    /// The cleanup and cancellation behavior matches [`Self::read_pnfs_range`].
    ///
    /// # Errors
    ///
    /// Also rejects unsupported layout types or incompatible data servers.
    pub async fn read_pnfs_range_with_layout(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
        layout_type: LayoutType,
    ) -> Result<Vec<u8>> {
        if !matches!(
            layout_type,
            LayoutType::NfsV4_1Files | LayoutType::FlexFiles
        ) {
            return Err(Error::nfsv4("pNFS file layout", Status::UnknownLayoutType));
        }
        self.pnfs_read_transfer(path, offset, count, layout_type, None)
            .await
    }

    /// Reads a file through a trusted object storage adapter. Tries the next
    /// mirror after a failed read, then reconstructs a single missing data
    /// column using XOR parity when available. Reports failures at LAYOUTRETURN.
    /// Use a private channel for the capabilities, such as RPCSEC_GSS privacy.
    ///
    /// # Errors
    ///
    /// Propagates negotiation, device, recall and cleanup failures.
    /// SSV-wrapped capabilities are rejected.
    pub async fn read_pnfs_object_range(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
        storage: Arc<dyn object::Storage>,
    ) -> Result<Vec<u8>> {
        self.pnfs_read_transfer(path, offset, count, LayoutType::Osd2Objects, Some(storage))
            .await
    }

    async fn pnfs_read_transfer(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
        layout_type: LayoutType,
        storage: Option<Arc<dyn object::Storage>>,
    ) -> Result<Vec<u8>> {
        self.locks.ensure_valid()?;
        if count == 0 {
            return Ok(Vec::new());
        }
        offset
            .checked_add(count)
            .ok_or_else(|| Error::Protocol("pNFS read range overflows".into()))?;
        let (mut metadata, callbacks, recall) = self.pnfs_context(layout_type).await?;
        let cancel = CancelOnDrop(recall.clone());
        let path = path.to_owned();
        let task = ::tokio::spawn(async move {
            let result = metadata
                .pnfs_read_operation(&path, offset, count, &callbacks, &recall, storage)
                .await;
            let shutdown = metadata.destroy_client_id().await;
            drop(callbacks);
            finish_with_close(result, shutdown)
        });
        let result = task
            .await
            .map_err(|error| Error::Protocol(format!("pNFS read worker failed: {error}")))?;
        drop(cancel);
        result
    }

    /// Writes an existing file directly through pNFS data servers.
    ///
    /// Commits data and layout metadata before returning the layout. Failed
    /// writes are never automatically replayed.
    ///
    /// # Cancellation
    ///
    /// Dropping the future signals a running worker to stop at an I/O boundary.
    /// An in-flight RPC can still complete. Keep the runtime alive during cleanup.
    ///
    /// # Errors
    ///
    /// An invalid range, recall, data-server error or failed commit can abort
    /// the transfer. Check the affected range for partial writes before retrying.
    pub async fn write_pnfs_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        self.write_pnfs_at_with_layout(path, offset, data, LayoutType::NfsV4_1Files)
            .await
    }

    /// Uses the selected pNFS file layout for this transfer. See
    /// [`crate::v4::pnfs`] for supported Flex Files devices and mirroring.
    /// The cleanup and cancellation behavior matches [`Self::write_pnfs_at`].
    ///
    /// # Errors
    ///
    /// Also rejects unsupported layout types or incompatible data servers.
    /// A failed write can leave a partially updated file.
    pub async fn write_pnfs_at_with_layout(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        layout_type: LayoutType,
    ) -> Result<()> {
        if !matches!(
            layout_type,
            LayoutType::NfsV4_1Files | LayoutType::FlexFiles
        ) {
            return Err(Error::nfsv4("pNFS file layout", Status::UnknownLayoutType));
        }
        self.pnfs_write_transfer(path, offset, data, layout_type, None)
            .await
    }

    /// Writes via a trusted object adapter. RAID 0 accepts arbitrary ranges.
    /// RAID 4 and RAID 5 require aligned, complete data stripes. All mirrors
    /// and parity must be durable before a stripe counts as written.
    /// Use a private channel for the capabilities, such as RPCSEC_GSS privacy.
    ///
    /// # Errors
    ///
    /// Rejects partial parity stripes, P+Q writes and SSV-wrapped keys before
    /// data transfer. Failed I/O may require server-side stripe repair.
    pub async fn write_pnfs_object_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        storage: Arc<dyn object::Storage>,
    ) -> Result<()> {
        self.pnfs_write_transfer(path, offset, data, LayoutType::Osd2Objects, Some(storage))
            .await
    }

    async fn pnfs_write_transfer(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        layout_type: LayoutType,
        storage: Option<Arc<dyn object::Storage>>,
    ) -> Result<()> {
        self.locks.ensure_valid()?;
        if data.is_empty() {
            return Ok(());
        }
        offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::Protocol("pNFS write range overflows".into()))?;
        let (mut metadata, callbacks, recall) = self.pnfs_context(layout_type).await?;
        let cancel = CancelOnDrop(recall.clone());
        let path = path.to_owned();
        let data = data.to_vec();
        let task = ::tokio::spawn(async move {
            let result = metadata
                .pnfs_write_operation(&path, offset, &data, &callbacks, &recall, storage)
                .await;
            let shutdown = metadata.destroy_client_id().await;
            drop(callbacks);
            finish_with_close(result, shutdown)
        });
        let result = task.await.map_err(|error| {
            Error::OutcomeUnknown(Box::new(Error::Protocol(format!(
                "pNFS write worker failed: {error}"
            ))))
        })?;
        drop(cancel);
        result
    }

    async fn object_plan(
        &mut self,
        grant: &LayoutGetResult,
        offset: u64,
        count: u64,
        write: bool,
        callbacks: &CallbackServer,
        recall: &RecallState,
    ) -> Result<object::Plan> {
        let mut plan = object::Plan::new(grant, offset, count, write)?;
        for device in std::mem::take(&mut plan.required) {
            check_channel(callbacks, recall)?;
            let info = self
                .get_device_info(device, LayoutType::Osd2Objects)
                .await?;
            plan.add(device, &info.device_addr)?;
        }
        Ok(plan)
    }

    async fn object_read(
        &mut self,
        grant: &LayoutGetResult,
        offset: u64,
        count: u64,
        callbacks: &CallbackServer,
        recall: &Arc<RecallState>,
        storage: Arc<dyn object::Storage>,
    ) -> Result<Vec<u8>> {
        let mut plan = self
            .object_plan(grant, offset, count, false, callbacks, recall)
            .await?;
        let mut out = Vec::new();
        while (out.len() as u64) < count {
            check_channel(callbacks, recall)?;
            self.recovery_compound(Vec::new()).await?.ensure_ok()?;
            let position = offset + out.len() as u64;
            let len = (count - out.len() as u64).min(u64::from(self.read_size)) as usize;
            let worker = recall.clone();
            let storage = storage.clone();
            let (result, next) = ::tokio::task::spawn_blocking(move || {
                let result = plan.read(storage.as_ref(), &worker, position, len);
                (result, plan)
            })
            .await
            .map_err(|err| Error::Protocol(format!("OSD read worker failed: {err}")))?;
            plan = next;
            out.extend(result?);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    async fn object_write(
        &mut self,
        grant: &LayoutGetResult,
        offset: u64,
        data: &[u8],
        callbacks: &CallbackServer,
        recall: &Arc<RecallState>,
        storage: Arc<dyn object::Storage>,
        written: &mut u64,
    ) -> Result<()> {
        let mut plan = self
            .object_plan(grant, offset, data.len() as u64, true, callbacks, recall)
            .await?;
        while (*written as usize) < data.len() {
            check_channel(callbacks, recall)?;
            self.recovery_compound(Vec::new()).await?.ensure_ok()?;
            let position = offset + *written;
            let start = *written as usize;
            let end = data
                .len()
                .min(start.saturating_add(plan.write_size(position, self.write_size as usize)?));
            let worker = recall.clone();
            let storage = storage.clone();
            let part = data[start..end].to_vec();
            let (result, delta, next) = ::tokio::task::spawn_blocking(move || {
                let mut delta = 0;
                let result = plan.write(storage.as_ref(), &worker, position, &part, &mut delta);
                (result, delta, plan)
            })
            .await
            .map_err(|err| {
                Error::OutcomeUnknown(Box::new(Error::Protocol(format!(
                    "OSD write worker failed: {err}"
                ))))
            })?;
            plan = next;
            *written += delta;
            result?;
        }
        Ok(())
    }

    async fn pnfs_context(
        &mut self,
        layout_type: LayoutType,
    ) -> Result<(Client, CallbackServer, Arc<RecallState>)> {
        require_minor_version("pNFS", self.minor_version, 1)?;
        if !matches!(
            layout_type,
            LayoutType::NfsV4_1Files
                | LayoutType::FlexFiles
                | LayoutType::Osd2Objects
                | LayoutType::Scsi
                | LayoutType::BlockVolume
        ) {
            return Err(Error::nfsv4("pNFS layout", Status::UnknownLayoutType));
        }
        let mut builder = self
            .builder
            .clone()
            .pnfs(true)
            .automatic_lease_renewal(false)
            .managed_delegations(false);
        // The short-lived identity isolates bulk recalls and cancellation from
        // persistent client locks and delegation state.
        builder.owner_id = crate::v4::default_owner_id(&builder.host);
        builder.open_owner = builder.owner_id.clone();
        builder.callback = Some((
            CallbackClient {
                program: CALLBACK_PROGRAM,
                location: NetAddr {
                    netid: "tcp".into(),
                    addr: String::new(),
                },
            },
            0,
        ));
        builder.max_minor_version = self.minor_version;
        let host = builder.host.clone();
        let port = builder.port;
        let auth = builder.rpc_auth();
        let timeout = builder.timeout.unwrap_or(Duration::from_secs(30));
        let reserved_port = builder.reserved_port;
        let client = Self::connect_session_minor(builder, self.minor_version, true).await?;
        let reverse = client.rpc.callback_security();
        let recall = Arc::new(RecallState::new(layout_type));
        let session = client.session_id;
        let minor = client.minor_version;
        let handler = recall.clone();
        let callback_result = ::tokio::task::spawn_blocking(move || {
            CallbackServer::backchannel_authenticated(
                (host.as_str(), port),
                session,
                minor,
                auth,
                timeout,
                reserved_port,
                reverse,
                handler,
            )
        })
        .await
        .map_err(|err| Error::Protocol(format!("callback setup task failed: {err}")))?;
        match callback_result {
            Ok(callbacks) => Ok((client, callbacks, recall)),
            Err(error) => Err(cleanup_error(
                error,
                "pNFS callback setup",
                client.destroy_client_id().await,
            )),
        }
    }

    async fn pnfs_read_operation(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
        callbacks: &CallbackServer,
        recall: &Arc<RecallState>,
        storage: Option<Arc<dyn object::Storage>>,
    ) -> Result<Vec<u8>> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_READ, OpenHow::NoCreate)
            .await?;
        let size_result = self
            .recovery_compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::GetAttr(Bitmap::from_known_attrs(&[FATTR4_SIZE])),
            ])
            .await
            .and_then(|response| {
                response.ensure_ok()?;
                response_getattr(&response)?
                    .parse_basic()?
                    .size
                    .ok_or_else(|| Error::Protocol("pNFS metadata server omitted file size".into()))
            });
        let size = match size_result {
            Ok(size) => size,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "pNFS size lookup cleanup",
                    self.close(opened).await,
                ));
            }
        };
        let count = count.min(size.saturating_sub(offset));
        if count == 0 {
            return finish_with_close(Ok(Vec::new()), self.close(opened).await);
        }
        let result = self
            .layout_get_opened(
                &opened,
                recall.layout_type,
                LayoutIomode::Read,
                offset,
                count,
                1,
                self.max_response_size,
                false,
            )
            .await;
        let layout = match result {
            Ok(layout) => layout,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "pNFS read OPEN cleanup",
                    self.close(opened).await,
                ));
            }
        };
        recall.register(&opened.handle, layout.stateid);
        let mut servers = HashMap::new();
        let result = if let Some(storage) = storage {
            self.object_read(&layout, offset, count, callbacks, recall, storage)
                .await
        } else {
            self.pnfs_read_layout(
                &opened,
                &layout,
                offset,
                count,
                callbacks,
                recall,
                &mut servers,
            )
            .await
        };
        let release = self
            .pnfs_release(&opened, &layout, recall, &mut servers)
            .await;
        let close = self.close(opened).await;
        finish_with_close(finish_with_close(result, release), close)
    }

    #[allow(clippy::too_many_arguments)]
    async fn pnfs_read_layout(
        &mut self,
        opened: &OpenedFile,
        layout: &LayoutGetResult,
        mut offset: u64,
        mut remaining: u64,
        callbacks: &CallbackServer,
        recall: &RecallState,
        servers: &mut HashMap<std::net::SocketAddr, Client>,
    ) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        let mut devices = HashMap::new();
        while remaining > 0 {
            check_channel(callbacks, recall)?;
            self.recovery_compound(Vec::new()).await?.ensure_ok()?;
            let segment = segment_at(&layout.layouts, offset, false)?;
            let pieces = Piece::mirrors(
                segment,
                recall.layout_type,
                offset,
                remaining.min(self.read_size as u64),
                false,
            )?;
            let mut failure = None;
            let mut received = None;
            for piece in pieces {
                check_channel(callbacks, recall)?;
                let operation = OpCode::Read;
                let data = async {
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        devices.entry(piece.device_id)
                    {
                        let device = self
                            .get_device_info(piece.device_id, recall.layout_type)
                            .await?;
                        entry.insert(Device::decode(&device.device_addr)?);
                    }
                    let device = &devices[&piece.device_id];
                    let destination = piece.destination(
                        device,
                        &opened.handle,
                        opened.stateid,
                        self.minor_version,
                    )?;
                    let server = self
                        .pnfs_server(
                            destination.paths,
                            destination.minor,
                            destination.fallback,
                            servers,
                        )
                        .await?;
                    let destination = if server.minor_version != destination.minor
                        && recall.layout_type == LayoutType::FlexFiles
                    {
                        piece.destination(
                            device,
                            &opened.handle,
                            opened.stateid,
                            server.minor_version,
                        )?
                    } else {
                        destination
                    };
                    let target = destination.target;
                    let stateid = destination.stateid;
                    let count = target
                        .length
                        .min(session_payload_limit(server.max_response_size) as u64)
                        as u32;
                    if count == 0 {
                        return Err(Error::Protocol("pNFS server has zero read capacity".into()));
                    }
                    let response = server
                        .recovery_compound(vec![
                            Operation::PutFh(target.file_handle),
                            Operation::Read {
                                stateid,
                                offset: target.data_offset,
                                count,
                            },
                        ])
                        .await?;
                    response.ensure_ok()?;
                    let data = crate::v4::pnfs::read_component(&response, count)?;
                    Ok(data)
                }
                .await
                .inspect_err(|error| {
                    recall.report_io_error(&piece, layout.stateid, operation, error)
                });

                match data {
                    Ok(bytes) => {
                        received = Some(bytes);
                        break;
                    }
                    Err(err) => {
                        // An abandoned DS connection cannot be reused for a
                        // second mirror or cleanly torn down on LAYOUTRETURN.
                        if err.is_transport_failure()
                            && let Some(device) = devices.get(&piece.device_id)
                            && let Ok(dest) = piece.destination(
                                device,
                                &opened.handle,
                                opened.stateid,
                                self.minor_version,
                            )
                        {
                            for addr in dest.paths.iter().filter_map(|a| socket_address(a).ok()) {
                                servers.remove(&addr);
                            }
                        }
                        failure = Some(err);
                    }
                }
            }
            let data = received.ok_or_else(|| {
                failure.unwrap_or_else(|| Error::Protocol("no pNFS read mirror".into()))
            })?;
            let len = data.len() as u64;
            output.extend_from_slice(&data);
            offset += len;
            remaining -= len;
        }
        Ok(output)
    }

    async fn pnfs_write_operation(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        callbacks: &CallbackServer,
        recall: &Arc<RecallState>,
        storage: Option<Arc<dyn object::Storage>>,
    ) -> Result<()> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await?;
        let layout = match self
            .layout_get_opened(
                &opened,
                recall.layout_type,
                LayoutIomode::ReadWrite,
                offset,
                data.len() as u64,
                1,
                self.max_response_size,
                false,
            )
            .await
        {
            Ok(layout) => layout,
            Err(err) => {
                return Err(cleanup_error(
                    err,
                    "pNFS write OPEN cleanup",
                    self.close(opened).await,
                ));
            }
        };
        recall.register(&opened.handle, layout.stateid);
        let mut servers = HashMap::new();
        let mut written = 0u64;
        let result = if let Some(storage) = storage {
            self.object_write(
                &layout,
                offset,
                data,
                callbacks,
                recall,
                storage,
                &mut written,
            )
            .await
        } else {
            self.pnfs_write_layout(
                &opened,
                &layout,
                offset,
                data,
                callbacks,
                recall,
                &mut servers,
                &mut written,
            )
            .await
        };
        // Even a partial write needs a LAYOUTCOMMIT to report its last byte.
        let object = recall.layout_type == LayoutType::Osd2Objects;
        let commit = if written > 0 || (object && recall.object_errors()) {
            async {
                let stateid = wait_for_recall_reply(
                    self.builder.timeout.unwrap_or(Duration::from_secs(30)),
                    || recall.commit_stateid(layout.stateid),
                )
                .await?;
                self.recovery_compound(vec![
                    Operation::PutFh(opened.handle.clone()),
                    Operation::LayoutCommit(LayoutCommitArgs {
                        // RFC 5664 §10.2 reserves the range for object layouts.
                        offset: if object { 0 } else { offset },
                        length: if object { 0 } else { written },
                        reclaim: false,
                        stateid,
                        last_write_offset: written.checked_sub(1).map(|last| offset + last),
                        time_modify: None,
                        layout_update: LayoutUpdate {
                            layout_type: recall.layout_type,
                            body: recall.object_update(),
                        },
                    }),
                ])
                .await
                .and_then(|r| r.ensure_ok())
            }
            .await
        } else {
            Ok(())
        };
        let release = self
            .pnfs_release(&opened, &layout, recall, &mut servers)
            .await;
        let close = self.close(opened).await;
        finish_with_close(
            finish_with_close(finish_with_close(result, commit), release),
            close,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn pnfs_write_layout(
        &mut self,
        opened: &OpenedFile,
        layout: &LayoutGetResult,
        mut offset: u64,
        mut data: &[u8],
        callbacks: &CallbackServer,
        recall: &RecallState,
        servers: &mut HashMap<std::net::SocketAddr, Client>,
        written: &mut u64,
    ) -> Result<()> {
        let mut devices = HashMap::new();
        while !data.is_empty() {
            check_channel(callbacks, recall)?;
            self.recovery_compound(Vec::new()).await?.ensure_ok()?;
            let segment = segment_at(&layout.layouts, offset, true)?;
            let pieces = Piece::mirrors(
                segment,
                recall.layout_type,
                offset,
                (data.len() as u64).min(self.write_size as u64),
                true,
            )?;
            // Validate the complete set before modifying any replica.
            for piece in &pieces {
                let validation = async {
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        devices.entry(piece.device_id)
                    {
                        let device = self
                            .get_device_info(piece.device_id, recall.layout_type)
                            .await?;
                        entry.insert(Device::decode(&device.device_addr)?);
                    }

                    piece.destination(
                        &devices[&piece.device_id],
                        &opened.handle,
                        opened.stateid,
                        self.minor_version,
                    )?;
                    Ok::<_, Error>(())
                }
                .await;
                validation.inspect_err(|err| {
                    recall.report_io_error(piece, layout.stateid, OpCode::Write, err)
                })?;
            }
            check_channel(callbacks, recall)?;
            // The first stable WRITE fixes the common prefix. A subsequent
            // mirror can require several smaller WRITE/COMMIT pairs.
            let mut common = 0usize;
            for (index, mut piece) in pieces.into_iter().enumerate() {
                let mut done = 0usize;
                loop {
                    if index != 0 {
                        piece.offset = offset + done as u64;
                        piece.length = (common - done) as u64;
                    }
                    let mut operation = OpCode::Write;
                    let write = async {
                        let device = &devices[&piece.device_id];
                        let destination = piece.destination(
                            device,
                            &opened.handle,
                            opened.stateid,
                            self.minor_version,
                        )?;
                        let server = self
                            .pnfs_server(
                                destination.paths,
                                destination.minor,
                                destination.fallback,
                                servers,
                            )
                            .await?;
                        let destination = if server.minor_version != destination.minor
                            && recall.layout_type == LayoutType::FlexFiles
                        {
                            piece.destination(
                                device,
                                &opened.handle,
                                opened.stateid,
                                server.minor_version,
                            )?
                        } else {
                            destination
                        };
                        let target = destination.target;
                        let stateid = destination.stateid;
                        let count = target
                            .length
                            .min(session_payload_limit(server.max_request_size) as u64)
                            as usize;
                        if count == 0 {
                            return Err(Error::Protocol(
                                "pNFS server has zero write capacity".into(),
                            ));
                        }
                        let response = server
                            .recovery_compound(vec![
                                Operation::PutFh(target.file_handle.clone()),
                                Operation::Write {
                                    stateid,
                                    offset: target.data_offset,
                                    stable: StableHow::FileSync,
                                    data: data[done..done + count].to_vec(),
                                },
                            ])
                            .await?;
                        response.ensure_ok()?;
                        let write = response_write(&response, count as u32)?;
                        if !write.committed.satisfies(StableHow::FileSync) {
                            operation = OpCode::Commit;
                            let request = Operation::Commit {
                                offset: if destination.commit_through_mds {
                                    piece.offset
                                } else {
                                    target.data_offset
                                },
                                count: write.count,
                            };
                            let commit = if destination.commit_through_mds {
                                self.recovery_compound(vec![
                                    Operation::PutFh(opened.handle.clone()),
                                    request,
                                ])
                                .await?
                            } else {
                                server
                                    .recovery_compound(vec![
                                        Operation::PutFh(target.file_handle),
                                        request,
                                    ])
                                    .await?
                            };
                            commit.ensure_ok()?;
                            if response_commit(&commit)?.verifier != write.verifier {
                                return Err(Error::Protocol(
                                    "pNFS WRITE/COMMIT verifier changed".into(),
                                ));
                            }
                        }
                        Ok(write)
                    }
                    .await
                    .inspect_err(|error| {
                        recall.report_io_error(&piece, layout.stateid, operation, error)
                    })
                    .map_err(|err| {
                        if index != 0 && !err.is_outcome_unknown() {
                            Error::OutcomeUnknown(Box::new(err))
                        } else {
                            err
                        }
                    })?;

                    done += write.count as usize;
                    if index == 0 {
                        common = done;
                    }
                    if done == common {
                        break;
                    }
                }
            }
            *written += common as u64;
            offset += common as u64;
            data = &data[common..];
        }
        Ok(())
    }

    async fn pnfs_server<'a>(
        &mut self,
        paths: &[NetAddr],
        minor: u32,
        fallback: bool,
        servers: &'a mut HashMap<std::net::SocketAddr, Client>,
    ) -> Result<&'a mut Client> {
        if let Some(addr) = paths
            .iter()
            .filter_map(|path| socket_address(path).ok())
            .find(|addr| {
                servers.get(addr).is_some_and(|ds| {
                    ds.minor_version == minor || fallback && ds.minor_version == 1
                })
            })
        {
            return Ok(servers.get_mut(&addr).unwrap());
        }
        let mut failure = None;
        for path in paths {
            let address = match socket_address(path) {
                Ok(addr) => addr,
                Err(err) => {
                    failure = Some(err);
                    continue;
                }
            };
            if servers.contains_key(&address) {
                failure = Some(Error::nfsv4(
                    "pNFS data server",
                    Status::MinorVersionMismatch,
                ));
                continue;
            }
            let mut builder = self.builder.clone();
            builder.host = address.ip().to_string();
            if let Some(auth) = &builder.gss_auth {
                builder.gss_auth = Some(auth.for_server(&builder.host)?);
            }
            builder.port = address.port();
            builder.callback = None;
            builder.exchange_flags = EXCHGID4_FLAG_USE_PNFS_DS;
            // RFC 7862 permits a v4.2 MDS to provide layouts for v4.1 DSs.
            let connection = match Self::connect_session_minor(builder.clone(), minor, false).await
            {
                Err(error) if fallback && is_minor_version_mismatch(&error) => {
                    Self::connect_session_minor(builder, 1, false).await
                }
                result => result,
            };
            match connection {
                Ok(client) => {
                    servers.insert(address, client);
                    return Ok(servers.get_mut(&address).unwrap());
                }
                Err(error) => failure = Some(error),
            }
        }
        Err(failure.unwrap_or_else(|| {
            Error::Protocol("pNFS data server has no usable network path".into())
        }))
    }

    async fn pnfs_release(
        &mut self,
        opened: &OpenedFile,
        layout: &LayoutGetResult,
        recall: &RecallState,
        servers: &mut HashMap<std::net::SocketAddr, Client>,
    ) -> Result<()> {
        let args = match wait_for_recall_reply(
            self.builder.timeout.unwrap_or(Duration::from_secs(30)),
            || recall.return_args(&opened.handle, layout.stateid),
        )
        .await
        {
            Ok(args) => args,
            Err(mut error) => {
                for (_, server) in servers.drain() {
                    error = cleanup_error(
                        error,
                        "pNFS data session cleanup",
                        server.destroy_client_id().await,
                    );
                }
                return Err(error);
            }
        };
        let mut result = self
            .recovery_compound(vec![
                Operation::PutFh(opened.handle.clone()),
                Operation::LayoutReturn(args),
            ])
            .await
            .and_then(|r| r.ensure_ok());
        for (_, server) in servers.drain() {
            let cleanup = match server.destroy_client_id().await {
                Err(Error::NfsV4 {
                    status: Status::ClientIdBusy,
                    ..
                }) => Ok(()),
                other => other,
            };
            result = finish_with_close(result, cleanup);
        }
        result
    }
}

async fn wait_for_recall_reply<T>(
    timeout: Duration,
    mut ready: impl FnMut() -> Option<T>,
) -> Result<T> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(value) = ready() {
            return Ok(value);
        }
        if std::time::Instant::now() >= deadline {
            return Err(Error::Protocol(
                "layout recall reply was not transmitted before timeout".into(),
            ));
        }
        ::tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

fn check_channel(callbacks: &CallbackServer, recall: &RecallState) -> Result<()> {
    recall.check()?;
    if callbacks.failed() {
        Err(Error::Protocol("pNFS callback channel disconnected".into()))
    } else {
        Ok(())
    }
}

struct CancelOnDrop(Arc<RecallState>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    use crate::v4::pnfs::tests::Cluster;
    #[::tokio::test]
    async fn flex_mirrors_failover_and_commit_all_durable_copies() {
        let cluster = Cluster::mirrored();
        let mut client =
            Client::connect_session(Client::builder("127.0.0.1").port(cluster.addr.port()), true)
                .await
                .unwrap();
        let flex = LayoutType::FlexFiles;
        let expected = cluster.contents();
        assert_eq!(
            client
                .read_pnfs_range_with_layout("/file", 17, 171, flex)
                .await
                .unwrap(),
            expected[17..188]
        );
        assert_eq!(cluster.reports(), vec![(4, OpCode::Read.as_u32())]);
        let data: Vec<_> = (0..171).map(|n| 255 - n as u8).collect();
        client
            .write_pnfs_at_with_layout("/file", 17, &data, flex)
            .await
            .unwrap();
        assert_eq!(cluster.contents(), cluster.mirror());
        assert_eq!(cluster.contents()[17..188], data);
        client.shutdown().await.unwrap();
        cluster.finish();
    }
    #[::tokio::test]
    async fn flex_mirrors_secondary_failure_prevents_layoutcommit() {
        let cluster = Cluster::mirrored();
        cluster.fail_second();
        let mut client =
            Client::connect_session(Client::builder("127.0.0.1").port(cluster.addr.port()), true)
                .await
                .unwrap();
        let err = client
            .write_pnfs_at_with_layout("/file", 17, &[99; 64], LayoutType::FlexFiles)
            .await
            .unwrap_err();
        assert!(err.is_outcome_unknown(), "{err:?}");
        assert_ne!(cluster.contents(), cluster.mirror());
        assert_eq!(cluster.reports(), vec![(5, OpCode::Write.as_u32())]);
        client.shutdown().await.unwrap();
        cluster.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires permission to bind reserved source ports"]
    async fn reserved_port_applies_to_metadata_and_data_server_version_fallback() {
        let cluster = Cluster::start_v41_data_server();
        let mut client = Client::connect_session(
            Client::builder("127.0.0.1")
                .port(cluster.addr.port())
                .reserved_port(true),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            client.read_pnfs_range("/file", 0, 512).await.unwrap(),
            cluster.contents()
        );
        client.shutdown().await.unwrap();
        let ports = cluster.source_ports();
        // Foreground MDS, pNFS MDS, backchannel, rejected v4.2 DS, v4.1 DS.
        assert!(ports.len() >= 5, "missing pNFS connections: {ports:?}");
        assert!(
            ports.iter().all(|port| (1..1024).contains(port)),
            "{ports:?}"
        );
        cluster.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn layout_recall_stops_next_write_and_uses_acknowledged_stateid() {
        let cluster = Cluster::start_recalled_write();
        let mut client =
            Client::connect_session(Client::builder("127.0.0.1").port(cluster.addr.port()), true)
                .await
                .unwrap();
        let original = cluster.contents();
        let error = client
            .write_pnfs_at("/file", 0, &[55; 256])
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::NfsV4 {
                    status: Status::RecallConflict,
                    ..
                }
            ),
            "{error:?}"
        );
        let written = cluster.contents();
        assert_eq!(&written[..64], &[55; 64]);
        assert_eq!(&written[64..], &original[64..]);
        assert_eq!(cluster.writes(), 1);
        client.shutdown().await.unwrap();
        cluster.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn metadata_v42_uses_v41_data_server() {
        let cluster = Cluster::start_v41_data_server();
        let mut client =
            Client::connect_session(Client::builder("127.0.0.1").port(cluster.addr.port()), true)
                .await
                .unwrap();
        assert_eq!(client.minor_version, 2);
        let expected = cluster.contents();
        assert_eq!(
            client.read_pnfs_range("/file", 0, 512).await.unwrap(),
            expected
        );
        client.write_pnfs_at("/file", 37, &[19; 167]).await.unwrap();
        assert_eq!(&cluster.contents()[37..204], &[19; 167]);
        client.shutdown().await.unwrap();
        cluster.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reads_component_holes_and_clamps_logical_eof() {
        for dense in [false, true] {
            let cluster = Cluster::start_holes(dense);
            let mut client = Client::connect_session(
                Client::builder("127.0.0.1").port(cluster.addr.port()),
                true,
            )
            .await
            .unwrap();
            let mut expected = cluster.contents();
            expected[..128].fill(0);
            assert_eq!(
                client.read_pnfs_range("/file", 0, 900).await.unwrap(),
                expected
            );
            client.shutdown().await.unwrap();
            cluster.finish();
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn failed_commit_does_not_publish_unstable_bytes_to_metadata_server() {
        let cluster = Cluster::start_commit_failure();
        let mut client =
            Client::connect_session(Client::builder("127.0.0.1").port(cluster.addr.port()), true)
                .await
                .unwrap();
        let error = client
            .write_pnfs_at("/file", 0, &[33; 128])
            .await
            .unwrap_err();
        assert!(error.to_string().contains("verifier changed"), "{error}");
        client.shutdown().await.unwrap();
        cluster.finish();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dense_layout_reads_and_writes_data_servers() {
        let cluster = Cluster::start(false);
        let mut client =
            Client::connect_session(Client::builder("127.0.0.1").port(cluster.addr.port()), true)
                .await
                .unwrap();
        let before = cluster.contents();
        assert_eq!(
            client.read_pnfs_range("/file", 31, 280).await.unwrap(),
            before[31..311]
        );
        client.write_pnfs_at("/file", 51, &[42; 201]).await.unwrap();
        assert_eq!(&cluster.contents()[51..252], &[42; 201]);
        client.shutdown().await.unwrap();
        cluster.finish();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn lost_data_server_write_reply_is_never_replayed() {
        let cluster = Cluster::start(true);
        let mut client =
            Client::connect_session(Client::builder("127.0.0.1").port(cluster.addr.port()), true)
                .await
                .unwrap();
        let error = client
            .write_pnfs_at("/file", 0, &[42; 80])
            .await
            .unwrap_err();
        assert!(error.is_outcome_unknown(), "{error:?}");
        client.shutdown().await.unwrap();
        cluster.finish();
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn cancelled_write_finishes_inflight_chunk_then_releases_layout() {
    let cluster = crate::v4::pnfs::tests::Cluster::start_paused();
    let mut client =
        Client::connect_session(Client::builder("127.0.0.1").port(cluster.addr.port()), true)
            .await
            .unwrap();
    let operation =
        ::tokio::spawn(async move { client.write_pnfs_at("/file", 0, &[77; 256]).await });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !cluster.io_started() {
        assert!(std::time::Instant::now() < deadline);
        ::tokio::time::sleep(Duration::from_millis(2)).await;
    }
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    cluster.resume();
    while !cluster.released() {
        assert!(
            std::time::Instant::now() < deadline,
            "cancelled pNFS operation leaked its layout"
        );
        ::tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(cluster.writes(), 1);
    while !cluster.idle() {
        assert!(
            std::time::Instant::now() < deadline,
            "pNFS cleanup left open connections"
        );
        ::tokio::time::sleep(Duration::from_millis(2)).await;
    }
    cluster.finish();
}
