use super::*;
use crate::v4::callback::{CALLBACK_PROGRAM, CallbackServer};
use crate::v4::pnfs::{FileDevice, FileLayout, RecallState, segment_at, socket_address};
use std::collections::HashMap;
use std::sync::Arc;

impl Client {
    /// Reads a range directly from pNFS file-layout data servers.
    ///
    /// Uses a short-lived client identity, OPEN and layout, and a dedicated
    /// callback connection. Layouts are returned before CLOSE. Server support
    /// for the NFSv4.1 file layout and AUTH_SYS backchannel is required.
    pub async fn read_pnfs_range(
        &mut self,
        path: &str,
        offset: u64,
        count: u64,
    ) -> Result<Vec<u8>> {
        self.locks.ensure_valid()?;
        if count == 0 {
            return Ok(Vec::new());
        }
        offset
            .checked_add(count)
            .ok_or_else(|| Error::Protocol("pNFS read range overflows".into()))?;
        let (mut metadata, callbacks, recall) = self.pnfs_context().await?;
        let cancel = CancelOnDrop(recall.clone());
        let path = path.to_owned();
        let task = ::tokio::spawn(async move {
            let result = metadata
                .pnfs_read_operation(&path, offset, count, &callbacks, &recall)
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
    /// Commits data and layout metadata before returning the layout. A failure
    /// may leave a partially written range; no failed write is replayed.
    pub async fn write_pnfs_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        self.locks.ensure_valid()?;
        if data.is_empty() {
            return Ok(());
        }
        offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::Protocol("pNFS write range overflows".into()))?;
        let (mut metadata, callbacks, recall) = self.pnfs_context().await?;
        let cancel = CancelOnDrop(recall.clone());
        let path = path.to_owned();
        let data = data.to_vec();
        let task = ::tokio::spawn(async move {
            let result = metadata
                .pnfs_write_operation(&path, offset, &data, &callbacks, &recall)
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

    async fn pnfs_context(&mut self) -> Result<(Client, CallbackServer, Arc<RecallState>)> {
        require_minor_version("pNFS", self.minor_version, 1)?;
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
        let auth = builder.auth.clone();
        let timeout = builder.timeout.unwrap_or(Duration::from_secs(30));
        let client = Self::connect_session_minor(builder, self.minor_version, true).await?;
        let recall = Arc::new(RecallState::default());
        let session = client.session_id;
        let minor = client.minor_version;
        let handler = recall.clone();
        let callback_result = ::tokio::task::spawn_blocking(move || {
            CallbackServer::backchannel(
                (host.as_str(), port),
                session,
                minor,
                auth,
                timeout,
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
        recall: &RecallState,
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
                LayoutType::NfsV4_1Files,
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
        let result = self
            .pnfs_read_layout(
                &opened,
                &layout,
                offset,
                count,
                callbacks,
                recall,
                &mut servers,
            )
            .await;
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
            let file = FileLayout::decode(&segment.content)?;
            if let std::collections::hash_map::Entry::Vacant(entry) = devices.entry(file.device_id)
            {
                let device = self
                    .get_device_info(file.device_id, LayoutType::NfsV4_1Files)
                    .await?;
                entry.insert(FileDevice::decode(&device.device_addr)?);
            }
            let device = &devices[&file.device_id];
            let extent = if segment.length == u64::MAX {
                u64::MAX
            } else {
                segment.length - (offset - segment.offset)
            };
            let target = file.target(
                device,
                &opened.handle,
                offset,
                remaining.min(extent).min(self.read_size as u64),
            )?;
            let server = self
                .pnfs_server(&device.servers[target.server_index], servers)
                .await?;
            let count = target
                .length
                .min(session_payload_limit(server.max_response_size) as u64)
                as u32;
            if count == 0 {
                return Err(Error::Protocol("pNFS server has zero read capacity".into()));
            }
            let mut stateid = opened.stateid;
            stateid.seqid = 0;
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
        recall: &RecallState,
    ) -> Result<()> {
        let opened = self
            .open(path, OPEN4_SHARE_ACCESS_WRITE, OpenHow::NoCreate)
            .await?;
        let layout = match self
            .layout_get_opened(
                &opened,
                LayoutType::NfsV4_1Files,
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
        let result = self
            .pnfs_write_layout(
                &opened,
                &layout,
                offset,
                data,
                callbacks,
                recall,
                &mut servers,
                &mut written,
            )
            .await;
        // Even a partial write needs a LAYOUTCOMMIT to report its last byte.
        let commit = if written > 0 {
            async {
                let stateid = wait_for_recall_reply(
                    self.builder.timeout.unwrap_or(Duration::from_secs(30)),
                    || recall.commit_stateid(layout.stateid),
                )
                .await?;
                self.recovery_compound(vec![
                    Operation::PutFh(opened.handle.clone()),
                    Operation::LayoutCommit(LayoutCommitArgs {
                        offset,
                        length: written,
                        reclaim: false,
                        stateid,
                        last_write_offset: Some(offset + written - 1),
                        time_modify: None,
                        layout_update: LayoutUpdate {
                            layout_type: LayoutType::NfsV4_1Files,
                            body: Vec::new(),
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
            let file = FileLayout::decode(&segment.content)?;
            if let std::collections::hash_map::Entry::Vacant(entry) = devices.entry(file.device_id)
            {
                let device = self
                    .get_device_info(file.device_id, LayoutType::NfsV4_1Files)
                    .await?;
                entry.insert(FileDevice::decode(&device.device_addr)?);
            }
            let device = &devices[&file.device_id];
            let extent = if segment.length == u64::MAX {
                u64::MAX
            } else {
                segment.length - (offset - segment.offset)
            };
            let target = file.target(
                device,
                &opened.handle,
                offset,
                (data.len() as u64).min(extent).min(self.write_size as u64),
            )?;
            let server = self
                .pnfs_server(&device.servers[target.server_index], servers)
                .await?;
            let count = target
                .length
                .min(session_payload_limit(server.max_request_size) as u64)
                as usize;
            if count == 0 {
                return Err(Error::Protocol(
                    "pNFS server has zero write capacity".into(),
                ));
            }
            let mut stateid = opened.stateid;
            stateid.seqid = 0;
            let response = server
                .recovery_compound(vec![
                    Operation::PutFh(target.file_handle.clone()),
                    Operation::Write {
                        stateid,
                        offset: target.data_offset,
                        stable: StableHow::FileSync,
                        data: data[..count].to_vec(),
                    },
                ])
                .await?;
            response.ensure_ok()?;
            let write = response_write(&response, count as u32)?;
            if !write.committed.satisfies(StableHow::FileSync) {
                let request = Operation::Commit {
                    offset: if file.commit_through_mds {
                        offset
                    } else {
                        target.data_offset
                    },
                    count: write.count,
                };
                let commit = if file.commit_through_mds {
                    self.recovery_compound(vec![Operation::PutFh(opened.handle.clone()), request])
                        .await?
                } else {
                    server
                        .recovery_compound(vec![Operation::PutFh(target.file_handle), request])
                        .await?
                };
                commit.ensure_ok()?;
                if response_commit(&commit)?.verifier != write.verifier {
                    return Err(Error::Protocol("pNFS WRITE/COMMIT verifier changed".into()));
                }
            }
            *written += u64::from(write.count);
            offset += u64::from(write.count);
            data = &data[write.count as usize..];
        }
        Ok(())
    }

    async fn pnfs_server<'a>(
        &mut self,
        paths: &[NetAddr],
        servers: &'a mut HashMap<std::net::SocketAddr, Client>,
    ) -> Result<&'a mut Client> {
        if let Some(addr) = paths
            .iter()
            .filter_map(|path| socket_address(path).ok())
            .find(|addr| servers.contains_key(addr))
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
            let mut builder = self.builder.clone();
            builder.host = address.ip().to_string();
            if let Some(auth) = &builder.gss_auth {
                builder.gss_auth = Some(auth.for_server(&builder.host)?);
            }
            builder.port = address.port();
            builder.callback = None;
            builder.exchange_flags = EXCHGID4_FLAG_USE_PNFS_DS;
            // RFC 7862 permits a v4.2 MDS to provide layouts for v4.1 DSs.
            let connection =
                match Self::connect_session_minor(builder.clone(), self.minor_version, false).await
                {
                    Err(error) if self.minor_version == 2 && is_minor_version_mismatch(&error) => {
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
