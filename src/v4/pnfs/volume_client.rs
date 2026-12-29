//! The two clients share OPEN, LAYOUTGET, commit and release ordering.

macro_rules! rpc {
    (async, $call:expr) => {
        $call.await
    };
    (sync, $call:expr) => {
        $call
    };
}

macro_rules! volume_client {
    ($mode:ident $(, $async:ident)?) => {
        impl Client {
            /// Reads an existing file through an authorized RFC 5663 block adapter.
            /// Reads stop at EOF. Holes are zero-filled without touching storage.
            ///
            /// # Errors
            ///
            /// Fails on unsupported layouts, invalid mappings, recall, expired
            /// leases or storage failure. No direct device access occurs unless
            /// the caller supplies a storage adapter.
            pub $($async)? fn read_pnfs_block_range(
                &mut self,
                path: &str,
                offset: u64,
                count: u64,
                storage: Arc<dyn block::Storage>,
            ) -> Result<Vec<u8>> {
                rpc!(
                    $mode,
                    self.volume_transfer(
                        path,
                        Transfer {
                            driver: Driver::Block(storage),
                            offset,
                            direction: Direction::Read(count)
                        }
                    )
                )
            }

            /// Writes through an RFC 5663 block adapter. Partial blocks use
            /// read-modify-write with copy-on-write and zero initialization.
            /// Both read and write permission are required.
            ///
            /// # Errors
            ///
            /// Fails on an invalid layout, recall, expired lease or storage or
            /// commit error. Inspect the file for partial writes before retrying.
            pub $($async)? fn write_pnfs_block_at(
                &mut self,
                path: &str,
                offset: u64,
                data: &[u8],
                storage: Arc<dyn block::Storage>,
            ) -> Result<()> {
                rpc!(
                    $mode,
                    self.volume_transfer(
                        path,
                        Transfer {
                            driver: Driver::Block(storage),
                            offset,
                            direction: Direction::Write(data.to_vec())
                        }
                    )
                )
                .map(|_| ())
            }

            /// Reads through an RFC 8154 SCSI adapter, holding persistent
            /// reservation registrations through the data transfer.
            ///
            /// # Errors
            ///
            /// Fails on registration, layout, lease or storage errors, or recall.
            pub $($async)? fn read_pnfs_scsi_range(
                &mut self,
                path: &str,
                offset: u64,
                count: u64,
                storage: Arc<dyn scsi::Storage>,
            ) -> Result<Vec<u8>> {
                rpc!(
                    $mode,
                    self.volume_transfer(
                        path,
                        Transfer {
                            driver: Driver::Scsi(storage),
                            offset,
                            direction: Direction::Read(count)
                        }
                    )
                )
            }

            /// Writes through an RFC 8154 SCSI adapter. Requires read and write
            /// permission to preserve untouched bytes in partial blocks.
            ///
            /// # Errors
            ///
            /// Fails on registration, layout, lease, storage or commit errors,
            /// or recall. Inspect the file for partial writes before retrying.
            pub $($async)? fn write_pnfs_scsi_at(
                &mut self,
                path: &str,
                offset: u64,
                data: &[u8],
                storage: Arc<dyn scsi::Storage>,
            ) -> Result<()> {
                rpc!(
                    $mode,
                    self.volume_transfer(
                        path,
                        Transfer {
                            driver: Driver::Scsi(storage),
                            offset,
                            direction: Direction::Write(data.to_vec())
                        }
                    )
                )
                .map(|_| ())
            }

            $($async)? fn volume_open(
                &mut self,
                path: &str,
                request: &Transfer,
                callbacks: &CallbackServer,
                recall: &RecallState,
            ) -> Result<Vec<u8>> {
                let opened = rpc!($mode, self.open(path, request.access(), OpenHow::NoCreate))?;
                let outcome = rpc!($mode, self.volume_get(&opened, request, callbacks, recall));
                let close = rpc!($mode, self.close(opened));
                finish_with_close(outcome, close)
            }

            $($async)? fn volume_get(
                &mut self,
                opened: &OpenedFile,
                request: &Transfer,
                callbacks: &CallbackServer,
                recall: &RecallState,
            ) -> Result<Vec<u8>> {
                let before = std::time::Instant::now();
                let response = rpc!(
                    $mode,
                    self.recovery_compound(request.metadata(&opened.handle, opened.stateid)?)
                )?;
                response.ensure_ok()?;
                let plan = Plan::new(request, response_getattr(&response)?, before)?;
                if plan.count == 0 {
                    return Ok(Vec::new());
                }
                let layout = rpc!(
                    $mode,
                    self.layout_get_opened(
                        opened,
                        request.kind(),
                        request.mode(),
                        plan.start,
                        plan.length,
                        plan.length,
                        self.max_response_size,
                        false
                    )
                )?;
                recall.register(&opened.handle, layout.stateid);
                let result = rpc!(
                    $mode,
                    self.volume_io(opened, request, callbacks, recall, plan, &layout)
                );
                let release = rpc!(
                    $mode,
                    self.pnfs_release(opened, &layout, recall, &mut HashMap::new())
                );
                finish_with_close(result, release)
            }

            $($async)? fn volume_io(
                &mut self,
                opened: &OpenedFile,
                request: &Transfer,
                callbacks: &CallbackServer,
                recall: &RecallState,
                mut plan: Plan,
                layout: &LayoutGetResult,
            ) -> Result<Vec<u8>> {
                plan.validate(request, &layout.layouts)?;
                let mut bindings = Vec::new();
                for &id in &plan.ids {
                    check_channel(callbacks, recall)?;
                    let info = rpc!($mode, self.get_device_info(id, request.kind()))?;
                    bindings.push(request.bind(&info.device_addr)?);
                }
                let mut reservations = Vec::new();
                for (binding, &id) in bindings.iter().zip(&plan.ids) {
                    check_channel(callbacks, recall)?;
                    reservations.push(binding.register(id)?);
                }
                let outcome = plan.run(request, &bindings, || check_channel(callbacks, recall));
                let commit = rpc!(
                    $mode,
                    self.volume_commit(opened, request, recall, &plan, layout.stateid)
                );
                drop(reservations);
                finish_with_close(outcome, commit)
            }

            $($async)? fn volume_commit(
                &mut self,
                opened: &OpenedFile,
                request: &Transfer,
                recall: &RecallState,
                plan: &Plan,
                prior: StateId,
            ) -> Result<()> {
                if !request.write() {
                    return Ok(());
                }
                let id = rpc!(
                    $mode,
                    wait_for_recall_reply(
                        self.builder.timeout.unwrap_or(Duration::from_secs(30)),
                        || recall.commit_stateid(prior)
                    )
                )?;
                if let Some(op) = plan.commit(request, id)? {
                    rpc!(
                        $mode,
                        self.recovery_compound(vec![Operation::PutFh(opened.handle.clone()), op])
                    )?
                    .ensure_ok()?;
                }
                Ok(())
            }
        }
    };
}

pub(crate) use {rpc, volume_client};
