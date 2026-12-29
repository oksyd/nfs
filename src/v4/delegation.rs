//! Managed file delegations with independent callback and return workers.
//!
//! Enable `ClientBuilder::managed_delegations(true)` to keep read delegations.
//! Ordinary reads still fetch data from the server. For explicit write-back,
//! call `request_write_delegation` and use [`WriteDelegation::write_at`].
//! Unsolicited write delegations from ordinary OPENs are returned immediately.
//!
//! A server can decline a request even when it supports delegations.
//! Handle `Ok(None)` as an ordinary read without a grant.
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! # {
//! let mut client = nfs::v4::blocking::Client::builder("files.example.com")
//!     .managed_delegations(true)
//!     .connect()?;
//! if let Some(grant) = client.request_read_delegation("/export/hello.txt")? {
//!     client.return_managed_delegation(grant)?;
//! }
//! client.shutdown()?;
//! # }
//! # Ok::<(), nfs::Error>(())
//! ```
mod writeback;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;
pub use writeback::WriteDelegation;

use super::callback::{CALLBACK_PROGRAM, CallbackHandler, CallbackServer};
use super::client::{
    response_create_session, response_exchange_id, validate_compound_response_shape,
};
use super::proto::*;
use crate::rpc::{Auth, RpcClient};
use crate::xdr::{Decode, Decoder};
use crate::{Error, Result};

const ACTIVE: u8 = 0;
const RETURNED: u8 = 1;
const LOST: u8 = 2;

#[derive(Debug)]
struct Grant {
    handle: FileHandle,
    stateid: StateId,
    status: AtomicU8,
    recalled: AtomicBool,
    cache: Mutex<Option<writeback::Cache>>,
}

/// A read delegation managed by the originating client.
///
/// Cloning or dropping this token does not release the delegation. The client
/// returns it on a server recall, explicit return, reconnect, or shutdown.
#[derive(Debug, Clone)]
pub struct ManagedDelegation {
    grant: Arc<Grant>,
    commands: mpsc::Sender<Command>,
    timeout: Duration,
    failed: Arc<AtomicBool>,
}
impl ManagedDelegation {
    /// True while the delegation remains usable and has not been recalled.
    pub fn is_valid(&self) -> bool {
        self.grant.status.load(Ordering::Acquire) == ACTIVE
            && !self.is_recalled()
            && !self.failed.load(Ordering::Acquire)
    }
    /// Returns true once a recall or explicit return has been requested,
    /// even while the return is still pending.
    pub fn is_recalled(&self) -> bool {
        self.grant.recalled.load(Ordering::Acquire)
    }
    /// Reports whether the delegation has been returned to the server.
    pub fn is_returned(&self) -> bool {
        self.grant.status.load(Ordering::Acquire) == RETURNED
    }
    /// Reports a lost grant or a failed control path while the grant was active. Discard data
    /// whose validity depended on this delegation.
    pub fn is_lost(&self) -> bool {
        self.grant.status.load(Ordering::Acquire) == LOST
            || (self.grant.status.load(Ordering::Acquire) == ACTIVE
                && self.failed.load(Ordering::Acquire))
    }
    /// Returns the original delegation state ID. The ID remains available for diagnostics after
    /// the grant becomes invalid.
    pub fn stateid(&self) -> StateId {
        self.grant.stateid
    }

    /// Returns the grant and waits for server acknowledgement.
    ///
    /// This is a blocking operation; asynchronous callers can use
    /// `Client::return_managed_delegation` or `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker stops, the deadline expires or the
    /// server rejects the return. Stop using the delegation as soon as the
    /// return is requested, even if the acknowledgement is lost.
    pub fn return_now(&self) -> Result<()> {
        let (sent, received) = mpsc::channel();
        self.grant.recalled.store(true, Ordering::Release);
        self.commands
            .send(Command::Return(self.grant.clone(), Some(sent)))
            .map_err(|_| Error::Protocol("delegation worker has stopped".into()))?;
        received
            .recv_timeout(self.timeout.saturating_mul(3))
            .map_err(|_| {
                Error::Protocol("delegation return did not complete before its deadline".into())
            })?
    }
}

#[derive(Debug)]
enum Command {
    Flush(Arc<Grant>, mpsc::Sender<Result<()>>),
    Return(Arc<Grant>, Option<mpsc::Sender<Result<()>>>),
    VerifyOffload(
        FileHandle,
        StateId,
        mpsc::Sender<Result<OffloadStatusResult>>,
    ),
    Stop(mpsc::Sender<Result<()>>),
}

#[derive(Debug)]
pub(crate) struct Registry {
    grants: Mutex<HashMap<[u8; 12], Arc<Grant>>>,
    commands: mpsc::Sender<Command>,
    failed: Arc<AtomicBool>,
    timeout: Duration,
    offloads: Mutex<Offloads>,
    verify_offloads: AtomicBool,
}

#[derive(Debug, Default)]
struct Offloads {
    preparing: HashMap<Vec<u8>, usize>,
    active: HashMap<[u8; 12], (FileHandle, StateId)>,
    completed: HashMap<[u8; 12], (FileHandle, StateId, OffloadStatusResult)>,
}
pub(crate) struct PreparingOffload {
    registry: Arc<Registry>,
    handle: FileHandle,
}
impl Drop for PreparingOffload {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.registry.offloads.lock()
            && let Some(count) = tasks.preparing.get_mut(self.handle.as_bytes())
        {
            *count -= 1;
            if *count == 0 {
                tasks.preparing.remove(self.handle.as_bytes());
            }
        }
    }
}
impl Registry {
    fn grant(&self, handle: &FileHandle, stateid: StateId) -> Arc<Grant> {
        let mut grants = self.grants.lock().unwrap_or_else(|err| err.into_inner());
        grants
            .entry(stateid.other)
            .or_insert_with(|| {
                Arc::new(Grant {
                    handle: handle.clone(),
                    stateid,
                    status: AtomicU8::new(ACTIVE),
                    recalled: AtomicBool::new(false),
                    cache: Mutex::new(None),
                })
            })
            .clone()
    }
    fn token(&self, grant: Arc<Grant>) -> ManagedDelegation {
        ManagedDelegation {
            grant,
            commands: self.commands.clone(),
            timeout: self.timeout,
            failed: self.failed.clone(),
        }
    }
    fn snapshot(&self) -> Vec<Arc<Grant>> {
        self.grants
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .values()
            .cloned()
            .collect()
    }
    fn invalidate(&self) {
        self.failed.store(true, Ordering::Release);
        for grant in self.snapshot() {
            if grant.status.load(Ordering::Acquire) == ACTIVE {
                grant.status.store(LOST, Ordering::Release);
            }
        }
    }
}
impl CallbackHandler for Registry {
    fn getattr(
        &self,
        handle: &FileHandle,
        requested: &Bitmap,
    ) -> std::result::Result<Fattr, Status> {
        self.cached_attributes(handle, requested)
    }

    fn offload(
        &self,
        handle: &FileHandle,
        stateid: StateId,
        result: OffloadStatusResult,
    ) -> Status {
        let Ok(mut tasks) = self.offloads.lock() else {
            return Status::ServerFault;
        };
        if let Some((known_handle, known_state, previous)) = tasks.completed.get(&stateid.other) {
            return if known_handle == handle && *known_state == stateid && *previous == result {
                Status::Ok
            } else {
                Status::BadStateId
            };
        }
        let known = tasks.active.get(&stateid.other);
        if known.is_some_and(|(h, s)| h != handle || *s != stateid)
            || (known.is_none() && !tasks.preparing.contains_key(handle.as_bytes()))
        {
            return Status::BadStateId;
        }
        if self.verify_offloads.load(Ordering::Acquire) {
            // A callback is only a notification. Verify its completion through
            // the independently authenticated forechannel before acknowledging
            // it (the server may release task state immediately after our ACK).
            drop(tasks);
            let (send, receive) = mpsc::channel();
            if self
                .commands
                .send(Command::VerifyOffload(handle.clone(), stateid, send))
                .is_err()
            {
                return Status::Delay;
            }
            match receive.recv_timeout(self.timeout.saturating_mul(2)) {
                Ok(Ok(verified)) if verified == result && verified.complete.is_some() => {}
                Ok(Ok(_)) => return Status::BadStateId,
                Ok(Err(Error::NfsV4 {
                    status: Status::BadStateId,
                    ..
                })) => {
                    // Foreground cancellation can retire the task while its
                    // completion notification is already in flight.
                    return Status::BadStateId;
                }
                _ => return Status::Delay,
            }
            tasks = match self.offloads.lock() {
                Ok(tasks) => tasks,
                Err(_) => return Status::ServerFault,
            };
            if !tasks
                .active
                .get(&stateid.other)
                .is_some_and(|(h, s)| h == handle && *s == stateid)
                && !tasks.preparing.contains_key(handle.as_bytes())
            {
                return Status::BadStateId;
            }
        }
        if tasks.completed.len() >= 512 {
            let obsolete = tasks
                .completed
                .keys()
                .find(|key| !tasks.active.contains_key(*key))
                .copied();
            if let Some(key) = obsolete {
                tasks.completed.remove(&key);
            } else {
                return Status::Resource;
            }
        }
        tasks
            .completed
            .insert(stateid.other, (handle.clone(), stateid, result));
        Status::Ok
    }
    fn recall(&self, handle: &FileHandle, stateid: StateId, _truncate: bool) -> Status {
        // A recall can race the OPEN reply being decoded. Keep its state so
        // registering that OPEN later cannot resurrect a returned delegation.
        let grant = self.grant(handle, stateid);
        if grant.handle != *handle {
            return Status::BadStateId;
        }
        grant.recalled.store(true, Ordering::Release);
        if self.commands.send(Command::Return(grant, None)).is_err() {
            self.invalidate();
            return Status::Resource;
        }
        Status::Ok
    }
    fn recall_any(&self, objects_to_keep: u32, _types: &Bitmap) -> Status {
        for grant in self.snapshot().into_iter().skip(objects_to_keep as usize) {
            grant.recalled.store(true, Ordering::Release);
            if self.commands.send(Command::Return(grant, None)).is_err() {
                return Status::Resource;
            }
        }
        Status::Ok
    }
}

pub(crate) struct Setup {
    pub reverse: Option<crate::rpcsec_gss::SharedSession>,
    registry: Arc<Registry>,
    receiver: mpsc::Receiver<Command>,
    listener: Option<CallbackServer>,
    pub endpoint: CallbackClient,
    pub ident: u32,
}
impl Setup {
    pub fn prepare(
        minor: u32,
        local: SocketAddr,
        peer: SocketAddr,
        timeout: Duration,
        direct: Option<super::callback::DirectGss>,
    ) -> Result<Self> {
        let (commands, receiver) = mpsc::channel();
        let registry = Arc::new(Registry {
            grants: Mutex::new(HashMap::new()),
            commands,
            failed: Arc::new(AtomicBool::new(false)),
            timeout,
            offloads: Mutex::new(Offloads::default()),
            verify_offloads: AtomicBool::new(false),
        });
        let listener = if minor == 0 {
            let any = match local.ip() {
                IpAddr::V4(_) => "0.0.0.0:0",
                IpAddr::V6(_) => "[::]:0",
            };
            Some(CallbackServer::listen_authenticated(
                any.parse().unwrap(),
                local.ip(),
                peer.ip(),
                direct,
                registry.clone(),
            )?)
        } else {
            None
        };
        let (endpoint, ident) = match &listener {
            Some(listener) => (listener.endpoint().clone(), listener.ident()),
            None => (
                CallbackClient {
                    program: CALLBACK_PROGRAM,
                    location: NetAddr {
                        netid: "tcp".into(),
                        addr: String::new(),
                    },
                },
                0,
            ),
        };
        Ok(Self {
            reverse: None,
            registry,
            receiver,
            listener,
            endpoint,
            ident,
        })
    }
}

pub(crate) struct ControlConfig {
    pub address: SocketAddr,
    pub auth: Auth,
    pub timeout: Duration,
    pub reserved_port: bool,
    pub client_id: u64,
    pub minor: u32,
    pub main_session: SessionId,
    pub owner: ClientOwner,
    pub exchange_flags: u32,
    pub machine_credentials: bool,
}

#[derive(Debug)]
pub(crate) struct Runtime {
    registry: Arc<Registry>,
    callback: Option<Arc<CallbackServer>>,
    worker: Option<JoinHandle<()>>,
}
impl Runtime {
    pub fn prepare_offload(&self, handle: &FileHandle) -> Result<PreparingOffload> {
        let mut tasks = self
            .registry
            .offloads
            .lock()
            .map_err(|_| Error::Protocol("copy completion registry poisoned".into()))?;
        if tasks.active.len() >= 256 {
            return Err(Error::Protocol("too many client copy tasks".into()));
        }
        *tasks
            .preparing
            .entry(handle.as_bytes().to_vec())
            .or_default() += 1;
        Ok(PreparingOffload {
            registry: self.registry.clone(),
            handle: handle.clone(),
        })
    }
    pub fn register_offload(&self, handle: &FileHandle, stateid: StateId) -> Result<()> {
        let mut tasks = self
            .registry
            .offloads
            .lock()
            .map_err(|_| Error::Protocol("copy completion registry poisoned".into()))?;
        if tasks
            .active
            .get(&stateid.other)
            .is_some_and(|(h, s)| h != handle || *s != stateid)
            || tasks
                .completed
                .get(&stateid.other)
                .is_some_and(|(h, s, _)| h != handle || *s != stateid)
        {
            return Err(Error::Protocol("server reused a live COPY stateid".into()));
        }
        tasks
            .active
            .insert(stateid.other, (handle.clone(), stateid));
        Ok(())
    }
    pub fn offload_result(
        &self,
        handle: &FileHandle,
        stateid: StateId,
    ) -> Option<OffloadStatusResult> {
        self.registry
            .offloads
            .lock()
            .ok()?
            .completed
            .get(&stateid.other)
            .filter(|(h, s, _)| h == handle && *s == stateid)
            .map(|(_, _, result)| *result)
    }
    pub fn finish_offload(&self, stateid: StateId) {
        if let Ok(mut tasks) = self.registry.offloads.lock() {
            tasks.active.remove(&stateid.other);
        }
    }
    pub fn start(setup: Setup, config: ControlConfig) -> Result<Self> {
        let mut control = Control::connect(&config)?;
        setup
            .registry
            .verify_offloads
            .store(true, Ordering::Release);
        let callback = if config.minor == 0 {
            setup.listener
        } else {
            Some(CallbackServer::backchannel_authenticated(
                config.address,
                config.main_session,
                config.minor,
                config.auth.clone(),
                config.timeout,
                config.reserved_port,
                setup.reverse,
                setup.registry.clone(),
            )?)
        };
        let callback = callback.map(Arc::new);
        let worker_callback = callback.clone();
        let registry = setup.registry.clone();
        let receiver = setup.receiver;
        let worker = std::thread::Builder::new()
            .name("nfs-delegation-returns".into())
            .spawn(move || {
                loop {
                    if worker_callback
                        .as_ref()
                        .is_some_and(|callback| callback.failed())
                    {
                        registry.invalidate();
                    }
                    match receiver.recv_timeout(Duration::from_secs(1)) {
                        Ok(Command::Flush(grant, done)) => {
                            let result = control.flush_grant(&grant);
                            if result.is_err() && grant.status.load(Ordering::Acquire) == ACTIVE {
                                grant.status.store(LOST, Ordering::Release);
                                registry.failed.store(true, Ordering::Release);
                            }
                            let _ = done.send(result);
                        }
                        Ok(Command::Return(grant, done)) => {
                            let result = control.return_grant(&grant);
                            if result.is_err() {
                                registry.failed.store(true, Ordering::Release);
                            }
                            if let Some(done) = done {
                                let _ = done.send(result);
                            }
                        }
                        Ok(Command::VerifyOffload(handle, stateid, done)) => {
                            let _ = done.send(control.offload_status(handle, stateid));
                        }
                        Ok(Command::Stop(done)) => {
                            let mut outcome = Ok(());
                            for grant in registry.snapshot() {
                                if let Err(error) = control.return_grant(&grant) {
                                    outcome = Err(error);
                                }
                            }
                            if let Err(error) = control.shutdown()
                                && outcome.is_ok()
                            {
                                outcome = Err(error);
                            }
                            let _ = done.send(outcome);
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if registry
                                .snapshot()
                                .iter()
                                .any(|grant| grant.status.load(Ordering::Acquire) == ACTIVE)
                                && control.renew().is_err()
                            {
                                registry.invalidate();
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(Self {
            registry: setup.registry,
            callback,
            worker: Some(worker),
        })
    }
    pub fn failed(&self) -> bool {
        self.registry.failed.load(Ordering::Acquire)
            || self
                .callback
                .as_ref()
                .is_some_and(|callback| callback.failed())
    }
    /// Returns true if this runtime took responsibility for returning the grant.
    pub fn retain(&self, handle: &FileHandle, delegation: &OpenDelegation) -> bool {
        if let OpenDelegation::Write(write) = delegation {
            // A repeated OPEN can report an existing, explicitly managed
            // grant. Never bypass the write-back worker on its return.
            let managed = self.registry.snapshot().into_iter().any(|grant| {
                grant.handle == *handle
                    && grant.stateid.other == write.stateid.other
                    && grant.status.load(Ordering::Acquire) == ACTIVE
                    && grant.cache.lock().is_ok_and(|cache| cache.is_some())
            });
            if managed && write.recall {
                self.registry.recall(handle, write.stateid, false);
            }
            return managed;
        }
        let OpenDelegation::Read(read) = delegation else {
            return false;
        };
        let grant = self.registry.grant(handle, read.stateid);
        if read.recall {
            let _ = self.registry.recall(handle, read.stateid, false);
        }
        if self.failed() {
            grant.status.store(LOST, Ordering::Release);
        }
        true
    }
    pub fn get(&self, handle: &FileHandle) -> Option<ManagedDelegation> {
        self.registry
            .snapshot()
            .into_iter()
            .find(|grant| {
                grant.handle == *handle
                    && grant.status.load(Ordering::Acquire) == ACTIVE
                    && !grant.recalled.load(Ordering::Acquire)
                    && grant.cache.lock().is_ok_and(|cache| cache.is_none())
            })
            .map(|grant| self.registry.token(grant))
    }
    pub fn stop(&mut self) -> Result<()> {
        let Some(worker) = self.worker.take() else {
            return Ok(());
        };
        let (sent, received) = mpsc::channel();
        let send = self.registry.commands.send(Command::Stop(sent));
        let result = if send.is_ok() {
            received
                .recv_timeout(self.registry.timeout.saturating_mul(3))
                .unwrap_or_else(|_| {
                    Err(Error::Protocol(
                        "delegation worker shutdown timed out".into(),
                    ))
                })
        } else {
            Err(Error::Protocol(
                "delegation worker stopped unexpectedly".into(),
            ))
        };
        let _ = worker.join();
        self.callback.take();
        self.registry.invalidate();
        result
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            // Rust Drop cannot await. Keep the independent worker and its
            // callback Arc alive while it returns grants and destroys its
            // control session, without blocking a Tokio executor thread.
            for grant in self.registry.snapshot() {
                grant.recalled.store(true, Ordering::Release);
            }
            let (done, _received) = mpsc::channel();
            let _ = self.registry.commands.send(Command::Stop(done));
            drop(worker);
        }
    }
}

struct Control {
    rpc: RpcClient,
    minor: u32,
    client_id: u64,
    session: SessionId,
    sequence: u32,
    write_limit: usize,
    closed: bool,
}
impl Control {
    fn connect(config: &ControlConfig) -> Result<Self> {
        let rpc = RpcClient::connect_with_reserved_port(
            config.address,
            config.auth.clone(),
            Some(config.timeout),
            config.reserved_port,
        )?;
        let mut control = Self {
            rpc,
            minor: config.minor,
            client_id: config.client_id,
            session: [0; 16],
            sequence: 1,
            write_limit: 128 * 1024,
            closed: false,
        };
        if config.minor != 0 {
            let exchange = control.raw(vec![super::client::exchange_id(
                ExchangeIdArgs {
                    client_owner: config.owner.clone(),
                    flags: config.exchange_flags,
                },
                config.machine_credentials,
            )])?;
            let exchange = response_exchange_id(&exchange, config.machine_credentials)?;
            if exchange.client_id != config.client_id {
                return Err(Error::nfsv4("EXCHANGE_ID", Status::StaleClientId));
            }
            let session = control.raw(vec![Operation::CreateSession(CreateSessionArgs {
                client_id: exchange.client_id,
                sequence_id: exchange.sequence_id,
                flags: 0,
                fore_channel_attrs: ChannelAttrs::fore_channel_default(),
                back_channel_attrs: ChannelAttrs::back_channel_disabled(),
                callback_program: 0,
                callback_sec_parms: Vec::new(),
            })])?;
            let session = response_create_session(&session)?;
            control.session = session.session_id;
            control.write_limit = control
                .write_limit
                .min(super::client::session_payload_limit(
                    session.fore_channel_attrs.max_request_size,
                ) as usize);
        }
        Ok(control)
    }
    fn raw(&mut self, operations: Vec<Operation>) -> Result<CompoundResponse> {
        let expected: Vec<_> = operations.iter().map(Operation::op_code).collect();
        let payload = self.rpc.call(
            NFS4_PROGRAM,
            NFS4_VERSION,
            1,
            &CompoundArgs {
                tag: "delegation-control".into(),
                minor_version: self.minor,
                operations,
            },
        )?;
        let mut decoder = Decoder::new(&payload);
        let response = CompoundResponse::decode(&mut decoder)?;
        decoder.finish()?;
        validate_compound_response_shape("delegation-control", &expected, &response)?;
        if super::client::sequence_succeeded(&response) {
            self.sequence = self.sequence.wrapping_add(1);
        }
        response.ensure_ok()?;
        if let Some(status) = super::client::response_revoked_lock_status(&response) {
            return Err(Error::nfsv4("SEQUENCE", status));
        }
        Ok(response)
    }
    fn call(&mut self, mut operations: Vec<Operation>) -> Result<CompoundResponse> {
        if self.minor != 0 {
            operations.insert(
                0,
                Operation::Sequence(SequenceArgs {
                    session_id: self.session,
                    sequence_id: self.sequence,
                    slot_id: 0,
                    highest_slot_id: 0,
                    cache_this: false,
                }),
            );
        }
        self.raw(operations)
    }
    fn request(&mut self, operations: Vec<Operation>) -> Result<()> {
        self.call(operations).map(|_| ())
    }
    fn offload_status(&mut self, handle: FileHandle, id: StateId) -> Result<OffloadStatusResult> {
        let response = self.call(vec![Operation::PutFh(handle), Operation::OffloadStatus(id)])?;
        super::client::response_offload_status(&response)
    }
    fn return_grant(&mut self, grant: &Grant) -> Result<()> {
        match grant.status.load(Ordering::Acquire) {
            RETURNED => return Ok(()),
            LOST if grant
                .cache
                .lock()
                .map_err(|_| Error::Protocol("write cache poisoned".into()))?
                .is_some() =>
            {
                return Err(Error::Protocol("write delegation lost".into()));
            }
            LOST => return Ok(()),
            _ => {}
        }
        grant.recalled.store(true, Ordering::Release);
        if let Err(error) = self.flush_grant(grant) {
            grant.status.store(LOST, Ordering::Release);
            return Err(error);
        }
        let outcome = self.request(vec![
            Operation::PutFh(grant.handle.clone()),
            Operation::DelegReturn(grant.stateid),
        ]);
        grant.status.store(
            if outcome.is_ok() { RETURNED } else { LOST },
            Ordering::Release,
        );
        outcome
    }
    fn renew(&mut self) -> Result<()> {
        let operations = if self.minor == 0 {
            vec![Operation::Renew(self.client_id)]
        } else {
            Vec::new()
        };
        self.request(operations)
    }
    fn shutdown(mut self) -> Result<()> {
        self.closed = true;
        let session_cleanup = if self.minor != 0 && self.session != [0; 16] {
            self.raw(vec![Operation::DestroySession(self.session)])
                .map(|_| ())
        } else {
            Ok(())
        };
        super::lease::finish_cleanup(
            session_cleanup,
            "destroy delegation RPCSEC_GSS context",
            self.rpc.destroy_gss_context(),
        )
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        if !self.closed {
            if self.minor != 0 && self.session != [0; 16] {
                let _ = self.raw(vec![Operation::DestroySession(self.session)]);
            }
            let _ = self.rpc.destroy_gss_context();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::AuthSys;
    use crate::v4::v40_tests::{Peer, Step, fh, state};

    #[test]
    fn copy_completion_binds_handle_and_state_and_accepts_reply_race() {
        let setup = Setup::prepare(
            2,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
            Duration::from_secs(1),
            None,
        )
        .unwrap();
        let registry = &setup.registry;
        let id = state(7);
        let result = OffloadStatusResult {
            count: 71,
            complete: Some(Status::Ok),
        };
        let wrong = FileHandle::new(vec![99]).unwrap();
        assert_eq!(registry.offload(&fh(), id, result), Status::BadStateId);
        registry
            .offloads
            .lock()
            .unwrap()
            .preparing
            .insert(fh().as_bytes().to_vec(), 1);
        // A legitimate completion can precede the COPY reply/stateid registration.
        assert_eq!(registry.offload(&fh(), id, result), Status::Ok);
        assert_eq!(registry.offload(&fh(), id, result), Status::Ok);
        assert_eq!(registry.offload(&wrong, id, result), Status::BadStateId);
        assert_eq!(
            registry.offload(
                &fh(),
                StateId {
                    seqid: id.seqid + 1,
                    ..id
                },
                result
            ),
            Status::BadStateId
        );
        assert_eq!(
            registry.offload(
                &fh(),
                id,
                OffloadStatusResult {
                    count: 72,
                    ..result
                }
            ),
            Status::BadStateId
        );
        let mut tasks = registry.offloads.lock().unwrap();
        tasks.preparing.clear();
        tasks.active.insert(id.other, (fh(), id));
        assert_eq!(tasks.completed.get(&id.other).unwrap().2, result);
        drop(tasks);
        assert_eq!(
            registry.offload(&fh(), state(8), result),
            Status::BadStateId
        );
    }

    #[test]
    fn callback_ack_requires_authenticated_status_and_duplicate_uses_verified_cache() {
        let setup = Setup::prepare(
            2,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
            Duration::from_secs(1),
            None,
        )
        .unwrap();
        setup
            .registry
            .verify_offloads
            .store(true, Ordering::Release);
        setup
            .registry
            .offloads
            .lock()
            .unwrap()
            .preparing
            .insert(fh().as_bytes().to_vec(), 1);
        let registry = setup.registry.clone();
        let id = state(7);
        let reported = OffloadStatusResult {
            count: 12,
            complete: Some(Status::Ok),
        };
        let worker = std::thread::spawn(move || {
            // Failed verification must not cache or acknowledge the callback.
            let Command::VerifyOffload(handle, seen, done) = setup.receiver.recv().unwrap() else {
                panic!()
            };
            assert_eq!(handle, fh());
            assert_eq!(seen, id);
            done.send(Err(Error::nfsv4("OFFLOAD_STATUS", Status::BadStateId)))
                .unwrap();
            let Command::VerifyOffload(_, _, done) = setup.receiver.recv().unwrap() else {
                panic!()
            };
            done.send(Ok(OffloadStatusResult {
                count: 11,
                ..reported
            }))
            .unwrap();
            let Command::VerifyOffload(_, _, done) = setup.receiver.recv().unwrap() else {
                panic!()
            };
            done.send(Ok(reported)).unwrap();
        });
        assert_eq!(registry.offload(&fh(), id, reported), Status::BadStateId);
        assert!(registry.offloads.lock().unwrap().completed.is_empty());
        assert_eq!(registry.offload(&fh(), id, reported), Status::BadStateId);
        assert!(registry.offloads.lock().unwrap().completed.is_empty());
        assert_eq!(registry.offload(&fh(), id, reported), Status::Ok);
        worker.join().unwrap();
        // No worker remains: duplicates must return the already verified reply.
        assert_eq!(registry.offload(&fh(), id, reported), Status::Ok);
    }

    #[test]
    #[ignore = "requires permission to bind reserved source ports"]
    fn reserved_port_applies_to_delegation_control_connection() {
        let peer = Peer::start(vec![vec![Step::ok(vec![Operation::Renew(1)])]]);
        let mut control = Control::connect(&ControlConfig {
            address: peer.addr,
            auth: Auth::sys(AuthSys::current()),
            timeout: Duration::from_secs(2),
            reserved_port: true,
            client_id: 1,
            minor: 0,
            main_session: [0; 16],
            owner: ClientOwner {
                verifier: [7; 8],
                owner_id: b"v40-client".to_vec(),
            },
            exchange_flags: EXCHGID4_FLAG_USE_NON_PNFS,
            machine_credentials: false,
        })
        .unwrap();
        assert!((1..1024).contains(&control.rpc.local_addr().unwrap().port()));
        control
            .raw(vec![Operation::Renew(1)])
            .unwrap()
            .ensure_ok()
            .unwrap();
        drop(control);
        peer.finish();
    }

    #[test]
    fn recall_before_open_registration_cannot_resurrect_returned_grant() {
        let peer = Peer::start(vec![vec![Step::ok(vec![
            Operation::PutFh(fh()),
            Operation::DelegReturn(state(1)),
        ])]]);
        let setup = Setup::prepare(
            0,
            "127.0.0.1:0".parse().unwrap(),
            peer.addr,
            Duration::from_secs(2),
            None,
        )
        .unwrap();
        let registry = setup.registry.clone();
        // The callback arrives before the foreground has decoded its OPEN reply.
        assert_eq!(registry.recall(&fh(), state(1), false), Status::Ok);
        let mut runtime = Runtime::start(
            setup,
            ControlConfig {
                address: peer.addr,
                auth: Auth::sys(AuthSys::current()),
                timeout: Duration::from_secs(2),
                reserved_port: false,
                client_id: 1,
                minor: 0,
                main_session: [0; 16],
                owner: ClientOwner {
                    verifier: [7; 8],
                    owner_id: b"v40-client".to_vec(),
                },
                exchange_flags: EXCHGID4_FLAG_USE_NON_PNFS,
                machine_credentials: false,
            },
        )
        .unwrap();
        let token = registry.token(registry.grant(&fh(), state(1)));
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !token.is_returned() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(token.is_returned());
        assert!(runtime.retain(
            &fh(),
            &OpenDelegation::Read(OpenReadDelegation {
                stateid: state(1),
                recall: false,
                permissions: NfsAce {
                    ace_type: 0,
                    flag: 0,
                    access_mask: 0,
                    who: "OWNER@".into()
                },
            })
        ));
        assert!(runtime.get(&fh()).is_none());
        assert!(!token.is_valid());
        runtime.stop().unwrap();
        peer.finish();
    }
}
