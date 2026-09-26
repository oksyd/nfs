//! Managed read delegations with independent callback and return workers.
//!
//! Enable `ClientBuilder::managed_delegations(true)` to keep read delegations.
//! File data is still read from the server; this module does not cache data.
//! Write delegations are returned immediately because there is no dirty-data
//! cache implementing the write-delegation CB_GETATTR contract.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use super::callback::{CALLBACK_PROGRAM, CallbackHandler, CallbackServer};
use super::client::{
    response_create_session, response_exchange_id, validate_compound_response_shape,
};
use super::proto::*;
use crate::rpc::{Auth, AuthSys, RpcClient};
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
    pub fn is_recalled(&self) -> bool {
        self.grant.recalled.load(Ordering::Acquire)
    }
    pub fn is_returned(&self) -> bool {
        self.grant.status.load(Ordering::Acquire) == RETURNED
    }
    pub fn is_lost(&self) -> bool {
        self.grant.status.load(Ordering::Acquire) == LOST
            || (self.grant.status.load(Ordering::Acquire) == ACTIVE
                && self.failed.load(Ordering::Acquire))
    }
    pub fn stateid(&self) -> StateId {
        self.grant.stateid
    }

    /// Returns the grant and waits for server acknowledgement.
    ///
    /// This is a blocking operation; asynchronous callers can use
    /// `Client::return_managed_delegation` or `tokio::task::spawn_blocking`.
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
    Return(Arc<Grant>, Option<mpsc::Sender<Result<()>>>),
    Stop(mpsc::Sender<Result<()>>),
}

#[derive(Debug)]
pub(crate) struct Registry {
    grants: Mutex<HashMap<[u8; 12], Arc<Grant>>>,
    commands: mpsc::Sender<Command>,
    failed: Arc<AtomicBool>,
    timeout: Duration,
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
    ) -> Result<Self> {
        let (commands, receiver) = mpsc::channel();
        let registry = Arc::new(Registry {
            grants: Mutex::new(HashMap::new()),
            commands,
            failed: Arc::new(AtomicBool::new(false)),
            timeout,
        });
        let listener = if minor == 0 {
            let any = match local.ip() {
                IpAddr::V4(_) => "0.0.0.0:0",
                IpAddr::V6(_) => "[::]:0",
            };
            Some(CallbackServer::listen(
                any.parse().unwrap(),
                local.ip(),
                peer.ip(),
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
    pub callback_auth: AuthSys,
    pub timeout: Duration,
    pub client_id: u64,
    pub minor: u32,
    pub main_session: SessionId,
    pub owner: ClientOwner,
    pub exchange_flags: u32,
}

#[derive(Debug)]
pub(crate) struct Runtime {
    registry: Arc<Registry>,
    callback: Option<Arc<CallbackServer>>,
    worker: Option<JoinHandle<()>>,
}
impl Runtime {
    pub fn start(setup: Setup, config: ControlConfig) -> Result<Self> {
        let mut control = Control::connect(&config)?;
        let callback = if config.minor == 0 {
            setup.listener
        } else {
            Some(CallbackServer::backchannel(
                config.address,
                config.main_session,
                config.minor,
                config.callback_auth,
                config.timeout,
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
                        Ok(Command::Return(grant, done)) => {
                            let result = control.return_grant(&grant);
                            if result.is_err() {
                                registry.failed.store(true, Ordering::Release);
                            }
                            if let Some(done) = done {
                                let _ = done.send(result);
                            }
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
            .find(|grant| grant.handle == *handle && grant.status.load(Ordering::Acquire) == ACTIVE)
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
    closed: bool,
}
impl Control {
    fn connect(config: &ControlConfig) -> Result<Self> {
        let rpc = RpcClient::connect_with_timeout(
            config.address,
            config.auth.clone(),
            Some(config.timeout),
        )?;
        let mut control = Self {
            rpc,
            minor: config.minor,
            client_id: config.client_id,
            session: [0; 16],
            sequence: 1,
            closed: false,
        };
        if config.minor != 0 {
            let exchange = control.raw(vec![Operation::ExchangeId(ExchangeIdArgs {
                client_owner: config.owner.clone(),
                flags: config.exchange_flags,
            })])?;
            let exchange = response_exchange_id(&exchange)?;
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
            control.session = response_create_session(&session)?.session_id;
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
    fn request(&mut self, mut operations: Vec<Operation>) -> Result<()> {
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
        self.raw(operations).map(|_| ())
    }
    fn return_grant(&mut self, grant: &Grant) -> Result<()> {
        if grant.status.load(Ordering::Acquire) != ACTIVE {
            return Ok(());
        }
        grant.recalled.store(true, Ordering::Release);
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
    use crate::v4::v40_tests::{Peer, Step, fh, state};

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
                callback_auth: AuthSys::current(),
                timeout: Duration::from_secs(2),
                client_id: 1,
                minor: 0,
                main_session: [0; 16],
                owner: ClientOwner {
                    verifier: [7; 8],
                    owner_id: b"v40-client".to_vec(),
                },
                exchange_flags: EXCHGID4_FLAG_USE_NON_PNFS,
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
