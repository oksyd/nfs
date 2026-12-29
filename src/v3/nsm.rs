//! Opt-in NLM lock recovery using a local Network Status Monitor (`rpc.statd`).
//!
//! The local statd persists reboot state and sends crash notifications to peers.
//! Its rpcbind service must allow local callback registration. `caller_name`
//! must resolve to this client from the NFS server. Both TCP and UDP callbacks
//! are registered; notifications are accepted only from the configured local
//! daemon address and must contain the private SM_MON cookie.
//!
//! # Recovering a monitored lock
//!
//! Obtain the handle from the NFSv3 client and use the remote lock manager's
//! address for `nlm_address`. The status monitor and rpcbind endpoints in
//! [`NsmConfig`] refer to local daemons. Check the grant before relying on it.
//! A successful check is a snapshot and cannot prevent a subsequent reboot.
//!
//! ```no_run
//! use nfs::v3::{FileHandle, nsm::{MonitoredNlmClient, NsmConfig}};
//! use std::net::SocketAddr;
//!
//! fn check_grant(handle: FileHandle, nlm_address: SocketAddr) -> nfs::Result<()> {
//!     let config = NsmConfig::new("files.example.com", nlm_address, "worker.example.com");
//!     let manager = MonitoredNlmClient::connect(config)?;
//!     let result = manager.lock(handle, true, 0, 0).and_then(|grant| grant.check());
//!     manager.shutdown()?;
//!     result
//! }
//! ```
use super::nlm::{NlmClient, NlmLock, NlmLockRequest, NlmStatus};
use super::{FileHandle, Transport};
use crate::rpc::{Auth, RpcClient};
use crate::xdr::{Decode, Decoder, Encode, Encoder};
use crate::{AuthSys, Error, Result};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NSM_PROGRAM: u32 = 100024;
const NSM_VERSION: u32 = 1;
const HELD: u32 = 1;
const RECOVERING: u32 = 2;
const RELEASED: u32 = 3;
const PENDING: u32 = 4;
const LOST: u32 = 100;
static NEXT_LOCK: AtomicU64 = AtomicU64::new(1);

/// Configuration for monitored NLM locks. The local status monitor is an
/// external service; this API does not change its persistent state files.
#[derive(Debug, Clone)]
pub struct NsmConfig {
    /// Server name registered with the local status monitor. Notifications must match this name.
    pub server_name: String,
    /// Address and port of the remote NLMv4 service, also used during reclaim.
    pub nlm_address: SocketAddr,
    /// Local hostname that the server can resolve for lock monitoring.
    pub caller_name: String,
    /// IPv4 loopback address of the local status monitor.
    pub statd_address: SocketAddr,
    /// IPv4 loopback address where the callback program is registered with rpcbind.
    pub rpcbind_address: SocketAddr,
    /// Local IPv4 loopback address for both TCP and UDP callbacks. Port zero chooses a free
    /// port.
    pub callback_bind: SocketAddr,
    /// AUTH_SYS credentials for lock manager calls.
    pub auth: AuthSys,
    /// Transport used to contact the remote lock manager.
    pub transport: Transport,
    /// Positive socket timeout for each RPC operation.
    pub timeout: Duration,
    /// Positive time budget for starting reclaim attempts after a notification. In-flight calls
    /// can finish later.
    pub recovery_timeout: Duration,
}
impl NsmConfig {
    /// Builds a configuration for a local statd listening on `127.0.0.1:32765`.
    /// Override its address when the daemon uses a different port.
    pub fn new(
        server_name: impl Into<String>,
        nlm_address: SocketAddr,
        caller_name: impl Into<String>,
    ) -> Self {
        Self {
            server_name: server_name.into(),
            nlm_address,
            caller_name: caller_name.into(),
            statd_address: "127.0.0.1:32765".parse().unwrap(),
            rpcbind_address: "127.0.0.1:111".parse().unwrap(),
            callback_bind: "127.0.0.1:0".parse().unwrap(),
            auth: AuthSys::current(),
            transport: Transport::Tcp,
            timeout: Duration::from_secs(2),
            recovery_timeout: Duration::from_secs(20),
        }
    }
}

/// State of a monitored lock after an NSM notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitoredLockState {
    /// The manager currently considers the grant usable.
    Held,
    /// Reclaim is pending. Pause operations that depend on the grant.
    Recovering,
    /// An unlock succeeded. All clones of this token observe the release.
    Released,
    /// The grant could not be recovered. Revalidate protected data before acquiring a new lock.
    Lost(NlmStatus),
}

/// A monitored grant. Clones refer to the same server lock.
#[derive(Debug, Clone)]
pub struct MonitoredLock {
    id: u64,
    manager: u32,
    state: Arc<AtomicU32>,
    recovering: Arc<AtomicBool>,
}
impl MonitoredLock {
    /// Reads the current state shared by all clones. A notification can change it after this
    /// call.
    pub fn state(&self) -> MonitoredLockState {
        match self.state.load(Ordering::Acquire) {
            HELD if self.recovering.load(Ordering::Acquire) => MonitoredLockState::Recovering,
            HELD => MonitoredLockState::Held,
            RECOVERING | PENDING => MonitoredLockState::Recovering,
            RELEASED => MonitoredLockState::Released,
            value => MonitoredLockState::Lost(NlmStatus::from_u32(value.saturating_sub(LOST))),
        }
    }
    /// Fails while recovery is in progress, after unlock, or after lock loss.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Nlm`] for a lost grant and [`Error::Protocol`] for a
    /// recovering or released grant.
    pub fn check(&self) -> Result<()> {
        match self.state() {
            MonitoredLockState::Held => Ok(()),
            MonitoredLockState::Lost(status) => Err(Error::Nlm { status }),
            MonitoredLockState::Recovering => {
                Err(Error::Protocol("NLM lock recovery is in progress".into()))
            }
            MonitoredLockState::Released => {
                Err(Error::Protocol("NLM lock has been released".into()))
            }
        }
    }
}
struct Tracked {
    request: NlmLockRequest,
    state: Arc<AtomicU32>,
}
struct Inner {
    client: NlmClient,
    locks: HashMap<u64, Tracked>,
}
struct Runtime {
    config: NsmConfig,
    reserved_port: bool,
    callback_version: u32,
    private: [u8; 16],
    monitor_state: i32,
    inner: Arc<Mutex<Inner>>,
    recovering: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    callback_address: SocketAddr,
    unregistered: AtomicBool,
}
/// A lock manager with a background NSM callback and recovery worker.
/// Clones share the same grants. Call `shutdown` to unlock and unregister.
#[derive(Clone)]
pub struct MonitoredNlmClient {
    runtime: Arc<Runtime>,
}
impl std::fmt::Debug for MonitoredNlmClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonitoredNlmClient")
            .field("server", &self.runtime.config.server_name)
            .field("callback", &self.runtime.callback_address)
            .finish()
    }
}

impl MonitoredNlmClient {
    /// Registers local callbacks, asks statd to monitor the remote host and connects to NLM.
    ///
    /// # Errors
    ///
    /// Rejects invalid names, zero timeouts and non-loopback or IPv6 local service addresses.
    /// Registration, socket and worker startup failures are returned to the caller.
    pub fn connect(config: NsmConfig) -> Result<Self> {
        Self::connect_with_reserved_port(config, false)
    }

    /// Requires reserved source ports for NLM, local statd, and rpcbind calls
    /// when enabled. Recovery and cleanup retain this setting.
    ///
    /// # Errors
    ///
    /// Fails on invalid configuration, callback or daemon registration errors, or an
    /// unavailable NLM endpoint. A required reserved port must be bindable.
    pub fn connect_with_reserved_port(config: NsmConfig, reserved_port: bool) -> Result<Self> {
        if config.timeout.is_zero()
            || config.recovery_timeout.is_zero()
            || !config.statd_address.is_ipv4()
            || !config.rpcbind_address.is_ipv4()
            || !config.callback_bind.is_ipv4()
            || !config.statd_address.ip().is_loopback()
            || !config.rpcbind_address.ip().is_loopback()
            || !config.callback_bind.ip().is_loopback()
        {
            return Err(Error::Protocol("NSM requires finite timeouts and IPv4 loopback statd, rpcbind and callback addresses".into()));
        }
        if config.server_name.is_empty()
            || config.server_name.len() > 1024
            || config.caller_name.is_empty()
            || config.caller_name.len() > 1024
        {
            return Err(Error::Protocol("invalid NSM server or caller name".into()));
        }
        let listener = TcpListener::bind(config.callback_bind)?;
        listener.set_nonblocking(true)?;
        let callback_address = listener.local_addr()?;
        let udp = UdpSocket::bind(callback_address)?;
        udp.set_read_timeout(Some(Duration::from_millis(50)))?;
        let mut private = [0; 16];
        for chunk in private.as_chunks_mut::<8>().0 {
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write(config.caller_name.as_bytes());
            chunk.copy_from_slice(&hasher.finish().to_be_bytes());
        }
        let callback_version =
            0x4000_0000 | (u32::from_be_bytes(private[..4].try_into().unwrap()) & 0x1fff_ffff);
        if let Err(error) = register(
            &config,
            callback_version,
            callback_address.port(),
            true,
            reserved_port,
        ) {
            let _ = register(&config, callback_version, 0, false, reserved_port);
            return Err(error);
        }
        let monitored = monitor(&config, callback_version, &private, true, reserved_port);
        let monitor_state = match monitored {
            Ok(state) => state,
            Err(err) => {
                let _ = monitor(&config, callback_version, &private, false, reserved_port);
                let _ = register(&config, callback_version, 0, false, reserved_port);
                return Err(err);
            }
        };
        let client = match NlmClient::connect_with_reserved_port(
            config.nlm_address,
            config.auth.clone(),
            Some(config.timeout),
            config.transport,
            reserved_port,
        ) {
            Ok(client) => client,
            Err(err) => {
                let _ = monitor(&config, callback_version, &private, false, reserved_port);
                let _ = register(&config, callback_version, 0, false, reserved_port);
                return Err(err);
            }
        };
        let inner = Arc::new(Mutex::new(Inner {
            client,
            locks: HashMap::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let recovering = Arc::new(AtomicBool::new(false));
        let context = Worker {
            config: config.clone(),
            callback_version,
            private,
            inner: inner.clone(),
            stop: stop.clone(),
            recovering: recovering.clone(),
        };
        let worker = match std::thread::Builder::new()
            .name("nfs-nsm-recovery".into())
            .spawn(move || serve(listener, udp, context))
        {
            Ok(worker) => worker,
            Err(error) => {
                let _ = monitor(&config, callback_version, &private, false, reserved_port);
                let _ = register(&config, callback_version, 0, false, reserved_port);
                return Err(error.into());
            }
        };
        Ok(Self {
            runtime: Arc::new(Runtime {
                config,
                reserved_port,
                callback_version,
                private,
                monitor_state,
                inner,
                stop,
                recovering,
                worker: Mutex::new(Some(worker)),
                callback_address,
                unregistered: AtomicBool::new(false),
            }),
        })
    }
    /// Returns the actual local TCP and UDP endpoint receiving NSM notifications.
    pub fn callback_address(&self) -> SocketAddr {
        self.runtime.callback_address
    }
    /// Returns true while the recovery worker processes a server restart. Check each grant after
    /// recovery completes.
    pub fn is_recovering(&self) -> bool {
        self.runtime.recovering.load(Ordering::Acquire)
    }
    /// Returns the local reboot state supplied by statd when monitoring began.
    pub fn local_monitor_state(&self) -> i32 {
        self.runtime.monitor_state
    }
    /// Acquires a nonblocking monitored lock. Recovery never silently replaces
    /// a lost grant with an ordinary new lock.
    ///
    /// # Errors
    ///
    /// Rejects overflowing ranges and requests during recovery or after shutdown.
    /// Contention returns [`Error::Nlm`]. A lost reply may require
    /// [`Self::unlock_all`].
    pub fn lock(
        &self,
        file_handle: FileHandle,
        exclusive: bool,
        offset: u64,
        length: u64,
    ) -> Result<MonitoredLock> {
        if self.runtime.stop.load(Ordering::Acquire) {
            return Err(Error::Protocol("NSM lock manager is shut down".into()));
        }
        if length != 0 && offset.checked_add(length - 1).is_none() {
            return Err(Error::Protocol("NLM lock range overflows u64".into()));
        }
        let mut inner = self.runtime.inner.lock().map_err(poison)?;
        if self.is_recovering() {
            return Err(Error::Protocol("NLM lock recovery is in progress".into()));
        }
        let id = NEXT_LOCK.fetch_add(1, Ordering::Relaxed);
        let mut owner = self.runtime.private.to_vec();
        owner.extend_from_slice(&id.to_be_bytes());
        let request = NlmLockRequest {
            lock: NlmLock {
                caller_name: self.runtime.config.caller_name.clone(),
                file_handle,
                owner,
                process_id: ((self.runtime.callback_version ^ id as u32) & 0x7fff_ffff) as i32,
                offset,
                length,
            },
            exclusive,
            block: false,
            reclaim: false,
            monitor_state: self.runtime.monitor_state,
        };
        let state = Arc::new(AtomicU32::new(PENDING));
        inner.locks.insert(
            id,
            Tracked {
                request: request.clone(),
                state: state.clone(),
            },
        );
        match inner.client.lock_request(&request, true) {
            Ok(NlmStatus::Granted) => {
                state.store(HELD, Ordering::Release);
                Ok(MonitoredLock {
                    id,
                    manager: self.runtime.callback_version,
                    state,
                    recovering: self.runtime.recovering.clone(),
                })
            }
            Ok(status) => {
                inner.locks.remove(&id);
                Err(Error::Nlm { status })
            }
            Err(error) => Err(error),
        }
    }
    /// Unlocks even a lost grant; on failure the token and owner are retained.
    ///
    /// # Errors
    ///
    /// Rejects tokens from another manager. A failed release leaves the token tracked
    /// so the caller can retry.
    pub fn unlock(&self, token: &MonitoredLock) -> Result<()> {
        if token.manager != self.runtime.callback_version {
            return Err(Error::Protocol(
                "monitored lock belongs to another manager".into(),
            ));
        }
        let mut inner = self.runtime.inner.lock().map_err(poison)?;
        let Some(entry) = inner.locks.get(&token.id) else {
            return Ok(());
        };
        let lock = entry.request.lock.clone();
        reconnect_if_needed(&mut inner, &self.runtime.config);
        inner.client.unlock_request(&lock)?;
        if let Some(entry) = inner.locks.remove(&token.id) {
            entry.state.store(RELEASED, Ordering::Release);
        }
        Ok(())
    }
    /// Releases known grants and any acquisitions whose replies were lost.
    ///
    /// # Errors
    ///
    /// Returns the first release failure. Earlier releases remain effective and
    /// subsequent requests remain tracked.
    pub fn unlock_all(&self) -> Result<()> {
        let mut inner = self.runtime.inner.lock().map_err(poison)?;
        reconnect_if_needed(&mut inner, &self.runtime.config);
        let entries: Vec<_> = inner
            .locks
            .iter()
            .map(|(id, entry)| (*id, entry.request.lock.clone()))
            .collect();
        for (id, lock) in entries {
            inner.client.unlock_request(&lock)?;
            if let Some(entry) = inner.locks.remove(&id) {
                entry.state.store(RELEASED, Ordering::Release);
            }
        }
        Ok(())
    }
    /// Unlocks all grants and unregisters the NSM callback. An unlock failure
    /// leaves the manager alive so the application can retry cleanup.
    ///
    /// # Errors
    ///
    /// Fails if locks cannot be released or the local daemons reject unregistration.
    pub fn shutdown(&self) -> Result<()> {
        self.unlock_all()?;
        self.runtime.stop.store(true, Ordering::Release);
        if let Some(worker) = self.runtime.worker.lock().map_err(poison)?.take() {
            let _ = worker.join();
        }
        monitor(
            &self.runtime.config,
            self.runtime.callback_version,
            &self.runtime.private,
            false,
            self.runtime.reserved_port,
        )?;
        register(
            &self.runtime.config,
            self.runtime.callback_version,
            0,
            false,
            self.runtime.reserved_port,
        )?;
        self.runtime.unregistered.store(true, Ordering::Release);
        Ok(())
    }
}
fn poison<T>(_: std::sync::PoisonError<T>) -> Error {
    Error::Protocol("NLM lock manager worker panicked".into())
}
fn reconnect_if_needed(inner: &mut Inner, config: &NsmConfig) {
    // A new connection preserves the NLM owner identity, including after a lost
    // reply. UNLOCK is idempotent and is safe to reconcile this way.
    let _ = inner.client.reconnect(
        config.nlm_address,
        config.auth.clone(),
        Some(config.timeout),
        config.transport,
    );
}
impl Drop for Runtime {
    fn drop(&mut self) {
        if self.unregistered.load(Ordering::Acquire) {
            return;
        }
        self.stop.store(true, Ordering::Release);
        if let Ok(worker) = self.worker.get_mut()
            && let Some(worker) = worker.take()
        {
            let _ = worker.join();
        }
        if let Ok(mut inner) = self.inner.lock() {
            reconnect_if_needed(&mut inner, &self.config);
            let locks: Vec<_> = inner
                .locks
                .values()
                .map(|entry| (entry.request.lock.clone(), entry.state.clone()))
                .collect();
            for (lock, state) in locks {
                if inner.client.unlock_request(&lock).is_ok() {
                    state.store(RELEASED, Ordering::Release);
                } else {
                    state.store(LOST + NlmStatus::Failed.as_u32(), Ordering::Release);
                }
            }
        }
        let _ = monitor(
            &self.config,
            self.callback_version,
            &self.private,
            false,
            self.reserved_port,
        );
        let _ = register(
            &self.config,
            self.callback_version,
            0,
            false,
            self.reserved_port,
        );
    }
}

struct MonitorArgs<'a> {
    config: &'a NsmConfig,
    callback_version: u32,
    private: &'a [u8; 16],
    register: bool,
}
impl Encode for MonitorArgs<'_> {
    fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
        e.write_string(&self.config.server_name, 1024)?;
        e.write_string(&self.config.callback_bind.ip().to_string(), 1024)?;
        e.write_u32(100021);
        e.write_u32(self.callback_version);
        e.write_u32(16);
        if self.register {
            e.write_fixed_opaque(self.private);
        }
        Ok(())
    }
}
fn monitor(
    config: &NsmConfig,
    callback_version: u32,
    private: &[u8; 16],
    register: bool,
    reserved_port: bool,
) -> Result<i32> {
    let mut rpc = RpcClient::connect_with_reserved_port(
        config.statd_address,
        Auth::sys(config.auth.clone()),
        Some(config.timeout),
        reserved_port,
    )?;
    let bytes = rpc.call(
        NSM_PROGRAM,
        NSM_VERSION,
        if register { 2 } else { 3 },
        &MonitorArgs {
            config,
            callback_version,
            private,
            register,
        },
    )?;
    let mut d = Decoder::new(&bytes);
    if register && d.read_u32()? != 0 {
        return Err(Error::Protocol(
            "local statd refused SM_MON registration".into(),
        ));
    }
    let state = d.read_i32()?;
    d.finish()?;
    Ok(state)
}
fn register(
    config: &NsmConfig,
    callback_version: u32,
    port: u16,
    set: bool,
    reserved_port: bool,
) -> Result<()> {
    for protocol in [6, 17] {
        let mut rpc = RpcClient::connect_with_reserved_port(
            config.rpcbind_address,
            Auth::sys(config.auth.clone()),
            Some(config.timeout),
            reserved_port,
        )?;
        let args = super::portmap::Mapping {
            program: 100021,
            version: callback_version,
            protocol,
            port: u32::from(port),
        };
        let payload = rpc.call(100000, 2, if set { 1 } else { 2 }, &args)?;
        let mut d = Decoder::new(&payload);
        let accepted = bool::decode(&mut d)?;
        d.finish()?;
        if !accepted {
            return Err(Error::Protocol(
                "local rpcbind refused NSM callback registration".into(),
            ));
        }
        if !set {
            break;
        }
    }
    Ok(())
}
struct Worker {
    config: NsmConfig,
    callback_version: u32,
    private: [u8; 16],
    inner: Arc<Mutex<Inner>>,
    stop: Arc<AtomicBool>,
    recovering: Arc<AtomicBool>,
}
fn notification(bytes: &[u8], worker: &Worker) -> Result<(Vec<u8>, Option<i32>)> {
    let mut d = Decoder::new(bytes);
    let xid = d.read_u32()?;
    if d.read_u32()? != 0
        || d.read_u32()? != 2
        || d.read_u32()? != 100021
        || d.read_u32()? != worker.callback_version
    {
        return Err(Error::Protocol("invalid NSM callback header".into()));
    }
    let procedure = d.read_u32()?;
    d.read_u32()?;
    d.read_opaque(400)?;
    d.read_u32()?;
    d.read_opaque(400)?;
    let state = if procedure == 0 {
        d.finish()?;
        None
    } else {
        if procedure != 16 {
            return Err(Error::Protocol("unsupported NSM callback procedure".into()));
        }
        let name = d.read_string(1024)?;
        let state = d.read_i32()?;
        let private = d.read_fixed_opaque(16)?;
        if private != worker.private || name != worker.config.server_name {
            return Err(Error::Protocol(
                "NSM callback cookie or monitored peer mismatch".into(),
            ));
        }
        d.finish()?;
        Some(state)
    };
    let mut e = Encoder::new();
    for word in [xid, 1, 0, 0, 0, 0] {
        e.write_u32(word);
    }
    Ok((e.into_bytes(), state))
}
fn serve(listener: TcpListener, udp: UdpSocket, worker: Worker) {
    let mut last_state = None;
    let mut buffer = vec![0; 8192];
    while !worker.stop.load(Ordering::Acquire) {
        let mut notification_state = None;
        match udp.recv_from(&mut buffer) {
            Ok((len, peer)) if peer.ip() == worker.config.statd_address.ip() => {
                if let Ok((reply, state)) = notification(&buffer[..len], &worker) {
                    if state.is_some() && state != last_state {
                        worker.recovering.store(true, Ordering::Release);
                    }
                    let _ = udp.send_to(&reply, peer);
                    if state.is_some() {
                        notification_state = state;
                    }
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(_) => break,
        }
        if let Ok((mut stream, peer)) = listener.accept()
            && peer.ip() == worker.config.statd_address.ip()
        {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
            let parsed = (|| -> Result<(Vec<u8>, Option<i32>)> {
                let mut record = Vec::new();
                for _ in 0..16 {
                    let mut header = [0; 4];
                    stream.read_exact(&mut header)?;
                    let marker = u32::from_be_bytes(header);
                    let length = (marker & 0x7fff_ffff) as usize;
                    if length == 0 || record.len() + length > 8192 {
                        return Err(Error::Protocol("invalid NSM callback record size".into()));
                    }
                    let start = record.len();
                    record.resize(start + length, 0);
                    stream.read_exact(&mut record[start..])?;
                    if marker & 0x8000_0000 != 0 {
                        return notification(&record, &worker);
                    }
                }
                Err(Error::Protocol("too many NSM RPC fragments".into()))
            })();
            if let Ok((reply, state)) = parsed {
                if state.is_some() && state != last_state {
                    worker.recovering.store(true, Ordering::Release);
                }
                let _ = stream.write_all(&(0x8000_0000 | reply.len() as u32).to_be_bytes());
                let _ = stream.write_all(&reply);
                if state.is_some() {
                    notification_state = state;
                }
            }
        }
        if let Some(state) = notification_state
            && Some(state) != last_state
        {
            last_state = Some(state);
            recover(&worker);
            worker.recovering.store(false, Ordering::Release);
        }
    }
    if !worker.stop.load(Ordering::Acquire) {
        worker.stop.store(true, Ordering::Release);
        if let Ok(inner) = worker.inner.lock() {
            for entry in inner.locks.values() {
                entry
                    .state
                    .store(LOST + NlmStatus::Failed.as_u32(), Ordering::Release);
            }
        }
    }
}
fn lost_status(status: NlmStatus) -> u32 {
    match status {
        NlmStatus::Unknown(_) => LOST + NlmStatus::Failed.as_u32(),
        _ => LOST + status.as_u32(),
    }
}

fn recover(worker: &Worker) {
    let Ok(mut inner) = worker.inner.lock() else {
        return;
    };
    for entry in inner.locks.values() {
        if entry.state.load(Ordering::Acquire) == HELD {
            entry.state.store(RECOVERING, Ordering::Release);
        } else if entry.state.load(Ordering::Acquire) == PENDING {
            entry
                .state
                .store(LOST + NlmStatus::Failed.as_u32(), Ordering::Release);
        }
    }
    let start = Instant::now();
    while start.elapsed() < worker.config.recovery_timeout && !worker.stop.load(Ordering::Acquire) {
        if inner
            .client
            .reconnect(
                worker.config.nlm_address,
                worker.config.auth.clone(),
                Some(worker.config.timeout),
                worker.config.transport,
            )
            .is_ok()
        {
            let entries: Vec<_> = inner
                .locks
                .iter()
                .filter(|(_, entry)| entry.state.load(Ordering::Acquire) == RECOVERING)
                .map(|(id, entry)| (*id, entry.request.clone()))
                .collect();
            let mut retry = false;
            for (id, mut request) in entries {
                request.reclaim = true;
                match inner.client.lock_request(&request, true) {
                    Ok(NlmStatus::Granted) => inner.locks[&id].state.store(HELD, Ordering::Release),
                    Ok(status) => inner.locks[&id]
                        .state
                        .store(lost_status(status), Ordering::Release),
                    Err(_) => {
                        retry = true;
                        break;
                    }
                }
            }
            if !retry {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    for entry in inner.locks.values() {
        if entry.state.load(Ordering::Acquire) == RECOVERING {
            entry
                .state
                .store(LOST + NlmStatus::Failed.as_u32(), Ordering::Release);
        }
    }
}

/// Tokio facade. The status monitor and recovery worker remain independent of
/// foreground futures, and blocking daemon calls run on Tokio's blocking pool.
#[cfg(feature = "tokio")]
#[derive(Debug, Clone)]
pub struct TokioMonitoredNlmClient {
    client: MonitoredNlmClient,
}
#[cfg(feature = "tokio")]
impl TokioMonitoredNlmClient {
    /// Registers the status monitor and connects to NLM on Tokio's blocking pool.
    ///
    /// # Errors
    ///
    /// Returns setup errors from [`MonitoredNlmClient::connect`] or a worker failure.
    pub async fn connect(config: NsmConfig) -> Result<Self> {
        Self::connect_with_reserved_port(config, false).await
    }

    /// Requires reserved source ports for NLM, local statd, and rpcbind calls
    /// when enabled. Recovery and cleanup retain this setting.
    ///
    /// # Errors
    ///
    /// Fails on invalid configuration, callback or daemon registration errors, or an
    /// unavailable NLM endpoint. A required reserved port must be bindable.
    pub async fn connect_with_reserved_port(
        config: NsmConfig,
        reserved_port: bool,
    ) -> Result<Self> {
        let client = ::tokio::task::spawn_blocking(move || {
            MonitoredNlmClient::connect_with_reserved_port(config, reserved_port)
        })
        .await
        .map_err(|error| Error::Protocol(format!("NSM worker failed: {error}")))??;
        Ok(Self { client })
    }
    /// Requests a monitored lock without waiting for a conflicting owner. A zero length extends
    /// through EOF.
    ///
    /// Cancelling the future does not stop an already running blocking call. Use
    /// [`Self::unlock_all`] to clean up outstanding grants after pending operations finish.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Nlm`] on denial. The manager rejects overflowing ranges and new
    /// requests during recovery or after shutdown.
    pub async fn lock(
        &self,
        handle: FileHandle,
        exclusive: bool,
        offset: u64,
        length: u64,
    ) -> Result<MonitoredLock> {
        let client = self.client.clone();
        ::tokio::task::spawn_blocking(move || client.lock(handle, exclusive, offset, length))
            .await
            .map_err(|error| Error::Protocol(format!("NSM worker failed: {error}")))?
    }
    /// Releases this manager's grant, including a lost grant. Successful release updates every
    /// clone of the token.
    ///
    /// # Errors
    ///
    /// A token from another manager is invalid. An RPC failure leaves the request tracked for
    /// later cleanup.
    pub async fn unlock(&self, lock: &MonitoredLock) -> Result<()> {
        let client = self.client.clone();
        let lock = lock.clone();
        ::tokio::task::spawn_blocking(move || client.unlock(&lock))
            .await
            .map_err(|error| Error::Protocol(format!("NSM worker failed: {error}")))?
    }
    /// Releases known and uncertain grants. A failed unlock stops the pass and leaves the
    /// remaining requests tracked.
    ///
    /// # Errors
    ///
    /// Returns the first release failure. Earlier releases remain effective and
    /// subsequent requests remain tracked.
    pub async fn unlock_all(&self) -> Result<()> {
        let client = self.client.clone();
        ::tokio::task::spawn_blocking(move || client.unlock_all())
            .await
            .map_err(|error| Error::Protocol(format!("NSM worker failed: {error}")))?
    }
    /// Unlocks outstanding grants, stops recovery, then unregisters monitoring and callbacks.
    /// This affects all clones of the manager.
    ///
    /// # Errors
    ///
    /// If unlocking fails, the manager remains active so callers can retry. Daemon errors can
    /// also prevent unregistration.
    pub async fn shutdown(&self) -> Result<()> {
        let client = self.client.clone();
        ::tokio::task::spawn_blocking(move || client.shutdown())
            .await
            .map_err(|error| Error::Protocol(format!("NSM worker failed: {error}")))?
    }
    /// Reports a recovery in progress. Use [`MonitoredLock::check`] to verify an individual
    /// grant.
    pub fn is_recovering(&self) -> bool {
        self.client.is_recovering()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;
    struct Server {
        address: SocketAddr,
        stop: Arc<AtomicBool>,
        task: Option<std::thread::JoinHandle<()>>,
    }
    impl Server {
        fn start(
            reserved_port: bool,
            mut handler: impl FnMut(u32, u32, &mut Decoder<'_>) -> Vec<u8> + Send + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stopping = stop.clone();
            let task = std::thread::spawn(move || {
                while !stopping.load(Ordering::Acquire) {
                    let Ok((mut stream, peer)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    loop {
                        let mut header = [0; 4];
                        if stream.read_exact(&mut header).is_err() {
                            break;
                        }
                        if reserved_port {
                            assert!(peer.port() < 1024);
                        }
                        let size = (u32::from_be_bytes(header) & 0x7fff_ffff) as usize;
                        assert!(size < 8192);
                        let mut bytes = vec![0; size];
                        stream.read_exact(&mut bytes).unwrap();
                        let mut d = Decoder::new(&bytes);
                        let xid = d.read_u32().unwrap();
                        assert_eq!(d.read_u32().unwrap(), 0);
                        assert_eq!(d.read_u32().unwrap(), 2);
                        let program = d.read_u32().unwrap();
                        d.read_u32().unwrap();
                        let procedure = d.read_u32().unwrap();
                        d.read_u32().unwrap();
                        d.read_opaque(400).unwrap();
                        d.read_u32().unwrap();
                        d.read_opaque(400).unwrap();
                        let payload = handler(program, procedure, &mut d);
                        d.finish().unwrap();
                        let mut reply = Encoder::new();
                        for word in [xid, 1, 0, 0, 0, 0] {
                            reply.write_u32(word);
                        }
                        let mut reply = reply.into_bytes();
                        reply.extend(payload);
                        stream
                            .write_all(&(0x8000_0000 | reply.len() as u32).to_be_bytes())
                            .unwrap();
                        stream.write_all(&reply).unwrap();
                    }
                }
            });
            Self {
                address,
                stop,
                task: Some(task),
            }
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.address);
            if let Some(task) = self.task.take() {
                task.join().unwrap();
            }
        }
    }
    struct Notify<'a> {
        name: &'a str,
        state: i32,
        private: &'a [u8; 16],
    }
    impl Encode for Notify<'_> {
        fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
            e.write_string(self.name, 1024)?;
            e.write_i32(self.state);
            e.write_fixed_opaque(self.private);
            Ok(())
        }
    }
    fn exercise(reclaim_status: NlmStatus, reserved_port: bool) {
        let rpcbind = Server::start(reserved_port, |program, procedure, d| {
            assert_eq!(program, 100000);
            assert!(procedure == 1 || procedure == 2);
            for _ in 0..4 {
                d.read_u32().unwrap();
            }
            1u32.to_be_bytes().to_vec()
        });
        let statd = Server::start(reserved_port, |program, procedure, d| {
            assert_eq!(program, 100024);
            assert_eq!(d.read_string(1024).unwrap(), "server");
            d.read_string(1024).unwrap();
            for _ in 0..3 {
                d.read_u32().unwrap();
            }
            let mut e = Encoder::new();
            if procedure == 2 {
                d.read_fixed_opaque(16).unwrap();
                e.write_u32(0);
            } else {
                assert_eq!(procedure, 3);
            }
            e.write_i32(77);
            e.into_bytes()
        });
        let reclaims = Arc::new(AtomicU32::new(0));
        let observed = reclaims.clone();
        let nlm = Server::start(reserved_port, move |program, procedure, d| {
            assert_eq!(program, 100021);
            assert!(procedure == 2 || procedure == 4);
            let cookie = d.read_opaque_vec(1024).unwrap();
            if procedure == 2 {
                assert!(!d.read_bool().unwrap());
                assert!(d.read_bool().unwrap());
            }
            assert_eq!(d.read_string(1024).unwrap(), "client");
            assert_eq!(d.read_opaque(64).unwrap(), b"handle");
            assert_eq!(d.read_opaque(1024).unwrap().len(), 24);
            d.read_i32().unwrap();
            assert_eq!(d.read_u64().unwrap(), 0);
            assert_eq!(d.read_u64().unwrap(), 0);
            let status = if procedure == 2 {
                let reclaim = d.read_bool().unwrap();
                assert_eq!(d.read_i32().unwrap(), 77);
                if reclaim {
                    observed.fetch_add(1, Ordering::Release);
                    reclaim_status
                } else {
                    NlmStatus::Granted
                }
            } else {
                NlmStatus::Granted
            };
            let mut e = Encoder::new();
            e.write_opaque(&cookie, 1024).unwrap();
            e.write_u32(status.as_u32());
            e.into_bytes()
        });
        let mut config = NsmConfig::new("server", nlm.address, "client");
        config.rpcbind_address = rpcbind.address;
        config.statd_address = statd.address;
        let manager =
            MonitoredNlmClient::connect_with_reserved_port(config, reserved_port).unwrap();
        assert_eq!(manager.local_monitor_state(), 77);
        let token = manager
            .lock(FileHandle::new(b"handle".to_vec()).unwrap(), true, 0, 0)
            .unwrap();
        assert_eq!(token.state(), MonitoredLockState::Held);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request = crate::rpc::encode_call(
            123,
            100021,
            manager.runtime.callback_version,
            16,
            &Auth::none(),
            &Notify {
                name: "server",
                state: 9,
                private: &manager.runtime.private,
            },
        )
        .unwrap();
        socket
            .send_to(&request, manager.callback_address())
            .unwrap();
        let mut reply = [0; 1024];
        socket.recv(&mut reply).unwrap();
        let start = Instant::now();
        while reclaims.load(Ordering::Acquire) == 0 || manager.is_recovering() {
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        }
        if reclaim_status == NlmStatus::Granted {
            assert_eq!(token.state(), MonitoredLockState::Held);
        } else {
            assert_eq!(token.state(), MonitoredLockState::Lost(reclaim_status));
            assert!(token.check().is_err());
        }
        // Duplicate NSM notifications must not reclaim the same grant twice.
        socket
            .send_to(&request, manager.callback_address())
            .unwrap();
        socket.recv(&mut reply).unwrap();
        assert_eq!(reclaims.load(Ordering::Acquire), 1);
        manager.shutdown().unwrap();
        assert_eq!(token.state(), MonitoredLockState::Released);
        drop(manager);
    }
    #[test]
    fn nsm_notification_reclaims_monitored_lock() {
        exercise(NlmStatus::Granted, false);
    }
    #[test]
    fn nsm_failed_reclaim_reports_lost_without_normal_reacquisition() {
        exercise(NlmStatus::DeniedGracePeriod, false);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires permission to bind reserved source ports"]
    fn nsm_reserved_port_covers_registration_recovery_and_cleanup() {
        exercise(NlmStatus::Granted, true);
    }
}
