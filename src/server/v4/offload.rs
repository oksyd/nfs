//! NFSv4.2 COPY authorization, bounded background work, and completion state.
use super::*;
use crate::rpc::{Auth, RpcClient};
use crate::rpcsec_gss::GssService;
use crate::server::OpenedFile;
use crate::v4::proto::{self as p, NetLoc};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// A configured COPY partner. Wire locations are matched exactly to a
/// preconfigured address. Clients cannot select arbitrary network destinations.
#[derive(Clone, Debug)]
pub struct CopyPeer {
    location: NetLoc,
    address: SocketAddr,
    auth: Auth,
    uid: u32,
}
impl CopyPeer {
    /// `auth` authenticates outbound reads from this partner. `uid` is the
    /// locally mapped identity required when this partner reads a COPY token.
    pub fn new(location: NetLoc, address: SocketAddr, auth: Auth, uid: u32) -> Self {
        Self {
            location,
            address,
            auth,
            uid,
        }
    }
}

/// Server-side copy policy. Local background copies require no peers. Remote
/// copies require configured peers and advertised source locations, and use
/// RPCSEC_GSS privacy unless explicitly allowed on a trusted network.
///
/// # Examples
///
/// Configure each partner with the other's exact network location. The
/// source advertises its location to the client in COPY_NOTIFY. The
/// destination uses that location to select the source address and credentials.
///
/// ```no_run
/// # #[cfg(feature = "kerberos")]
/// # {
/// use nfs::Auth;
/// use nfs::rpcsec_gss::{GssConfig, GssService};
/// use nfs::server::{CopyConfig, CopyPeer};
/// use nfs::v4::NetLoc;
///
/// let auth = Auth::Gss(GssConfig::kerberos("nfs@source.example.com", GssService::Privacy)?);
/// let source = CopyPeer::new(
///     NetLoc::Name("source.example.com".into()),
///     "192.0.2.10:2049".parse()?,
///     auth,
///     1001,
/// );
/// let destination_policy = CopyConfig::new().peer(source).limits(2, 64);
/// # }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct CopyConfig {
    peers: Vec<CopyPeer>,
    advertised: Vec<NetLoc>,
    workers: usize,
    tasks: usize,
    insecure: bool,
    lease: Duration,
    timeout: Duration,
}
impl Default for CopyConfig {
    fn default() -> Self {
        Self {
            peers: Vec::new(),
            advertised: Vec::new(),
            workers: 2,
            tasks: 256,
            insecure: false,
            lease: Duration::from_secs(90),
            timeout: Duration::from_secs(5),
        }
    }
}
impl CopyConfig {
    /// Starts with two workers, a limit of 256 retained entries and no remote
    /// partners. Notification leases last 90 seconds and network operations
    /// time out after five seconds.
    pub fn new() -> Self {
        Self::default()
    }
    /// Adds one exact network-location mapping and inbound partner identity.
    /// Binding accepts up to 64 peers and rejects duplicate locations.
    pub fn peer(mut self, peer: CopyPeer) -> Self {
        self.peers.push(peer);
        self
    }
    /// Replaces the list of locations returned in successful COPY_NOTIFY
    /// replies. Binding accepts up to 16 locations.
    pub fn advertise(mut self, locations: Vec<NetLoc>) -> Self {
        self.advertised = locations;
        self
    }
    /// Enables the RFC 7862 AUTH_SYS trust model on an administratively trusted
    /// network. Source tokens remain bound to a configured partner IP and UID.
    pub fn allow_insecure_auth_sys(mut self, allow: bool) -> Self {
        self.insecure = allow;
        self
    }
    /// Limits running copy threads (1..=16) and retained task/token state
    /// (1..=4096). Invalid limits are rejected when binding the server.
    pub fn limits(mut self, workers: usize, tasks: usize) -> Self {
        self.workers = workers;
        self.tasks = tasks;
        self
    }
    /// Bounds the interval in which a destination must begin reading a token.
    /// The duration must be positive and at most one hour.
    pub fn notification_lease(mut self, lease: Duration) -> Self {
        self.lease = lease;
        self
    }
    /// Bounds each remote connection and RPC operation. The duration must
    /// be positive and at most 60 seconds.
    pub fn network_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    #[cfg(feature = "tls")]
    pub(crate) fn has_peers(&self) -> bool {
        !self.peers.is_empty() || !self.advertised.is_empty()
    }

    pub(crate) fn validate(&self) -> crate::Result<()> {
        if !(1..=16).contains(&self.workers)
            || !(1..=4096).contains(&self.tasks)
            || self.peers.len() > 64
            || self.advertised.len() > 16
            || self.lease.is_zero()
            || self.lease > Duration::from_secs(3600)
            || self.timeout.is_zero()
            || self.timeout > Duration::from_secs(60)
            || self.peers.iter().any(|p| {
                p.address.ip().is_unspecified()
                    || p.address.ip().is_multicast()
                    || p.address.port() == 0
                    || p.uid == u32::MAX
                    || matches!(p.auth, Auth::None)
            })
        {
            return Err(crate::Error::Protocol(
                "invalid server copy configuration".into(),
            ));
        }
        for (i, peer) in self.peers.iter().enumerate() {
            if self.peers[..i].iter().any(|p| p.location == peer.location) {
                return Err(crate::Error::Protocol(
                    "duplicate copy partner location".into(),
                ));
            }
            crate::xdr::to_bytes(&peer.location)?;
        }
        for location in &self.advertised {
            crate::xdr::to_bytes(location)?;
        }
        Ok(())
    }
    fn peer_for(&self, location: &NetLoc) -> NResult<&CopyPeer> {
        self.peers
            .iter()
            .find(|p| &p.location == location)
            .ok_or(Status::OffloadDenied)
    }
    fn protect(&self, context: &Context) -> NResult<()> {
        if self.insecure || context.gss_service == Some(GssService::Privacy) {
            Ok(())
        } else {
            Err(Status::WrongSec)
        }
    }
}

struct Authorization {
    owner: u64,
    identity: StateIdentity,
    node: u64,
    stateid: StateId,
    file: Arc<dyn OpenedFile>,
    partner: CopyPeer,
    issued: Instant,
    lease: Duration,
    started: AtomicBool,
    insecure: bool,
}
struct Work {
    owner: u64,
    identity: StateIdentity,
    node: u64,
    stateid: StateId,
    handle: Vec<u8>,
    progress: AtomicU64,
    cancel: AtomicBool,
    outcome: Mutex<Option<Status>>,
    callback_pending: AtomicBool,
}
impl Work {
    fn result(&self) -> Option<Status> {
        self.outcome
            .lock()
            .map(|v| *v)
            .unwrap_or(Some(Status::ServerFault))
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

#[derive(Default)]
pub(super) struct State {
    tokens: HashMap<[u8; 12], Authorization>,
    jobs: HashMap<[u8; 12], Arc<Work>>,
    active: Arc<AtomicUsize>,
    workers: Vec<JoinHandle<()>>,
}
impl State {
    pub(super) fn busy(&self, matches: impl Fn(u64) -> bool) -> bool {
        self.has_active_copy() || self.tokens.values().any(|a| matches(a.node))
    }
    pub fn has_active_copy(&self) -> bool {
        self.active.load(Ordering::Acquire) != 0
    }
    pub fn has_client(&self, client: u64) -> bool {
        self.tokens.values().any(|a| a.owner == client)
            || self.jobs.values().any(|w| w.owner == client)
    }
    pub fn has_state(&self, id: &[u8; 12]) -> bool {
        self.tokens.contains_key(id) || self.jobs.contains_key(id)
    }
    pub fn retain_clients(&mut self, clients: &std::collections::HashSet<u64>) {
        self.workers.retain(|worker| !worker.is_finished());
        self.tokens.retain(|_, a| {
            clients.contains(&a.owner)
                && (a.started.load(Ordering::Acquire) || a.issued.elapsed() < a.lease)
        });
        self.jobs.retain(|_, work| {
            if clients.contains(&work.owner) {
                true
            } else {
                work.cancel.store(true, Ordering::Release);
                false
            }
        });
    }
    pub fn source_file(
        &self,
        cred: &Credentials,
        context: &Context,
        id: StateId,
        node: u64,
        access: u32,
    ) -> Option<NResult<Arc<dyn OpenedFile>>> {
        self.tokens.get(&id.other).map(|token| {
            if token.node != node || id.seqid != token.stateid.seqid {
                return Err(Status::BadStateId);
            }
            if access != 1
                || (!token.insecure && context.gss_service != Some(GssService::Privacy))
                || context
                    .peer
                    .is_none_or(|p| p.ip() != token.partner.address.ip())
                || cred.uid != token.partner.uid
            {
                return Err(Status::PartnerNoAuth);
            }
            if !token.started.load(Ordering::Acquire) && token.issued.elapsed() >= token.lease {
                return Err(Status::PartnerNoAuth);
            }
            token.started.store(true, Ordering::Release);
            Ok(token.file.clone())
        })
    }
    pub fn callback_done(&mut self, tag: [u8; 12], success: bool) {
        if success {
            self.jobs.remove(&tag);
        } else if let Some(work) = self.jobs.get(&tag) {
            work.callback_pending.store(false, Ordering::Release);
        }
    }
}
impl Drop for State {
    fn drop(&mut self) {
        for work in self.jobs.values() {
            work.cancel.store(true, Ordering::Release);
        }
    }
}

fn fresh(state: &super::State) -> NResult<StateId> {
    loop {
        let mut other = [0; 12];
        getrandom::fill(&mut other).map_err(|_| Status::Resource)?;
        if other != [0; 12]
            && other != [255; 12]
            && !state.opens.contains_key(&other)
            && !state.lock_states.contains_key(&other)
            && !state.delegations.has_state(&other)
            && !state.pnfs.has_state(&other)
            && !state.offload.has_state(&other)
        {
            return Ok(StateId { seqid: 1, other });
        }
    }
}

pub(super) fn notify(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &Context,
    id: StateId,
    destination: &NetLoc,
    out: &mut Encoder,
) -> NResult<()> {
    shared.copy.protect(context)?;
    if shared.copy.advertised.is_empty() {
        return Err(Status::OffloadDenied);
    }
    let partner = shared.copy.peer_for(destination)?.clone();
    let owner = context.client.ok_or(Status::BadSession)?;
    let node = context.real()?;
    let resolved = resolve_state(context, id, false)?;
    // COPY_NOTIFY requires an OPEN or LOCK state, not an anonymous or delegation state.
    if !state.opens.contains_key(&resolved.other)
        && !state.lock_states.contains_key(&resolved.other)
    {
        return Err(Status::BadStateId);
    }
    let file = access_file(shared, cred, state, context, resolved, node, 1)?;
    if !file.getattr().map_err(nf)?.is_file() {
        return Err(Status::WrongType);
    }
    let matching = state.offload.tokens.iter().find_map(|(key, a)| {
        (a.owner == owner
            && a.identity.matches(cred.uid, context)
            && a.node == node
            && a.partner.location == *destination)
            .then_some(*key)
    });
    let stateid = if let Some(key) = matching {
        let token = state
            .offload
            .tokens
            .get_mut(&key)
            .ok_or(Status::ServerFault)?;
        token.issued = Instant::now();
        token.stateid
    } else {
        if state.offload.tokens.len() + state.offload.jobs.len() >= shared.copy.tasks {
            return Err(Status::Resource);
        }
        let stateid = fresh(state)?;
        state.offload.tokens.insert(
            stateid.other,
            Authorization {
                owner,
                identity: StateIdentity::new(cred.uid, context),
                node,
                stateid,
                file,
                partner,
                issued: Instant::now(),
                lease: shared.copy.lease,
                started: AtomicBool::new(false),
                insecure: shared.copy.insecure,
            },
        );
        stateid
    };
    out.write_i64(shared.copy.lease.as_secs() as i64);
    out.write_u32(shared.copy.lease.subsec_nanos());
    enc(stateid.encode(out))?;
    enc(out.write_array(&shared.copy.advertised, 16))
}

pub(super) fn status(
    cred: &Credentials,
    state: &super::State,
    context: &Context,
    id: StateId,
    out: &mut Encoder,
) -> NResult<()> {
    let work = state
        .offload
        .jobs
        .get(&id.other)
        .ok_or(Status::BadStateId)?;
    check_work(work, cred, context, id)?;
    // Read completion first: observing the final outcome must include every
    // byte committed before it, even if the worker finishes during this poll.
    let result = work.result();
    out.write_u64(work.progress.load(Ordering::Acquire));
    match result {
        Some(status) => {
            out.write_u32(1);
            out.write_u32(status.as_u32());
        }
        None => out.write_u32(0),
    }
    Ok(())
}
fn check_work(work: &Work, cred: &Credentials, context: &Context, id: StateId) -> NResult<()> {
    if Some(work.owner) != context.client
        || !work.identity.matches(cred.uid, context)
        || work.node != context.real()?
        || work.stateid != id
    {
        Err(Status::BadStateId)
    } else {
        Ok(())
    }
}
pub(super) fn cancel(
    cred: &Credentials,
    state: &mut super::State,
    context: &Context,
    id: StateId,
) -> NResult<()> {
    if let Some(token) = state.offload.tokens.get(&id.other) {
        if Some(token.owner) != context.client
            || !token.identity.matches(cred.uid, context)
            || token.node != context.real()?
            || token.stateid != id
        {
            return Err(Status::BadStateId);
        }
        state.offload.tokens.remove(&id.other);
        return Ok(());
    }
    let work = state
        .offload
        .jobs
        .get(&id.other)
        .ok_or(Status::BadStateId)?;
    check_work(work, cred, context, id)?;
    work.cancel.store(true, Ordering::Release);
    // A successful cancellation never races with another write to the target.
    if work.result().is_none() {
        return Err(Status::Delay);
    }
    state.offload.jobs.remove(&id.other);
    Ok(())
}

enum Source {
    Local(Arc<dyn OpenedFile>),
    Remote {
        peer: CopyPeer,
        handle: p::FileHandle,
        token: StateId,
        timeout: Duration,
    },
}

/// The caller has already checked the writable target OPEN and local source.
#[allow(clippy::too_many_arguments)]
pub(super) fn start(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &Context,
    local: Option<Arc<dyn OpenedFile>>,
    target: Arc<dyn OpenedFile>,
    source_id: StateId,
    source_offset: u64,
    target_offset: u64,
    count: u64,
    servers: &[NetLoc],
    out: &mut Encoder,
) -> NResult<()> {
    let owner = context.client.ok_or(Status::BadSession)?;
    if !state.delegations.can_callback(owner, 2) {
        return Err(Status::CbPathDown);
    }
    if state.offload.tokens.len() + state.offload.jobs.len() >= shared.copy.tasks
        || state.offload.active.load(Ordering::Acquire) >= shared.copy.workers
    {
        return Err(Status::Resource);
    }
    let source = if servers.is_empty() {
        Source::Local(local.ok_or(Status::BadHandle)?)
    } else {
        shared.copy.protect(context)?;
        let peer = servers
            .iter()
            .find_map(|location| shared.copy.peer_for(location).ok())
            .ok_or(Status::OffloadDenied)?
            .clone();
        if !shared.copy.insecure
            && !matches!(&peer.auth, Auth::Gss(gss) if gss.service() == GssService::Privacy)
        {
            return Err(Status::WrongSec);
        }
        let raw = context.saved_foreign.as_ref().ok_or(Status::BadHandle)?;
        let handle = p::FileHandle::new(raw.clone()).map_err(|_| Status::BadHandle)?;
        Source::Remote {
            peer,
            handle,
            token: source_id,
            timeout: shared.copy.timeout,
        }
    };
    let id = fresh(state)?;
    let work = Arc::new(Work {
        owner,
        identity: StateIdentity::new(cred.uid, context),
        node: context.real()?,
        stateid: id,
        handle: handle(shared, context.node()?)?,
        progress: AtomicU64::new(0),
        cancel: AtomicBool::new(false),
        outcome: Mutex::new(None),
        callback_pending: AtomicBool::new(false),
    });
    let active = state.offload.active.clone();
    active.fetch_add(1, Ordering::AcqRel);
    let running = work.clone();
    let chunk = shared.options.max_io_size.clamp(1, 1024 * 1024);
    let thread = std::thread::Builder::new()
        .name("nfs-copy".into())
        .spawn(move || {
            struct Active(Arc<AtomicUsize>);
            impl Drop for Active {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let _active = Active(active);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                transfer(
                    &running,
                    source,
                    target,
                    source_offset,
                    target_offset,
                    count,
                    chunk,
                )
            }));
            let status = match result {
                Ok(Ok(())) => Status::Ok,
                Ok(Err(e)) => e,
                Err(_) => Status::ServerFault,
            };
            if let Ok(mut outcome) = running.outcome.lock() {
                *outcome = Some(status);
            }
        });
    let thread = match thread {
        Ok(thread) => thread,
        Err(_) => {
            state.offload.active.fetch_sub(1, Ordering::AcqRel);
            return Err(Status::Resource);
        }
    };
    state.offload.workers.push(thread);
    state.offload.jobs.insert(id.other, work);
    out.write_u32(1);
    enc(id.encode(out))?;
    out.write_u64(0);
    out.write_u32(2);
    out.write_fixed_opaque(&shared.verifier);
    out.write_bool(true); // Prefix progress is always consecutive.
    out.write_bool(false);
    Ok(())
}

fn transfer(
    work: &Work,
    source: Source,
    target: Arc<dyn OpenedFile>,
    source_offset: u64,
    target_offset: u64,
    count: u64,
    chunk: u32,
) -> NResult<()> {
    enum Reader {
        Local(Arc<dyn OpenedFile>),
        Remote(Box<Remote>),
    }
    let mut source = match source {
        Source::Local(file) => Reader::Local(file),
        Source::Remote {
            peer,
            handle,
            token,
            timeout,
        } => Reader::Remote(Box::new(Remote::connect(peer, handle, token, timeout)?)),
    };
    let mut done = 0_u64;
    loop {
        if work.cancel.load(Ordering::Acquire) {
            return Err(Status::OffloadDenied);
        }
        if count != 0 && done == count {
            return Ok(());
        }
        let amount = if count == 0 {
            u64::from(chunk)
        } else {
            (count - done).min(u64::from(chunk))
        };
        let offset = source_offset.checked_add(done).ok_or(Status::Fbig)?;
        let (bytes, eof) = match &mut source {
            Reader::Local(file) => file.read(offset, amount as u32).map_err(nf)?,
            Reader::Remote(remote) => remote.read(offset, amount as u32)?,
        };
        if bytes.len() > amount as usize {
            return Err(Status::ServerFault);
        }
        if bytes.is_empty() {
            return if eof { Ok(()) } else { Err(Status::Io) };
        }
        let mut written = 0;
        while written < bytes.len() {
            if work.cancel.load(Ordering::Acquire) {
                return Err(Status::OffloadDenied);
            }
            let offset = target_offset.checked_add(done).ok_or(Status::Fbig)?;
            if offset
                .checked_add((bytes.len() - written) as u64)
                .is_none_or(|n| n > i64::MAX as u64)
            {
                return Err(Status::Fbig);
            }
            let n = target.write(offset, &bytes[written..]).map_err(nf)? as usize;
            if n == 0 || n > bytes.len() - written {
                return Err(Status::Io);
            }
            // The backend write contract is durable; expose only committed progress.
            written += n;
            done += n as u64;
            work.progress.store(done, Ordering::Release);
        }
        if eof {
            return Ok(());
        }
    }
}

struct Remote {
    rpc: RpcClient,
    session: Option<[u8; 16]>,
    client: Option<u64>,
    sequence: u32,
    handle: p::FileHandle,
    token: StateId,
    max_read: u32,
}
impl Remote {
    fn connect(
        peer: CopyPeer,
        handle: p::FileHandle,
        token: StateId,
        timeout: Duration,
    ) -> NResult<Self> {
        let mut rpc = RpcClient::connect_with_timeout(peer.address, peer.auth, Some(timeout))
            .map_err(remote_error)?;
        rpc.set_operation_timeout(timeout);
        rpc.set_max_record_size(2 * 1024 * 1024)
            .map_err(remote_error)?;
        // Record resources as they are acquired so a failed handshake also
        // releases any established GSS context, client ID or session.
        let mut remote = Self {
            rpc,
            session: None,
            client: None,
            sequence: 1,
            handle,
            token,
            max_read: 0,
        };
        let mut owner = [0; 16];
        getrandom::fill(&mut owner).map_err(|_| Status::Resource)?;
        let response = remote_compound(
            &mut remote.rpc,
            vec![p::Operation::ExchangeId(p::ExchangeIdArgs {
                client_owner: p::ClientOwner {
                    verifier: owner[..8].try_into().unwrap(),
                    owner_id: owner.to_vec(),
                },
                flags: 0,
            })],
        )?;
        let exchange = response
            .results
            .into_iter()
            .find_map(|r| match r {
                p::OperationResult::ExchangeId { result, .. } => result,
                _ => None,
            })
            .ok_or(Status::PartnerNotSupp)?;
        remote.client = Some(exchange.client_id);
        let response = remote_compound(
            &mut remote.rpc,
            vec![p::Operation::CreateSession(p::CreateSessionArgs {
                client_id: exchange.client_id,
                sequence_id: exchange.sequence_id,
                flags: 0,
                fore_channel_attrs: p::ChannelAttrs::fore_channel_default(),
                back_channel_attrs: p::ChannelAttrs::back_channel_disabled(),
                callback_program: 0,
                callback_sec_parms: Vec::new(),
            })],
        )?;
        let session = response
            .results
            .into_iter()
            .find_map(|r| match r {
                p::OperationResult::CreateSession { result, .. } => result,
                _ => None,
            })
            .ok_or(Status::PartnerNotSupp)?;
        remote.session = Some(session.session_id);
        if session.sequence_id != exchange.sequence_id {
            return Err(Status::PartnerNotSupp);
        }
        // Account for SEQUENCE/PUTFH/READ, RPC framing, and GSS protection.
        // The negotiated response ceiling applies even when the file is shorter
        // than the requested READ; servers may budget before executing it.
        remote.max_read = remote_read_limit(session.fore_channel_attrs.max_response_size)?;
        Ok(remote)
    }
    fn read(&mut self, offset: u64, count: u32) -> NResult<(Vec<u8>, bool)> {
        let session_id = self.session.ok_or(Status::BadSession)?;
        let count = count.min(self.max_read);
        let response = remote_compound(
            &mut self.rpc,
            vec![
                p::Operation::Sequence(p::SequenceArgs {
                    session_id,
                    sequence_id: self.sequence,
                    slot_id: 0,
                    highest_slot_id: 0,
                    cache_this: false,
                }),
                p::Operation::PutFh(self.handle.clone()),
                p::Operation::Read {
                    stateid: self.token,
                    offset,
                    count,
                },
            ],
        )?;
        let mut results = response.results.into_iter();
        match results.next() {
            Some(p::OperationResult::Sequence {
                result: Some(seq), ..
            }) if seq.session_id == session_id
                && seq.sequence_id == self.sequence
                && seq.slot_id == 0 => {}
            _ => return Err(Status::PartnerNotSupp),
        }
        self.sequence = self.sequence.wrapping_add(1);
        match results.next_back() {
            Some(p::OperationResult::Read { data, eof, .. }) if data.len() <= count as usize => {
                Ok((data, eof))
            }
            _ => Err(Status::PartnerNotSupp),
        }
    }
}
fn remote_read_limit(max_response: u32) -> NResult<u32> {
    max_response
        .checked_sub(1024)
        .filter(|size| *size > 0)
        .map(|size| size.min(1024 * 1024))
        .ok_or(Status::PartnerNotSupp)
}
impl Drop for Remote {
    fn drop(&mut self) {
        if let Some(session) = self.session {
            let _ = remote_compound(&mut self.rpc, vec![p::Operation::DestroySession(session)]);
        }
        if let Some(client) = self.client {
            let _ = remote_compound(&mut self.rpc, vec![p::Operation::DestroyClientId(client)]);
        }
        let _ = self.rpc.destroy_gss_context();
    }
}
fn remote_compound(
    rpc: &mut RpcClient,
    operations: Vec<p::Operation>,
) -> NResult<p::CompoundResponse> {
    let expected: Vec<_> = operations.iter().map(p::Operation::op_code).collect();
    let bytes = rpc
        .call(
            100003,
            4,
            1,
            &p::CompoundArgs {
                tag: "copy".into(),
                minor_version: 2,
                operations,
            },
        )
        .map_err(remote_error)?;
    let mut decoder = Decoder::new(&bytes);
    let response = p::CompoundResponse::decode(&mut decoder).map_err(|_| Status::PartnerNotSupp)?;
    decoder.finish().map_err(|_| Status::PartnerNotSupp)?;
    crate::v4::client::validate_compound_response_shape("copy", &expected, &response)
        .map_err(|_| Status::PartnerNotSupp)?;
    if response.status != Status::Ok {
        return Err(response.status);
    }
    Ok(response)
}
fn remote_error(error: crate::Error) -> Status {
    match error {
        crate::Error::NfsV4 { status, .. } => status,
        crate::Error::RpcDenied { .. } => Status::PartnerNoAuth,
        _ => Status::Io,
    }
}

pub(super) fn tick(shared: &Shared) {
    let Ok(mut state) = shared.v4.lock() else {
        return;
    };
    delegations::poll(&mut state);
    let live = state
        .clients
        .iter()
        .filter(|(_, c)| c.renewed.elapsed() < Duration::from_secs(LEASE.into()))
        .map(|(id, _)| *id)
        .collect();
    state.offload.retain_clients(&live);
    let completed: Vec<_> = state
        .offload
        .jobs
        .values()
        .filter(|work| work.result().is_some() && !work.callback_pending.load(Ordering::Acquire))
        .cloned()
        .collect();
    for work in completed {
        let Some(status) = work.result() else {
            continue;
        };
        let mut body = Encoder::new();
        if body.write_opaque(&work.handle, 128).is_err() || work.stateid.encode(&mut body).is_err()
        {
            continue;
        }
        body.write_u32(status.as_u32());
        if status == Status::Ok {
            body.write_u32(0);
            body.write_u64(work.progress.load(Ordering::Acquire));
            body.write_u32(2);
            body.write_fixed_opaque(&shared.verifier);
        } else {
            body.write_u64(work.progress.load(Ordering::Acquire));
        }
        if delegations::enqueue_callback(
            shared,
            &mut state,
            work.owner,
            15,
            body.as_slice(),
            work.stateid.other,
        )
        .is_ok()
        {
            work.callback_pending.store(true, Ordering::Release);
        }
    }
}
pub(super) fn shutdown(shared: &Shared) {
    let workers: Vec<_> = if let Ok(mut state) = shared.v4.lock() {
        for work in state.offload.jobs.values() {
            work.cancel.store(true, Ordering::Release);
        }
        let threads = std::mem::take(&mut state.offload.workers);
        state.offload.tokens.clear();
        threads
    } else {
        Vec::new()
    };
    for thread in workers {
        let _ = thread.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::backend::FsResult;
    use crate::v3::{FileAttr, NfsStatus};

    struct File {
        bytes: Mutex<Vec<u8>>,
        maximum: usize,
    }
    impl OpenedFile for File {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn node_id(&self) -> u64 {
            7
        }
        fn getattr(&self) -> FsResult<FileAttr> {
            Err(NfsStatus::NotSupported)
        }
        fn read(&self, offset: u64, count: u32) -> FsResult<(Vec<u8>, bool)> {
            let bytes = self.bytes.lock().unwrap();
            let start = (offset as usize).min(bytes.len());
            let end = (start + count as usize).min(bytes.len());
            Ok((bytes[start..end].to_vec(), end == bytes.len()))
        }
        fn write(&self, offset: u64, bytes: &[u8]) -> FsResult<u32> {
            let mut target = self.bytes.lock().unwrap();
            if offset as usize >= self.maximum {
                return Err(NfsStatus::NoSpc);
            }
            let count = bytes.len().min(3).min(self.maximum - offset as usize);
            let length = (offset as usize + count).max(target.len());
            target.resize(length, 0);
            target[offset as usize..offset as usize + count].copy_from_slice(&bytes[..count]);
            Ok(count as u32)
        }
        fn commit(&self) -> FsResult<()> {
            Ok(())
        }
        fn set_len(&self, _: u64) -> FsResult<()> {
            Err(NfsStatus::NotSupported)
        }
    }
    fn context() -> Context {
        Context {
            session_id: None,
            gss_principal: None,
            gss_mechanism: None,
            ssv_client: None,
            current: Some(Node::Real(7)),
            saved: None,
            client: Some(11),
            current_state: None,
            saved_state: None,
            minor_version: 2,
            peer: Some("127.0.0.1:12345".parse().unwrap()),
            gss_service: Some(GssService::Privacy),
            current_foreign: None,
            saved_foreign: None,
        }
    }
    fn credentials() -> Credentials {
        Credentials {
            uid: 42,
            gid: 42,
            groups: Vec::new(),
        }
    }
    fn stateid() -> StateId {
        StateId {
            seqid: 1,
            other: [7; 12],
        }
    }
    fn work() -> Work {
        Work {
            owner: 11,
            identity: StateIdentity::new(42, &context()),
            node: 7,
            stateid: stateid(),
            handle: vec![7],
            progress: AtomicU64::new(0),
            cancel: AtomicBool::new(false),
            outcome: Mutex::new(None),
            callback_pending: AtomicBool::new(false),
        }
    }
    fn authorization() -> Authorization {
        Authorization {
            owner: 11,
            identity: StateIdentity::new(42, &context()),
            node: 7,
            stateid: stateid(),
            file: Arc::new(File {
                bytes: Mutex::new(b"private".to_vec()),
                maximum: usize::MAX,
            }),
            partner: CopyPeer::new(
                NetLoc::Name("partner".into()),
                "127.0.0.1:2049".parse().unwrap(),
                Auth::Sys(crate::AuthSys::current()),
                42,
            ),
            issued: Instant::now(),
            lease: Duration::from_secs(30),
            started: AtomicBool::new(false),
            insecure: false,
        }
    }
    #[test]
    fn source_authorization_requires_exact_object_partner_uid_and_privacy() {
        let mut state = State::default();
        state.tokens.insert(stateid().other, authorization());
        let mut context = context();
        assert!(
            state
                .source_file(&credentials(), &context, stateid(), 7, 1)
                .unwrap()
                .is_ok()
        );
        for service in [None, Some(GssService::None), Some(GssService::Integrity)] {
            context.gss_service = service;
            assert!(matches!(
                state.source_file(&credentials(), &context, stateid(), 7, 1),
                Some(Err(Status::PartnerNoAuth))
            ));
        }
        context.gss_service = Some(GssService::Privacy);
        context.peer = Some("127.0.0.2:12345".parse().unwrap());
        assert!(matches!(
            state.source_file(&credentials(), &context, stateid(), 7, 1),
            Some(Err(Status::PartnerNoAuth))
        ));
        context.peer = Some("127.0.0.1:12345".parse().unwrap());
        let mut wrong = credentials();
        wrong.uid += 1;
        assert!(matches!(
            state.source_file(&wrong, &context, stateid(), 7, 1),
            Some(Err(Status::PartnerNoAuth))
        ));
        assert!(matches!(
            state.source_file(&credentials(), &context, stateid(), 8, 1),
            Some(Err(Status::BadStateId))
        ));
        assert!(matches!(
            state.source_file(&credentials(), &context, stateid(), 7, 2),
            Some(Err(Status::PartnerNoAuth))
        ));
        assert!(matches!(
            state.source_file(
                &credentials(),
                &context,
                StateId {
                    seqid: 2,
                    ..stateid()
                },
                7,
                1
            ),
            Some(Err(Status::BadStateId))
        ));
    }
    #[test]
    fn notification_expiration_and_owner_revocation_bound_source_reads() {
        let mut state = State::default();
        let mut token = authorization();
        token.issued = Instant::now() - Duration::from_secs(31);
        state.tokens.insert(stateid().other, token);
        assert!(matches!(
            state.source_file(&credentials(), &context(), stateid(), 7, 1),
            Some(Err(Status::PartnerNoAuth))
        ));
        // Once transfer starts, only the original NFS client lease/revocation bounds it.
        state
            .tokens
            .get_mut(&stateid().other)
            .unwrap()
            .started
            .store(true, Ordering::Release);
        assert!(
            state
                .source_file(&credentials(), &context(), stateid(), 7, 1)
                .unwrap()
                .is_ok()
        );
        let job = Arc::new(work());
        state.jobs.insert(stateid().other, job.clone());
        state.active.store(1, Ordering::Release);
        state.retain_clients(&std::collections::HashSet::new());
        assert!(
            state
                .source_file(&credentials(), &context(), stateid(), 7, 1)
                .is_none()
        );
        assert!(job.cancel.load(Ordering::Acquire));
        assert!(
            state.has_active_copy(),
            "revoked worker still blocks delegations until it exits"
        );
        assert!(
            State::default()
                .source_file(&credentials(), &context(), stateid(), 7, 1)
                .is_none(),
            "restart forgets ephemeral tokens"
        );
    }
    #[test]
    fn expired_unused_tokens_are_collected_and_read_budget_preserves_headroom() {
        let mut state = State::default();
        let mut token = authorization();
        token.issued = Instant::now() - Duration::from_secs(31);
        state.tokens.insert(stateid().other, token);
        state.retain_clients(&std::collections::HashSet::from([11]));
        assert!(state.tokens.is_empty());
        assert_eq!(remote_read_limit(1024 * 1024), Ok(1024 * 1024 - 1024));
        assert_eq!(remote_read_limit(1024), Err(Status::PartnerNotSupp));
    }

    #[cfg(all(feature = "kerberos", target_os = "linux"))]
    #[test]
    #[ignore = "requires the disposable docker Kerberos realm"]
    fn private_copy_connections_release_source_contexts() {
        use crate::rpcsec_gss::GssConfig;
        use crate::server::{GssServerConfig, LocalFileSystem, Server, security::MAX_CONTEXTS};
        let path = std::env::temp_dir().join(format!("nfs-copy-gss-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let config = GssServerConfig::kerberos(
            "nfs@nfs-kerberos.test",
            Some(std::path::Path::new("/etc/krb5.keytab")),
            |principal: &str| {
                assert_eq!(principal, "root@NFS.TEST");
                Ok(credentials())
            },
        )
        .unwrap();
        let server = Server::builder(LocalFileSystem::new(&path).unwrap())
            .rpcsec_gss(config)
            .bind("127.0.0.1:0")
            .unwrap();
        let peer = CopyPeer::new(
            NetLoc::Name("source".into()),
            server.local_addr(),
            Auth::Gss(GssConfig::kerberos("nfs@nfs-kerberos.test", GssService::Privacy).unwrap()),
            credentials().uid,
        );
        // Each connection negotiates its own context. A missing DESTROY would
        // exhaust the source's context table before the last handshake.
        for _ in 0..=MAX_CONTEXTS {
            let remote = Remote::connect(
                peer.clone(),
                p::FileHandle::new(vec![1]).unwrap(),
                stateid(),
                Duration::from_secs(5),
            )
            .unwrap();
            drop(remote);
        }
        server.shutdown().unwrap();
        std::fs::remove_dir(path).unwrap();
    }

    #[test]
    fn failed_copy_reports_only_durable_consecutive_prefix() {
        let job = work();
        let source = Arc::new(File {
            bytes: Mutex::new(b"abcdefghij".to_vec()),
            maximum: usize::MAX,
        });
        let target = Arc::new(File {
            bytes: Mutex::new(Vec::new()),
            maximum: 5,
        });
        assert_eq!(
            transfer(&job, Source::Local(source), target.clone(), 0, 0, 10, 8),
            Err(Status::NoSpc)
        );
        assert_eq!(job.progress.load(Ordering::Acquire), 5);
        assert_eq!(&*target.bytes.lock().unwrap(), b"abcde");
    }
}
