//! NLMv4 advisory locks and an embedded NSM peer reboot monitor.
//!
//! Host identity is the authenticated RPC connection's source IP. Caller names
//! are labels only and never select a callback address.
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::{
    Credentials, Shared,
    locks::{Conflict, LockError, Owner, Range},
    rpc::RpcError,
};
use crate::xdr::{Decoder, Encode, Encoder};

const MAX_PEERS: usize = 1024;
const MAX_PENDING: usize = 256;
const GRACE: Duration = Duration::from_secs(90);
const RETRY: Duration = Duration::from_secs(2);

#[derive(Clone)]
struct Peer {
    name: String,
    server_name: String,
    state: i32,
    notify: bool,
    retry: Instant,
}
#[derive(Clone)]
struct Lock {
    caller: String,
    handle: Vec<u8>,
    owner: Vec<u8>,
    pid: i32,
    range: Range,
}
impl Lock {
    fn decode(d: &mut Decoder<'_>) -> Result<Self, RpcError> {
        let caller = d.read_string(1024)?;
        let handle = d.read_opaque(64)?.to_vec();
        let owner = d.read_opaque(1024)?.to_vec();
        let pid = d.read_i32()?;
        let start = d.read_u64()?;
        let length = d.read_u64()?;
        let end = if length == 0 {
            u64::MAX
        } else {
            start.checked_add(length - 1).ok_or(RpcError::GarbageArgs)?
        };
        Ok(Self {
            caller,
            handle,
            owner,
            pid,
            range: Range { start, end },
        })
    }
    fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
        e.write_string(&self.caller, 1024)?;
        e.write_opaque(&self.handle, 64)?;
        e.write_opaque(&self.owner, 1024)?;
        e.write_i32(self.pid);
        e.write_u64(self.range.start);
        e.write_u64(wire_length(self.range));
        Ok(())
    }
    fn owner(&self, peer: IpAddr, cred: &Credentials) -> Owner {
        let mut owner = cred.uid.to_be_bytes().to_vec();
        owner.extend_from_slice(&self.owner);
        Owner::Nlm {
            host: peer.to_string(),
            owner,
            pid: self.pid,
        }
    }
}
#[derive(Clone)]
struct Pending {
    id: u64,
    peer: IpAddr,
    node: u64,
    owner: Owner,
    lock: Lock,
    cookie: Vec<u8>,
    exclusive: bool,
    granted: bool,
    previous: Vec<(Range, bool)>,
    retry: Instant,
}
#[derive(Clone)]
struct Job {
    peer: IpAddr,
    program: u32,
    version: u32,
    procedure: u32,
    args: Vec<u8>,
}
#[derive(Clone)]
struct Monitor {
    peer: IpAddr,
    remote: IpAddr,
    name: String,
    program: u32,
    version: u32,
    procedure: u32,
    private: [u8; 16],
}

pub(super) struct State {
    own_state: i32,
    name: String,
    peers: HashMap<IpAddr, Peer>,
    reclaim: HashSet<IpAddr>,
    grace_until: Option<Instant>,
    pending: Vec<Pending>,
    held: HashMap<(Vec<u8>, Owner), u64>,
    jobs: VecDeque<Job>,
    monitors: Vec<Monitor>,
    next_id: u64,
}
impl State {
    pub(super) fn new(
        verifier: [u8; 8],
        directory: Option<&super::state::Directory>,
        name: String,
    ) -> crate::Result<Self> {
        if name.is_empty() || name.len() > 1024 || name.contains('\0') {
            return Err(crate::Error::Protocol("invalid NSM server name".into()));
        }
        let mut own_state = (u32::from_be_bytes(verifier[..4].try_into().unwrap()) | 1) as i32;
        let mut peers = HashMap::new();
        if let Some(bytes) = directory
            .map(|directory| directory.load("nlm-monitor", 4 * 1024 * 1024))
            .transpose()?
            .flatten()
        {
            let mut d = Decoder::new(&bytes);
            let version = d.read_u32()?;
            if !matches!(version, 1 | 2) {
                return Err(crate::Error::Protocol(
                    "unsupported NLM recovery state".into(),
                ));
            }
            own_state = d.read_i32()?.wrapping_add(2) | 1;
            let count = d.read_u32()? as usize;
            if count > MAX_PEERS {
                return Err(crate::Error::Protocol(
                    "oversized NLM recovery peer list".into(),
                ));
            }
            for _ in 0..count {
                let ip = d
                    .read_string(64)?
                    .parse()
                    .map_err(|_| crate::Error::Protocol("invalid NLM recovery address".into()))?;
                let peer_name = d.read_string(1024)?;
                let peer_state = d.read_i32()?;
                let server_name = if version == 2 {
                    d.read_string(1024)?
                } else {
                    notification_name(&name, None, ip)
                };
                peers.insert(
                    ip,
                    Peer {
                        name: peer_name,
                        server_name,
                        state: peer_state,
                        notify: true,
                        retry: Instant::now(),
                    },
                );
            }
            d.finish()?;
        }
        let reclaim = peers.keys().copied().collect();
        let grace_until = (!peers.is_empty()).then(|| Instant::now() + GRACE);
        let state = Self {
            own_state,
            name,
            peers,
            reclaim,
            grace_until,
            pending: Vec::new(),
            held: HashMap::new(),
            jobs: VecDeque::new(),
            monitors: Vec::new(),
            next_id: 0,
        };
        if let Some(directory) = directory {
            state.persist(directory)?;
        }
        Ok(state)
    }
    pub(super) fn busy(&self, matches: impl Fn(u64) -> bool) -> bool {
        self.held.values().any(|node| matches(*node))
            || self.pending.iter().any(|p| matches(p.node))
    }
    fn grace(&self) -> bool {
        self.grace_until.is_some_and(|until| Instant::now() < until)
    }
    pub(super) fn in_grace(&self) -> bool {
        self.grace()
    }
    fn persist(&self, directory: &super::state::Directory) -> crate::Result<()> {
        let mut e = Encoder::new();
        e.write_u32(2);
        e.write_i32(self.own_state);
        e.write_u32(self.peers.len() as u32);
        for (ip, peer) in &self.peers {
            e.write_string(&ip.to_string(), 64)?;
            e.write_string(&peer.name, 1024)?;
            e.write_i32(peer.state);
            e.write_string(&peer.server_name, 1024)?;
        }
        directory.store("nlm-monitor", e.as_slice())?;
        Ok(())
    }
    fn monitor(
        &mut self,
        shared: &Shared,
        address: SocketAddr,
        name: &str,
        state: i32,
    ) -> Result<(), RpcError> {
        let peer = address.ip();
        if !self.peers.contains_key(&peer) && self.peers.len() >= MAX_PEERS {
            return Err(RpcError::SystemError);
        }
        if self.peers.get(&peer).is_some_and(|old| old.state != state) {
            self.release_host(shared, peer)?;
        }
        let previous = self.peers.insert(
            peer,
            Peer {
                name: name.to_owned(),
                server_name: notification_name(
                    &self.name,
                    shared.callbacks.local_address(address),
                    peer,
                ),
                state,
                notify: false,
                retry: Instant::now(),
            },
        );
        if let Some(directory) = &shared.recovery
            && self.persist(directory).is_err()
        {
            if let Some(previous) = previous {
                self.peers.insert(peer, previous);
            } else {
                self.peers.remove(&peer);
            }
            return Err(RpcError::SystemError);
        }
        Ok(())
    }
    fn release_host(&mut self, shared: &Shared, peer: IpAddr) -> Result<(), RpcError> {
        shared
            .locks
            .lock()
            .map_err(|_| RpcError::SystemError)?
            .release_nlm_host(&peer.to_string());
        self.pending.retain(|pending| pending.peer != peer);
        self.held.retain(
            |(_, owner), _| !matches!(owner, Owner::Nlm {host, ..} if *host == peer.to_string()),
        );
        Ok(())
    }
}

fn wire_length(range: Range) -> u64 {
    if range.end == u64::MAX {
        0
    } else {
        range.end - range.start + 1
    }
}

fn notification_name(configured: &str, local: Option<SocketAddr>, peer: IpAddr) -> String {
    if !configured
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_unspecified())
    {
        return configured.to_owned();
    }
    if let Some(address) = local.filter(|address| !address.ip().is_unspecified()) {
        return address.ip().to_string();
    }
    // UDP connect selects the route's local source address without sending any
    // packets. This handles legacy records created before local IP persistence.
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    if let Ok(socket) = std::net::UdpSocket::bind(bind)
        && socket.connect(SocketAddr::new(peer, 9)).is_ok()
        && let Ok(address) = socket.local_addr()
        && !address.ip().is_unspecified()
    {
        return address.ip().to_string();
    }
    std::env::var("HOSTNAME")
        .ok()
        .filter(|name| !name.is_empty() && name.len() <= 1024 && !name.contains('\0'))
        .unwrap_or_else(|| "localhost".into())
}
fn status(error: crate::v3::NfsStatus) -> u32 {
    use crate::v3::NfsStatus;
    match error {
        NfsStatus::ReadOnlyFs => 6,
        NfsStatus::BadHandle | NfsStatus::Stale | NfsStatus::NoEnt => 7,
        NfsStatus::Fbig => 8,
        _ => 9,
    }
}
fn response(cookie: &[u8], status: u32, conflict: Option<Conflict>) -> Result<Vec<u8>, RpcError> {
    let mut e = Encoder::new();
    e.write_opaque(cookie, 1024)?;
    e.write_u32(status);
    if let Some(conflict) = conflict {
        e.write_bool(conflict.write);
        let (pid, owner) = match conflict.owner {
            Owner::Nlm { pid, owner, .. } => (pid, owner.get(4..).unwrap_or_default().to_vec()),
            Owner::Nfs4 { owner, .. } => (0, owner),
        };
        e.write_i32(pid);
        e.write_opaque(&owner[..owner.len().min(1024)], 1024)?;
        e.write_u64(conflict.range.start);
        e.write_u64(wire_length(conflict.range));
    }
    Ok(e.into_bytes())
}
fn lock_status(error: LockError) -> u32 {
    match error {
        LockError::Denied(_) => 1,
        LockError::Resources => 2,
        LockError::Range => 8,
    }
}

fn recall_conflict() -> Conflict {
    Conflict {
        owner: Owner::Nfs4 {
            client: 0,
            owner: Vec::new(),
        },
        write: true,
        range: Range {
            start: 0,
            end: u64::MAX,
        },
    }
}

pub(super) fn dispatch(
    shared: &Shared,
    peer: SocketAddr,
    cred: &Credentials,
    procedure: u32,
    args: &[u8],
) -> Result<Vec<u8>, RpcError> {
    let mut d = Decoder::new(args);
    if procedure == 0 {
        d.finish()?;
        return Ok(Vec::new());
    }
    if procedure == 23 {
        d.read_string(1024)?;
        d.read_i32()?;
        d.finish()?;
        shared
            .nlm
            .lock()
            .map_err(|_| RpcError::SystemError)?
            .release_host(shared, peer.ip())?;
        return Ok(Vec::new());
    }
    let asynchronous = (6..=9).contains(&procedure);
    let operation = if asynchronous {
        procedure - 5
    } else {
        procedure
    };
    if !matches!(operation, 1..=4 | 22) {
        return Err(RpcError::ProcedureUnavailable);
    }
    let cookie = d.read_opaque(1024)?.to_vec();
    let block = if matches!(operation, 2 | 3 | 22) {
        d.read_bool()?
    } else {
        false
    };
    #[cfg(feature = "tls")]
    if shared.options.tls.is_some() && block {
        return Err(RpcError::ProcedureUnavailable);
    }
    let exclusive = if operation != 4 {
        d.read_bool()?
    } else {
        false
    };
    let lock = Lock::decode(&mut d)?;
    let (reclaim, monitor_state) = if matches!(operation, 2 | 22) {
        (d.read_bool()?, d.read_i32()?)
    } else {
        (false, 0)
    };
    d.finish()?;
    let result = (|| -> Result<Vec<u8>, RpcError> {
        let owner = lock.owner(peer.ip(), cred);
        let key = (lock.handle.clone(), owner.clone());
        let node = match shared.node(&lock.handle) {
            Ok(node) => node,
            Err(error) => {
                let previous = if matches!(operation, 3 | 4) {
                    shared
                        .nlm
                        .lock()
                        .map_err(|_| RpcError::SystemError)?
                        .held
                        .get(&key)
                        .copied()
                } else {
                    None
                };
                match previous {
                    Some(node) => node,
                    None => return response(&cookie, status(error), None),
                }
            }
        };
        if !matches!(operation, 3 | 4) {
            let attr = match shared.fs.getattr(node, cred) {
                Ok(attr) => attr,
                Err(error) => return response(&cookie, status(error), None),
            };
            if attr.file_type != crate::v3::FileType::Regular {
                return response(&cookie, 9, None);
            }
            if exclusive && shared.readonly(node) {
                return response(&cookie, 6, None);
            }
            let access = if exclusive { 2 } else { 4 };
            if let Err(error) = shared.fs.check_access(node, cred, access) {
                return response(&cookie, status(error), None);
            }
        }
        let v4_grace = matches!(operation, 1 | 2 | 22) && super::v4::in_grace(shared);
        let recalling =
            matches!(operation, 1 | 2 | 22) && super::v4::recall_for_other_protocol(shared);
        let mut state = shared.nlm.lock().map_err(|_| RpcError::SystemError)?;
        if asynchronous && state.jobs.len() >= MAX_PENDING {
            return response(&cookie, 2, None);
        }
        if matches!(operation, 1 | 2 | 22)
            && ((state.grace() || v4_grace) != reclaim
                || (reclaim && !state.reclaim.contains(&peer.ip())))
        {
            return response(&cookie, 4, None);
        }
        if operation == 2 {
            state.monitor(shared, peer, &lock.caller, monitor_state)?;
        }
        let mut locks = shared.locks.lock().map_err(|_| RpcError::SystemError)?;
        match operation {
            1 => match locks
                .test(node, &owner, exclusive, lock.range)
                .or_else(|| recalling.then(recall_conflict))
            {
                Some(conflict) => response(&cookie, 1, Some(conflict)),
                None => response(&cookie, 0, None),
            },
            2 | 22 => {
                if state.held.len() >= 16_384 && !state.held.contains_key(&key) {
                    return response(&cookie, 2, None);
                }
                if state.pending.iter().any(|pending| {
                    pending.node == node
                        && pending.owner == owner
                        && pending.lock.range == lock.range
                        && pending.exclusive == exclusive
                }) {
                    return response(&cookie, 3, None);
                }
                if state.pending.iter().any(|pending| {
                    pending.node == node
                        && pending.owner == owner
                        && pending.lock.range.start <= lock.range.end
                        && lock.range.start <= pending.lock.range.end
                }) {
                    return response(&cookie, 2, None);
                }
                match if recalling {
                    Err(LockError::Denied(recall_conflict()))
                } else {
                    locks.lock(node, owner.clone(), exclusive, lock.range)
                } {
                    Ok(()) => {
                        state.held.insert(key, node);
                        response(&cookie, 0, None)
                    }
                    Err(LockError::Denied(_)) if block => {
                        if state.pending.len() >= MAX_PENDING {
                            return response(&cookie, 2, None);
                        }
                        state.next_id = state.next_id.wrapping_add(1);
                        let id = state.next_id;
                        state.held.insert(key, node);
                        state.pending.push(Pending {
                            id,
                            peer: peer.ip(),
                            node,
                            owner,
                            lock: lock.clone(),
                            cookie: cookie.clone(),
                            exclusive,
                            granted: false,
                            previous: Vec::new(),
                            retry: Instant::now(),
                        });
                        response(&cookie, 3, None)
                    }
                    Err(error) => response(&cookie, lock_status(error), None),
                }
            }
            3 => {
                let index = state.pending.iter().position(|pending| {
                    pending.node == node
                        && pending.owner == owner
                        && pending.lock.range == lock.range
                        && pending.exclusive == exclusive
                });
                if let Some(index) = index {
                    let pending = &state.pending[index];
                    if pending.granted
                        && let Err(error) =
                            locks.replace_owner_range(node, &owner, lock.range, &pending.previous)
                    {
                        return response(&cookie, lock_status(error), None);
                    }
                    state.pending.remove(index);
                }
                if !locks.has_owner(node, &owner)
                    && !state
                        .pending
                        .iter()
                        .any(|pending| pending.node == node && pending.owner == owner)
                {
                    state.held.remove(&key);
                }
                response(&cookie, if index.is_some() { 0 } else { 1 }, None)
            }
            4 => {
                let mut restored = locks.clone();
                for pending in state.pending.iter().filter(|pending| {
                    pending.granted
                        && pending.node == node
                        && pending.owner == owner
                        && pending.lock.range.start <= lock.range.end
                        && lock.range.start <= pending.lock.range.end
                }) {
                    if let Err(error) = restored.replace_owner_range(
                        node,
                        &owner,
                        pending.lock.range,
                        &pending.previous,
                    ) {
                        return response(&cookie, lock_status(error), None);
                    }
                }
                *locks = restored;
                state.pending.retain(|pending| {
                    !(pending.node == node
                        && pending.owner == owner
                        && pending.lock.range.start <= lock.range.end
                        && lock.range.start <= pending.lock.range.end)
                });
                let status = locks
                    .unlock(node, &owner, lock.range)
                    .err()
                    .map_or(0, lock_status);
                if !locks.has_owner(node, &owner)
                    && !state
                        .pending
                        .iter()
                        .any(|pending| pending.node == node && pending.owner == owner)
                {
                    state.held.remove(&key);
                }
                response(&cookie, status, None)
            }
            _ => unreachable!(),
        }
    })()?;
    if asynchronous {
        let mut state = shared.nlm.lock().map_err(|_| RpcError::SystemError)?;
        if state.jobs.len() >= MAX_PENDING {
            return Err(RpcError::SystemError);
        }
        state.jobs.push_back(Job {
            peer: peer.ip(),
            program: 100021,
            version: 4,
            procedure: operation + 10,
            args: result,
        });
        Ok(Vec::new())
    } else {
        Ok(result)
    }
}

pub(super) fn nsm(
    shared: &Shared,
    peer: SocketAddr,
    procedure: u32,
    args: &[u8],
) -> Result<Vec<u8>, RpcError> {
    let mut d = Decoder::new(args);
    if procedure == 0 {
        d.finish()?;
        return Ok(Vec::new());
    }
    let mut state = shared.nlm.lock().map_err(|_| RpcError::SystemError)?;
    let mut e = Encoder::new();
    match procedure {
        1 => {
            d.read_string(1024)?;
            d.finish()?;
            e.write_u32(0);
            e.write_i32(state.own_state);
        }
        2..=4 => {
            if !peer.ip().is_loopback() {
                return Err(RpcError::ProcedureUnavailable);
            }
            let name = if procedure != 4 {
                d.read_string(1024)?
            } else {
                String::new()
            };
            d.read_string(1024)?; // my_name never controls callback destination
            let program = d.read_u32()?;
            let version = d.read_u32()?;
            let callback = d.read_u32()?;
            let private = if procedure == 2 {
                d.read_fixed_opaque(16)?.try_into().unwrap()
            } else {
                [0; 16]
            };
            d.finish()?;
            state.monitors.retain(|monitor| {
                !(monitor.peer == peer.ip()
                    && monitor.program == program
                    && monitor.version == version
                    && monitor.procedure == callback
                    && (procedure == 4 || monitor.name == name))
            });
            if procedure == 2 {
                let remote = state.peers.iter().find_map(|(ip, peer)| {
                    (peer.name == name || ip.to_string() == name).then_some(*ip)
                });
                if let Some(remote) = remote.filter(|_| state.monitors.len() < MAX_PENDING) {
                    state.monitors.push(Monitor {
                        peer: peer.ip(),
                        remote,
                        name,
                        program,
                        version,
                        procedure: callback,
                        private,
                    });
                    e.write_u32(0);
                } else {
                    e.write_u32(1);
                }
            }
            e.write_i32(state.own_state);
        }
        6 => {
            let name = d.read_string(1024)?;
            let new_state = d.read_i32()?;
            d.finish()?;
            if let Some(old) = state.peers.get(&peer.ip())
                && old.state != new_state
            {
                state.release_host(shared, peer.ip())?;
                if let Some(old) = state.peers.get_mut(&peer.ip()) {
                    old.state = new_state;
                }
                if let Some(directory) = &shared.recovery {
                    state
                        .persist(directory)
                        .map_err(|_| RpcError::SystemError)?;
                }
            }
            let monitors: Vec<_> = state
                .monitors
                .iter()
                .filter(|monitor| monitor.name == name && monitor.remote == peer.ip())
                .cloned()
                .collect();
            for monitor in monitors {
                if state.jobs.len() >= MAX_PENDING {
                    break;
                }
                let mut body = Encoder::new();
                body.write_string(&name, 1024)?;
                body.write_i32(new_state);
                body.write_fixed_opaque(&monitor.private);
                state.jobs.push_back(Job {
                    peer: monitor.peer,
                    program: monitor.program,
                    version: monitor.version,
                    procedure: monitor.procedure,
                    args: body.into_bytes(),
                });
            }
        }
        _ => return Err(RpcError::ProcedureUnavailable),
    }
    Ok(e.into_bytes())
}

struct Raw<'a>(&'a [u8]);
impl Encode for Raw<'_> {
    fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
        e.write_fixed_opaque(self.0);
        Ok(())
    }
}
fn callback(job: &Job) -> crate::Result<Vec<u8>> {
    let mut args = Encoder::new();
    args.write_u32(job.program);
    args.write_u32(job.version);
    let port = if job.peer.is_ipv4() {
        args.write_u32(6);
        args.write_u32(0);
        let result = rpc_call(
            SocketAddr::new(job.peer, 111),
            100000,
            2,
            3,
            args.as_slice(),
        )?;
        let mut d = Decoder::new(&result);
        let port = d.read_u32()?;
        d.finish()?;
        u16::try_from(port).map_err(|_| crate::Error::Protocol("invalid callback port".into()))?
    } else {
        args.write_string("tcp6", 32)?;
        args.write_string("", 1024)?;
        args.write_string("", 1024)?;
        let result = rpc_call(
            SocketAddr::new(job.peer, 111),
            100000,
            4,
            3,
            args.as_slice(),
        )?;
        let mut d = Decoder::new(&result);
        let address = d.read_string(1024)?;
        d.finish()?;
        let mut parts = address.rsplit('.');
        let low = parts
            .next()
            .and_then(|part| part.parse::<u8>().ok())
            .ok_or_else(|| crate::Error::Protocol("invalid callback universal address".into()))?;
        let high = parts
            .next()
            .and_then(|part| part.parse::<u8>().ok())
            .ok_or_else(|| crate::Error::Protocol("invalid callback universal address".into()))?;
        u16::from(high) * 256 + u16::from(low)
    };
    if port == 0 {
        return Err(crate::Error::Protocol(
            "peer has no callback service".into(),
        ));
    }
    rpc_call(
        SocketAddr::new(job.peer, port),
        job.program,
        job.version,
        job.procedure,
        &job.args,
    )
}

fn rpc_call(
    address: SocketAddr,
    program: u32,
    version: u32,
    procedure: u32,
    args: &[u8],
) -> crate::Result<Vec<u8>> {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    };
    static NEXT_XID: AtomicU32 = AtomicU32::new(1);
    let xid = NEXT_XID.fetch_add(1, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut stream = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    let control = super::Control {
        stopped: AtomicBool::new(false),
        sockets: Mutex::new(HashMap::new()),
    };
    let request = crate::rpc::encode_call(
        xid,
        program,
        version,
        procedure,
        &crate::rpc::Auth::None,
        &Raw(args),
    )?;
    super::write_all_until(
        &mut stream,
        &(0x8000_0000 | request.len() as u32).to_be_bytes(),
        deadline,
        &control,
    )?;
    super::write_all_until(&mut stream, &request, deadline, &control)?;
    let mut reply = Vec::new();
    for _ in 0..128 {
        let mut marker = [0; 4];
        super::read_exact_until(&mut stream, &mut marker, deadline, &control)?;
        let marker = u32::from_be_bytes(marker);
        let length = (marker & 0x7fff_ffff) as usize;
        if length > 8192usize.saturating_sub(reply.len()) || (length == 0 && marker >> 31 == 0) {
            return Err(crate::Error::Protocol(
                "invalid NLM callback reply framing".into(),
            ));
        }
        let start = reply.len();
        reply.resize(start + length, 0);
        super::read_exact_until(&mut stream, &mut reply[start..], deadline, &control)?;
        if marker >> 31 != 0 {
            return crate::rpc::decode_reply(xid, &reply);
        }
    }
    Err(crate::Error::Protocol(
        "too many NLM callback fragments".into(),
    ))
}

/// Called by the server's bounded background worker. Network callbacks happen
/// with no shared-state or lock-manager mutex held; each RPC has a finite timeout.
pub(super) fn tick(shared: &Shared) {
    let has_pending = shared
        .nlm
        .lock()
        .is_ok_and(|state| !state.pending.is_empty());
    let recalling = has_pending && super::v4::recall_for_other_protocol(shared);
    let v4_grace = has_pending && super::v4::in_grace(shared);
    let (job, notification, pending) = {
        let Ok(mut state) = shared.nlm.lock() else {
            return;
        };
        let job = state.jobs.pop_front();
        let own_state = state.own_state;
        let notification = state
            .peers
            .iter_mut()
            .find(|(_, peer)| peer.notify && peer.retry <= Instant::now())
            .map(|(ip, peer)| {
                peer.retry = Instant::now() + RETRY;
                (*ip, own_state, peer.server_name.clone())
            });
        let pending = if state.grace() || v4_grace || recalling {
            None
        } else {
            state.pending.iter_mut().find_map(|pending| {
                if pending.retry > Instant::now() {
                    return None;
                }
                if !pending.granted {
                    let Ok(mut locks) = shared.locks.lock() else {
                        return None;
                    };
                    let previous: Vec<_> = locks
                        .owner_ranges(pending.node, &pending.owner)
                        .into_iter()
                        .filter(|(range, _)| {
                            range.start <= pending.lock.range.end
                                && pending.lock.range.start <= range.end
                        })
                        .collect();
                    let mut reservation = locks.clone();
                    if reservation
                        .lock(
                            pending.node,
                            pending.owner.clone(),
                            pending.exclusive,
                            pending.lock.range,
                        )
                        .is_err()
                    {
                        return None;
                    }
                    // Preserve older write authority until the client accepts a
                    // downgrade, so cancellation can always restore that lock.
                    for &(range, write) in &previous {
                        if write
                            && reservation
                                .lock(
                                    pending.node,
                                    pending.owner.clone(),
                                    true,
                                    Range {
                                        start: range.start.max(pending.lock.range.start),
                                        end: range.end.min(pending.lock.range.end),
                                    },
                                )
                                .is_err()
                        {
                            return None;
                        }
                    }
                    *locks = reservation;
                    pending.previous = previous;
                    pending.granted = true;
                }
                pending.retry = Instant::now() + RETRY;
                Some(pending.clone())
            })
        };
        (job, notification, pending)
    };
    if let Some(job) = job {
        let _ = callback(&job);
    }
    if let Some((peer, own_state, name)) = notification {
        let mut e = Encoder::new();
        if e.write_string(&name, 1024).is_ok() {
            e.write_i32(own_state);
            let delivered = callback(&Job {
                peer,
                program: 100024,
                version: 1,
                procedure: 6,
                args: e.into_bytes(),
            })
            .is_ok();
            if let Ok(mut state) = shared.nlm.lock()
                && let Some(peer) = state.peers.get_mut(&peer)
            {
                peer.retry = Instant::now() + RETRY;
                if delivered {
                    peer.notify = false;
                }
            }
        }
    }
    if let Some(pending) = pending {
        let mut e = Encoder::new();
        if e.write_opaque(&pending.cookie, 1024).is_err() {
            return;
        }
        e.write_bool(pending.exclusive);
        if pending.lock.encode(&mut e).is_err() {
            return;
        }
        let reply = callback(&Job {
            peer: pending.peer,
            program: 100021,
            version: 4,
            procedure: 5,
            args: e.into_bytes(),
        });
        let accepted = reply.ok().and_then(|reply| {
            let mut d = Decoder::new(&reply);
            if d.read_opaque(1024).ok()? != pending.cookie {
                return None;
            }
            let status = d.read_u32().ok()?;
            d.finish().ok()?;
            Some(status == 0)
        });
        if let Ok(mut state) = shared.nlm.lock()
            && let Some(index) = state
                .pending
                .iter()
                .position(|entry| entry.id == pending.id)
        {
            state.pending[index].retry = Instant::now() + RETRY;
            if let Some(accepted) = accepted
                && let Ok(mut locks) = shared.locks.lock()
            {
                let result = if accepted {
                    locks.lock(
                        pending.node,
                        pending.owner.clone(),
                        pending.exclusive,
                        pending.lock.range,
                    )
                } else {
                    locks.replace_owner_range(
                        pending.node,
                        &pending.owner,
                        pending.lock.range,
                        &pending.previous,
                    )
                };
                if result.is_err() {
                    return;
                }
                state.pending.remove(index);
                if !locks.has_owner(pending.node, &pending.owner) {
                    state
                        .held
                        .remove(&(pending.lock.handle.clone(), pending.owner.clone()));
                }
            }
        }
    }
}
