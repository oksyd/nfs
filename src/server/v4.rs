//! NFSv4.0/4.1/4.2 COMPOUND dispatcher with sessions, open handles, and lock recovery.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::backend::{CreateKind, CreateMode, OpenedFile};
use super::{AclAttributes, AclCapabilities, Credentials, NfsAcl, RpcError, Shared};
use crate::v3::{FileAttr, FileType, NfsStatus, NfsTime, SetAttr, SetTime};
use crate::v4::proto::{Bitmap, ChannelAttrs, Fattr, StateId, Status};
use crate::xdr::{Decode, Decoder, Encode, Encoder};

mod acl;
mod delegations;
mod extensions;
mod locking;
mod minor0;
pub(super) mod offload;
mod pnfs;
mod recovery;
mod referral;
mod xattr;

const LEASE: u32 = 90;
const MAX_CLIENTS: usize = 256;
const MAX_SESSIONS: usize = 64;
const MAX_OPENS: usize = 4096;
const MAX_SLOTS: u32 = 4;
const MAX_OPS: usize = 64;
const MAX_ATTRIBUTE_BYTES: usize = 16 * 1024;
const SUPPORTED: &[u32] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 26, 27, 28, 29,
    30, 31, 33, 34, 35, 36, 37, 41, 42, 43, 44, 45, 47, 48, 51, 52, 53, 54, 55,
];
type NResult<T> = Result<T, Status>;

pub(super) struct State {
    verifier: [u8; 8],
    server_identity: [u8; 16],
    next: u64,
    clients: HashMap<u64, Client>,
    sessions: HashMap<[u8; 16], Session>,
    opens: HashMap<[u8; 12], Open>,
    lock_states: HashMap<[u8; 12], locking::LockState>,
    pnfs: pnfs::State,
    delegations: delegations::State,
    recovery: recovery::Recovery,
    minor0: minor0::State,
    offload: offload::State,
}
#[derive(Clone)]
struct Client {
    minor_version: u32,
    owner: Vec<u8>,
    verifier: [u8; 8],
    uid: u32,
    principal: Option<String>,
    service: Option<crate::rpcsec_gss::GssService>,
    // Set for SP4_MACH_CRED and the SP4_SSV bootstrap. The GSS mechanism
    // and initiating principal together identify the machine credential.
    machine_mechanism: Option<Vec<u8>>,
    #[cfg(feature = "ssv")]
    ssv: Option<crate::rpcsec_gss::ssv::Secret>,
    create_sequence: u32,
    create_identity: Option<ReplayIdentity>,
    create_request: Vec<u8>,
    create_reply: Vec<u8>,
    renewed: Instant,
    reclaimed: bool,
}
impl Client {
    // An export can map unrelated GSS principals to the same POSIX account.
    // A client ID is controlled by the creating principal, while new requests
    // on an established session can still be made by individual users.
    fn uses_ssv(&self) -> bool {
        #[cfg(feature = "ssv")]
        {
            self.ssv.is_some()
        }
        #[cfg(not(feature = "ssv"))]
        {
            false
        }
    }
    fn authorizes(&self, id: u64, cred: &Credentials, context: &Context) -> bool {
        if self.uses_ssv() {
            context.ssv_client == Some(id)
        } else {
            self.managed_by(cred, context)
        }
    }
    fn managed_by(&self, cred: &Credentials, context: &Context) -> bool {
        context.ssv_client.is_none()
            && self.uid == cred.uid
            && self.principal == context.gss_principal
            && (self.minor_version != 0 || self.service == context.gss_service)
            && self
                .machine_mechanism
                .as_deref()
                .is_none_or(|oid| context.machine_mechanism() == Some(oid))
    }
}
struct Session {
    client: u64,
    minor_version: u32,
    // The callback registry reserves each peer until disconnect_peer clears
    // its bindings. Unprotected sessions retain implicit forechannel binding.
    forechannels: Option<std::collections::HashSet<std::net::SocketAddr>>,
    slots: Vec<Slot>,
    max_request: u32,
    max_response: u32,
    max_cached: u32,
    max_operations: u32,
    callback: Option<(u32, super::callback::Auth)>,
}
#[derive(Clone)]
struct ReplayIdentity {
    credentials: Credentials,
    mechanism: Option<Vec<u8>>,
    principal: Option<String>,
    service: Option<crate::rpcsec_gss::GssService>,
    policy: u64,
    origin: Option<(std::net::IpAddr, bool)>,
}
impl ReplayIdentity {
    fn new(shared: &Shared, cred: &Credentials, context: &Context) -> Self {
        Self {
            credentials: cred.clone(),
            principal: context.gss_principal.clone(),
            mechanism: context.gss_mechanism.clone(),
            service: context.gss_service,
            policy: shared.generation(),
            origin: context.peer.map(|p| (p.ip(), p.port() < 1024)),
        }
    }
    fn matches(&self, shared: &Shared, cred: &Credentials, context: &Context) -> bool {
        self.credentials == *cred
            && self.principal == context.gss_principal
            && self.mechanism == context.gss_mechanism
            && self.service == context.gss_service
            && self.policy == shared.generation()
            && self.origin == context.peer.map(|p| (p.ip(), p.port() < 1024))
    }
}
#[derive(Default)]
struct Slot {
    sequence: u32,
    identity: Option<ReplayIdentity>,
    request: Vec<u8>,
    reply: Option<Vec<u8>>,
}
// The same numeric account can represent multiple authenticated users.
// Keep retained file authority tied to the initiating identity.
#[derive(Clone, Default)]
struct StateIdentity {
    uid: u32,
    mechanism: Option<Vec<u8>>,
    principal: Option<String>,
    service: Option<crate::rpcsec_gss::GssService>,
}
impl StateIdentity {
    fn new(uid: u32, context: &Context) -> Self {
        Self {
            uid,
            principal: context.gss_principal.clone(),
            mechanism: context.gss_mechanism.clone(),
            service: context.gss_service,
        }
    }
    fn matches(&self, uid: u32, context: &Context) -> bool {
        self.uid == uid
            && self.principal == context.gss_principal
            && self.mechanism == context.gss_mechanism
            && self.service == context.gss_service
    }
}

struct Open {
    client: u64,
    identity: StateIdentity,
    node: u64,
    owner: Vec<u8>,
    access: u32,
    deny: u32,
    sequence: u32,
    wire_handle: Vec<u8>,
    read_file: Option<Arc<dyn OpenedFile>>,
    write_file: Option<Arc<dyn OpenedFile>>,
}
impl State {
    pub(super) fn new(verifier: [u8; 8]) -> Self {
        Self {
            verifier,
            server_identity: {
                let mut identity = [0; 16];
                identity[..8].copy_from_slice(&verifier);
                identity[8..].copy_from_slice(&verifier);
                identity
            },
            next: 1,
            clients: HashMap::new(),
            sessions: HashMap::new(),
            opens: HashMap::new(),
            lock_states: HashMap::new(),
            pnfs: pnfs::State::default(),
            delegations: delegations::State::default(),
            recovery: recovery::Recovery::default(),
            minor0: minor0::State::default(),
            offload: offload::State::default(),
        }
    }
    pub(super) fn restore(
        verifier: [u8; 8],
        directory: Option<&super::state::Directory>,
    ) -> crate::Result<Self> {
        let mut state = Self::new(verifier);
        state.recovery = recovery::Recovery::restore(directory)?;
        if let Some(directory) = directory {
            state.server_identity = if let Some(bytes) = directory.load("v4-server-identity", 16)? {
                bytes.try_into().map_err(|_| {
                    crate::Error::Protocol("invalid NFSv4 durable server identity".into())
                })?
            } else {
                let mut identity = [0; 16];
                getrandom::fill(&mut identity).map_err(std::io::Error::other)?;
                directory.store("v4-server-identity", &identity)?;
                identity
            };
        }
        Ok(state)
    }
    fn allocate(&mut self) -> u64 {
        let value = self.next;
        self.next = self.next.wrapping_add(1);
        value ^ u64::from_be_bytes(self.verifier)
    }
    fn has_client_state(&self, id: u64) -> bool {
        self.sessions.values().any(|session| session.client == id)
            || self.opens.values().any(|open| open.client == id)
            || self.lock_states.values().any(|lock| lock.client == id)
            || self.delegations.has_client(id)
            || self.pnfs.has_client(id)
            || self.offload.has_client(id)
    }
    fn release_clients(
        &mut self,
        shared: &Shared,
        ids: &std::collections::HashSet<u64>,
    ) -> NResult<()> {
        let keys: Vec<_> = self
            .clients
            .iter()
            .filter(|(id, _)| ids.contains(id))
            .map(|(_, client)| recovery::Key::from(client))
            .collect();
        self.recovery.forget(shared.recovery.as_deref(), &keys)?;
        self.clients.retain(|id, _| !ids.contains(id));
        self.minor0.retain_clients(&self.clients);
        self.sessions
            .retain(|_, session| !ids.contains(&session.client));
        self.opens.retain(|_, open| !ids.contains(&open.client));
        self.lock_states
            .retain(|_, lock| !ids.contains(&lock.client));
        self.pnfs.retain_clients(&self.clients);
        let live = self.clients.keys().copied().collect();
        self.offload.retain_clients(&live);
        self.delegations.retain_clients(&live);
        shared
            .locks
            .lock()
            .map_err(|_| Status::ServerFault)?
            .retain_nfs4_clients(&live);
        Ok(())
    }
    fn reserve_client_slot(&mut self, shared: &Shared) -> NResult<()> {
        if self.clients.len() < MAX_CLIENTS {
            return Ok(());
        }
        // RFC 8881 2.4.2 permits releasing a client with no associated state
        // under resource pressure. A client still entitled to reclaim is kept.
        let idle = self
            .clients
            .iter()
            .filter(|(id, client)| {
                !self.has_client_state(**id) && self.recovery.check_reclaim(client).is_err()
            })
            .min_by_key(|(_, client)| client.renewed)
            .map(|(id, _)| *id)
            .ok_or(Status::Resource)?;
        self.release_clients(shared, &std::collections::HashSet::from([idle]))
    }
    fn expire(&mut self, shared: &Shared) -> NResult<()> {
        minor0::expire_recovery(shared, self)?;
        self.recovery.expire(shared.recovery.as_deref())?;
        let expired: Vec<_> = self
            .clients
            .values()
            .filter(|client| client.renewed.elapsed() >= Duration::from_secs(LEASE.into()))
            .map(recovery::Key::from)
            .collect();
        self.recovery.forget(shared.recovery.as_deref(), &expired)?;
        self.clients
            .retain(|_, c| c.renewed.elapsed() < Duration::from_secs(LEASE.into()));
        self.minor0.retain_clients(&self.clients);
        self.offload
            .retain_clients(&self.clients.keys().copied().collect());
        self.pnfs.retain_clients(&self.clients);
        self.delegations
            .retain_clients(&self.clients.keys().copied().collect());
        self.sessions
            .retain(|_, s| self.clients.contains_key(&s.client));
        self.opens
            .retain(|_, o| self.clients.contains_key(&o.client));
        self.lock_states
            .retain(|_, o| self.clients.contains_key(&o.client));
        shared
            .locks
            .lock()
            .map_err(|_| Status::ServerFault)?
            .retain_nfs4_clients(&self.clients.keys().copied().collect());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    Pseudo(usize),
    Real(u64),
}
#[derive(Default)]
struct Context {
    minor_version: u32,
    peer: Option<std::net::SocketAddr>,
    session_id: Option<[u8; 16]>,
    gss_principal: Option<String>,
    gss_mechanism: Option<Vec<u8>>,
    ssv_client: Option<u64>,
    gss_service: Option<crate::rpcsec_gss::GssService>,
    current_foreign: Option<Vec<u8>>,
    saved_foreign: Option<Vec<u8>>,
    current: Option<Node>,
    saved: Option<Node>,
    client: Option<u64>,
    current_state: Option<StateId>,
    saved_state: Option<StateId>,
}
impl Context {
    fn machine_mechanism(&self) -> Option<&[u8]> {
        use crate::rpcsec_gss::GssService;
        if !matches!(
            self.gss_service,
            Some(GssService::Integrity | GssService::Privacy)
        ) || self.gss_principal.is_none()
        {
            return None;
        }
        self.gss_mechanism
            .as_deref()
            .filter(|oid| !oid.is_empty() && oid.len() <= 1024)
    }
    fn node(&self) -> NResult<Node> {
        self.current.ok_or(Status::NoFileHandle)
    }
    fn real(&self) -> NResult<u64> {
        match self.node()? {
            Node::Real(id) => Ok(id),
            Node::Pseudo(_) => Err(Status::ReadOnlyFs),
        }
    }
}
struct Request {
    code: u32,
    args: Args,
    seqid: Option<u32>,
    wire: Vec<u8>,
}
enum Protection {
    Plain,
    Machine,
    #[cfg(feature = "ssv")]
    Ssv(crate::v4::proto::SsvInfo, bool),
}
enum Args {
    ForeignHandle(Vec<u8>),
    Minor0(minor0::Args),
    Pnfs(pnfs::Args),
    Extension(extensions::Args),
    Xattr(xattr::Args),
    Lock(crate::v4::proto::LockArgs),
    LockTest(crate::v4::proto::LockTestArgs),
    LockUnlock(crate::v4::proto::LockUnlockArgs),
    Empty,
    Name(String),
    Number(u32),
    Client(u64),
    DelegPurge,
    Handle(Vec<u8>),
    Session([u8; 16]),
    Bind([u8; 16], u32, bool),
    Sequence([u8; 16], u32, u32, u32, bool),
    Exchange([u8; 8], Vec<u8>, u32, NResult<Protection>),
    SetSsv(Vec<u8>, Vec<u8>),
    Backchannel(u32, NResult<Option<super::callback::Auth>>),
    CreateSession(
        u64,
        u32,
        u32,
        ChannelAttrs,
        ChannelAttrs,
        u32,
        NResult<Option<super::callback::Auth>>,
    ),
    Attributes(Bitmap),
    SetAttr(StateId, Fattr),
    State(StateId),
    States(Vec<StateId>),
    Open(OpenArgs),
    OpenAttr(bool),
    Downgrade(StateId, u32, u32),
    Read(StateId, u64, u32),
    Write(StateId, u64, u32, Vec<u8>),
    Commit,
    ReadDir(u64, [u8; 8], u32, u32, Bitmap),
    DirectoryDelegation,
    WantDelegation(u32, u32, Option<u32>),
    Rename(String, String),
    Create(Option<CreateKind>, String, Fattr),
    Verify(Fattr),
    Reclaim(bool),
    Unsupported,
}
struct OpenArgs {
    seqid: u32,
    client: u64,
    access: u32,
    deny: u32,
    owner: Vec<u8>,
    create: Option<(CreateMode, Fattr)>,
    claim: u32,
    delegation: Option<StateId>,
    name: Option<String>,
}
fn fixed<const N: usize>(d: &mut Decoder<'_>) -> crate::xdr::Result<[u8; N]> {
    let mut value = [0; N];
    value.copy_from_slice(d.read_fixed_opaque(N)?);
    Ok(value)
}
fn fattr(d: &mut Decoder<'_>) -> crate::xdr::Result<Fattr> {
    Ok(Fattr {
        attrmask: Bitmap::decode(d)?,
        attr_vals: d.read_opaque_vec(MAX_ATTRIBUTE_BYTES)?,
    })
}
fn parse(
    d: &mut Decoder<'_>,
    max_io: usize,
    minor_version: u32,
    auth: Option<&super::security::Authenticated<'_>>,
) -> Result<Request, RpcError> {
    let code = d.read_u32()?;
    let mut seqid = None;
    let args = match code {
        7 | 30 | 35 | 36 | 39 if minor_version == 0 => Args::Minor0(minor0::parse(code, d)?),
        7 => {
            d.read_u64()?; // The session supplies the client ID (RFC 8881 §18.5).
            Args::DelegPurge
        }
        3 | 52 => Args::Number(d.read_u32()?),
        4 => {
            seqid = Some(d.read_u32()?);
            Args::State(StateId::decode(d)?)
        }
        5 => {
            d.read_u64()?;
            d.read_u32()?;
            Args::Commit
        }
        6 => {
            let kind = match d.read_u32()? {
                2 => Some(CreateKind::Directory),
                3 => Some(CreateKind::BlockDevice {
                    major: d.read_u32()?,
                    minor: d.read_u32()?,
                }),
                4 => Some(CreateKind::CharacterDevice {
                    major: d.read_u32()?,
                    minor: d.read_u32()?,
                }),
                5 => Some(CreateKind::Symlink(d.read_path(4096)?)),
                6 => Some(CreateKind::Socket),
                7 => Some(CreateKind::Fifo),
                _ => None,
            };
            Args::Create(kind, d.read_name(1024)?, fattr(d)?)
        }
        9 => Args::Attributes(Bitmap::decode(d)?),
        10 | 16 | 23 | 24 | 27 | 31 | 32 => Args::Empty,
        11 | 15 | 28 | 33 => Args::Name(d.read_name(1024)?),
        12 => {
            use crate::v4::proto::{LockArgs, LockOwner, LockType, Locker};
            let lock_type = LockType::from_u32(d.read_u32()?).ok_or(RpcError::GarbageArgs)?;
            let reclaim = d.read_bool()?;
            let offset = d.read_u64()?;
            let length = d.read_u64()?;
            let locker = if d.read_bool()? {
                Locker::New {
                    open_seqid: d.read_u32()?,
                    open_stateid: StateId::decode(d)?,
                    lock_seqid: d.read_u32()?,
                    lock_owner: LockOwner::decode(d)?,
                }
            } else {
                Locker::Existing {
                    lock_stateid: StateId::decode(d)?,
                    lock_seqid: d.read_u32()?,
                }
            };
            Args::Lock(LockArgs {
                lock_type,
                reclaim,
                offset,
                length,
                locker,
            })
        }
        13 => {
            use crate::v4::proto::{LockOwner, LockTestArgs, LockType};
            Args::LockTest(LockTestArgs {
                lock_type: LockType::from_u32(d.read_u32()?).ok_or(RpcError::GarbageArgs)?,
                offset: d.read_u64()?,
                length: d.read_u64()?,
                owner: LockOwner::decode(d)?,
            })
        }
        14 => {
            use crate::v4::proto::{LockType, LockUnlockArgs};
            Args::LockUnlock(LockUnlockArgs {
                lock_type: LockType::from_u32(d.read_u32()?).ok_or(RpcError::GarbageArgs)?,
                seqid: d.read_u32()?,
                lock_stateid: StateId::decode(d)?,
                offset: d.read_u64()?,
                length: d.read_u64()?,
            })
        }
        17 | 37 => Args::Verify(fattr(d)?),
        18 => {
            let seqid = d.read_u32()?;
            let access = d.read_u32()?;
            let deny = d.read_u32()?;
            let client = d.read_u64()?;
            let owner = d.read_opaque_vec(1024)?;
            let create = match d.read_u32()? {
                0 => None,
                1 => Some(match d.read_u32()? {
                    0 => (CreateMode::Unchecked, fattr(d)?),
                    1 => (CreateMode::Guarded, fattr(d)?),
                    2 => (CreateMode::Exclusive(fixed(d)?), Fattr::empty()),
                    3 if minor_version != 0 => (CreateMode::Exclusive(fixed(d)?), fattr(d)?),
                    _ => return Err(RpcError::GarbageArgs),
                }),
                _ => return Err(RpcError::GarbageArgs),
            };
            let claim = d.read_u32()?;
            let mut delegation = None;
            let name = match claim {
                0 | 3 => Some(d.read_name(1024)?),
                1 => {
                    if d.read_u32()? > 2 {
                        return Err(RpcError::GarbageArgs);
                    }
                    None
                }
                2 => {
                    delegation = Some(StateId::decode(d)?);
                    Some(d.read_name(1024)?)
                }
                4 | 6 => None,
                5 => {
                    delegation = Some(StateId::decode(d)?);
                    None
                }
                _ => return Err(RpcError::GarbageArgs),
            };
            Args::Open(OpenArgs {
                seqid,
                client,
                access,
                deny,
                owner,
                create,
                claim,
                delegation,
                name,
            })
        }
        19 => Args::OpenAttr(d.read_bool()?),
        20 if minor_version == 0 => {
            let id = StateId::decode(d)?;
            seqid = Some(d.read_u32()?);
            Args::State(id)
        }
        21 => {
            let state = StateId::decode(d)?;
            seqid = Some(d.read_u32()?);
            Args::Downgrade(state, d.read_u32()?, d.read_u32()?)
        }
        22 => Args::Handle(d.read_opaque_vec(128)?),
        25 => Args::Read(StateId::decode(d)?, d.read_u64()?, d.read_u32()?),
        26 => Args::ReadDir(
            d.read_u64()?,
            fixed(d)?,
            d.read_u32()?,
            d.read_u32()?,
            Bitmap::decode(d)?,
        ),
        29 => Args::Rename(d.read_name(1024)?, d.read_name(1024)?),
        34 => Args::SetAttr(StateId::decode(d)?, fattr(d)?),
        38 => Args::Write(
            StateId::decode(d)?,
            d.read_u64()?,
            d.read_u32()?,
            d.read_opaque_vec(max_io)?,
        ),
        40 if minor_version != 0 => {
            Args::Backchannel(d.read_u32()?, delegations::parse_callback(d)?.resolve(auth))
        }
        41 => Args::Bind(fixed(d)?, d.read_u32()?, d.read_bool()?),
        42 => {
            let verifier = fixed(d)?;
            let owner = d.read_opaque_vec(1024)?;
            let flags = d.read_u32()?;
            let protection = match d.read_u32()? {
                0 => Ok(Protection::Plain),
                1 => {
                    // Protect all required operations. No proxy authority.
                    crate::v4::proto::StateProtectOps::decode(d)?;
                    Ok(Protection::Machine)
                }
                2 => {
                    let params = crate::v4::proto::SsvParameters::decode(d)?;
                    #[cfg(feature = "ssv")]
                    {
                        crate::rpcsec_gss::ssv::negotiate(&params)
                            .map(|info| Protection::Ssv(info, params.handles > 0))
                    }
                    #[cfg(not(feature = "ssv"))]
                    Err(
                        if params.hash_algorithms.is_empty()
                            || params.encryption_algorithms.is_empty()
                            || params.window == 0
                        {
                            Status::Inval
                        } else {
                            Status::HashAlgUnsupported
                        },
                    )
                }
                _ => return Err(RpcError::GarbageArgs),
            };
            let count = d.read_u32()?;
            if count > 1 {
                return Err(RpcError::GarbageArgs);
            }
            for _ in 0..count {
                d.read_string(1024)?;
                d.read_string(1024)?;
                d.read_i64()?;
                d.read_u32()?;
            }
            Args::Exchange(verifier, owner, flags, protection)
        }
        43 => {
            let client = d.read_u64()?;
            let sequence = d.read_u32()?;
            let flags = d.read_u32()?;
            let fore = ChannelAttrs::decode(d)?;
            let back = ChannelAttrs::decode(d)?;
            let program = d.read_u32()?;
            let callback = delegations::parse_callback(d)?.resolve(auth);
            Args::CreateSession(client, sequence, flags, fore, back, program, callback)
        }
        44 => Args::Session(fixed(d)?),
        8 | 45 => Args::State(StateId::decode(d)?),
        46 if minor_version != 0 => {
            // Consume all GET_DIR_DELEGATION notification preferences.
            // The server currently grants only synchronous recall capability.
            d.read_bool()?;
            Bitmap::decode(d)?;
            crate::v4::NfsTime::decode(d)?;
            crate::v4::NfsTime::decode(d)?;
            Bitmap::decode(d)?;
            Bitmap::decode(d)?;
            Args::DirectoryDelegation
        }
        53 => Args::Sequence(
            fixed(d)?,
            d.read_u32()?,
            d.read_u32()?,
            d.read_u32()?,
            d.read_bool()?,
        ),
        54 => Args::SetSsv(d.read_opaque_vec(1024)?, d.read_opaque_vec(1024)?),
        47..=51 => Args::Pnfs(pnfs::parse(code, d, max_io)?),
        56 if minor_version != 0 => {
            let want = d.read_u32()?;
            let claim = d.read_u32()?;
            let previous = match claim {
                1 => Some(d.read_u32()?),
                4 | 6 => None,
                _ => return Err(RpcError::GarbageArgs),
            };
            Args::WantDelegation(want, claim, previous)
        }
        55 => Args::States(d.read_array::<StateId>(4096)?),
        57 => Args::Client(d.read_u64()?),
        58 => Args::Reclaim(d.read_bool()?),
        59..=71 if minor_version == 2 => Args::Extension(extensions::parse(code, d, max_io)?),
        72..=75 if minor_version == 2 => Args::Xattr(xattr::parse(code, d)?),
        _ => Args::Unsupported,
    };
    Ok(Request {
        code,
        args,
        seqid,
        wire: Vec::new(),
    })
}

// Locate eligible opaque payloads using the normal operation decoder. Offsets
// include the RPC envelope, which the transport passes in the same cursor.
#[cfg(feature = "rdma")]
pub(super) fn rdma_positions(d: &mut Decoder<'_>, max_io: usize) -> Result<Vec<usize>, RpcError> {
    d.read_opaque(1024)?;
    let minor = d.read_u32()?;
    let count = d.read_u32()? as usize;
    if minor > 2 || count > MAX_OPS {
        return Err(RpcError::GarbageArgs);
    }
    let mut positions = Vec::new();
    for _ in 0..count {
        let start = d.position();
        let request = parse(d, max_io, minor, None)?;
        match request.args {
            Args::Write(..) => positions.push(start + 4 + 16 + 8 + 4 + 4),
            Args::Create(Some(CreateKind::Symlink(_)), ..) => positions.push(start + 12),
            Args::Unsupported => return Err(RpcError::GarbageArgs),
            _ => {}
        }
    }
    if !d.is_finished() {
        return Err(RpcError::GarbageArgs);
    }
    Ok(positions)
}

/// Only stateless mutation compounds are eligible for the TCP duplicate cache.
pub(super) fn replayable(args: &[u8], max_io: usize) -> bool {
    let mut d = Decoder::new(args);
    if d.read_opaque(1024).is_err() || !matches!(d.read_u32(), Ok(0)) {
        return false;
    }
    let Ok(count) = d.read_u32() else {
        return false;
    };
    if count as usize > MAX_OPS {
        return false;
    }
    let mut mutation = false;
    for _ in 0..count {
        let Ok(request) = parse(&mut d, max_io, 0, None) else {
            return false;
        };
        match request.code {
            19 => mutation |= matches!(request.args, Args::OpenAttr(true)),
            6 | 11 | 28 | 29 | 34 | 38 => mutation = true,
            3 | 9 | 10 | 15 | 16 | 17 | 22 | 23 | 24 | 31 | 32 | 37 => (),
            _ => return false,
        }
    }
    mutation && d.finish().is_ok()
}

fn response(
    tag: &[u8],
    status: Status,
    results: &[(u32, Status, Vec<u8>)],
) -> Result<Vec<u8>, RpcError> {
    let mut e = Encoder::new();
    e.write_u32(status.as_u32());
    e.write_opaque(tag, 1024)?;
    e.write_u32(results.len() as u32);
    for (code, status, body) in results {
        e.write_u32(*code);
        e.write_u32(status.as_u32());
        e.write_fixed_opaque(body);
    }
    Ok(e.into_bytes())
}
fn single_error(tag: &[u8], code: u32, status: Status) -> Result<Vec<u8>, RpcError> {
    response(tag, status, &[(code, status, Vec::new())])
}
#[cfg(test)]
pub(super) fn dispatch(
    shared: &Shared,
    cred: &Credentials,
    procedure: u32,
    bytes: &[u8],
) -> Result<Vec<u8>, RpcError> {
    dispatch_from(shared, cred, None, procedure, bytes)
}
#[cfg(test)]
pub(super) fn dispatch_from(
    shared: &Shared,
    cred: &Credentials,
    peer: Option<std::net::SocketAddr>,
    procedure: u32,
    bytes: &[u8],
) -> Result<Vec<u8>, RpcError> {
    dispatch_authenticated(shared, cred, peer, procedure, bytes, None)
}
fn reply_budget(requests: &[Request], tag_len: usize, max_io: u32) -> usize {
    requests
        .iter()
        .map(|r| match &r.args {
            Args::Extension(args) => extensions::reply_budget(args, max_io),
            Args::Xattr(args) => xattr::reply_budget(args),
            Args::Lock(_) | Args::LockTest(_) => 1200,
            Args::Pnfs(args) => pnfs::reply_budget(args),
            Args::Read(_, _, n) => (*n).min(max_io) as usize + 32,
            Args::ReadDir(_, _, _, n, _) => (*n).min(max_io) as usize + 32,
            Args::States(states) => states.len() * 4 + 16,
            Args::Attributes(mask) => {
                if acl::ATTRS.iter().any(|attr| mask.contains(*attr)) || mask.contains(24) {
                    MAX_ATTRIBUTE_BYTES + 4096
                } else {
                    4096
                }
            }
            Args::Empty if r.code == 27 => 4120,
            _ => 256,
        })
        .sum::<usize>()
        + tag_len
        + 16
}
pub(super) fn dispatch_authenticated(
    shared: &Shared,
    cred: &Credentials,
    peer: Option<std::net::SocketAddr>,
    procedure: u32,
    bytes: &[u8],
    auth: Option<super::security::Authenticated<'_>>,
) -> Result<Vec<u8>, RpcError> {
    if procedure == 0 {
        return if bytes.is_empty() {
            Ok(Vec::new())
        } else {
            Err(RpcError::GarbageArgs)
        };
    }
    if procedure != 1 {
        return Err(RpcError::ProcedureUnavailable);
    }
    let mut d = Decoder::new(bytes);
    let tag = d.read_opaque(1024)?;
    let minor_version = d.read_u32()?;
    if minor_version > 2 {
        return response(tag, Status::MinorVersionMismatch, &[]);
    }
    let count = d.read_u32()? as usize;
    if count > MAX_OPS {
        return response(
            tag,
            if minor_version == 0 {
                Status::Resource
            } else {
                Status::TooManyOps
            },
            &[],
        );
    }
    let mut requests = Vec::with_capacity(count);
    let mut terminal = false;
    for _ in 0..count {
        let start = d.position();
        let mut request = parse(
            &mut d,
            shared.options.max_io_size as usize,
            minor_version,
            auth.as_ref(),
        )?;
        if minor_version == 0 {
            request.wire = bytes[start..d.position()].to_vec();
            if request.code > 39 {
                request.args = Args::Unsupported;
            }
        }
        terminal = matches!(request.args, Args::Unsupported);
        requests.push(request);
        if terminal {
            break;
        }
    }
    if !terminal {
        d.finish()?;
    }
    if requests.is_empty() {
        return response(tag, Status::Ok, &[]);
    }
    // Only the explicit inter-server COPY source pair may carry a foreign FH.
    // It is never resolved as a local node or usable by ordinary file operations.
    let foreign: Vec<_> = requests.iter().enumerate().filter_map(|(index, request)| {
        if matches!(&request.args, Args::Extension(extensions::Args::Copy(_, _, _, _, _, _, _, servers)) if !servers.is_empty()) {
            requests[..index].iter().rposition(|request| request.code == 32)
                .filter(|save| *save > 0 && requests[*save - 1].code == 22).map(|save| save - 1)
        } else { None }
    }).collect();
    for index in foreign {
        if let Args::Handle(value) = &requests[index].args {
            requests[index].args = Args::ForeignHandle(value.clone());
        }
    }
    let first = &requests[0];
    if minor_version == 0
        && reply_budget(&requests, tag.len(), shared.options.max_io_size) > super::MAX_RECORD_SIZE
    {
        return single_error(tag, first.code, Status::Resource);
    }
    if !(3..=if minor_version == 0 {
        39
    } else if minor_version == 2 {
        75
    } else {
        58
    })
        .contains(&first.code)
    {
        return single_error(tag, 10044, Status::OpIllegal);
    }
    let mut state = shared.v4.lock().map_err(|_| RpcError::SystemError)?;
    state.expire(shared).map_err(|_| RpcError::SystemError)?;
    delegations::poll(&mut state);
    let mut context = Context {
        minor_version,
        // RDMA providers supply per-message addresses, not TCP connection IDs.
        peer: peer.filter(|_| !shared.options.rdma),
        session_id: None,
        gss_service: auth.as_ref().map(|a| a.service),
        gss_mechanism: auth
            .as_ref()
            .and_then(|a| a.mechanism_oid.map(<[u8]>::to_vec)),
        ssv_client: auth.as_ref().and_then(|a| a.ssv_client),
        gss_principal: auth.map(|a| a.principal.to_owned()),
        current_foreign: None,
        saved_foreign: None,
        current: None,
        saved: None,
        client: None,
        current_state: None,
        saved_state: None,
    };
    // SSV is limited to the negotiated state-management operations. It
    // never inherits the initiating principal's filesystem permissions.
    if context.ssv_client.is_some() {
        if minor_version == 0 {
            return single_error(tag, first.code, Status::WrongCred);
        }
        if requests
            .iter()
            .any(|r| !matches!(r.code, 7 | 40..=44 | 53 | 54 | 57))
        {
            return single_error(tag, first.code, Status::WrongCred);
        }
    }
    #[cfg(feature = "ssv")]
    let replay_digest = requests.iter().any(|r| r.code == 54).then(|| {
        use sha2::Digest;
        sha2::Sha256::digest(bytes)
    });
    #[cfg(feature = "ssv")]
    let replay_bytes = replay_digest
        .as_ref()
        .map_or(bytes, |digest| digest.as_slice());
    #[cfg(not(feature = "ssv"))]
    let replay_bytes = bytes;
    let mut slot_key = None;
    if minor_version == 0 {
        context.client = minor0::infer_client(&state, cred, &requests);
    } else if let Args::Sequence(id, sequence, slot, highest, cache) = &first.args {
        let Some(session) = state.sessions.get(id) else {
            return single_error(tag, 53, Status::BadSession);
        };
        if context.ssv_client.is_some_and(|id| id != session.client) {
            return single_error(tag, 53, Status::WrongCred);
        }
        // Enforce binding before replay lookup or lease renewal.
        if let Some(bound) = &session.forechannels
            && context.peer.is_none_or(|peer| !bound.contains(&peer))
        {
            return single_error(tag, 53, Status::ConnNotBoundToSession);
        }
        if *slot >= session.slots.len() as u32 {
            return single_error(tag, 53, Status::BadSlot);
        }
        if *highest >= session.slots.len() as u32 || highest < slot {
            return single_error(tag, 53, Status::BadHighSlot);
        }
        if bytes.len() > session.max_request as usize {
            return single_error(tag, 53, Status::ReqTooBig);
        }
        if count > session.max_operations as usize {
            return single_error(tag, 53, Status::TooManyOps);
        }
        let entry = &session.slots[*slot as usize];
        if *sequence == entry.sequence && !entry.request.is_empty() {
            if replay_bytes != entry.request
                || entry
                    .identity
                    .as_ref()
                    .is_none_or(|id| !id.matches(shared, cred, &context))
            {
                return single_error(tag, 53, Status::SeqFalseRetry);
            }
            let reply = match &entry.reply {
                Some(reply) => Ok(reply.clone()),
                None => Err(RpcError::SystemError),
            };
            let client_id = session.client;
            if let Some(client) = state.clients.get_mut(&client_id) {
                client.renewed = Instant::now();
            }
            return reply;
        }
        if *sequence != entry.sequence.wrapping_add(1) {
            return single_error(tag, 53, Status::SeqMisordered);
        }
        // Bound replies before executing mutations, including their replay copy.
        let budget = reply_budget(&requests, tag.len(), shared.options.max_io_size);
        if budget > session.max_response as usize {
            return single_error(tag, 53, Status::RepTooBig);
        }
        if *cache && budget > session.max_cached as usize {
            return single_error(tag, 53, Status::RepTooBigToCache);
        }
        let client_id = session.client;
        context.client = Some(client_id);
        context.session_id = Some(*id);
        slot_key = Some((*id, *slot, *sequence, *cache));
        if let Some(client) = state.clients.get_mut(&client_id) {
            client.renewed = Instant::now();
        }
    } else {
        if !matches!(first.code, 41..=44 | 57) {
            return single_error(tag, first.code, Status::OpNotInSession);
        }
        if count != 1 {
            return single_error(tag, first.code, Status::NotOnlyOp);
        }
    }
    let mut results: Vec<(u32, Status, Vec<u8>)> = Vec::new();
    let mut status = Status::Ok;
    for (index, request) in requests.iter().enumerate() {
        let mut e = Encoder::new();
        let result = if context.current.is_some_and(|n| referral::moved(shared, n))
            && !matches!(request.code, 9 | 17 | 37)
        {
            Err(Status::Moved)
        } else if minor_version == 0 {
            minor0::execute(shared, cred, &mut state, &mut context, request, &mut e)
        } else if let Args::SetSsv(delta, digest) = &request.args {
            #[cfg(feature = "ssv")]
            {
                let secret = context
                    .client
                    .and_then(|id| state.clients.get(&id))
                    .and_then(|c| c.ssv.as_ref());
                match (secret, &first.args) {
                    (None, _) => Err(Status::Inval),
                    (Some(_), _)
                        if context.gss_service != Some(crate::rpcsec_gss::GssService::Privacy) =>
                    {
                        Err(Status::WrongCred)
                    }
                    (Some(secret), Args::Sequence(id, seq, slot, highest, cache)) => {
                        let sequence = crate::v4::proto::SequenceArgs {
                            session_id: *id,
                            sequence_id: *seq,
                            slot_id: *slot,
                            highest_slot_id: *highest,
                            cache_this: *cache,
                        };
                        let mut response = Encoder::new();
                        response.write_u32(0);
                        response.write_fixed_opaque(&results[0].2);
                        let args = crate::xdr::to_bytes(&sequence)?;
                        secret
                            .accept_update(delta, digest, &args, response.as_slice())
                            .map_err(|_| Status::BadSessionDigest)
                            .and_then(|mac| enc(e.write_opaque(&mac, 1024)))
                    }
                    _ => Err(Status::OpNotInSession),
                }
            }
            #[cfg(not(feature = "ssv"))]
            {
                let _ = (delta, digest);
                Err(Status::Inval)
            }
        } else if request.code == 53 && index != 0 {
            Err(Status::SequencePos)
        } else if (matches!(request.code, 41..=43) && index != 0)
            || (request.code == 44 && index + 1 != requests.len())
        {
            Err(Status::NotOnlyOp)
        } else {
            execute(
                shared,
                cred,
                &mut state,
                &mut context,
                request,
                bytes,
                &mut e,
            )
        };
        status = result.err().unwrap_or(Status::Ok);
        if let Some(peer) = peer {
            let name = match &request.args {
                Args::Name(name) | Args::Create(_, name, _) | Args::Rename(name, _) => {
                    Some(name.as_str())
                }
                Args::Open(args) => args.name.as_deref(),
                _ => None,
            };
            shared.audit(peer, 4, request.code, cred.uid, name, status.as_u32());
        }
        if status != Status::Ok
            && !((matches!(request.code, 12 | 13) && status == Status::Denied)
                || (request.code == 47 && status == Status::TooSmall)
                || (request.code == 35 && status == Status::ClidInUse)
                || (request.code == 60 && status == Status::OffloadNoReqs)
                || (request.code == 34 && !e.as_slice().is_empty()))
        {
            e = Encoder::new();
            // SETATTR returns attrsset even on failure.
            if request.code == 34 {
                e.write_u32(0);
            }
        }
        let code = if matches!(request.args, Args::Unsupported)
            && !(3..=if minor_version == 0 { 39 } else { 58 }).contains(&request.code)
        {
            10044
        } else {
            request.code
        };
        results.push((code, status, e.into_bytes()));
        if status != Status::Ok {
            break;
        }
    }
    let reply = response(tag, status, &results)?;
    // A failed RENEW must not extend an inferred v4.0 client lease.
    // For v4.1+, successful SEQUENCE already renewed the client above.
    if status == Status::Ok
        && let Some(client_id) = context.client
        && let Some(client) = state.clients.get_mut(&client_id)
    {
        client.renewed = Instant::now();
    }
    if let Some((id, slot, sequence, cache)) = slot_key
        && let Some(session) = state.sessions.get_mut(&id)
    {
        let entry = &mut session.slots[slot as usize];
        entry.sequence = sequence;
        entry.identity = Some(ReplayIdentity::new(shared, cred, &context));
        entry.request = replay_bytes.to_vec();
        entry.reply = Some(
            if cache || results.len() == 1 || reply.len() <= session.max_cached as usize {
                reply.clone()
            } else {
                // An uncached retry still returns the original successful SEQUENCE.
                // Only the next operation reports RETRY_UNCACHED_REP (RFC 8881 2.10.6).
                let second = &results[1];
                let status = if matches!(
                    second.1,
                    Status::OpIllegal | Status::NotSupported | Status::BadXdr
                ) {
                    second.1
                } else {
                    Status::RetryUncachedRep
                };
                let mut body = Vec::new();
                if second.0 == 34 {
                    body.extend_from_slice(&0u32.to_be_bytes());
                }
                response(tag, status, &[results[0].clone(), (second.0, status, body)])?
            },
        );
    }
    Ok(reply)
}

fn nf(status: NfsStatus) -> Status {
    match status {
        NfsStatus::Jukebox => Status::Delay,
        NfsStatus::NotSync => Status::NotSame,
        NfsStatus::Nodev | NfsStatus::Remote => Status::Io,
        other => Status::from_u32(other.as_u32()),
    }
}
fn enc<T>(value: crate::xdr::Result<T>) -> NResult<T> {
    value.map_err(|_| Status::ServerFault)
}
fn components(shared: &Shared) -> Vec<&str> {
    shared
        .options
        .export_path
        .split('/')
        .filter(|v| !v.is_empty())
        .collect()
}
fn root(shared: &Shared) -> Node {
    if components(shared).is_empty() {
        Node::Real(shared.fs.root())
    } else {
        Node::Pseudo(0)
    }
}
fn handle(shared: &Shared, node: Node) -> NResult<Vec<u8>> {
    match node {
        Node::Real(id) => shared.handle(id).map_err(nf),
        Node::Pseudo(depth) => {
            let mut e = Encoder::new();
            e.write_u32(0x50534555);
            e.write_fixed_opaque(&shared.verifier);
            e.write_u64(depth as u64);
            Ok(e.into_bytes())
        }
    }
}
fn decode_handle(shared: &Shared, value: &[u8]) -> NResult<Node> {
    if value.len() == 20 && value[..4] == 0x50534555u32.to_be_bytes() {
        if value[4..12] != shared.verifier {
            return Err(Status::FhExpired);
        }
        let depth =
            u64::from_be_bytes(value[12..20].try_into().map_err(|_| Status::BadHandle)?) as usize;
        if shared.view.as_ref().map_or_else(
            || depth >= components(shared).len(),
            |view| !view.valid_dir(depth),
        ) {
            return Err(Status::BadHandle);
        }
        return Ok(Node::Pseudo(depth));
    }
    shared.node(value).map(Node::Real).map_err(|status| {
        // The shared handle registry reports a previous server generation as
        // STALE for v3. v4 advertises volatile handles, which expire instead.
        if status == NfsStatus::Stale {
            Status::FhExpired
        } else {
            nf(status)
        }
    })
}
fn valid_name(name: &str) -> NResult<()> {
    if matches!(name, "." | "..") {
        Err(Status::BadName)
    } else if crate::path::name_bytes(name)
        .map_err(|_| Status::BadName)?
        .len()
        > 255
    {
        Err(Status::NameTooLong)
    } else {
        Ok(())
    }
}
fn lookup(shared: &Shared, cred: &Credentials, node: Node, name: &str) -> NResult<Node> {
    valid_name(name)?;
    match node {
        Node::Real(id) => shared.fs.lookup(id, name, cred).map(Node::Real).map_err(nf),
        Node::Pseudo(depth) => {
            if let Some(view) = &shared.view {
                if let Some(list) = view.child_flavors(depth, name).map_err(nf)?
                    && view.wrong_security(list)
                {
                    return Err(Status::WrongSec);
                }
                let (real, dir) = view.lookup_dir(depth, name).map_err(nf)?;
                return Ok(real.map_or(Node::Pseudo(dir), Node::Real));
            }
            let parts = components(shared);
            if parts.get(depth) != Some(&name) {
                return Err(Status::NoEnt);
            }
            Ok(if depth + 1 == parts.len() {
                Node::Real(shared.fs.root())
            } else {
                Node::Pseudo(depth + 1)
            })
        }
    }
}
fn parent(shared: &Shared, cred: &Credentials, node: Node) -> NResult<Node> {
    match node {
        Node::Pseudo(0) => Err(Status::NoEnt),
        Node::Pseudo(depth) => Ok(Node::Pseudo(match &shared.view {
            Some(v) => v.ancestor(depth).map_err(nf)?,
            None => depth - 1,
        })),
        Node::Real(id) if id == shared.fs.root() => {
            let n = components(shared).len();
            if n == 0 {
                Err(Status::NoEnt)
            } else {
                Ok(Node::Pseudo(n - 1))
            }
        }
        Node::Real(id) => {
            if let Some(view) = &shared.view
                && let Some(dir) = view.parent(id).map_err(nf)?
            {
                return Ok(Node::Pseudo(dir));
            }
            shared.fs.lookup(id, "..", cred).map(Node::Real).map_err(nf)
        }
    }
}
fn attributes(shared: &Shared, cred: &Credentials, node: Node) -> NResult<FileAttr> {
    match node {
        Node::Real(id) => shared.fs.getattr(id, cred).map_err(nf),
        Node::Pseudo(depth) => {
            let mut attr = shared.fs.getattr(shared.fs.root(), cred).map_err(nf)?;
            attr.file_type = FileType::Directory;
            attr.mode = 0o555;
            attr.uid = 0;
            attr.gid = 0;
            attr.size = 0;
            attr.used = 0;
            attr.nlink = 2;
            attr.fsid = u64::MAX;
            attr.fileid = u64::MAX - depth as u64;
            Ok(attr)
        }
    }
}
fn change(attr: &FileAttr) -> u64 {
    (u64::from(attr.ctime.seconds) << 32) | u64::from(attr.ctime.nseconds)
}
fn change_info(e: &mut Encoder, before: u64, after: u64) {
    e.write_bool(false);
    e.write_u64(before);
    e.write_u64(after);
}
fn change_of(shared: &Shared, cred: &Credentials, node: Node) -> NResult<u64> {
    Ok(change(&attributes(shared, cred, node)?))
}
fn bitmap_attrs(bitmap: &Bitmap) -> impl Iterator<Item = u32> + '_ {
    bitmap.words().iter().enumerate().flat_map(|(word, bits)| {
        (0..32).filter_map(move |bit| {
            if bits & (1 << bit) != 0 {
                Some(word as u32 * 32 + bit)
            } else {
                None
            }
        })
    })
}
fn get_attributes(
    shared: &Shared,
    cred: &Credentials,
    node: Node,
    requested: &Bitmap,
    minor_version: u32,
) -> NResult<Fattr> {
    if let Some(attrs) = referral::attrs(shared, node, requested)? {
        return Ok(attrs);
    }
    if requested.contains(48) || requested.contains(54) {
        return Err(Status::Inval);
    }
    get_attributes_inner(
        shared,
        cred,
        node,
        requested,
        attributes(shared, cred, node)?,
        None,
        minor_version,
    )
}
fn wire_type(kind: FileType) -> u32 {
    match kind {
        FileType::Regular => 1,
        FileType::Directory => 2,
        FileType::BlockDevice => 3,
        FileType::CharacterDevice => 4,
        FileType::Symlink => 5,
        FileType::Socket => 6,
        FileType::Fifo => 7,
    }
}
fn get_attributes_inner(
    shared: &Shared,
    cred: &Credentials,
    node: Node,
    requested: &Bitmap,
    attr: FileAttr,
    retained_handle: Option<&[u8]>,
    minor_version: u32,
) -> NResult<Fattr> {
    let mut supported = SUPPORTED.to_vec();
    let mut caps = AclCapabilities::default();
    if matches!(node, Node::Pseudo(_))
        && minor_version != 0
        && shared.fs.supports_exclusive_create()
    {
        supported.push(75);
    }
    if let Node::Real(id) = node {
        if minor_version != 0
            && (requested.contains(0) || requested.contains(75))
            && shared
                .fs
                .supports_exclusive_create_on(id, cred)
                .map_err(nf)?
        {
            supported.push(75);
        }
        if minor_version == 2
            && (requested.contains(0) || requested.contains(82))
            && shared.fs.supports_xattrs(id, cred).map_err(nf)?
        {
            supported.push(82);
        }
        if [0, 12, 13, 58, 59, 75]
            .iter()
            .any(|attr| requested.contains(*attr))
        {
            caps = shared.fs.acl_capabilities(id, cred).map_err(nf)?;
            if attr.is_symlink() && !caps.symlinks {
                caps = AclCapabilities::default();
            }
            supported.extend(
                acl::ATTRS
                    .into_iter()
                    .filter(|attr| caps.supports(*attr, minor_version)),
            );
        }
    }
    if minor_version != 0
        && (shared.options.layout.is_some()
            || shared.pnfs_address.is_some()
            || shared
                .distributed
                .as_ref()
                .is_some_and(|runtime| runtime.is_metadata()))
    {
        supported.extend_from_slice(&[62, 64, 65]);
        if shared
            .options
            .layout
            .as_ref()
            .is_some_and(|p| p.layout_type() == crate::v4::LayoutType::BlockVolume)
        {
            supported.push(63);
        }
    }
    let returned: Vec<_> = bitmap_attrs(requested)
        .filter(|a| supported.contains(a))
        .collect();
    let acls = acl::snapshot(shared, cred, node, &returned, caps, attr.is_dir())?;
    let mut values = Encoder::new();
    let stat = if returned.iter().any(|v| matches!(v, 21..=23 | 42..=44)) {
        Some(
            shared
                .fs
                .fsstat(
                    match node {
                        Node::Real(id) if retained_handle.is_none() => id,
                        _ => shared.fs.root(),
                    },
                    cred,
                )
                .map_err(nf)?,
        )
    } else {
        None
    };
    for id in &returned {
        match *id {
            0 => enc(Bitmap::from_known_attrs(&supported).encode(&mut values))?,
            1 => values.write_u32(match node {
                Node::Real(id) if retained_handle.is_none() => {
                    match shared.fs.named_attr_kind(id, cred).map_err(nf)? {
                        Some(super::NamedAttrKind::Directory) => 8,
                        Some(super::NamedAttrKind::File) => 9,
                        None => wire_type(attr.file_type),
                    }
                }
                _ => wire_type(attr.file_type),
            }),
            2 => {
                let persistent = match node {
                    Node::Real(id) => shared
                        .fs
                        .persistent_handle(if retained_handle.is_some() {
                            shared.fs.root()
                        } else {
                            id
                        })
                        .map_err(nf)?
                        .is_some(),
                    Node::Pseudo(_) => false,
                };
                values.write_u32(if persistent { 0 } else { 2 });
            }
            3 => values.write_u64(change(&attr)),
            4 => values.write_u64(attr.size),
            5 | 6 | 9 | 15 | 17 | 18 | 34 => values.write_bool(true),
            7 => values.write_bool(match node {
                Node::Real(id) if retained_handle.is_none() => {
                    shared.fs.has_named_attributes(id, cred).map_err(nf)?
                }
                _ => false,
            }),
            16 | 26 => values.write_bool(false),
            8 => {
                values.write_u64(attr.fsid);
                values.write_u64(0);
            }
            10 => values.write_u32(LEASE),
            11 => values.write_u32(0),
            12 | 58 | 59 => acl::encode(&mut values, *id, &acls)?,
            13 => values.write_u32(caps.ace_types & 15),
            19 => {
                let value = match retained_handle {
                    Some(value) => value.to_vec(),
                    None => handle(shared, node)?,
                };
                enc(values.write_opaque(&value, 128))?;
            }
            55 if shared.view.is_some() && matches!(node, Node::Real(_)) => {
                let Node::Real(node) = node else {
                    unreachable!()
                };
                let view = shared.view.as_ref().unwrap();
                values.write_u64(if view.parent(node).map_err(nf)?.is_some() {
                    view.fsid(node).map_err(nf)?
                } else {
                    attr.fileid
                });
            }
            20 | 55 => values.write_u64(attr.fileid),
            21 => values.write_u64(stat.as_ref().ok_or(Status::ServerFault)?.available_files),
            22 => values.write_u64(stat.as_ref().ok_or(Status::ServerFault)?.free_files),
            23 => values.write_u64(stat.as_ref().ok_or(Status::ServerFault)?.total_files),
            27 => values.write_u64(i64::MAX as u64),
            28 => values.write_u32(65535),
            29 => values.write_u32(255),
            30 | 31 => values.write_u64(shared.options.max_io_size.into()),
            33 => values.write_u32(attr.mode & 0o7777),
            35 => values.write_u32(attr.nlink),
            36 => enc(values.write_string(&shared.options.owner_name(attr.uid, false), 1024))?,
            37 => enc(values.write_string(&shared.options.owner_name(attr.gid, true), 1024))?,
            41 => {
                values.write_u32(attr.rdev.specdata1);
                values.write_u32(attr.rdev.specdata2);
            }
            42 => values.write_u64(stat.as_ref().ok_or(Status::ServerFault)?.available_bytes),
            43 => values.write_u64(stat.as_ref().ok_or(Status::ServerFault)?.free_bytes),
            44 => values.write_u64(stat.as_ref().ok_or(Status::ServerFault)?.total_bytes),
            45 => values.write_u64(attr.used),
            47 | 51 | 52 | 53 => {
                let t = match id {
                    47 => attr.atime,
                    52 => attr.ctime,
                    53 => attr.mtime,
                    _ => NfsTime {
                        seconds: 0,
                        nseconds: 1,
                    },
                };
                values.write_i64(t.seconds.into());
                values.write_u32(t.nseconds);
            }
            62 | 64 if shared.options.layout.is_some() => {
                values.write_u32(1);
                values.write_u32(
                    shared
                        .options
                        .layout
                        .as_ref()
                        .unwrap()
                        .layout_type()
                        .as_u32(),
                );
            }
            63 => return Err(Status::Inval),
            65 if shared.options.layout.is_some() => {
                values.write_u32(shared.options.layout.as_ref().unwrap().block_size())
            }
            62 | 64 => {
                values.write_u32(2);
                values.write_u32(1);
                values.write_u32(4);
            }
            65 => values.write_u32(
                shared
                    .distributed
                    .as_ref()
                    .map_or(pnfs::STRIPE_UNIT, |runtime| runtime.stripe_unit()),
            ),
            82 => values.write_bool(true),
            75 => {
                let mut allowed = vec![4, 33, 36, 37, 48, 54];
                if caps.create {
                    allowed.extend(
                        acl::ATTRS
                            .into_iter()
                            .filter(|attr| caps.supports(*attr, minor_version)),
                    );
                }
                enc(Bitmap::from_known_attrs(&allowed).encode(&mut values))?;
            }
            _ => return Err(Status::ServerFault),
        }
    }
    if values.as_slice().len() > MAX_ATTRIBUTE_BYTES {
        return Err(Status::Resource);
    }
    Ok(Fattr {
        attrmask: Bitmap::from_known_attrs(&returned),
        attr_vals: values.into_bytes(),
    })
}
fn parse_attributes(
    shared: &Shared,
    cred: &Credentials,
    node: u64,
    create: Option<&CreateKind>,
    attrs: &Fattr,
    minor_version: u32,
) -> NResult<(SetAttr, AclAttributes)> {
    let mut caps = AclCapabilities::default();
    let mut directory = false;
    if acl::ATTRS.iter().any(|id| attrs.attrmask.contains(*id)) {
        caps = shared.fs.acl_capabilities(node, cred).map_err(nf)?;
        if create.is_some() && !caps.create
            || attrs.attrmask.contains(12)
                && (attrs.attrmask.contains(58) || attrs.attrmask.contains(59))
            || acl::ATTRS
                .iter()
                .any(|id| attrs.attrmask.contains(*id) && !caps.supports(*id, minor_version))
        {
            return Err(Status::AttrNotSupp);
        }
        let symlink;
        (directory, symlink) = match create {
            Some(kind) => (
                matches!(kind, CreateKind::Directory),
                matches!(kind, CreateKind::Symlink(_)),
            ),
            None => {
                let attr = shared.fs.getattr(node, cred).map_err(nf)?;
                (attr.is_dir(), attr.is_symlink())
            }
        };
        if symlink && !caps.symlinks {
            return Err(Status::AttrNotSupp);
        }
    }
    let mut acl = AclAttributes::default();
    let mut d = Decoder::new(&attrs.attr_vals);
    let mut set = SetAttr::default();
    for id in bitmap_attrs(&attrs.attrmask) {
        match id {
            4 => set.size = Some(d.read_u64().map_err(|_| Status::BadXdr)?),
            12 | 58 | 59 => acl::decode(&mut d, id, caps, directory, &mut acl)?,
            33 => set.mode = Some(d.read_u32().map_err(|_| Status::BadXdr)?),
            36 | 37 => {
                let owner = d.read_string(1024).map_err(|_| Status::BadXdr)?;
                let id_value = shared.options.owner_id(&owner, id == 37)?;
                if id == 36 {
                    set.uid = Some(id_value);
                } else {
                    set.gid = Some(id_value);
                }
            }
            48 | 54 => {
                let time = match d.read_u32().map_err(|_| Status::BadXdr)? {
                    0 => SetTime::ServerTime,
                    1 => {
                        let seconds = d.read_i64().map_err(|_| Status::BadXdr)?;
                        let nseconds = d.read_u32().map_err(|_| Status::BadXdr)?;
                        if nseconds >= 1_000_000_000 {
                            return Err(Status::Inval);
                        }
                        SetTime::ClientTime(NfsTime {
                            seconds: seconds.try_into().map_err(|_| Status::Inval)?,
                            nseconds,
                        })
                    }
                    _ => return Err(Status::Inval),
                };
                if id == 48 {
                    set.atime = time;
                } else {
                    set.mtime = time;
                }
            }
            _ => {
                return Err(if SUPPORTED.contains(&id) {
                    Status::Inval
                } else {
                    Status::AttrNotSupp
                });
            }
        }
    }
    d.finish().map_err(|_| Status::BadXdr)?;
    acl::to_backend(shared, &mut acl)?;
    Ok((set, acl))
}
fn writable(shared: &Shared, context: &Context) -> NResult<()> {
    if shared.options.read_only || shared.view.is_some() && shared.readonly(context.real()?) {
        Err(Status::ReadOnlyFs)
    } else {
        Ok(())
    }
}
fn allowed(attr: &FileAttr, cred: &Credentials, needed: u32) -> bool {
    if cred.uid == 0 {
        return needed & 1 == 0 || attr.is_dir() || attr.mode & 0o111 != 0;
    }
    let shift = if cred.uid == attr.uid {
        6
    } else if cred.gid == attr.gid || cred.groups.contains(&attr.gid) {
        3
    } else {
        0
    };
    (attr.mode >> shift) & needed == needed
}
fn resolve_state(context: &Context, id: StateId, preserve_sequence: bool) -> NResult<StateId> {
    if id.seqid == 1 && id.other == [0; 12] {
        if context.minor_version == 0 {
            return Err(Status::BadStateId);
        }
        let mut current = context.current_state.ok_or(Status::BadStateId)?;
        if !preserve_sequence {
            current.seqid = 0;
        }
        Ok(current)
    } else {
        Ok(id)
    }
}
fn check_state(
    state: &State,
    context: &Context,
    cred: &Credentials,
    id: StateId,
    node: u64,
    access: u32,
    anonymous: bool,
) -> NResult<StateId> {
    let id = resolve_state(context, id, false)?;
    if anonymous && (id.is_anonymous() || (id.seqid == u32::MAX && id.other == [255; 12])) {
        if state
            .opens
            .values()
            .any(|o| o.node == node && o.deny & access != 0)
        {
            return Err(Status::Locked);
        }
        return Ok(id);
    }
    if let Some(client) = context.client
        && let Some(result) = state
            .delegations
            .file(client, cred.uid, context, node, id, access)
    {
        result?;
        return Ok(id);
    }
    let (open, sequence) = if let Some(lock) = state.lock_states.get(&id.other) {
        locking::validate(state, context, cred, id, Some(node))?;
        (
            state.opens.get(&lock.open).ok_or(Status::BadStateId)?,
            lock.sequence,
        )
    } else {
        let open = state.opens.get(&id.other).ok_or_else(|| {
            if context.minor_version == 0 {
                minor0::missing_state(state, id)
            } else {
                Status::BadStateId
            }
        })?;
        (open, open.sequence)
    };
    if Some(open.client) != context.client
        || !open.identity.matches(cred.uid, context)
        || open.node != node
    {
        return Err(Status::BadStateId);
    }
    if (context.minor_version == 0 || id.seqid != 0) && id.seqid != sequence {
        return Err(if id.seqid < sequence {
            Status::OldStateId
        } else {
            Status::BadStateId
        });
    }
    if open.access & access != access {
        return Err(Status::OpenMode);
    }
    if context.minor_version == 0 && !state.minor0.confirmed_owner(open.client, &open.owner) {
        return Err(Status::BadStateId);
    }
    Ok(id)
}

fn retained_open<'a>(
    state: &'a State,
    context: &Context,
    cred: &Credentials,
    node: u64,
) -> Option<&'a Open> {
    state.opens.values().find(|open| {
        open.node == node
            && Some(open.client) == context.client
            && open.identity.matches(cred.uid, context)
    })
}
fn retained_file(open: &Open) -> NResult<&Arc<dyn OpenedFile>> {
    open.read_file
        .as_ref()
        .or(open.write_file.as_ref())
        .ok_or(Status::BadStateId)
}
fn retained_node(
    state: &State,
    context: &Context,
    cred: &Credentials,
    node: u64,
) -> Option<(Vec<u8>, Arc<dyn OpenedFile>)> {
    if let Some(open) = retained_open(state, context, cred, node) {
        Some((open.wire_handle.clone(), retained_file(open).ok()?.clone()))
    } else {
        state
            .delegations
            .retained_node(context.client?, cred.uid, context, node)
    }
}
fn open_change(
    shared: &Shared,
    cred: &Credentials,
    state: &State,
    context: &Context,
    node: Node,
) -> NResult<u64> {
    match change_of(shared, cred, node) {
        Err(Status::Stale | Status::FhExpired) => {
            let Node::Real(id) = node else {
                return Err(Status::Stale);
            };
            let (_, file) = retained_node(state, context, cred, id).ok_or(Status::Stale)?;
            Ok(change(&file.getattr().map_err(nf)?))
        }
        result => result,
    }
}
fn context_attributes(
    shared: &Shared,
    cred: &Credentials,
    state: &State,
    context: &Context,
    mask: &Bitmap,
) -> NResult<Fattr> {
    let node = context.node()?;
    match get_attributes(shared, cred, node, mask, context.minor_version) {
        Err(Status::Stale | Status::FhExpired) => {
            let Node::Real(id) = node else {
                return Err(Status::Stale);
            };
            let (handle, file) = retained_node(state, context, cred, id).ok_or(Status::Stale)?;
            get_attributes_inner(
                shared,
                cred,
                node,
                mask,
                file.getattr().map_err(nf)?,
                Some(&handle),
                context.minor_version,
            )
        }
        result => result,
    }
}

fn security_flavors(shared: &Shared, e: &mut Encoder, requested: &[u32]) -> NResult<()> {
    let defaults;
    let flavors = if requested.is_empty() {
        defaults = shared.security.as_ref().map_or_else(
            || vec![crate::rpc::AUTH_SYS],
            |security| security.auth_flavors(),
        );
        &defaults[..]
    } else {
        requested
    };
    e.write_u32(flavors.len() as u32);
    for flavor in flavors {
        if *flavor == crate::rpc::AUTH_SYS {
            e.write_u32(*flavor);
        } else {
            e.write_u32(crate::rpcsec_gss::RPCSEC_GSS);
            enc(e.write_opaque(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2], 1024))?;
            e.write_u32(0);
            e.write_u32(*flavor - 390002);
        }
    }
    Ok(())
}

fn node_security(shared: &Shared, node: Node) -> NResult<&[u32]> {
    match (node, &shared.view) {
        (Node::Real(id), Some(view)) => view.node_flavors(id).map_err(nf),
        _ => Ok(&[]),
    }
}

fn access_file(
    shared: &Shared,
    cred: &Credentials,
    state: &State,
    context: &Context,
    id: StateId,
    node: u64,
    access: u32,
) -> NResult<Arc<dyn OpenedFile>> {
    if ordinary_grace(shared, state)? {
        return Err(Status::Grace);
    }
    let id = resolve_state(context, id, false)?;
    if let Some(result) = state.offload.source_file(cred, context, id, node, access) {
        return result;
    }
    if let Some(client) = context.client
        && let Some(result) = state
            .delegations
            .file(client, cred.uid, context, node, id, access)
    {
        return result;
    }
    let id = check_state(state, context, cred, id, node, access, true)?;
    if id.is_anonymous() || (id.seqid == u32::MAX && id.other == [255; 12]) {
        if access == 0 {
            return match shared.fs.open(node, true, false, cred) {
                Err(NfsStatus::Access) => shared.fs.open(node, false, true, cred).map_err(nf),
                result => result.map_err(nf),
            };
        }
        return shared
            .fs
            .open(node, access & 1 != 0, access & 2 != 0, cred)
            .map_err(nf);
    }
    let key = state
        .lock_states
        .get(&id.other)
        .map_or(id.other, |lock| lock.open);
    let open = state.opens.get(&key).ok_or(Status::BadStateId)?;
    let file = if access & 2 != 0 {
        open.write_file.as_ref()
    } else if access == 0 {
        open.read_file.as_ref().or(open.write_file.as_ref())
    } else {
        open.read_file.as_ref()
    };
    file.cloned().ok_or(Status::OpenMode)
}

pub(super) fn has_backchannel(shared: &Shared, peer: std::net::SocketAddr) -> bool {
    shared.v4.lock().is_ok_and(|state| {
        state
            .delegations
            .has_backchannel(peer, &state.sessions, &state.clients)
    })
}
pub(super) fn disconnect_peer(shared: &Shared, peer: std::net::SocketAddr) {
    if let Ok(mut state) = shared.v4.lock() {
        state.delegations.disconnect(peer);
        for session in state.sessions.values_mut() {
            if let Some(bound) = &mut session.forechannels {
                bound.remove(&peer);
            }
        }
    }
}
pub(super) fn offload_tick(shared: &Shared) {
    offload::tick(shared);
}
pub(super) fn offload_shutdown(shared: &Shared) {
    offload::shutdown(shared);
}
pub(super) fn pnfs_tick(shared: &Shared) {
    if let Ok(mut state) = shared.v4.lock() {
        // Lease expiry must also release locks when the surviving traffic is
        // NLM-only. Fence data servers before withdrawing their authorities.
        {
            let Ok(_transaction) = pnfs::transaction(shared) else {
                return;
            };
            if state.expire(shared).is_err() || pnfs::synchronize(shared, &mut state).is_err() {
                return;
            }
        }
        delegations::poll(&mut state);
        pnfs::tick(shared, &mut state);
    }
}

pub(super) fn in_grace(shared: &Shared) -> bool {
    shared
        .v4
        .lock()
        .map_or(true, |state| state.recovery.in_grace())
}
fn ordinary_grace(shared: &Shared, state: &State) -> NResult<bool> {
    Ok(state.recovery.in_grace()
        || shared
            .nlm
            .lock()
            .map_err(|_| Status::ServerFault)?
            .in_grace())
}

pub(super) fn recall_for_other_protocol(shared: &Shared) -> bool {
    if !shared.options.delegations {
        return false;
    }
    match shared.v4.lock() {
        Ok(mut state) => delegations::recall_external(shared, &mut state, false).is_err(),
        Err(_) => true,
    }
}

/// Ask all file and directory clients to flush and return cached authority
/// before changing the export or its authentication/authorization rules.
pub(super) fn can_reload(shared: &Shared, affected: impl Fn(u64) -> bool + Copy) -> bool {
    shared.v4.lock().is_ok_and(|mut state| {
        (!shared.options.delegations
            || delegations::recall_external(shared, &mut state, true).is_ok())
            && !state.offload.busy(affected)
            && !state.pnfs.busy(affected)
            && !state.opens.values().any(|o| affected(o.node))
    })
}

/// Keep the delegation check and the v3 operation in the same critical
/// section. Otherwise v4 could grant a delegation after the check but
/// before a pending v3 mutation becomes visible.
pub(super) fn v3_guard(
    shared: &Shared,
    procedure: u32,
) -> Result<Option<std::sync::MutexGuard<'_, State>>, ()> {
    if !shared.options.delegations || !(1..=21).contains(&procedure) {
        return Ok(None);
    }
    let mut state = shared.v4.lock().map_err(|_| ())?;
    delegations::recall_external(shared, &mut state, matches!(procedure, 2 | 8..=15))
        .map_err(|_| ())?;
    Ok(Some(state))
}

fn execute(
    shared: &Shared,
    cred: &Credentials,
    state: &mut State,
    context: &mut Context,
    request: &Request,
    wire: &[u8],
    e: &mut Encoder,
) -> NResult<()> {
    let _transaction = pnfs::transaction(shared)?;
    let result = execute_inner(shared, cred, state, context, request, wire, e);
    let synchronized = pnfs::synchronize(shared, state);
    result.and(synchronized)
}
fn execute_inner(
    shared: &Shared,
    cred: &Credentials,
    state: &mut State,
    context: &mut Context,
    request: &Request,
    wire: &[u8],
    e: &mut Encoder,
) -> NResult<()> {
    if let Some(result) = pnfs::data_operation(shared, cred, state, context, request, e) {
        return result;
    }
    delegations::gate(shared, cred, state, context, request)?;
    if ordinary_grace(shared, state)?
        && matches!(
            request.code,
            5 | 6 | 11 | 25 | 28 | 29 | 34 | 38 | 46 | 59 | 60 | 62 | 67 | 70 | 71 | 73 | 75
        )
    {
        return Err(Status::Grace);
    }
    match &request.args {
        Args::WantDelegation(want, claim, previous) => {
            return delegations::want(shared, cred, state, context, (*want, *claim, *previous), e);
        }
        Args::OpenAttr(create) => {
            let Node::Real(id) = context.node()? else {
                return Err(Status::NotSupported);
            };
            if shared.fs.named_attr_kind(id, cred).map_err(nf)?.is_some() {
                return Err(Status::WrongType);
            }
            let directory = match shared.fs.open_attr(id, false, cred) {
                Err(NfsStatus::NoEnt) if *create => {
                    writable(shared, context)?;
                    if ordinary_grace(shared, state)? {
                        return Err(Status::Grace);
                    }
                    shared.fs.open_attr(id, true, cred).map_err(nf)?
                }
                result => result.map_err(nf)?,
            };
            context.current = Some(Node::Real(directory));
            context.current_state = None;
        }
        Args::DirectoryDelegation => {
            return delegations::directory(shared, cred, state, context, e);
        }
        Args::Pnfs(args) => return pnfs::execute(shared, cred, state, context, args, e),
        Args::Extension(args) => return extensions::execute(shared, cred, state, context, args, e),
        Args::Xattr(args) => return xattr::execute(shared, cred, context, args, e),
        Args::Lock(args) => return locking::lock(shared, cred, state, context, args, e),
        Args::LockTest(args) => return locking::test(shared, cred, state, context, args, e),
        Args::LockUnlock(args) => return locking::unlock(shared, cred, state, context, args, e),
        Args::DelegPurge => {
            let id = context.client.ok_or(Status::OpNotInSession)?;
            let client = state.clients.get(&id).ok_or(Status::BadSession)?;
            if !client.authorizes(id, cred, context) {
                return Err(Status::WrongCred);
            }
            // Only unreclaimed grants are purged. No such grants persist.
        }
        // RFC 8881 §18.47.3: this operation requires a negotiated SSV.
        Args::SetSsv(..) => return Err(Status::Inval),
        Args::Exchange(verifier, owner, flags, protection) => {
            let protection = protection.as_ref().map_err(|s| *s)?;
            let machine = !matches!(protection, Protection::Plain);
            #[cfg(feature = "ssv")]
            let ssv = match protection {
                Protection::Ssv(info, _) => Some(crate::rpcsec_gss::ssv::Secret::new(info.window)),
                _ => None,
            };
            #[cfg(feature = "ssv")]
            let wants_ssv = ssv.is_some();
            #[cfg(not(feature = "ssv"))]
            let wants_ssv = false;
            if wants_ssv
                && shared.security.as_ref().is_none_or(|s| {
                    !s.services()
                        .contains(&crate::rpcsec_gss::GssService::Privacy)
                })
            {
                return Err(Status::Inval);
            }
            if machine && shared.options.rdma {
                return Err(Status::Inval);
            }
            let machine_mechanism = if machine {
                Some(context.machine_mechanism().ok_or(Status::Inval)?.to_vec())
            } else {
                None
            };
            if owner.is_empty() {
                return Err(Status::Inval);
            }
            if flags & !0x4007_0103 != 0 {
                return Err(Status::Inval);
            }
            let existing = state
                .clients
                .iter()
                .filter(|(_, c)| c.minor_version != 0 && c.owner == *owner)
                .min_by_key(|(_, c)| (c.verifier != *verifier, c.create_reply.is_empty()))
                .map(|(id, _)| *id);
            let mut confirmed = false;
            let id = if let Some(id) = existing {
                let client = &state.clients[&id];
                if client.uses_ssv() != wants_ssv
                    || if context.ssv_client.is_some() {
                        !wants_ssv || context.ssv_client != Some(id) || client.verifier != *verifier
                    } else {
                        client.machine_mechanism != machine_mechanism
                            || !client.managed_by(cred, context)
                    }
                {
                    return Err(Status::ClidInUse);
                }
                if client.verifier == *verifier {
                    confirmed = !client.create_reply.is_empty();
                    id
                } else {
                    if flags & 0x4000_0000 != 0 {
                        return Err(Status::NotSame);
                    }
                    // A new verifier remains unconfirmed until CREATE_SESSION.
                    // Merely exchanging identities must not revoke live locks.
                    state.reserve_client_slot(shared)?;
                    let id = state.allocate();
                    state.clients.insert(
                        id,
                        Client {
                            minor_version: context.minor_version,
                            owner: owner.clone(),
                            verifier: *verifier,
                            uid: cred.uid,
                            principal: context.gss_principal.clone(),
                            service: context.gss_service,
                            machine_mechanism,
                            #[cfg(feature = "ssv")]
                            ssv,
                            create_sequence: 0,
                            create_identity: None,
                            create_request: Vec::new(),
                            create_reply: Vec::new(),
                            renewed: Instant::now(),
                            reclaimed: false,
                        },
                    );
                    id
                }
            } else {
                if context.ssv_client.is_some() {
                    return Err(Status::ClidInUse);
                }
                if flags & 0x4000_0000 != 0 {
                    return Err(Status::NoEnt);
                }
                state.reserve_client_slot(shared)?;
                let id = state.allocate();
                state.clients.insert(
                    id,
                    Client {
                        minor_version: context.minor_version,
                        owner: owner.clone(),
                        verifier: *verifier,
                        uid: cred.uid,
                        principal: context.gss_principal.clone(),
                        service: context.gss_service,
                        machine_mechanism,
                        #[cfg(feature = "ssv")]
                        ssv,
                        create_sequence: 0,
                        create_identity: None,
                        create_request: Vec::new(),
                        create_reply: Vec::new(),
                        renewed: Instant::now(),
                        reclaimed: false,
                    },
                );
                id
            };
            let client = state.clients.get_mut(&id).ok_or(Status::ServerFault)?;
            client.renewed = Instant::now();
            e.write_u64(id);
            e.write_u32(client.create_sequence.wrapping_add(1));
            e.write_u32(
                (if let Some(runtime) = &shared.distributed {
                    if runtime.is_data() {
                        0x0004_0000
                    } else {
                        0x0002_0000
                    }
                } else if shared.options.layout.is_some() {
                    0x0002_0000
                } else if shared.pnfs_address.is_some() {
                    0x0006_0000
                } else {
                    0x0001_0000
                }) | if confirmed { 0x8000_0000 } else { 0 },
            );
            match protection {
                Protection::Plain => e.write_u32(0),
                Protection::Machine => {
                    e.write_u32(1);
                    enc(crate::v4::proto::StateProtectOps::machine_credentials().encode(e))?;
                }
                #[cfg(feature = "ssv")]
                Protection::Ssv(info, want_handle) => {
                    let secret = client.ssv.as_ref().ok_or(Status::ServerFault)?;
                    if secret.window().map_err(|_| Status::ServerFault)? != info.window {
                        return Err(Status::NotSame);
                    }
                    e.write_u32(2);
                    enc(info.ops.encode(e))?;
                    for value in [
                        info.hash_algorithm,
                        info.encryption_algorithm,
                        info.length,
                        info.window,
                        u32::from(*want_handle),
                    ] {
                        e.write_u32(value);
                    }
                    if *want_handle {
                        let service = shared.security.as_deref().ok_or(Status::Inval)?;
                        let principal = client.principal.as_deref().ok_or(Status::Inval)?;
                        let handle = service.ssv_handle(id, secret, principal, cred)?;
                        enc(e.write_opaque(&handle, 380))?;
                    }
                }
            }
            e.write_u64(0); // one server within this durable server-owner major identity
            enc(e.write_opaque(&state.server_identity, 1024))?;
            enc(e.write_opaque(&state.server_identity, 1024))?;
            e.write_u32(0); // no implementation identifiers
        }
        Args::Backchannel(program, offered) => {
            let id = context.session_id.ok_or(Status::OpNotInSession)?;
            let session = state.sessions.get_mut(&id).ok_or(Status::BadSession)?;
            if *program == 0 {
                return Err(Status::Inval);
            }
            if state
                .clients
                .get(&session.client)
                .is_none_or(|client| !client.authorizes(session.client, cred, context))
            {
                return Err(Status::WrongCred);
            }
            let (_, old) = session.callback.as_ref().ok_or(Status::NotSupported)?;
            let mut auth = offered.clone()?.unwrap_or_else(|| old.clone());
            // Expiration of the last context must not silently switch a
            // previously protected channel to a plaintext fallback.
            if !old.gss.is_empty() && auth.gss.is_empty() {
                return Err(Status::WrongCred);
            }
            if !auth.add_contexts(old) {
                return Err(Status::Resource);
            }
            state.delegations.update(&id, *program, &auth);
            session.callback = Some((*program, auth));
        }
        Args::CreateSession(client_id, sequence, flags, requested, back, program, callback) => {
            let client = state.clients.get(client_id).ok_or(Status::StaleClientId)?;
            if client.minor_version == 0 {
                return Err(Status::StaleClientId);
            }
            let bootstrap =
                client.create_reply.is_empty() || (*sequence == 1 && client.create_sequence == 1);
            if !(if bootstrap {
                client.managed_by(cred, context)
            } else {
                client.authorizes(*client_id, cred, context)
            }) {
                return Err(Status::WrongCred);
            }
            if *sequence == client.create_sequence && !client.create_reply.is_empty() {
                if client.create_request != wire
                    || client
                        .create_identity
                        .as_ref()
                        .is_none_or(|id| !id.matches(shared, cred, context))
                {
                    return Err(Status::SeqFalseRetry);
                }
                e.write_fixed_opaque(&client.create_reply);
                return Ok(());
            }
            if *sequence != client.create_sequence.wrapping_add(1) {
                return Err(Status::SeqMisordered);
            }
            if flags & !7 != 0 || !requested.rdma_ird.is_empty() {
                return Err(Status::Inval);
            }
            let callback = callback.clone()?;
            let forechannels = if client.machine_mechanism.is_some() {
                Some(std::collections::HashSet::from([context
                    .peer
                    .ok_or(Status::WrongCred)?]))
            } else {
                None
            };
            let displaced: std::collections::HashSet<_> = if client.create_reply.is_empty() {
                state
                    .clients
                    .iter()
                    .filter(|(id, other)| {
                        **id != *client_id
                            && other.minor_version != 0
                            && other.owner == client.owner
                            && other.managed_by(cred, context)
                    })
                    .map(|(id, _)| *id)
                    .collect()
            } else {
                Default::default()
            };
            if state
                .sessions
                .values()
                .filter(|session| !displaced.contains(&session.client))
                .count()
                >= MAX_SESSIONS
            {
                return Err(Status::Resource);
            }
            let limit = shared.options.max_io_size.saturating_add(64 * 1024);
            let fore = ChannelAttrs {
                header_pad_size: 0,
                max_request_size: requested.max_request_size.min(limit),
                max_response_size: requested.max_response_size.min(limit),
                max_response_size_cached: requested
                    .max_response_size_cached
                    .min(limit)
                    .min(requested.max_response_size),
                max_operations: requested.max_operations.min(MAX_OPS as u32),
                max_requests: requested.max_requests.min(MAX_SLOTS),
                rdma_ird: Vec::new(),
            };
            if fore.max_request_size < 256
                || fore.max_response_size < 256
                || fore.max_operations < 2
                || fore.max_requests == 0
            {
                return Err(Status::TooSmall);
            }
            let id = loop {
                let mut candidate = [0; 16];
                getrandom::fill(&mut candidate).map_err(|_| Status::ServerFault)?;
                if !state.sessions.contains_key(&candidate) {
                    break candidate;
                }
            };
            state.release_clients(shared, &displaced)?;
            let callback_supported = back.max_requests > 0
                && back.max_operations >= 2
                && back.max_request_size >= 256
                && back.max_response_size >= 128
                && *program != 0;
            let session_callback = if callback_supported {
                callback.clone().map(|auth| (*program, auth))
            } else {
                None
            };
            let has_backchannel = flags & 2 != 0
                && callback_supported
                && state.delegations.register(
                    id,
                    *client_id,
                    context.minor_version,
                    context.peer,
                    *program,
                    callback.clone(),
                );
            e.write_fixed_opaque(&id);
            e.write_u32(*sequence);
            e.write_u32(if has_backchannel { 2 } else { 0 });
            enc(fore.encode(e))?;
            // Backchannel requests use one bounded callback slot.
            let disabled = ChannelAttrs {
                header_pad_size: 0,
                max_request_size: back.max_request_size.min(limit),
                max_response_size: back.max_response_size.min(limit),
                max_response_size_cached: 0,
                max_operations: back.max_operations.min(MAX_OPS as u32),
                max_requests: back.max_requests.min(1),
                rdma_ird: Vec::new(),
            };
            enc(disabled.encode(e))?;
            state.sessions.insert(
                id,
                Session {
                    client: *client_id,
                    minor_version: context.minor_version,
                    forechannels,
                    slots: (0..fore.max_requests).map(|_| Slot::default()).collect(),
                    max_request: fore.max_request_size,
                    max_response: fore.max_response_size,
                    max_cached: fore.max_response_size_cached,
                    max_operations: fore.max_operations,
                    callback: session_callback,
                },
            );
            let client = state
                .clients
                .get_mut(client_id)
                .ok_or(Status::ServerFault)?;
            client.create_sequence = *sequence;
            client.create_identity = Some(ReplayIdentity::new(shared, cred, context));
            client.create_request = wire.to_vec();
            client.create_reply = e.as_slice().to_vec();
            client.renewed = Instant::now();
        }
        Args::Sequence(id, sequence, slot, _, _) => {
            let session = state.sessions.get(id).ok_or(Status::BadSession)?;
            e.write_fixed_opaque(id);
            e.write_u32(*sequence);
            e.write_u32(*slot);
            e.write_u32(session.slots.len() as u32 - 1);
            e.write_u32(session.slots.len() as u32 - 1);
            e.write_u32(state.delegations.flags(session.client, id));
        }
        Args::Bind(id, direction, rdma) => {
            if *rdma {
                return Err(Status::NotSupported);
            }
            if !matches!(direction, 1 | 2 | 3 | 7) {
                return Err(Status::NotSupported);
            }
            let session = state.sessions.get_mut(id).ok_or(Status::BadSession)?;
            if state
                .clients
                .get(&session.client)
                .is_none_or(|c| !c.authorizes(session.client, cred, context))
            {
                return Err(Status::WrongCred);
            }
            let bound = if matches!(direction, 2 | 3 | 7)
                && let Some(peer) = context.peer
            {
                state.delegations.bind(shared, id, peer)?
                    || session.callback.as_ref().is_some_and(|(program, auth)| {
                        state.delegations.register(
                            *id,
                            session.client,
                            session.minor_version,
                            Some(peer),
                            *program,
                            Some(auth.clone()),
                        )
                    })
            } else {
                false
            };
            if matches!(direction, 2 | 7) && !bound {
                return Err(Status::NotSupported);
            }
            if *direction != 2
                && let Some(peers) = &mut session.forechannels
            {
                peers.insert(context.peer.ok_or(Status::WrongCred)?);
            }
            e.write_fixed_opaque(id);
            e.write_u32(if bound {
                if *direction == 2 { 2 } else { 3 }
            } else {
                1
            });
            e.write_bool(false);
        }
        Args::Session(id) => {
            let session = state.sessions.get(id).ok_or(Status::BadSession)?;
            if state
                .clients
                .get(&session.client)
                .is_none_or(|c| !c.authorizes(session.client, cred, context))
            {
                return Err(Status::WrongCred);
            }
            state.sessions.remove(id);
            state.delegations.remove_session(id);
        }
        Args::Client(id) => {
            let client = state.clients.get(id).ok_or(Status::StaleClientId)?;
            if client.minor_version == 0 {
                return Err(Status::StaleClientId);
            }
            if !client.authorizes(*id, cred, context) {
                return Err(Status::WrongCred);
            }
            if state.has_client_state(*id) {
                return Err(Status::ClientIdBusy);
            }
            state
                .recovery
                .forget(shared.recovery.as_deref(), &[recovery::Key::from(client)])?;
            state.clients.remove(id);
        }
        Args::Reclaim(one_fs) => {
            if *one_fs {
                context.node()?;
            }
            let client = state
                .clients
                .get_mut(&context.client.ok_or(Status::OpNotInSession)?)
                .ok_or(Status::StaleClientId)?;
            if !client.managed_by(cred, context) {
                return Err(Status::WrongCred);
            }
            if client.reclaimed && !one_fs {
                return Err(Status::CompleteAlready);
            }
            // This server exports one filesystem; completion for that
            // filesystem also completes all reclaimable state here.
            state
                .recovery
                .complete(shared.recovery.as_deref(), recovery::Key::from(&*client))?;
            client.reclaimed = true;
        }
        Args::ForeignHandle(value) => {
            context.current = None;
            context.current_state = None;
            context.current_foreign = Some(value.clone());
        }
        Args::Handle(value) => {
            context.current_foreign = None;
            let retained = state
                .opens
                .values()
                .find(|open| {
                    open.wire_handle == *value
                        && Some(open.client) == context.client
                        && open.identity.matches(cred.uid, context)
                })
                .and_then(|open| {
                    retained_file(open)
                        .ok()
                        .map(|file| (open.node, file.clone()))
                })
                .or_else(|| {
                    state
                        .delegations
                        .retained(context.client?, cred.uid, context, value)
                });
            let node = match decode_handle(shared, value) {
                Ok(node) => node,
                Err(error) => match &retained {
                    Some((node, _)) => Node::Real(*node),
                    None => return Err(error),
                },
            };
            if let Node::Real(id) = node {
                shared.check_node(id).map_err(nf)?;
            }
            if !referral::moved(shared, node)
                && let Err(error) = attributes(shared, cred, node)
            {
                if let Some((_, file)) = &retained {
                    file.getattr().map_err(nf)?;
                } else {
                    return Err(error);
                }
            }
            context.current = Some(node);
        }
        Args::Attributes(mask) => {
            enc(context_attributes(shared, cred, state, context, mask)?.encode(e))?
        }
        Args::Name(name) if request.code == 15 => {
            context.current = Some(lookup(shared, cred, context.node()?, name)?);
        }
        Args::Name(name) if request.code == 33 => {
            let node = context.node()?;
            valid_name(name)?;
            let child = match (node, &shared.view) {
                (Node::Pseudo(dir), Some(view)) => view.child_flavors(dir, name).map_err(nf)?,
                _ => None,
            };
            let flavors = match child {
                Some(list) => list,
                None => node_security(shared, lookup(shared, cred, node, name)?)?,
            };
            security_flavors(shared, e, flavors)?;
            if context.minor_version != 0 {
                context.current = None;
            }
        }
        Args::Number(style) if request.code == 52 => {
            let node = context.node()?;
            let target = match style {
                0 => node,
                1 => parent(shared, cred, node)?,
                _ => return Err(Status::Inval),
            };
            security_flavors(shared, e, node_security(shared, target)?)?;
            context.current = None;
        }
        Args::Number(access) => {
            let mask = if context.minor_version == 2 {
                63 | xattr::ACCESS_MASK
            } else {
                63
            };
            if access & !mask != 0 {
                return Err(Status::Inval);
            }
            let attr = attributes(shared, cred, context.node()?)?;
            let mut supported = if attr.is_dir() { 31 } else { 45 };
            supported &= access;
            let mut granted = 0;
            let modify = if attr.is_dir() { 3 } else { 2 };
            for (bit, mode) in [(1, 4), (2, 1), (4, modify), (8, modify), (16, 3), (32, 1)] {
                if supported & bit != 0
                    && match context.node()? {
                        Node::Real(id) => shared.fs.check_access(id, cred, mode).is_ok(),
                        Node::Pseudo(_) => allowed(&attr, cred, mode),
                    }
                    && (!(matches!(context.node()?, Node::Pseudo(_))
                        || context.real().is_ok_and(|id| shared.readonly(id)))
                        || bit & 28 == 0)
                {
                    granted |= bit;
                }
            }
            let (xa_supported, xa_granted) = xattr::access(shared, cred, context, *access)?;
            supported |= xa_supported;
            granted |= xa_granted;
            e.write_u32(supported);
            e.write_u32(granted);
        }
        Args::Open(args) => {
            let client = context.client.ok_or(Status::OpNotInSession)?;
            let access = args.access & 3;
            if access == 0
                || args.deny > 3
                || args.access & !0x0003_ff03 != 0
                || !matches!(
                    args.access & 0xff00,
                    0 | 0x100 | 0x200 | 0x300 | 0x400 | 0x500
                )
            {
                return Err(Status::Inval);
            }
            if access & 2 != 0 || args.create.is_some() {
                writable(shared, context)?;
            }
            if args.claim == 1 {
                state
                    .recovery
                    .check_reclaim(state.clients.get(&client).ok_or(Status::StaleClientId)?)?;
            } else if ordinary_grace(shared, state)? {
                return Err(Status::Grace);
            }
            if !matches!(args.claim, 0 | 1 | 2 | 4 | 5) {
                return Err(Status::NotSupported);
            }
            if args.claim != 0 && args.create.is_some() {
                return Err(Status::Inval);
            }
            if state.opens.len() >= MAX_OPENS {
                return Err(Status::Resource);
            }
            let directory = context.node()?;
            let before = open_change(shared, cred, state, context, directory)?;
            let mut applied = Bitmap::empty();
            state.recovery.grant(
                shared.recovery.as_deref(),
                state.clients.get(&client).ok_or(Status::StaleClientId)?,
            )?;
            let mut newly_created = false;
            let mut opened = None;
            let node = if matches!(args.claim, 1 | 4 | 5) {
                context.real()?
            } else {
                let name = args.name.as_deref().ok_or(Status::BadName)?;
                valid_name(name)?;
                if let Some((mode, attrs)) = &args.create {
                    let dir = context.real()?;
                    let (mut set, mut acl) = parse_attributes(
                        shared,
                        cred,
                        dir,
                        Some(&CreateKind::File),
                        attrs,
                        context.minor_version,
                    )?;
                    applied = attrs.attrmask.clone();
                    // Check existing permissions and reservations before an
                    // UNCHECKED create is allowed to truncate.
                    match shared.fs.lookup(dir, name, cred) {
                        Ok(existing) => {
                            let attr = shared.fs.getattr(existing, cred).map_err(nf)?;
                            if !attr.is_file() {
                                return Err(if attr.is_symlink() {
                                    Status::Symlink
                                } else {
                                    Status::IsDir
                                });
                            }
                            let needed = (if access & 1 != 0 { 4 } else { 0 })
                                | (if access & 2 != 0 { 2 } else { 0 });
                            shared.fs.check_access(existing, cred, needed).map_err(nf)?;
                            for open in state.opens.values().filter(|o| o.node == existing) {
                                if open.client == client && open.owner == args.owner {
                                    if !open.identity.matches(cred.uid, context) {
                                        return Err(Status::WrongCred);
                                    }
                                } else if open.deny & access != 0 || args.deny & open.access != 0 {
                                    return Err(Status::ShareDenied);
                                }
                            }
                            if *mode == CreateMode::Unchecked {
                                // RFC 8881 §18.16.3: only size=0 applies to an
                                // existing file. Never replace its ACL or mode.
                                (set, applied) = if set.size == Some(0) {
                                    (SetAttr::size(0), Bitmap::from_known_attrs(&[4]))
                                } else {
                                    (SetAttr::default(), Bitmap::empty())
                                };
                                acl = AclAttributes::default();
                            }
                        }
                        Err(NfsStatus::NoEnt) => {
                            newly_created = true;
                        }
                        Err(error) => return Err(nf(error)),
                    }
                    let (id, file) = shared
                        .fs
                        .create_open_with_acl_attributes(
                            dir,
                            name,
                            &set,
                            if newly_created && *mode == CreateMode::Unchecked {
                                CreateMode::Guarded
                            } else {
                                *mode
                            },
                            access & 1 != 0,
                            access & 2 != 0,
                            &acl,
                            cred,
                        )
                        .map_err(nf)?;
                    opened = Some(file);
                    id
                } else {
                    match lookup(shared, cred, directory, name)? {
                        Node::Real(id) => id,
                        _ => return Err(Status::IsDir),
                    }
                }
            };
            if let Some(id) = args.delegation {
                let id = resolve_state(context, id, false)?;
                opened = Some(
                    state
                        .delegations
                        .file(client, cred.uid, context, node, id, access)
                        .ok_or(Status::BadStateId)??,
                );
            }
            let attr = match &opened {
                Some(file) => file.getattr().map_err(nf)?,
                None => shared.fs.getattr(node, cred).map_err(nf)?,
            };
            if !attr.is_file() {
                return Err(if attr.is_symlink() {
                    Status::Symlink
                } else {
                    Status::IsDir
                });
            }
            if state.opens.values().any(|o| {
                o.node == node
                    && (o.client != client || o.owner != args.owner)
                    && (o.deny & access != 0 || args.deny & o.access != 0)
            }) {
                return Err(Status::ShareDenied);
            }
            let file = match opened {
                Some(file) => file,
                None => shared
                    .fs
                    .open(node, access & 1 != 0, access & 2 != 0, cred)
                    .map_err(nf)?,
            };
            let existing = state
                .opens
                .iter()
                .find(|(_, o)| o.node == node && o.client == client && o.owner == args.owner)
                .map(|(key, _)| *key);
            let wire_handle = match retained_node(state, context, cred, node) {
                Some((handle, _)) => handle,
                None => shared.handle(node).map_err(nf)?,
            };
            let other = if let Some(key) = existing {
                let open = state.opens.get_mut(&key).ok_or(Status::ServerFault)?;
                if !open.identity.matches(cred.uid, context) {
                    return Err(Status::WrongCred);
                }
                if access & 1 != 0 {
                    open.read_file = Some(file.clone());
                }
                if access & 2 != 0 {
                    open.write_file = Some(file.clone());
                }
                open.access |= access;
                open.deny |= args.deny;
                open.sequence = open.sequence.wrapping_add(1).max(1);
                key
            } else {
                let key = loop {
                    let mut candidate = [0; 12];
                    getrandom::fill(&mut candidate).map_err(|_| Status::ServerFault)?;
                    if context.minor_version == 0 {
                        candidate[..4].copy_from_slice(&state.verifier[..4]);
                    }
                    if candidate != [0; 12]
                        && candidate != [255; 12]
                        && !state.opens.contains_key(&candidate)
                        && !state.lock_states.contains_key(&candidate)
                        && !state.pnfs.has_state(&candidate)
                        && !state.delegations.has_state(&candidate)
                        && !state.offload.has_state(&candidate)
                    {
                        break candidate;
                    }
                };
                state.opens.insert(
                    key,
                    Open {
                        client,
                        identity: StateIdentity::new(cred.uid, context),
                        node,
                        owner: args.owner.clone(),
                        access,
                        deny: args.deny,
                        sequence: 1,
                        wire_handle,
                        read_file: if access & 1 != 0 {
                            Some(file.clone())
                        } else {
                            None
                        },
                        write_file: if access & 2 != 0 {
                            Some(file.clone())
                        } else {
                            None
                        },
                    },
                );
                key
            };
            let id = StateId {
                seqid: state.opens[&other].sequence,
                other,
            };
            enc(id.encode(e))?;
            change_info(
                e,
                before,
                open_change(shared, cred, state, context, directory)?,
            );
            let confirm = context.minor_version == 0
                && args.claim == 0
                && !state.minor0.confirmed_owner(client, &args.owner);
            e.write_u32(4 | if confirm { 2 } else { 0 });
            enc(applied.encode(e))?;
            let wire_handle = state.opens[&other].wire_handle.clone();
            if let Some(grant) = if confirm {
                None
            } else {
                delegations::grant(
                    shared,
                    state,
                    context,
                    node,
                    cred.uid,
                    access,
                    args.access,
                    file,
                    wire_handle,
                )
            } {
                grant.encode(e)?;
            } else {
                e.write_u32(0);
            }
            context.current = Some(Node::Real(node));
            context.current_state = Some(id);
        }
        Args::State(id) if request.code == 8 => {
            let id = resolve_state(context, *id, false)?;
            state.delegations.return_grant(
                context.client.ok_or(Status::OpNotInSession)?,
                context.real()?,
                id,
            )?;
        }
        Args::State(id) if request.code == 4 => {
            let node = context.real()?;
            let id = resolve_state(context, *id, true)?;
            let id = check_state(state, context, cred, id, node, 0, false)?;
            locking::close(shared, state, id.other)?;
            let mut open = state.opens.remove(&id.other).ok_or(Status::BadStateId)?;
            open.sequence = open.sequence.wrapping_add(1).max(1);
            enc(StateId {
                seqid: open.sequence,
                other: id.other,
            }
            .encode(e))?;
            context.current_state = None;
        }
        Args::Downgrade(id, access, deny) => {
            let node = context.real()?;
            let id = resolve_state(context, *id, true)?;
            let id = check_state(state, context, cred, id, node, 0, false)?;
            let open = state.opens.get_mut(&id.other).ok_or(Status::BadStateId)?;
            if *access == 0
                || *access > 3
                || *deny > 3
                || access & !open.access != 0
                || deny & !open.deny != 0
            {
                return Err(Status::Inval);
            }
            if access & 1 == 0 {
                open.read_file = None;
            }
            if access & 2 == 0 {
                open.write_file = None;
            }
            open.access = *access;
            open.deny = *deny;
            open.sequence = open.sequence.wrapping_add(1).max(1);
            let id = StateId {
                seqid: open.sequence,
                other: id.other,
            };
            enc(id.encode(e))?;
            context.current_state = Some(id);
        }
        Args::State(id) if request.code == 45 => {
            let id = resolve_state(context, *id, false)?;
            if let Some(client) = context.client
                && let Some(status) = state.delegations.status(client, id)
            {
                if state.delegations.free_revoked(client, id) {
                    return Ok(());
                }
                return Err(if status == Status::Ok {
                    Status::LocksHeld
                } else {
                    status
                });
            }
            if state.pnfs.has_state(&id.other) {
                let status = state.pnfs.test(id, context, cred.uid);
                return Err(if status == Status::Ok {
                    Status::LocksHeld
                } else {
                    status
                });
            }
            if state.lock_states.contains_key(&id.other) {
                return locking::free(shared, cred, state, context, id);
            }
            let open = state.opens.get(&id.other).ok_or(Status::BadStateId)?;
            if Some(open.client) != context.client || !open.identity.matches(cred.uid, context) {
                return Err(Status::BadStateId);
            }
            return Err(Status::LocksHeld); // open state must be released with CLOSE
        }
        Args::States(ids) => {
            e.write_u32(ids.len() as u32);
            for id in ids {
                if let Some(client) = context.client
                    && let Some(status) = state.delegations.status(client, *id)
                {
                    e.write_u32(status.as_u32());
                    continue;
                }
                if state.pnfs.has_state(&id.other) {
                    e.write_u32(state.pnfs.test(*id, context, cred.uid).as_u32());
                    continue;
                }
                if state.lock_states.contains_key(&id.other) {
                    let status = locking::validate(state, context, cred, *id, None)
                        .map(|_| Status::Ok)
                        .unwrap_or_else(|error| error);
                    e.write_u32(status.as_u32());
                    continue;
                }
                let status = match state.opens.get(&id.other) {
                    Some(open)
                        if Some(open.client) == context.client
                            && open.identity.matches(cred.uid, context) =>
                    {
                        if id.seqid == 0 || id.seqid == open.sequence {
                            Status::Ok
                        } else if id.seqid < open.sequence {
                            Status::OldStateId
                        } else {
                            Status::BadStateId
                        }
                    }
                    _ => Status::BadStateId,
                };
                e.write_u32(status.as_u32());
            }
        }
        Args::Read(id, offset, count) => {
            let node = context.real()?;
            let file = access_file(shared, cred, state, context, *id, node, 1)?;
            if offset.checked_add(u64::from(*count)).is_none() {
                return Err(Status::Inval);
            }
            let (data, eof) = file
                .read(*offset, (*count).min(shared.options.max_io_size))
                .map_err(nf)?;
            shared.io(false, data.len());
            e.write_bool(eof);
            enc(e.write_opaque(&data, shared.options.max_io_size as usize))?;
        }
        Args::Write(id, offset, stable, data) => {
            writable(shared, context)?;
            let node = context.real()?;
            let file = access_file(shared, cred, state, context, *id, node, 2)?;
            if *stable > 2 || offset.checked_add(data.len() as u64).is_none() {
                return Err(Status::Inval);
            }
            let written = file.write(*offset, data).map_err(nf)?;
            shared.io(true, written as usize);
            e.write_u32(written);
            e.write_u32(2);
            e.write_fixed_opaque(&shared.verifier);
        }
        Args::Commit => {
            writable(shared, context)?;
            let node = context.real()?;
            if let Some(file) =
                retained_open(state, context, cred, node).and_then(|open| open.write_file.as_ref())
            {
                file.commit().map_err(nf)?;
            } else {
                shared.fs.commit(node, cred).map_err(nf)?;
            }
            e.write_fixed_opaque(&shared.verifier);
        }
        Args::SetAttr(id, attrs) => {
            if bitmap_attrs(&attrs.attrmask).eq([63]) {
                return pnfs::set_block_hint(shared, state, context, cred, *id, attrs, e);
            }
            writable(shared, context)?;
            let node = context.real()?;
            let (mut set, acl) =
                parse_attributes(shared, cred, node, None, attrs, context.minor_version)?;
            let size = set.size.take();
            let file = if size.is_some() {
                Some(access_file(shared, cred, state, context, *id, node, 2)?)
            } else {
                check_state(state, context, cred, *id, node, 0, true)?;
                None
            };
            let mut applied = Vec::new();
            if set != SetAttr::default() {
                shared.fs.setattr(node, &set, None, cred).map_err(nf)?;
                applied.extend(
                    bitmap_attrs(&attrs.attrmask).filter(|id| !matches!(id, 4 | 12 | 58 | 59)),
                );
            }
            if let (Some(file), Some(size)) = (file, size) {
                if let Err(error) = file.set_len(size) {
                    enc(Bitmap::from_known_attrs(&applied).encode(e))?;
                    return Err(nf(error));
                }
                applied.push(4);
            }
            if acl.requested()
                && let Err(error) = shared.fs.set_acl_attributes(node, &acl, cred)
            {
                enc(Bitmap::from_known_attrs(&applied).encode(e))?;
                return Err(nf(error));
            }
            enc(attrs.attrmask.encode(e))?;
        }
        Args::Create(kind, name, attrs) => {
            writable(shared, context)?;
            valid_name(name)?;
            let dir = context.real()?;
            let kind = kind.clone().ok_or(Status::BadType)?;
            let (set, acl) =
                parse_attributes(shared, cred, dir, Some(&kind), attrs, context.minor_version)?;
            let before = change_of(shared, cred, Node::Real(dir))?;
            let id = shared
                .fs
                .create_with_acl_attributes(dir, name, kind, &set, CreateMode::Guarded, &acl, cred)
                .map_err(nf)?;
            change_info(e, before, change_of(shared, cred, Node::Real(dir))?);
            enc(attrs.attrmask.encode(e))?;
            context.current = Some(Node::Real(id));
        }
        Args::Name(name) if request.code == 28 => {
            writable(shared, context)?;
            valid_name(name)?;
            let dir = context.real()?;
            let before = change_of(shared, cred, Node::Real(dir))?;
            let id = shared.fs.lookup(dir, name, cred).map_err(nf)?;
            let attr = shared.fs.getattr(id, cred).map_err(nf)?;
            shared
                .fs
                .remove(dir, name, attr.is_dir(), cred)
                .map_err(nf)?;
            change_info(e, before, change_of(shared, cred, Node::Real(dir))?);
        }
        Args::Name(name) if request.code == 11 => {
            writable(shared, context)?;
            valid_name(name)?;
            let dir = context.real()?;
            let id = match context.saved.ok_or(Status::NoFileHandle)? {
                Node::Real(id) => id,
                _ => return Err(Status::ReadOnlyFs),
            };
            let before = change_of(shared, cred, Node::Real(dir))?;
            shared.fs.link(id, dir, name, cred).map_err(nf)?;
            change_info(e, before, change_of(shared, cred, Node::Real(dir))?);
        }
        Args::Rename(old, new) => {
            writable(shared, context)?;
            valid_name(old)?;
            valid_name(new)?;
            let to = context.real()?;
            let from = match context.saved.ok_or(Status::NoFileHandle)? {
                Node::Real(id) => id,
                _ => return Err(Status::ReadOnlyFs),
            };
            let before_from = change_of(shared, cred, Node::Real(from))?;
            let before_to = change_of(shared, cred, Node::Real(to))?;
            shared.fs.rename(from, old, to, new, cred).map_err(nf)?;
            change_info(e, before_from, change_of(shared, cred, Node::Real(from))?);
            change_info(e, before_to, change_of(shared, cred, Node::Real(to))?);
        }
        Args::ReadDir(cookie, verifier, _dircount, maxcount, mask) => {
            let node = context.node()?;
            if *cookie == 1 || *cookie == 2 {
                return Err(Status::BadCookie);
            }
            let current_verifier = change_of(shared, cred, node)?.to_be_bytes();
            if *cookie != 0 && *verifier != current_verifier {
                return Err(Status::BadCookie);
            }
            let entries: Vec<(String, Node)> = match node {
                Node::Real(id) => shared
                    .fs
                    .readdir(id, cred)
                    .map_err(nf)?
                    .into_iter()
                    .map(|entry| (entry.name, Node::Real(entry.id)))
                    .collect(),
                Node::Pseudo(depth) if shared.view.is_some() => shared
                    .view
                    .as_ref()
                    .unwrap()
                    .children(depth)
                    .map_err(nf)?
                    .into_iter()
                    .map(|name| Ok((name.clone(), lookup(shared, cred, node, &name)?)))
                    .collect::<NResult<_>>()?,
                Node::Pseudo(depth) => {
                    let parts = components(shared);
                    let name = parts.get(depth).ok_or(Status::Stale)?.to_string();
                    let child = lookup(shared, cred, node, &name)?;
                    vec![(name, child)]
                }
            };
            let start = if *cookie == 0 {
                0
            } else {
                (*cookie - 2).try_into().map_err(|_| Status::BadCookie)?
            };
            if start > entries.len() {
                return Err(Status::BadCookie);
            }
            let limit = (*maxcount).min(shared.options.max_io_size) as usize;
            if limit < 24 {
                return Err(Status::TooSmall);
            }
            e.write_fixed_opaque(&current_verifier);
            let mut end = start;
            for (index, (name, child)) in entries.iter().enumerate().skip(start) {
                let mut item = Encoder::new();
                item.write_bool(true);
                item.write_u64(index as u64 + 3);
                enc(item.write_name(name, 1024))?;
                let attrs = match get_attributes(shared, cred, *child, mask, context.minor_version)
                {
                    Ok(attrs) => attrs,
                    Err(error) if mask.contains(11) => {
                        let mut value = Encoder::new();
                        value.write_u32(error.as_u32());
                        Fattr {
                            attrmask: Bitmap::from_known_attrs(&[11]),
                            attr_vals: value.into_bytes(),
                        }
                    }
                    Err(error) => return Err(error),
                };
                enc(attrs.encode(&mut item))?;
                if e.len() + item.len() + 16 > limit {
                    if end == start {
                        return Err(Status::TooSmall);
                    }
                    break;
                }
                e.write_fixed_opaque(item.as_slice());
                end = index + 1;
            }
            e.write_bool(false);
            e.write_bool(end == entries.len());
        }
        Args::Verify(expected) => {
            let actual = context_attributes(shared, cred, state, context, &expected.attrmask)?;
            if actual.attrmask != expected.attrmask {
                return Err(if referral::moved(shared, context.node()?) {
                    Status::Moved
                } else {
                    Status::AttrNotSupp
                });
            }
            let same = actual.attr_vals == expected.attr_vals;
            if request.code == 37 && !same {
                return Err(Status::NotSame);
            }
            if request.code == 17 && same {
                return Err(Status::Same);
            }
        }
        Args::Empty => match request.code {
            10 => {
                let node = context.node()?;
                let value = match node {
                    Node::Real(id) => {
                        retained_node(state, context, cred, id).map(|(handle, _)| handle)
                    }
                    _ => None,
                };
                let value = match value {
                    Some(value) => value,
                    None => handle(shared, node)?,
                };
                enc(e.write_opaque(&value, 128))?;
            }
            16 => {
                context.current = Some(parent(shared, cred, context.node()?)?);
            }
            23 | 24 => {
                context.current = Some(root(shared));
                context.current_foreign = None;
            }
            27 => enc(e.write_path(
                &shared.fs.readlink(context.real()?, cred).map_err(nf)?,
                4096,
            ))?,
            31 => {
                context.current = if context.saved_foreign.is_some() {
                    None
                } else {
                    Some(context.saved.ok_or(Status::RestoreFh)?)
                };
                context.current_foreign = context.saved_foreign.clone();
                context.current_state = context.saved_state;
            }
            32 => {
                context.saved = if context.current_foreign.is_some() {
                    None
                } else {
                    Some(context.node()?)
                };
                context.saved_foreign = context.current_foreign.clone();
                context.saved_state = context.current_state;
            }
            _ => return Err(Status::OpIllegal),
        },
        Args::Unsupported => {
            return Err(if (3..=58).contains(&request.code) {
                Status::NotSupported
            } else {
                Status::OpIllegal
            });
        }
        _ => return Err(Status::OpIllegal),
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    mod native_acl;
    use crate::server::{LocalFileSystem, Server};
    use crate::v4::proto as p;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Mutex;

    fn v40_call(fixture: &Fixture, operations: Vec<p::Operation>) -> p::CompoundResponse {
        decode(&dispatch(&fixture.shared, &fixture.cred, 1, &request(0, operations)).unwrap())
    }
    fn v40_connect(fixture: &Fixture, verifier: [u8; 8]) -> u64 {
        let reply = v40_call(
            fixture,
            vec![p::Operation::SetClientId(p::SetClientIdArgs {
                client: p::ClientOwner {
                    verifier,
                    owner_id: b"minor-zero-client".to_vec(),
                },
                callback: p::CallbackClient {
                    program: 0,
                    location: p::NetAddr {
                        netid: "tcp".into(),
                        addr: "127.0.0.1.0.0".into(),
                    },
                },
                callback_ident: 0,
            })],
        );
        let result = match &reply.results[0] {
            p::OperationResult::SetClientId {
                result: Some(result),
                ..
            } => result.clone(),
            value => panic!("{value:?}"),
        };
        assert_eq!(
            v40_call(
                fixture,
                vec![p::Operation::SetClientIdConfirm(
                    p::SetClientIdConfirmArgs {
                        client_id: result.client_id,
                        verifier: result.verifier,
                    }
                )]
            )
            .status,
            Status::Ok
        );
        result.client_id
    }
    fn v40_open(client: u64, seqid: u32) -> p::Operation {
        p::Operation::Open(p::OpenArgs {
            seqid,
            share_access: 3,
            share_deny: 0,
            owner: p::OpenOwner {
                client_id: client,
                owner: b"minor-zero-owner".to_vec(),
            },
            openhow: p::OpenHow::NoCreate,
            claim: p::OpenClaim::Null("file".into()),
        })
    }
    fn v40_root(fixture: &Fixture) -> p::Operation {
        p::Operation::PutFh(
            p::FileHandle::new(fixture.shared.handle(fixture.shared.fs.root()).unwrap()).unwrap(),
        )
    }
    #[test]
    fn minor_zero_reply_budget_rejects_before_namespace_mutation() {
        let fixture = Fixture::new();
        let mut operations = vec![v40_root(&fixture), p::Operation::Remove("file".into())];
        operations.extend((0..4).map(|_| p::Operation::Read {
            stateid: StateId::anonymous(),
            offset: 0,
            count: 1024 * 1024,
        }));
        assert_eq!(v40_call(&fixture, operations).status, Status::Resource);
        assert_eq!(
            std::fs::read(fixture.path.join("file")).unwrap(),
            b"original"
        );
    }
    #[test]
    fn minor_zero_owner_confirmation_replay_and_closed_state_tombstone() {
        let fixture = Fixture::new();
        let client = v40_connect(&fixture, [1; 8]);
        let operations = vec![v40_root(&fixture), v40_open(client, 7), p::Operation::GetFh];
        let reply = v40_call(&fixture, operations.clone());
        assert_eq!(reply.status, Status::Ok);
        let id = match &reply.results[1] {
            p::OperationResult::Open {
                result: Some(result),
                ..
            } => {
                assert_ne!(result.result_flags & 2, 0);
                result.stateid
            }
            value => panic!("{value:?}"),
        };
        assert_eq!(reply, v40_call(&fixture, operations));
        assert_eq!(
            v40_call(
                &fixture,
                vec![
                    fixture.file(),
                    p::Operation::Read {
                        stateid: id,
                        offset: 0,
                        count: 8
                    }
                ]
            )
            .status,
            Status::BadStateId
        );
        let confirm = vec![
            fixture.file(),
            p::Operation::OpenConfirm {
                stateid: id,
                seqid: 8,
            },
        ];
        let confirmed = v40_call(&fixture, confirm.clone());
        assert_eq!(confirmed, v40_call(&fixture, confirm));
        let id = match confirmed.results[1] {
            p::OperationResult::OpenConfirm {
                stateid: Some(id), ..
            } => id,
            ref value => panic!("{value:?}"),
        };
        assert_eq!(
            v40_call(
                &fixture,
                vec![
                    fixture.file(),
                    p::Operation::Read {
                        stateid: id,
                        offset: 0,
                        count: 8
                    }
                ]
            )
            .status,
            Status::Ok
        );
        assert_eq!(
            v40_call(
                &fixture,
                vec![
                    fixture.file(),
                    p::Operation::Close {
                        seqid: 10,
                        stateid: id
                    }
                ]
            )
            .status,
            Status::BadSeqId
        );
        let close = vec![
            fixture.file(),
            p::Operation::Close {
                seqid: 9,
                stateid: id,
            },
        ];
        let closed = v40_call(&fixture, close.clone());
        assert_eq!(closed.status, Status::Ok);
        assert_eq!(closed, v40_call(&fixture, close));
        let reopened = v40_call(&fixture, vec![v40_root(&fixture), v40_open(client, 10)]);
        assert_eq!(reopened.status, Status::Ok);
        assert!(
            matches!(&reopened.results[1], p::OperationResult::Open { result: Some(result), .. } if result.result_flags & 2 == 0)
        );
    }
    #[test]
    fn minor_zero_unconfirmed_owner_restarts_and_bad_confirmation_releases_state() {
        let fixture = Fixture::new();
        let client = v40_connect(&fixture, [1; 8]);
        let first = opened(&v40_call(
            &fixture,
            vec![v40_root(&fixture), v40_open(client, 0)],
        ));
        let replacement = opened(&v40_call(
            &fixture,
            vec![v40_root(&fixture), v40_open(client, 10)],
        ));
        assert_ne!(first.other, replacement.other);
        assert!(
            !fixture
                .shared
                .v4
                .lock()
                .unwrap()
                .opens
                .contains_key(&first.other)
        );
        assert_eq!(
            v40_call(
                &fixture,
                vec![
                    fixture.file(),
                    p::Operation::OpenConfirm {
                        stateid: replacement,
                        seqid: 12
                    }
                ]
            )
            .status,
            Status::BadSeqId
        );
        assert!(
            !fixture
                .shared
                .v4
                .lock()
                .unwrap()
                .opens
                .contains_key(&replacement.other)
        );
        let next = opened(&v40_call(
            &fixture,
            vec![v40_root(&fixture), v40_open(client, 50)],
        ));
        assert_eq!(
            v40_call(
                &fixture,
                vec![
                    fixture.file(),
                    p::Operation::OpenConfirm {
                        stateid: next,
                        seqid: 51
                    }
                ]
            )
            .status,
            Status::Ok
        );
    }

    struct Fixture {
        path: PathBuf,
        shared: Shared,
        cred: Credentials,
        session: [u8; 16],
    }
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "nfs-v4-server-{}-{}",
                std::process::id(),
                getrandom::u64().unwrap()
            ));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
            std::fs::write(path.join("file"), b"original").unwrap();
            std::fs::set_permissions(path.join("file"), std::fs::Permissions::from_mode(0o666))
                .unwrap();
            let builder = Server::builder(LocalFileSystem::new(&path).unwrap()).root_squash(false);
            let shared = Shared {
                exports: None,
                view: None,
                quota: None,
                failover: None,
                management: Default::default(),
                replay: Default::default(),
                fs: builder.fs,
                options: builder.options,
                verifier: [9; 8],
                v4: Mutex::new(State::new([9; 8])).into(),
                handles: Mutex::new(super::super::Handles::default()).into(),
                recovery: None,
                copy: super::offload::CopyConfig::default(),
                distributed: None,
                rpcbind_address: None,
                pnfs_address: None,
                address: "127.0.0.1:0".parse().unwrap(),
                callbacks: Arc::new(crate::server::callback::Registry::default()),
                security: None,
                locks: Mutex::new(Default::default()).into(),
                nlm: Mutex::new(
                    crate::server::nlm::State::new([9; 8], None, "localhost".into()).unwrap(),
                )
                .into(),
            };
            let cred = Credentials {
                uid: 0,
                gid: 0,
                groups: Vec::new(),
            };
            let exchange = request(
                1,
                vec![p::Operation::ExchangeId(p::ExchangeIdArgs {
                    client_owner: p::ClientOwner {
                        verifier: [1; 8],
                        owner_id: b"test-client".to_vec(),
                    },
                    flags: 0,
                })],
            );
            let reply = decode(&dispatch(&shared, &cred, 1, &exchange).unwrap());
            let client_id = match &reply.results[0] {
                p::OperationResult::ExchangeId {
                    result: Some(value),
                    ..
                } => value.client_id,
                value => panic!("{value:?}"),
            };
            let create = request(
                1,
                vec![p::Operation::CreateSession(p::CreateSessionArgs {
                    client_id,
                    sequence_id: 1,
                    flags: 0,
                    fore_channel_attrs: p::ChannelAttrs::fore_channel_default(),
                    back_channel_attrs: p::ChannelAttrs::back_channel_disabled(),
                    callback_program: 0,
                    callback_sec_parms: Vec::new(),
                })],
            );
            let result = dispatch(&shared, &cred, 1, &create).unwrap();
            // CREATE_SESSION has its own replay slot, independent of SEQUENCE.
            assert_eq!(result, dispatch(&shared, &cred, 1, &create).unwrap());
            let session = match &decode(&result).results[0] {
                p::OperationResult::CreateSession {
                    result: Some(value),
                    ..
                } => value.session_id,
                value => panic!("{value:?}"),
            };
            Self {
                path,
                shared,
                cred,
                session,
            }
        }
        fn connect(&self, owner: &[u8]) -> [u8; 16] {
            let reply = decode(
                &dispatch(
                    &self.shared,
                    &self.cred,
                    1,
                    &request(
                        1,
                        vec![p::Operation::ExchangeId(p::ExchangeIdArgs {
                            client_owner: p::ClientOwner {
                                verifier: [1; 8],
                                owner_id: owner.to_vec(),
                            },
                            flags: 0,
                        })],
                    ),
                )
                .unwrap(),
            );
            let id = match reply.results[0] {
                p::OperationResult::ExchangeId {
                    result: Some(ref result),
                    ..
                } => result.client_id,
                _ => panic!("exchange failed"),
            };
            let reply = decode(
                &dispatch(
                    &self.shared,
                    &self.cred,
                    1,
                    &request(
                        1,
                        vec![p::Operation::CreateSession(p::CreateSessionArgs {
                            client_id: id,
                            sequence_id: 1,
                            flags: 0,
                            fore_channel_attrs: p::ChannelAttrs::fore_channel_default(),
                            back_channel_attrs: p::ChannelAttrs::back_channel_disabled(),
                            callback_program: 0,
                            callback_sec_parms: vec![],
                        })],
                    ),
                )
                .unwrap(),
            );
            match reply.results[0] {
                p::OperationResult::CreateSession {
                    result: Some(ref result),
                    ..
                } => result.session_id,
                _ => panic!("create session failed"),
            }
        }
        fn wire(&self, sequence: u32, cache: bool, operations: Vec<p::Operation>) -> Vec<u8> {
            let mut all = vec![p::Operation::Sequence(p::SequenceArgs {
                session_id: self.session,
                sequence_id: sequence,
                slot_id: 0,
                highest_slot_id: 0,
                cache_this: cache,
            })];
            all.extend(operations);
            request(1, all)
        }
        fn call(&self, sequence: u32, operations: Vec<p::Operation>) -> p::CompoundResponse {
            decode(
                &dispatch(
                    &self.shared,
                    &self.cred,
                    1,
                    &self.wire(sequence, true, operations),
                )
                .unwrap(),
            )
        }
        fn file(&self) -> p::Operation {
            let id = self
                .shared
                .fs
                .lookup(self.shared.fs.root(), "file", &self.cred)
                .unwrap();
            p::Operation::PutFh(p::FileHandle::new(self.shared.handle(id).unwrap()).unwrap())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
    fn request(minor_version: u32, operations: Vec<p::Operation>) -> Vec<u8> {
        crate::xdr::to_bytes(&p::CompoundArgs {
            tag: "server-test".into(),
            minor_version,
            operations,
        })
        .unwrap()
    }
    fn decode(bytes: &[u8]) -> p::CompoundResponse {
        let mut d = Decoder::new(bytes);
        let result = p::CompoundResponse::decode(&mut d).unwrap();
        d.finish().unwrap();
        result
    }
    fn open(owner: &[u8], access: u32, deny: u32) -> p::Operation {
        p::Operation::Open(p::OpenArgs {
            seqid: 0,
            share_access: access,
            share_deny: deny,
            // Arbitrary owner.clientid must be ignored by a v4.1 server.
            owner: p::OpenOwner {
                client_id: 0,
                owner: owner.to_vec(),
            },
            openhow: p::OpenHow::NoCreate,
            claim: p::OpenClaim::CurrentFileHandle,
        })
    }
    fn opened(response: &p::CompoundResponse) -> StateId {
        assert_eq!(response.status, Status::Ok);
        match response.results.last().unwrap() {
            p::OperationResult::Open {
                result: Some(open), ..
            } => open.stateid,
            result => panic!("{result:?}"),
        }
    }
    #[test]
    fn minor_versions_and_missing_session_are_explicit() {
        let fixture = Fixture::new();
        for minor in [3, u32::MAX] {
            let result = decode(
                &dispatch(
                    &fixture.shared,
                    &fixture.cred,
                    1,
                    &request(minor, vec![p::Operation::PutRootFh]),
                )
                .unwrap(),
            );
            assert_eq!(result.status, Status::MinorVersionMismatch);
            assert!(result.results.is_empty());
        }
        let result = decode(
            &dispatch(
                &fixture.shared,
                &fixture.cred,
                1,
                &request(1, vec![p::Operation::PutRootFh]),
            )
            .unwrap(),
        );
        assert_eq!(result.status, Status::OpNotInSession);
    }
    #[test]
    fn machine_credentials_check_principal_mechanism_service_and_forechannel() {
        use crate::rpcsec_gss::GssService;
        use p::Operation as Op;
        let fixture = Fixture::new();
        let shared = &fixture.shared;
        let peer = "127.0.0.1:4200".parse().unwrap();
        let other = "127.0.0.1:4201".parse().unwrap();
        let exchange = p::ExchangeIdArgs {
            client_owner: p::ClientOwner {
                verifier: [1; 8],
                owner_id: b"machine".to_vec(),
            },
            flags: 0,
        };
        let protected = Op::ExchangeIdMachineCredentials(
            exchange.clone(),
            p::StateProtectOps::machine_credentials(),
        );
        let call = |ctx: &mut Context, op: Op| {
            let wire = crate::xdr::to_bytes(&op).unwrap();
            let mut d = Decoder::new(&wire);
            let req = parse(&mut d, 4096, 1, None).unwrap();
            d.finish().unwrap();
            let mut e = Encoder::new();
            execute(
                shared,
                &fixture.cred,
                &mut shared.v4.lock().unwrap(),
                ctx,
                &req,
                &wire,
                &mut e,
            )?;
            Ok(e.into_bytes())
        };
        let mut ctx = Context {
            minor_version: 1,
            peer: Some(peer),
            ..Default::default()
        };
        assert_eq!(call(&mut ctx, protected.clone()), Err(Status::Inval));
        ctx.gss_principal = Some("machine@EXAMPLE".into());
        ctx.gss_service = Some(GssService::Integrity);
        assert_eq!(call(&mut ctx, protected.clone()), Err(Status::Inval));
        ctx.gss_mechanism = Some(vec![1, 2, 3]);
        let response = call(&mut ctx, protected.clone()).unwrap();
        let client_id = Decoder::new(&response).read_u64().unwrap();
        let response = call(
            &mut ctx,
            Op::CreateSession(p::CreateSessionArgs {
                client_id,
                sequence_id: 1,
                flags: 0,
                fore_channel_attrs: p::ChannelAttrs::fore_channel_default(),
                back_channel_attrs: p::ChannelAttrs::back_channel_disabled(),
                callback_program: 0,
                callback_sec_parms: vec![],
            }),
        )
        .unwrap();
        let session_id = response[..16].try_into().unwrap();
        let sequence = request(
            1,
            vec![
                Op::Sequence(p::SequenceArgs {
                    session_id,
                    sequence_id: 1,
                    slot_id: 0,
                    highest_slot_id: 0,
                    cache_this: true,
                }),
                Op::PutRootFh,
            ],
        );
        // Regular users can operate on the machine's bound transport.
        let run = |peer| {
            decode(&dispatch_from(shared, &fixture.cred, Some(peer), 1, &sequence).unwrap()).status
        };
        assert_eq!(run(peer), Status::Ok);
        assert_eq!(run(other), Status::ConnNotBoundToSession);
        let mut rdma = shared.clone();
        rdma.options.rdma = true;
        let response = dispatch_from(&rdma, &fixture.cred, Some(peer), 1, &sequence).unwrap();
        assert_eq!(decode(&response).status, Status::ConnNotBoundToSession);
        let bind = Op::BindConnToSession(p::BindConnToSessionArgs {
            session_id,
            direction: p::ChannelDirFromClient::Fore,
            use_conn_in_rdma_mode: false,
        });
        ctx.peer = Some(other);
        ctx.gss_service = Some(GssService::None);
        assert_eq!(call(&mut ctx, bind.clone()), Err(Status::WrongCred));
        ctx.gss_service = Some(GssService::Privacy);
        ctx.gss_mechanism = Some(vec![2, 3, 4]);
        assert_eq!(call(&mut ctx, protected), Err(Status::ClidInUse));
        assert_eq!(
            call(&mut ctx, Op::DestroySession(session_id)),
            Err(Status::WrongCred)
        );
        ctx.gss_mechanism = Some(vec![1, 2, 3]);
        ctx.gss_principal = Some("other@EXAMPLE".into());
        assert_eq!(call(&mut ctx, bind.clone()), Err(Status::WrongCred));
        assert_eq!(run(other), Status::ConnNotBoundToSession);
        ctx.gss_principal = Some("machine@EXAMPLE".into());
        assert_eq!(
            call(&mut ctx, Op::ExchangeId(exchange)),
            Err(Status::ClidInUse)
        );
        call(&mut ctx, bind).unwrap();
        assert_eq!(run(other), Status::Ok);
        disconnect_peer(shared, other);
        assert_eq!(run(other), Status::ConnNotBoundToSession);
        assert_eq!(run(peer), Status::Ok);
        call(&mut ctx, Op::DestroySession(session_id)).unwrap();
        call(&mut ctx, Op::DestroyClientId(client_id)).unwrap();
    }

    #[test]
    fn ssv_requests_fail_without_negotiated_mechanism() {
        let fixture = Fixture::new();
        let attempt = |window| {
            let args = p::ExchangeIdArgs {
                client_owner: p::ClientOwner {
                    verifier: [1; 8],
                    owner_id: vec![1],
                },
                flags: 0,
            };
            let params = p::SsvParameters {
                ops: p::StateProtectOps::machine_credentials(),
                hash_algorithms: vec![p::SecurityOid(vec![1])],
                encryption_algorithms: vec![p::SecurityOid(vec![2])],
                window,
                handles: 1,
            };
            let wire = request(1, vec![p::Operation::ExchangeIdSsv(args, params)]);
            decode(&dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap()).status
        };
        assert_eq!(attempt(0), Status::Inval);
        assert_eq!(attempt(1), Status::HashAlgUnsupported);
        assert_eq!(
            fixture
                .call(
                    1,
                    vec![p::Operation::SetSsv(p::SetSsvArgs {
                        ssv: vec![1; 32],
                        digest: vec![2; 32],
                    })]
                )
                .status,
            Status::Inval
        );
    }

    #[test]
    fn client_management_and_slot_replays_do_not_alias_on_uid() {
        use crate::rpcsec_gss::GssService;
        use p::Operation as Op;
        let fixture = Fixture::new();
        let shared = &fixture.shared;
        let wire = fixture.wire(1, true, vec![Op::PutRootFh]);
        let call = |cred: &Credentials, bytes: &[u8]| {
            decode(&dispatch(shared, cred, 1, bytes).unwrap()).status
        };
        assert_eq!(call(&fixture.cred, &wire), Status::Ok);
        let (client_id, create) = {
            let state = shared.v4.lock().unwrap();
            let id = state.sessions[&fixture.session].client;
            (id, state.clients[&id].create_request.clone())
        };
        for credential in [
            Credentials {
                gid: 7,
                ..fixture.cred.clone()
            },
            Credentials {
                groups: vec![45],
                ..fixture.cred.clone()
            },
        ] {
            assert_eq!(call(&credential, &wire), Status::SeqFalseRetry);
            assert_eq!(call(&credential, &create), Status::SeqFalseRetry);
        }
        {
            let mut state = shared.v4.lock().unwrap();
            let client = state.clients.get_mut(&client_id).unwrap();
            client.principal = Some("other@EXAMPLE".into());
            client.service = Some(GssService::Privacy);
            let slot = &mut state.sessions.get_mut(&fixture.session).unwrap().slots[0];
            slot.identity.as_mut().unwrap().principal = Some("other@EXAMPLE".into());
        }
        assert_eq!(call(&fixture.cred, &wire), Status::SeqFalseRetry);
        assert_eq!(call(&fixture.cred, &create), Status::WrongCred);
        for op in [
            Op::BindConnToSession(p::BindConnToSessionArgs {
                session_id: fixture.session,
                direction: p::ChannelDirFromClient::Fore,
                use_conn_in_rdma_mode: false,
            }),
            Op::DestroySession(fixture.session),
            Op::DestroyClientId(client_id),
        ] {
            assert_eq!(
                call(&fixture.cred, &request(1, vec![op])),
                Status::WrongCred
            );
        }
        assert_eq!(
            fixture
                .call(2, vec![Op::ReclaimComplete { one_fs: false }])
                .status,
            Status::WrongCred
        );
        assert_eq!(fixture.call(3, vec![Op::PutRootFh]).status, Status::Ok);
        let zero = v40_connect(&fixture, [6; 8]);
        let renew = request(0, vec![Op::Renew(zero)]);
        assert_eq!(call(&fixture.cred, &renew), Status::Ok);
        let user = Credentials {
            uid: 1234,
            ..fixture.cred.clone()
        };
        let before = shared.v4.lock().unwrap().clients[&zero].renewed;
        assert_eq!(call(&user, &renew), Status::Access);
        assert_eq!(shared.v4.lock().unwrap().clients[&zero].renewed, before);
        let open = request(0, vec![v40_root(&fixture), v40_open(zero, 1)]);
        assert_eq!(call(&user, &open), Status::Ok);
        assert_eq!(call(&user, &renew), Status::Ok);
        let changed = Credentials {
            groups: vec![9],
            ..user
        };
        assert_eq!(call(&changed, &open), Status::BadSeqId);
    }
    #[test]
    fn session_replay_does_not_repeat_rename_or_leak_to_another_user() {
        let fixture = Fixture::new();
        let operations = vec![
            p::Operation::PutRootFh,
            p::Operation::Lookup("export".into()),
            p::Operation::SaveFh,
            p::Operation::Rename {
                oldname: "file".into(),
                newname: "renamed".into(),
            },
        ];
        let wire = fixture.wire(1, true, operations);
        let result = dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap();
        assert_eq!(decode(&result).status, Status::Ok);
        assert!(!fixture.path.join("file").exists());
        assert_eq!(
            result,
            dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap()
        );
        let other_user = Credentials {
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
        };
        let denied = decode(&dispatch(&fixture.shared, &other_user, 1, &wire).unwrap());
        assert_eq!(denied.status, Status::SeqFalseRetry);
        let changed = fixture.wire(1, true, vec![p::Operation::PutRootFh]);
        assert_eq!(
            decode(&dispatch(&fixture.shared, &fixture.cred, 1, &changed).unwrap()).status,
            Status::SeqFalseRetry
        );
        // A new slot sequence may use a different user's credentials.
        let next = fixture.wire(
            2,
            true,
            vec![
                p::Operation::PutRootFh,
                p::Operation::Lookup("export".into()),
                p::Operation::Lookup("renamed".into()),
                p::Operation::Read {
                    stateid: StateId::anonymous(),
                    offset: 0,
                    count: 8,
                },
            ],
        );
        assert_eq!(
            decode(&dispatch(&fixture.shared, &other_user, 1, &next).unwrap()).status,
            Status::Ok
        );
    }
    #[test]
    fn uncached_retry_preserves_successful_sequence() {
        let fixture = Fixture::new();
        fixture
            .shared
            .v4
            .lock()
            .unwrap()
            .sessions
            .get_mut(&fixture.session)
            .unwrap()
            .max_cached = 0;
        let wire = fixture.wire(
            1,
            false,
            vec![
                fixture.file(),
                p::Operation::Read {
                    stateid: StateId::anonymous(),
                    offset: 0,
                    count: 8,
                },
            ],
        );
        assert_eq!(
            decode(&dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap()).status,
            Status::Ok
        );
        let retry = decode(&dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap());
        assert_eq!(retry.status, Status::RetryUncachedRep);
        assert_eq!(retry.results.len(), 2);
        assert_eq!(retry.results[0].status(), Status::Ok);
        assert_eq!(retry.results[1].status(), Status::RetryUncachedRep);
    }
    #[test]
    fn retained_open_requires_original_principal_and_service() {
        use crate::rpcsec_gss::GssService;
        let fixture = Fixture::new();
        let id = opened(&fixture.call(1, vec![fixture.file(), open(b"reader", 1, 0)]));
        let mut state = fixture.shared.v4.lock().unwrap();
        let open = state.opens.get_mut(&id.other).unwrap();
        let node = open.node;
        open.identity.principal = Some("reader@EXAMPLE".into());
        open.identity.service = Some(GssService::Privacy);
        let mut ctx = Context {
            client: Some(open.client),
            minor_version: 1,
            ..Default::default()
        };
        let allowed = |ctx: &Context| {
            let access = check_state(&state, ctx, &fixture.cred, id, node, 1, false);
            assert_eq!(
                access.is_ok(),
                retained_node(&state, ctx, &fixture.cred, node).is_some()
            );
            access.is_ok()
        };
        assert!(!allowed(&ctx));
        ctx.gss_service = Some(GssService::Privacy);
        ctx.gss_principal = Some("different@EXAMPLE".into());
        assert!(!allowed(&ctx));
        ctx.gss_principal = Some("reader@EXAMPLE".into());
        assert!(allowed(&ctx));
        ctx.gss_service = Some(GssService::Integrity);
        assert!(!allowed(&ctx));
    }
    #[test]
    fn open_state_access_share_reservations_and_close_are_enforced() {
        let fixture = Fixture::new();
        let id = opened(&fixture.call(1, vec![fixture.file(), open(b"reader", 1, 2)]));
        assert_eq!(
            fixture
                .call(2, vec![fixture.file(), open(b"writer", 2, 0)])
                .status,
            Status::ShareDenied
        );
        assert_eq!(
            fixture
                .call(
                    3,
                    vec![
                        fixture.file(),
                        p::Operation::Write {
                            stateid: id,
                            offset: 0,
                            stable: p::StableHow::FileSync,
                            data: b"bad".to_vec()
                        }
                    ]
                )
                .status,
            Status::OpenMode
        );
        let invalid = StateId {
            seqid: id.seqid,
            other: [0x77; 12],
        };
        assert_eq!(
            fixture
                .call(
                    4,
                    vec![
                        fixture.file(),
                        p::Operation::Read {
                            stateid: invalid,
                            offset: 0,
                            count: 8
                        }
                    ]
                )
                .status,
            Status::BadStateId
        );
        assert_eq!(
            fixture
                .call(
                    5,
                    vec![
                        fixture.file(),
                        p::Operation::Close {
                            seqid: 0,
                            stateid: id
                        }
                    ]
                )
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture
                .call(
                    6,
                    vec![
                        fixture.file(),
                        p::Operation::Read {
                            stateid: id,
                            offset: 0,
                            count: 8
                        }
                    ]
                )
                .status,
            Status::BadStateId
        );
        assert_eq!(
            std::fs::read(fixture.path.join("file")).unwrap(),
            b"original"
        );
    }
    #[test]
    fn malformed_later_operation_prevents_earlier_write() {
        let fixture = Fixture::new();
        let mut wire = fixture.wire(
            1,
            true,
            vec![
                fixture.file(),
                p::Operation::Write {
                    stateid: StateId::anonymous(),
                    offset: 0,
                    stable: p::StableHow::FileSync,
                    data: b"changed".to_vec(),
                },
                p::Operation::GetAttr(Bitmap::from_known_attrs(&[4])),
            ],
        );
        wire.truncate(wire.len() - 2);
        assert!(matches!(
            dispatch(&fixture.shared, &fixture.cred, 1, &wire),
            Err(RpcError::GarbageArgs)
        ));
        assert_eq!(
            std::fs::read(fixture.path.join("file")).unwrap(),
            b"original"
        );
        assert_eq!(fixture.call(1, vec![fixture.file()]).status, Status::Ok);
    }
    #[test]
    fn reply_budget_checked_before_mutation_and_expired_sessions_rejected() {
        let fixture = Fixture::new();
        fixture
            .shared
            .v4
            .lock()
            .unwrap()
            .sessions
            .get_mut(&fixture.session)
            .unwrap()
            .max_cached = 128;
        let result = fixture.call(
            1,
            vec![
                fixture.file(),
                p::Operation::Write {
                    stateid: StateId::anonymous(),
                    offset: 0,
                    stable: p::StableHow::FileSync,
                    data: b"changed".to_vec(),
                },
            ],
        );
        assert_eq!(result.status, Status::RepTooBigToCache);
        assert_eq!(
            std::fs::read(fixture.path.join("file")).unwrap(),
            b"original"
        );
        let mut state = fixture.shared.v4.lock().unwrap();
        for client in state.clients.values_mut() {
            client.renewed = Instant::now() - Duration::from_secs(u64::from(LEASE) + 1);
        }
        drop(state);
        pnfs_tick(&fixture.shared);
        assert!(fixture.shared.v4.lock().unwrap().sessions.is_empty());
        assert_eq!(
            fixture.call(1, vec![p::Operation::PutRootFh]).status,
            Status::BadSession
        );
        assert!(fixture.shared.v4.lock().unwrap().sessions.is_empty());
    }
    #[test]
    fn current_state_survives_save_restore_after_downgrade() {
        let fixture = Fixture::new();
        let current = StateId {
            seqid: 1,
            other: [0; 12],
        };
        let result = fixture.call(
            1,
            vec![
                fixture.file(),
                open(b"owner", 3, 0),
                p::Operation::SaveFh,
                p::Operation::OpenDowngrade {
                    seqid: 0,
                    stateid: current,
                    share_access: 1,
                    share_deny: 0,
                },
                p::Operation::RestoreFh,
                p::Operation::Read {
                    stateid: current,
                    offset: 0,
                    count: 8,
                },
            ],
        );
        assert_eq!(result.status, Status::Ok);
    }

    #[test]
    fn all_ones_state_uses_anonymous_write_and_setattr_rules() {
        let fixture = Fixture::new();
        let bypass = StateId {
            seqid: u32::MAX,
            other: [255; 12],
        };
        let mut values = Encoder::new();
        values.write_u32(0o600);
        let result = fixture.call(
            1,
            vec![
                fixture.file(),
                p::Operation::Write {
                    stateid: bypass,
                    offset: 0,
                    stable: p::StableHow::FileSync,
                    data: b"new".to_vec(),
                },
                p::Operation::SetAttr {
                    stateid: bypass,
                    attrs: Fattr {
                        attrmask: Bitmap::from_known_attrs(&[33]),
                        attr_vals: values.into_bytes(),
                    },
                },
            ],
        );
        assert_eq!(result.status, Status::Ok);
        assert_eq!(
            std::fs::read(fixture.path.join("file")).unwrap(),
            b"newginal"
        );
    }

    #[test]
    fn advisory_access_accepts_anonymous_write_only_authority() {
        let fixture = Fixture::new();
        let node = fixture
            .shared
            .fs
            .lookup(fixture.shared.fs.root(), "file", &fixture.cred)
            .unwrap();
        std::fs::set_permissions(
            fixture.path.join("file"),
            std::fs::Permissions::from_mode(0o202),
        )
        .unwrap();
        let cred = Credentials {
            uid: 1000,
            gid: 1000,
            groups: Vec::new(),
        };
        let state = fixture.shared.v4.lock().unwrap();
        let context = Context {
            session_id: None,
            gss_principal: None,
            gss_mechanism: None,
            ssv_client: None,
            minor_version: 2,
            peer: None,
            gss_service: None,
            current_foreign: None,
            saved_foreign: None,
            current: Some(Node::Real(node)),
            saved: None,
            client: Some(state.sessions[&fixture.session].client),
            current_state: None,
            saved_state: None,
        };
        for id in [
            StateId::anonymous(),
            StateId {
                seqid: u32::MAX,
                other: [255; 12],
            },
        ] {
            let file = access_file(&fixture.shared, &cred, &state, &context, id, node, 0).unwrap();
            assert_eq!(file.read(0, 1).unwrap_err(), NfsStatus::Access);
            assert_eq!(file.write(0, b"a").unwrap(), 1);
        }
        std::fs::set_permissions(
            fixture.path.join("file"),
            std::fs::Permissions::from_mode(0o0),
        )
        .unwrap();
        assert!(matches!(
            access_file(
                &fixture.shared,
                &cred,
                &state,
                &context,
                StateId::anonymous(),
                node,
                0
            ),
            Err(Status::Access)
        ));
    }

    #[test]
    fn open_checks_existing_owner_before_truncation_and_allows_new_mode_zero() {
        let fixture = Fixture::new();
        opened(&fixture.call(1, vec![fixture.file(), open(b"shared-owner", 3, 0)]));
        let mut value = Encoder::new();
        value.write_u64(0);
        let opening = p::Operation::Open(p::OpenArgs {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: p::OpenOwner {
                client_id: 0,
                owner: b"shared-owner".to_vec(),
            },
            openhow: p::OpenHow::Unchecked(Fattr {
                attrmask: Bitmap::from_known_attrs(&[4]),
                attr_vals: value.into_bytes(),
            }),
            claim: p::OpenClaim::Null("file".into()),
        });
        let another = Credentials {
            uid: 1000,
            gid: 1000,
            groups: Vec::new(),
        };
        let wire = fixture.wire(
            2,
            true,
            vec![
                p::Operation::PutRootFh,
                p::Operation::Lookup("export".into()),
                opening,
            ],
        );
        assert_eq!(
            decode(&dispatch(&fixture.shared, &another, 1, &wire).unwrap()).status,
            Status::WrongCred
        );
        assert_eq!(
            std::fs::read(fixture.path.join("file")).unwrap(),
            b"original"
        );

        let auth = crate::AuthSys::current();
        let creator = Credentials {
            // Use a mapped UID even inside a single-UID build sandbox.
            uid: auth.uid,
            gid: auth.gid,
            groups: auth.gids,
        };
        let mut value = Encoder::new();
        value.write_u32(0);
        let create = p::Operation::Open(p::OpenArgs {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: p::OpenOwner {
                client_id: 0,
                owner: b"creator".to_vec(),
            },
            openhow: p::OpenHow::Unchecked(Fattr {
                attrmask: Bitmap::from_known_attrs(&[33]),
                attr_vals: value.into_bytes(),
            }),
            claim: p::OpenClaim::Null("mode-zero".into()),
        });
        let wire = fixture.wire(
            3,
            true,
            vec![
                p::Operation::PutRootFh,
                p::Operation::Lookup("export".into()),
                create,
            ],
        );
        assert_eq!(
            decode(&dispatch(&fixture.shared, &creator, 1, &wire).unwrap()).status,
            Status::Ok
        );
        assert_eq!(
            std::fs::metadata(fixture.path.join("mode-zero"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0
        );
    }

    #[test]
    fn destroy_session_must_be_last_and_replay_renews_lease() {
        let fixture = Fixture::new();
        assert_eq!(
            fixture
                .call(
                    1,
                    vec![
                        p::Operation::DestroySession(fixture.session),
                        p::Operation::PutRootFh
                    ]
                )
                .status,
            Status::NotOnlyOp
        );
        let wire = fixture.wire(2, true, vec![p::Operation::PutRootFh]);
        assert_eq!(
            decode(&dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap()).status,
            Status::Ok
        );
        {
            let mut state = fixture.shared.v4.lock().unwrap();
            for client in state.clients.values_mut() {
                client.renewed = Instant::now() - Duration::from_secs(60);
            }
        }
        assert_eq!(
            decode(&dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap()).status,
            Status::Ok
        );
        assert!(
            fixture
                .shared
                .v4
                .lock()
                .unwrap()
                .clients
                .values()
                .all(|c| c.renewed.elapsed() < Duration::from_secs(1))
        );
    }
    #[test]
    fn exclusive_create_advertises_attributes_and_replays_without_truncation() {
        let fixture = Fixture::new();
        let attrs = get_attributes(
            &fixture.shared,
            &fixture.cred,
            root(&fixture.shared),
            &Bitmap::from_known_attrs(&[0, 75]),
            1,
        )
        .unwrap();
        assert!(attrs.attrmask.contains(75));
        let mut values = Decoder::new(&attrs.attr_vals);
        assert!(Bitmap::decode(&mut values).unwrap().contains(75));
        assert_eq!(
            Bitmap::decode(&mut values).unwrap(),
            Bitmap::from_known_attrs(&[4, 33, 36, 37, 48, 54])
        );
        values.finish().unwrap();
        let create = |verifier| {
            let mut values = Encoder::new();
            values.write_u64(0);
            values.write_u32(0o600);
            p::Operation::Open(p::OpenArgs {
                seqid: 0,
                share_access: 3,
                share_deny: 0,
                owner: p::OpenOwner {
                    client_id: 0,
                    owner: b"exclusive".to_vec(),
                },
                openhow: p::OpenHow::ExclusiveWithAttrs {
                    verifier,
                    attrs: Fattr {
                        attrmask: Bitmap::from_known_attrs(&[4, 33]),
                        attr_vals: values.into_bytes(),
                    },
                },
                claim: p::OpenClaim::Null("exclusive".into()),
            })
        };
        let id = opened(&fixture.call(
            1,
            vec![
                p::Operation::PutRootFh,
                p::Operation::Lookup("export".into()),
                create([1; 8]),
            ],
        ));
        let node = fixture
            .shared
            .fs
            .lookup(fixture.shared.fs.root(), "exclusive", &fixture.cred)
            .unwrap();
        let result = fixture.call(
            2,
            vec![
                p::Operation::PutFh(
                    p::FileHandle::new(fixture.shared.handle(node).unwrap()).unwrap(),
                ),
                p::Operation::Write {
                    stateid: id,
                    offset: 0,
                    stable: p::StableHow::FileSync,
                    data: b"retained".to_vec(),
                },
                p::Operation::Close {
                    seqid: 0,
                    stateid: id,
                },
            ],
        );
        assert_eq!(result.status, Status::Ok);
        assert_eq!(
            fixture
                .call(
                    3,
                    vec![
                        p::Operation::PutRootFh,
                        p::Operation::Lookup("export".into()),
                        create([1; 8])
                    ]
                )
                .status,
            Status::Ok
        );
        assert_eq!(
            std::fs::read(fixture.path.join("exclusive")).unwrap(),
            b"retained"
        );
        assert_eq!(
            fixture
                .call(
                    4,
                    vec![
                        p::Operation::PutRootFh,
                        p::Operation::Lookup("export".into()),
                        create([2; 8])
                    ]
                )
                .status,
            Status::Exist
        );
    }
    #[test]
    fn illegal_operations_and_expired_volatile_handles_are_encoded_correctly() {
        let fixture = Fixture::new();
        let mut illegal = request(1, vec![p::Operation::PutRootFh]);
        let offset = illegal.len() - 4;
        illegal[offset..].copy_from_slice(&999u32.to_be_bytes());
        let reply = decode(&dispatch(&fixture.shared, &fixture.cred, 1, &illegal).unwrap());
        assert_eq!(reply.status, Status::OpIllegal);
        assert_eq!(reply.results[0].op_code(), p::OpCode::Illegal);
        let mut old_handle = fixture.shared.handle(fixture.shared.fs.root()).unwrap();
        old_handle[0] ^= 1;
        let reply = fixture.call(
            1,
            vec![p::Operation::PutFh(p::FileHandle::new(old_handle).unwrap())],
        );
        assert_eq!(reply.status, Status::FhExpired);
    }
    fn lock_state(response: &p::CompoundResponse) -> StateId {
        assert_eq!(response.status, Status::Ok);
        match response.results.last().unwrap() {
            p::OperationResult::Lock {
                stateid: Some(id), ..
            }
            | p::OperationResult::LockUnlock {
                stateid: Some(id), ..
            } => *id,
            value => panic!("{value:?}"),
        }
    }
    fn new_lock(open: StateId, owner: &[u8], offset: u64, length: u64) -> p::Operation {
        p::Operation::Lock(p::LockArgs {
            lock_type: p::LockType::Write,
            reclaim: false,
            offset,
            length,
            locker: p::Locker::New {
                open_seqid: 77,
                open_stateid: open,
                lock_seqid: 94,
                lock_owner: p::LockOwner {
                    client_id: u64::MAX,
                    owner: owner.to_vec(),
                },
            },
        })
    }
    fn test_lock(owner: &[u8], offset: u64, length: u64) -> p::Operation {
        p::Operation::LockTest(p::LockTestArgs {
            lock_type: p::LockType::Write,
            offset,
            length,
            owner: p::LockOwner {
                client_id: 0,
                owner: owner.to_vec(),
            },
        })
    }
    #[test]
    fn byte_range_locks_replay_split_conflicts_and_release() {
        let fixture = Fixture::new();
        let open = opened(&fixture.call(1, vec![fixture.file(), open(b"open", 3, 0)]));
        let request = fixture.wire(
            2,
            true,
            vec![fixture.file(), new_lock(open, b"owner-a", 10, 20)],
        );
        let reply = dispatch(&fixture.shared, &fixture.cred, 1, &request).unwrap();
        let lock = lock_state(&decode(&reply));
        assert_eq!(
            reply,
            dispatch(&fixture.shared, &fixture.cred, 1, &request).unwrap()
        );
        assert_eq!(
            fixture
                .call(3, vec![fixture.file(), test_lock(b"owner-b", 15, 1)])
                .status,
            Status::Denied
        );
        assert_eq!(
            fixture
                .call(4, vec![fixture.file(), p::Operation::FreeStateId(lock)])
                .status,
            Status::LocksHeld
        );
        assert_eq!(
            fixture
                .call(
                    5,
                    vec![
                        fixture.file(),
                        p::Operation::Close {
                            seqid: 0,
                            stateid: open
                        }
                    ]
                )
                .status,
            Status::LocksHeld
        );
        let unlocked = lock_state(&fixture.call(
            6,
            vec![
                fixture.file(),
                p::Operation::LockUnlock(p::LockUnlockArgs {
                    lock_type: p::LockType::Write,
                    seqid: 999,
                    lock_stateid: lock,
                    offset: 15,
                    length: 5,
                }),
            ],
        ));
        assert_eq!(
            fixture
                .call(7, vec![fixture.file(), test_lock(b"owner-b", 15, 5)])
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture
                .call(8, vec![fixture.file(), test_lock(b"owner-b", 14, 1)])
                .status,
            Status::Denied
        );
        assert_eq!(
            fixture
                .call(
                    9,
                    vec![
                        fixture.file(),
                        p::Operation::Read {
                            stateid: unlocked,
                            offset: 0,
                            count: 8
                        }
                    ]
                )
                .status,
            Status::Ok
        );
        let unlocked = lock_state(&fixture.call(
            10,
            vec![
                fixture.file(),
                p::Operation::LockUnlock(p::LockUnlockArgs {
                    lock_type: p::LockType::Write,
                    seqid: 0,
                    lock_stateid: unlocked,
                    offset: 0,
                    length: u64::MAX,
                }),
            ],
        ));
        assert_eq!(
            fixture
                .call(11, vec![p::Operation::FreeStateId(unlocked)])
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture
                .call(
                    12,
                    vec![
                        fixture.file(),
                        p::Operation::Close {
                            seqid: 0,
                            stateid: open
                        }
                    ]
                )
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture.shared.locks.lock().unwrap().test(
                fixture
                    .shared
                    .fs
                    .lookup(fixture.shared.fs.root(), "file", &fixture.cred)
                    .unwrap(),
                &crate::server::locks::Owner::Nfs4 {
                    client: 0,
                    owner: vec![]
                },
                true,
                crate::server::locks::Range::new(0, u64::MAX).unwrap()
            ),
            None
        );
    }
    #[test]
    fn held_open_survives_chmod_unlink_and_rejects_new_open() {
        let fixture = Fixture::new();
        let user = Credentials {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        let fh = fixture.file();
        let response = decode(
            &dispatch(
                &fixture.shared,
                &user,
                1,
                &fixture.wire(1, true, vec![fh.clone(), open(b"user-open", 3, 0)]),
            )
            .unwrap(),
        );
        let id = opened(&response);
        std::fs::set_permissions(
            fixture.path.join("file"),
            std::fs::Permissions::from_mode(0o0),
        )
        .unwrap();
        let result = decode(
            &dispatch(
                &fixture.shared,
                &user,
                1,
                &fixture.wire(2, true, vec![fh.clone(), open(b"new-open", 1, 0)]),
            )
            .unwrap(),
        );
        assert_eq!(result.status, Status::Access);
        let removed = fixture.call(
            3,
            vec![
                p::Operation::PutRootFh,
                p::Operation::Lookup("export".into()),
                p::Operation::Remove("file".into()),
            ],
        );
        assert_eq!(removed.status, Status::Ok);
        let result = decode(
            &dispatch(
                &fixture.shared,
                &user,
                1,
                &fixture.wire(
                    4,
                    true,
                    vec![
                        fh.clone(),
                        p::Operation::Write {
                            stateid: id,
                            offset: 0,
                            stable: p::StableHow::FileSync,
                            data: b"retained".to_vec(),
                        },
                        p::Operation::Read {
                            stateid: id,
                            offset: 0,
                            count: 8,
                        },
                        p::Operation::GetAttr(Bitmap::from_known_attrs(&[4, 35])),
                    ],
                ),
            )
            .unwrap(),
        );
        assert_eq!(result.status, Status::Ok);
        match &result.results[3] {
            p::OperationResult::Read { data, .. } => assert_eq!(data, b"retained"),
            value => panic!("{value:?}"),
        }
        let result = decode(
            &dispatch(
                &fixture.shared,
                &user,
                1,
                &fixture.wire(
                    5,
                    true,
                    vec![
                        fh.clone(),
                        p::Operation::Close {
                            seqid: 0,
                            stateid: id,
                        },
                    ],
                ),
            )
            .unwrap(),
        );
        assert_eq!(result.status, Status::Ok);
        assert_eq!(fixture.call(6, vec![fh]).status, Status::Stale);
    }

    #[test]
    fn separate_clients_conflict_and_lease_expiry_releases_locks() {
        let mut fixture = Fixture::new();
        let first_session = fixture.session;
        let id = opened(&fixture.call(1, vec![fixture.file(), open(b"opener", 3, 0)]));
        lock_state(&fixture.call(2, vec![fixture.file(), new_lock(id, b"same-owner", 0, 100)]));
        fixture.session = fixture.connect(b"second-client");
        let second = opened(&fixture.call(1, vec![fixture.file(), open(b"opener", 3, 0)]));
        assert_eq!(
            fixture
                .call(
                    2,
                    vec![fixture.file(), new_lock(second, b"same-owner", 0, 100)]
                )
                .status,
            Status::Denied
        );
        {
            let mut state = fixture.shared.v4.lock().unwrap();
            let first_client = state.sessions[&first_session].client;
            state.clients.get_mut(&first_client).unwrap().renewed =
                Instant::now() - Duration::from_secs(u64::from(LEASE) + 1);
        }
        lock_state(&fixture.call(
            3,
            vec![fixture.file(), new_lock(second, b"same-owner", 0, 100)],
        ));
        let state = fixture.shared.v4.lock().unwrap();
        assert_eq!(state.lock_states.len(), 1);
        assert_eq!(state.opens.len(), 1);
        assert!(!state.sessions.contains_key(&first_session));
    }
    #[test]
    fn idle_lease_monitor_releases_v40_and_session_locks_for_nlm() {
        for minor_version in [0, 1] {
            let fixture = Fixture::new();
            if minor_version == 0 {
                let client = v40_connect(&fixture, [3; 8]);
                let opened = opened(&v40_call(
                    &fixture,
                    vec![v40_root(&fixture), v40_open(client, 0)],
                ));
                let confirmed = v40_call(
                    &fixture,
                    vec![
                        fixture.file(),
                        p::Operation::OpenConfirm {
                            stateid: opened,
                            seqid: 1,
                        },
                    ],
                );
                let p::OperationResult::OpenConfirm {
                    stateid: Some(opened),
                    ..
                } = confirmed.results[1]
                else {
                    panic!("OPEN_CONFIRM: {confirmed:?}");
                };
                let mut locking = new_lock(opened, b"idle", 0, 100);
                if let p::Operation::Lock(p::LockArgs {
                    locker:
                        p::Locker::New {
                            open_seqid,
                            lock_seqid,
                            lock_owner,
                            ..
                        },
                    ..
                }) = &mut locking
                {
                    *open_seqid = 2;
                    *lock_seqid = 0;
                    lock_owner.client_id = client;
                }
                lock_state(&v40_call(&fixture, vec![fixture.file(), locking]));
            } else {
                let opened = opened(&fixture.call(1, vec![fixture.file(), open(b"idle", 3, 0)]));
                lock_state(
                    &fixture.call(2, vec![fixture.file(), new_lock(opened, b"idle", 0, 100)]),
                );
            }
            let node = fixture
                .shared
                .fs
                .lookup(fixture.shared.fs.root(), "file", &fixture.cred)
                .unwrap();
            let mut args = Encoder::new();
            args.write_opaque(b"cookie", 1024).unwrap();
            args.write_bool(false);
            args.write_bool(true);
            args.write_string("nlm-client", 1024).unwrap();
            args.write_opaque(&fixture.shared.handle(node).unwrap(), 64)
                .unwrap();
            args.write_opaque(b"nlm-owner", 1024).unwrap();
            args.write_i32(10);
            args.write_u64(0);
            args.write_u64(100);
            args.write_bool(false);
            args.write_i32(1);
            let nlm_lock = || {
                let reply = crate::server::nlm::dispatch(
                    &fixture.shared,
                    "127.0.0.1:12345".parse().unwrap(),
                    &fixture.cred,
                    22,
                    args.as_slice(),
                )
                .unwrap();
                let mut decoded = Decoder::new(&reply);
                assert_eq!(decoded.read_opaque(1024).unwrap(), b"cookie");
                let status = decoded.read_u32().unwrap();
                decoded.finish().unwrap();
                status
            };
            assert_eq!(nlm_lock(), 1, "NLM must conflict with active v4 lock");
            for client in fixture.shared.v4.lock().unwrap().clients.values_mut() {
                client.renewed = Instant::now() - Duration::from_secs(u64::from(LEASE) + 1);
            }
            // No NFSv4 request is sent after expiry: the periodic monitor alone
            // must make the range available to the surviving NLM client.
            pnfs_tick(&fixture.shared);
            assert!(fixture.shared.v4.lock().unwrap().lock_states.is_empty());
            assert_eq!(nlm_lock(), 0, "NLM must acquire the expired v4 range");
        }
    }
    #[test]
    fn reclaim_open_and_lock_complete_across_restart() {
        let mut fixture = Fixture::new();
        let directory =
            Arc::new(crate::server::state::Directory::open(fixture.path.join("recovery")).unwrap());
        fixture.shared.recovery = Some(directory.clone());
        let id = opened(&fixture.call(1, vec![fixture.file(), open(b"owner", 3, 0)]));
        lock_state(&fixture.call(2, vec![fixture.file(), new_lock(id, b"lock-owner", 2, 8)]));
        *fixture.shared.v4.lock().unwrap() = State::restore([8; 8], Some(&directory)).unwrap();
        fixture.session = fixture.connect(b"test-client");
        assert_eq!(
            fixture
                .call(1, vec![fixture.file(), open(b"new-open", 3, 0)])
                .status,
            Status::Grace
        );
        let reclaimed = opened(&fixture.call(
            2,
            vec![
                fixture.file(),
                p::Operation::Open(p::OpenArgs {
                    seqid: 0,
                    share_access: 3,
                    share_deny: 0,
                    owner: p::OpenOwner {
                        client_id: 0,
                        owner: b"owner".to_vec(),
                    },
                    openhow: p::OpenHow::NoCreate,
                    claim: p::OpenClaim::Previous(p::OpenDelegationType::None),
                }),
            ],
        ));
        let mut lock = new_lock(reclaimed, b"lock-owner", 2, 8);
        if let p::Operation::Lock(ref mut args) = lock {
            args.reclaim = true;
        }
        lock_state(&fixture.call(3, vec![fixture.file(), lock]));
        assert_eq!(
            fixture
                .call(4, vec![p::Operation::ReclaimComplete { one_fs: false }])
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture
                .call(
                    5,
                    vec![
                        fixture.file(),
                        p::Operation::Read {
                            stateid: reclaimed,
                            offset: 0,
                            count: 8
                        }
                    ]
                )
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture
                .call(6, vec![p::Operation::ReclaimComplete { one_fs: false }])
                .status,
            Status::CompleteAlready
        );
        let next = State::restore([7; 8], Some(&directory)).unwrap();
        assert!(next.recovery.in_grace());
        assert_eq!(
            next.server_identity,
            fixture.shared.v4.lock().unwrap().server_identity
        );
    }
    #[test]
    fn setattr_reports_applied_size_when_later_acl_is_rejected() {
        let fixture = Fixture::new();
        let mut values = Encoder::new();
        values.write_u64(3);
        values.write_u32(1);
        values.write_u32(0);
        values.write_u32(0);
        values.write_u32(2); // Valid NFSv4 write without append cannot map to POSIX.
        values.write_string("OWNER@", 1024).unwrap();
        let attrs = Fattr {
            attrmask: Bitmap::from_known_attrs(&[4, 12]),
            attr_vals: values.into_bytes(),
        };
        let wire = fixture.wire(
            1,
            true,
            vec![
                fixture.file(),
                p::Operation::SetAttr {
                    stateid: StateId::anonymous(),
                    attrs,
                },
            ],
        );
        let reply = dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap();
        let mut d = Decoder::new(&reply);
        assert_ne!(d.read_u32().unwrap(), 0);
        d.read_opaque(1024).unwrap();
        assert_eq!(d.read_u32().unwrap(), 3);
        assert_eq!(d.read_u32().unwrap(), 53);
        assert_eq!(d.read_u32().unwrap(), 0);
        d.read_fixed_opaque(36).unwrap();
        assert_eq!(d.read_u32().unwrap(), 22);
        assert_eq!(d.read_u32().unwrap(), 0);
        assert_eq!(d.read_u32().unwrap(), 34);
        assert_ne!(d.read_u32().unwrap(), 0);
        assert_eq!(
            Bitmap::decode(&mut d).unwrap(),
            Bitmap::from_known_attrs(&[4])
        );
        d.finish().unwrap();
        assert_eq!(std::fs::read(fixture.path.join("file")).unwrap(), b"ori");
        assert_eq!(
            reply,
            dispatch(&fixture.shared, &fixture.cred, 1, &wire).unwrap()
        );
    }
    #[test]
    fn create_and_open_acl_mode_precedence_and_replay() {
        let fixture = Fixture::new();
        let attrs = |directory: bool| {
            let mut values = Encoder::new();
            values.write_u32(1);
            values.write_u32(0);
            values.write_u32(if directory { 3 } else { 0 });
            values.write_u32(if directory { 1 | 6 | 32 | 64 } else { 1 | 6 });
            values.write_string("OWNER@", 1024).unwrap();
            values.write_u32(0o777);
            Fattr {
                attrmask: Bitmap::from_known_attrs(&[12, 33]),
                attr_vals: values.into_bytes(),
            }
        };
        let create = p::Operation::Create(p::CreateArgs {
            kind: p::CreateKind::Directory,
            name: "private".into(),
            attrs: attrs(true),
        });
        let root = || v40_root(&fixture);
        let response = fixture.call(
            1,
            vec![
                root(),
                create,
                p::Operation::GetAttr(Bitmap::from_known_attrs(&[12, 33, 58, 75])),
            ],
        );
        assert_eq!(response.status, Status::Ok);
        let p::OperationResult::GetAttr {
            attrs: Some(got), ..
        } = response.results.last().unwrap()
        else {
            panic!()
        };
        let mut d = Decoder::new(&got.attr_vals);
        let acl = d.read_array::<p::NfsAce>(1024).unwrap();
        assert!(acl.iter().any(|a| a.flag & 0x0b == 0x0b));
        assert_eq!(d.read_u32().unwrap(), 0o700);
        assert_eq!(d.read_u32().unwrap(), 0);
        assert_eq!(d.read_array::<p::NfsAce>(1024).unwrap(), acl);
        let exclusive_attrs = Bitmap::decode(&mut d).unwrap();
        assert!(exclusive_attrs.contains(12) && exclusive_attrs.contains(58));
        d.finish().unwrap();
        let open = |name: &str, openhow| {
            p::Operation::Open(p::OpenArgs {
                seqid: 0,
                share_access: 3,
                share_deny: 0,
                owner: p::OpenOwner {
                    client_id: 0,
                    owner: name.as_bytes().to_vec(),
                },
                openhow,
                claim: p::OpenClaim::Null(name.into()),
            })
        };
        for (index, (name, how)) in [
            ("guarded", p::OpenHow::Guarded(attrs(false))),
            (
                "exclusive",
                p::OpenHow::ExclusiveWithAttrs {
                    verifier: [1; 8],
                    attrs: attrs(false),
                },
            ),
            ("unchecked", p::OpenHow::Unchecked(attrs(false))),
        ]
        .into_iter()
        .enumerate()
        {
            let sequence = index as u32 + 2;
            let operations = vec![root(), open(name, how)];
            let reply = fixture.call(sequence, operations.clone());
            assert_eq!(reply.status, Status::Ok);
            assert_eq!(reply, fixture.call(sequence, operations));
            let p::OperationResult::Open {
                result: Some(result),
                ..
            } = reply.results.last().unwrap()
            else {
                panic!()
            };
            assert!(result.attrset.contains(12) && result.attrset.contains(33));
            assert_eq!(
                std::fs::metadata(fixture.path.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let existing = fixture.call(
            5,
            vec![root(), open("file", p::OpenHow::Unchecked(attrs(false)))],
        );
        assert_eq!(existing.status, Status::Ok);
        let p::OperationResult::Open {
            result: Some(result),
            ..
        } = existing.results.last().unwrap()
        else {
            panic!()
        };
        assert_eq!(result.attrset, Bitmap::empty());
        assert_eq!(
            std::fs::metadata(fixture.path.join("file"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o666
        );
        assert_eq!(
            std::fs::read(fixture.path.join("file")).unwrap(),
            b"original"
        );
    }

    #[test]
    fn dacl_creation_and_invalid_acl_leave_no_partial_objects() {
        let fixture = Fixture::new();
        let create = |name: &str, mask: &[u32], flags: u32| {
            let mut values = Encoder::new();
            values.write_u32(flags);
            values.write_u32(0);
            p::Operation::Create(p::CreateArgs {
                kind: p::CreateKind::Directory,
                name: name.to_owned(),
                attrs: Fattr {
                    attrmask: Bitmap::from_known_attrs(mask),
                    attr_vals: values.into_bytes(),
                },
            })
        };
        for (sequence, mask, flags, expected) in [
            (1, &[12, 58][..], 0, Status::AttrNotSupp),
            (2, &[58], 1, Status::NotSupported),
        ] {
            assert_eq!(
                fixture
                    .call(
                        sequence,
                        vec![v40_root(&fixture), create("invalid", mask, flags)]
                    )
                    .status,
                expected
            );
            assert!(!fixture.path.join("invalid").exists());
        }
        assert_eq!(
            fixture
                .call(3, vec![v40_root(&fixture), create("deny-all", &[58], 0)])
                .status,
            Status::Ok
        );
        assert_eq!(
            std::fs::metadata(fixture.path.join("deny-all"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0
        );
        assert_eq!(
            v40_call(
                &fixture,
                vec![v40_root(&fixture), create("minor-zero", &[58], 0)]
            )
            .status,
            Status::AttrNotSupp
        );
        assert!(!fixture.path.join("minor-zero").exists());
    }

    #[test]
    fn acl_attributes_roundtrip_via_setattr_and_getattr() {
        let fixture = Fixture::new();
        let node = fixture
            .shared
            .fs
            .lookup(fixture.shared.fs.root(), "file", &fixture.cred)
            .unwrap();
        let acl = fixture.shared.fs.get_acl(node, &fixture.cred).unwrap();
        let mut values = Encoder::new();
        values.write_u32(acl.len() as u32);
        for ace in &acl {
            values.write_u32(ace.ace_type);
            values.write_u32(ace.flag);
            values.write_u32(ace.access_mask);
            values.write_string(&ace.who, 1024).unwrap();
        }
        let attrs = Fattr {
            attrmask: Bitmap::from_known_attrs(&[12]),
            attr_vals: values.into_bytes(),
        };
        assert_eq!(
            fixture
                .call(
                    1,
                    vec![
                        fixture.file(),
                        p::Operation::SetAttr {
                            stateid: StateId::anonymous(),
                            attrs
                        }
                    ]
                )
                .status,
            Status::Ok
        );
        let response = fixture.call(
            2,
            vec![
                fixture.file(),
                p::Operation::GetAttr(Bitmap::from_known_attrs(&[12, 13])),
            ],
        );
        assert_eq!(response.status, Status::Ok);
        match response.results.last().unwrap() {
            p::OperationResult::GetAttr {
                attrs: Some(attrs), ..
            } => {
                assert!(attrs.attrmask.contains(12));
                let mut d = Decoder::new(&attrs.attr_vals);
                assert_eq!(d.read_array::<p::NfsAce>(1024).unwrap(), acl);
                assert_eq!(d.read_u32().unwrap(), 3);
                d.finish().unwrap();
            }
            value => panic!("{value:?}"),
        }
    }

    #[test]
    fn directory_access_requires_write_and_search_for_mutations() {
        let mut fixture = Fixture::new();
        let root = fixture.shared.fs.root();
        let attr = fixture.shared.fs.getattr(root, &fixture.cred).unwrap();
        let handle = p::FileHandle::new(fixture.shared.handle(root).unwrap()).unwrap();
        fixture.cred = Credentials {
            uid: attr.uid.wrapping_add(1),
            gid: attr.gid.wrapping_add(1),
            groups: Vec::new(),
        };
        for (sequence, mode, expected) in [(1, 0o702, 0), (2, 0o703, 30)] {
            // Keep the daemon owner's permissions independent of remote credentials.
            std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(mode)).unwrap();
            let response = fixture.call(
                sequence,
                vec![
                    p::Operation::PutFh(handle.clone()),
                    p::Operation::Access(31),
                ],
            );
            assert_eq!(response.status, Status::Ok);
            match response.results.last().unwrap() {
                p::OperationResult::Access {
                    result: Some(result),
                    ..
                } => {
                    assert_eq!(result.supported, 31);
                    assert_eq!(result.access, expected);
                }
                value => panic!("{value:?}"),
            }
        }
    }

    #[test]
    #[ignore = "requires mapped GIDs 2000/2001 for POSIX ACL xattrs; run in the Docker test container"]
    fn directory_access_cannot_combine_distinct_acl_group_grants() {
        let mut fixture = Fixture::new();

        // Directory mutation requires write and search in one matching ACL
        // class; two supplementary groups must not combine separate grants.
        use std::os::fd::AsRawFd;
        let directory = std::fs::File::open(&fixture.path).unwrap();
        let mut posix_acl = 2u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in [
            (1u16, 7u16, u32::MAX),
            (4, 0, u32::MAX),
            (8, 2, 2000),
            (8, 1, 2001),
            (16, 3, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            posix_acl.extend_from_slice(&tag.to_le_bytes());
            posix_acl.extend_from_slice(&permissions.to_le_bytes());
            posix_acl.extend_from_slice(&id.to_le_bytes());
        }
        // SAFETY: the directory descriptor, literal xattr name and encoded ACL
        // buffer all remain valid throughout this synchronous syscall.
        let result = unsafe {
            libc::fsetxattr(
                directory.as_raw_fd(),
                c"system.posix_acl_access".as_ptr(),
                posix_acl.as_ptr().cast(),
                posix_acl.len(),
                0,
            )
        };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        let root = fixture.shared.fs.root();
        fixture.cred = Credentials {
            uid: fixture
                .shared
                .fs
                .getattr(root, &fixture.cred)
                .unwrap()
                .uid
                .wrapping_add(1),
            gid: 2000,
            groups: vec![2001],
        };
        let response = fixture.call(
            1,
            vec![
                p::Operation::PutFh(
                    p::FileHandle::new(fixture.shared.handle(root).unwrap()).unwrap(),
                ),
                p::Operation::Access(31),
            ],
        );
        assert_eq!(response.status, Status::Ok);
        match response.results.last().unwrap() {
            p::OperationResult::Access {
                result: Some(result),
                ..
            } => {
                assert_eq!(result.supported, 31);
                assert_eq!(result.access, 2);
            }
            value => panic!("{value:?}"),
        }
    }
    fn enable_fake_backchannel(fixture: &mut Fixture) -> u64 {
        fixture.shared.options.delegations = true;
        let mut state = fixture.shared.v4.lock().unwrap();
        let client = state.sessions[&fixture.session].client;
        assert!(state.delegations.register(
            fixture.session,
            client,
            1,
            Some("127.0.0.1:1".parse().unwrap()),
            0x40000001,
            Some(super::super::callback::Auth::default())
        ));
        client
    }
    #[test]
    fn disconnected_backchannel_requires_bind_and_replays_unacknowledged_callback() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};

        fn read_callback(stream: &mut TcpStream) -> Vec<u8> {
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut marker = [0; 4];
            stream.read_exact(&mut marker).unwrap();
            let mut call = vec![0; (u32::from_be_bytes(marker) & 0x7fff_ffff) as usize];
            stream.read_exact(&mut call).unwrap();
            call
        }
        let mut fixture = Fixture::new();
        let client = enable_fake_backchannel(&mut fixture);
        let peer = "127.0.0.1:1".parse().unwrap();
        let control = Arc::new(crate::server::Control {
            stopped: std::sync::atomic::AtomicBool::new(false),
            sockets: Mutex::new(HashMap::new()),
        });
        // Use two distinct TCP connections and force the same registry key,
        // without depending on when the kernel recycles ephemeral ports.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || {
            let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let registration = fixture
                .shared
                .callbacks
                .register(
                    peer,
                    listener.accept().unwrap().0,
                    Duration::from_secs(3),
                    control.clone(),
                )
                .unwrap();
            (registration, stream)
        };
        let send = || {
            delegations::enqueue_callback(
                &fixture.shared,
                &mut fixture.shared.v4.lock().unwrap(),
                client,
                5,
                &[0; 4],
                [7; 12],
            )
        };
        let (first, mut old_stream) = connect();
        send().unwrap();
        let original = read_callback(&mut old_stream);
        disconnect_peer(&fixture.shared, peer);
        drop((first, old_stream));

        let (_second, mut new_stream) = connect();
        assert!(!has_backchannel(&fixture.shared, peer));
        assert_eq!(send(), Err(Status::Delay));
        let sequence = fixture.call(1, vec![p::Operation::PutRootFh]);
        assert!(matches!(
            &sequence.results[0],
            p::OperationResult::Sequence { result: Some(result), .. }
                if result.status_flags & p::SEQ4_STATUS_CB_PATH_DOWN_SESSION != 0
        ));
        let bind = request(
            1,
            vec![p::Operation::BindConnToSession(p::BindConnToSessionArgs {
                session_id: fixture.session,
                direction: p::ChannelDirFromClient::Back,
                use_conn_in_rdma_mode: false,
            })],
        );
        let reply = dispatch_from(&fixture.shared, &fixture.cred, Some(peer), 1, &bind).unwrap();
        assert_eq!(decode(&reply).status, Status::Ok);
        assert!(has_backchannel(&fixture.shared, peer));
        let retried = read_callback(&mut new_stream);
        // Only the RPC XID may change. Reusing a CB_SEQUENCE slot with
        // different arguments would make the receiver reject the retry.
        assert_eq!(&retried[4..], &original[4..]);
        control.stop();
        fixture.shared.callbacks.shutdown();
    }
    #[test]
    fn backchannel_idle_lifetime_is_bound_to_live_session_and_lease() {
        let mut fixture = Fixture::new();
        let peer = "127.0.0.1:1".parse().unwrap();
        assert!(!has_backchannel(&fixture.shared, peer));
        let client = enable_fake_backchannel(&mut fixture);
        assert!(has_backchannel(&fixture.shared, peer));
        assert!(!has_backchannel(
            &fixture.shared,
            "127.0.0.1:2".parse().unwrap()
        ));
        fixture
            .shared
            .v4
            .lock()
            .unwrap()
            .clients
            .get_mut(&client)
            .unwrap()
            .renewed = Instant::now() - Duration::from_secs(u64::from(LEASE) + 1);
        assert!(!has_backchannel(&fixture.shared, peer));
        {
            let mut state = fixture.shared.v4.lock().unwrap();
            state.clients.get_mut(&client).unwrap().renewed = Instant::now();
            state.sessions.remove(&fixture.session);
        }
        assert!(!has_backchannel(&fixture.shared, peer));
    }
    fn delegated(response: &p::CompoundResponse) -> StateId {
        assert_eq!(response.status, Status::Ok);
        match response.results.last().unwrap() {
            p::OperationResult::Open {
                result: Some(result),
                ..
            } => match &result.delegation {
                p::OpenDelegation::Read(grant) => grant.stateid,
                _ => panic!("read delegation expected"),
            },
            value => panic!("{value:?}"),
        }
    }
    #[test]
    fn delegation_retains_unlinked_handle_and_checks_future_state_sequence() {
        let mut fixture = Fixture::new();
        enable_fake_backchannel(&mut fixture);
        let fh = fixture.file();
        let opened_response = fixture.call(1, vec![fh.clone(), open(b"delegated", 1, 0)]);
        let openid = opened(&opened_response);
        let delegation = delegated(&opened_response);
        assert_eq!(
            fixture
                .call(
                    2,
                    vec![
                        fh.clone(),
                        p::Operation::Close {
                            seqid: 0,
                            stateid: openid
                        }
                    ]
                )
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture
                .call(
                    3,
                    vec![
                        p::Operation::PutRootFh,
                        p::Operation::Lookup("export".into()),
                        p::Operation::Remove("file".into())
                    ]
                )
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture
                .call(
                    4,
                    vec![
                        fh.clone(),
                        p::Operation::Read {
                            stateid: delegation,
                            offset: 0,
                            count: 8
                        },
                        p::Operation::GetAttr(Bitmap::from_known_attrs(&[2, 4, 19, 35]))
                    ]
                )
                .status,
            Status::Ok
        );
        let future = StateId {
            seqid: delegation.seqid + 1,
            ..delegation
        };
        assert_eq!(
            fixture
                .call(5, vec![fh.clone(), p::Operation::DelegReturn(future)])
                .status,
            Status::BadStateId
        );
        assert_eq!(
            fixture
                .call(6, vec![fh.clone(), p::Operation::DelegReturn(delegation)])
                .status,
            Status::Ok
        );
        assert_eq!(fixture.call(7, vec![fh]).status, Status::Stale);
    }
    #[test]
    fn destroy_client_refuses_remaining_delegation_after_open_and_session_close() {
        let mut fixture = Fixture::new();
        let client = enable_fake_backchannel(&mut fixture);
        let response = fixture.call(1, vec![fixture.file(), open(b"delegated", 1, 0)]);
        let openid = opened(&response);
        delegated(&response);
        assert_eq!(
            fixture
                .call(
                    2,
                    vec![
                        fixture.file(),
                        p::Operation::Close {
                            seqid: 0,
                            stateid: openid
                        },
                        p::Operation::DestroySession(fixture.session)
                    ]
                )
                .status,
            Status::Ok
        );
        let reply = decode(
            &dispatch(
                &fixture.shared,
                &fixture.cred,
                1,
                &request(1, vec![p::Operation::DestroyClientId(client)]),
            )
            .unwrap(),
        );
        assert_eq!(reply.status, Status::ClientIdBusy);
    }
    #[test]
    fn client_capacity_reclaims_only_stateless_clients_under_pressure() {
        let fixture = Fixture::new();
        let mut first = None;
        for index in 0..MAX_CLIENTS + 8 {
            let response = decode(
                &dispatch(
                    &fixture.shared,
                    &fixture.cred,
                    1,
                    &request(
                        1,
                        vec![p::Operation::ExchangeId(p::ExchangeIdArgs {
                            client_owner: p::ClientOwner {
                                verifier: [4; 8],
                                owner_id: format!("short-lived-{index}").into_bytes(),
                            },
                            flags: 0,
                        })],
                    ),
                )
                .unwrap(),
            );
            assert_eq!(response.status, Status::Ok);
            if let p::OperationResult::ExchangeId {
                result: Some(result),
                ..
            } = &response.results[0]
            {
                first.get_or_insert(result.client_id);
            }
        }
        assert_eq!(fixture.call(1, vec![fixture.file()]).status, Status::Ok);
        assert_eq!(fixture.shared.v4.lock().unwrap().clients.len(), MAX_CLIENTS);
        let response = decode(
            &dispatch(
                &fixture.shared,
                &fixture.cred,
                1,
                &request(
                    1,
                    vec![p::Operation::CreateSession(p::CreateSessionArgs {
                        client_id: first.unwrap(),
                        sequence_id: 1,
                        flags: 0,
                        fore_channel_attrs: p::ChannelAttrs::fore_channel_default(),
                        back_channel_attrs: p::ChannelAttrs::back_channel_disabled(),
                        callback_program: 0,
                        callback_sec_parms: vec![],
                    })],
                ),
            )
            .unwrap(),
        );
        assert_eq!(response.status, Status::StaleClientId);
    }
    #[test]
    fn new_client_verifier_preserves_live_state_until_create_session_confirms() {
        let fixture = Fixture::new();
        let openid = opened(&fixture.call(1, vec![fixture.file(), open(b"live", 3, 0)]));
        lock_state(&fixture.call(2, vec![fixture.file(), new_lock(openid, b"held", 0, 8)]));
        let exchange = request(
            1,
            vec![p::Operation::ExchangeId(p::ExchangeIdArgs {
                client_owner: p::ClientOwner {
                    verifier: [2; 8],
                    owner_id: b"test-client".to_vec(),
                },
                flags: 0,
            })],
        );
        let response = decode(&dispatch(&fixture.shared, &fixture.cred, 1, &exchange).unwrap());
        let client = match response.results[0] {
            p::OperationResult::ExchangeId {
                result: Some(ref result),
                ..
            } => result.client_id,
            _ => panic!("exchange"),
        };
        assert_eq!(
            fixture
                .call(
                    3,
                    vec![
                        fixture.file(),
                        p::Operation::Read {
                            stateid: openid,
                            offset: 0,
                            count: 8
                        }
                    ]
                )
                .status,
            Status::Ok
        );
        assert_eq!(fixture.shared.v4.lock().unwrap().lock_states.len(), 1);
        let confirmation = request(
            1,
            vec![p::Operation::CreateSession(p::CreateSessionArgs {
                client_id: client,
                sequence_id: 1,
                flags: 0,
                fore_channel_attrs: p::ChannelAttrs::fore_channel_default(),
                back_channel_attrs: p::ChannelAttrs::back_channel_disabled(),
                callback_program: 0,
                callback_sec_parms: vec![],
            })],
        );
        assert_eq!(
            decode(&dispatch(&fixture.shared, &fixture.cred, 1, &confirmation).unwrap()).status,
            Status::Ok
        );
        assert_eq!(fixture.call(4, vec![]).status, Status::BadSession);
        let state = fixture.shared.v4.lock().unwrap();
        assert!(state.opens.is_empty());
        assert!(state.lock_states.is_empty());
    }
    #[test]
    fn delegated_open_claim_uses_existing_authority_after_chmod_and_unlink() {
        let mut fixture = Fixture::new();
        enable_fake_backchannel(&mut fixture);
        fixture.cred = Credentials {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        };
        let fh = fixture.file();
        let response = fixture.call(1, vec![fh.clone(), open(b"initial", 1, 0)]);
        let grant = delegated(&response);
        let openid = opened(&response);
        std::fs::set_permissions(
            fixture.path.join("file"),
            std::fs::Permissions::from_mode(0o0),
        )
        .unwrap();
        assert_eq!(
            fixture
                .call(
                    2,
                    vec![
                        fh.clone(),
                        p::Operation::Close {
                            seqid: 0,
                            stateid: openid
                        }
                    ]
                )
                .status,
            Status::Ok
        );
        assert_eq!(
            fixture
                .call(3, vec![fh.clone(), open(b"unauthorized-new", 1, 0)])
                .status,
            Status::Access
        );
        assert_eq!(
            fixture
                .call(
                    4,
                    vec![
                        p::Operation::PutRootFh,
                        p::Operation::Lookup("export".into()),
                        p::Operation::Remove("file".into())
                    ]
                )
                .status,
            Status::Ok
        );
        let operation = p::Operation::Open(p::OpenArgs {
            seqid: 0,
            share_access: 1,
            share_deny: 0,
            owner: p::OpenOwner {
                client_id: 0,
                owner: b"delegated-local-open".to_vec(),
            },
            openhow: p::OpenHow::NoCreate,
            claim: p::OpenClaim::DelegateCurrentFileHandle(grant),
        });
        let reclaimed = opened(&fixture.call(5, vec![fh.clone(), operation]));
        assert_eq!(
            fixture
                .call(
                    6,
                    vec![
                        fh,
                        p::Operation::Read {
                            stateid: reclaimed,
                            offset: 0,
                            count: 8
                        }
                    ]
                )
                .status,
            Status::Ok
        );
    }
}
