//! NFSv4.0 client confirmation and owner sequencing (RFC 7530 sections 9/16).
use super::*;
use crate::v4::proto::{LockOwner, Locker};
use std::collections::HashSet;
use std::net::SocketAddr;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Callback {
    pub address: Option<SocketAddr>,
    pub program: u32,
    pub ident: u32,
    pub direct_gss: Option<crate::rpcsec_gss::GssConfig>,
}
pub(super) enum Args {
    Set([u8; 8], Vec<u8>, u32, String, String, u32),
    Confirm(u64, [u8; 8]),
    Renew(u64),
    Purge(u64),
    Release(LockOwner),
}
struct Pending {
    client: Client,
    confirm: [u8; 8],
    callback: Callback,
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct Owner {
    client: u64,
    name: Vec<u8>,
    lock: bool,
}
struct Replay {
    identity: ReplayIdentity,
    seqid: u32,
    wire: Vec<u8>,
    input: Option<Node>,
    input_state: Option<[u8; 12]>,
    output: Option<Node>,
    state: Option<StateId>,
    status: Status,
    body: Vec<u8>,
}
struct OwnerState {
    identity: StateIdentity,
    confirmed: bool,
    last: Option<Replay>,
    touched: Instant,
}
#[derive(Default)]
pub(super) struct State {
    pending: HashMap<u64, Pending>,
    confirmed: HashMap<u64, [u8; 8]>,
    owners: HashMap<Owner, OwnerState>,
    reclaimed: HashSet<u64>,
}
impl State {
    pub fn retain_clients(&mut self, clients: &HashMap<u64, Client>) {
        self.pending
            .retain(|_, p| p.client.renewed.elapsed() < Duration::from_secs(LEASE.into()));
        self.confirmed.retain(|id, _| clients.contains_key(id));
        self.owners
            .retain(|owner, _| clients.contains_key(&owner.client));
        self.reclaimed.retain(|id| clients.contains_key(id));
    }
    pub fn confirmed_owner(&self, client: u64, owner: &[u8]) -> bool {
        self.owners
            .get(&Owner {
                client,
                name: owner.to_vec(),
                lock: false,
            })
            .is_some_and(|record| record.confirmed)
    }
}
pub(super) fn parse(code: u32, d: &mut Decoder<'_>) -> Result<Args, RpcError> {
    Ok(match code {
        7 => Args::Purge(d.read_u64()?),
        30 => Args::Renew(d.read_u64()?),
        35 => Args::Set(
            fixed(d)?,
            d.read_opaque_vec(1024)?,
            d.read_u32()?,
            d.read_string(32)?,
            d.read_string(1024)?,
            d.read_u32()?,
        ),
        36 => Args::Confirm(d.read_u64()?, fixed(d)?),
        39 => Args::Release(LockOwner::decode(d)?),
        _ => return Err(RpcError::GarbageArgs),
    })
}
fn callback(
    program: u32,
    netid: &str,
    universal: &str,
    ident: u32,
    peer: Option<SocketAddr>,
    missing_gss: bool,
) -> Callback {
    let address = (|| {
        let (address, lo) = universal.rsplit_once('.')?;
        let (address, hi) = address.rsplit_once('.')?;
        let ip: std::net::IpAddr = address.parse().ok()?;
        let port = u16::from(hi.parse::<u8>().ok()?) * 256 + u16::from(lo.parse::<u8>().ok()?);
        // Never downgrade a protected SETCLIENTID callback to AUTH_SYS.
        if missing_gss
            || program == 0
            || port == 0
            || peer?.ip() != ip
            || !matches!(
                (netid, ip),
                ("tcp", std::net::IpAddr::V4(_)) | ("tcp6", std::net::IpAddr::V6(_))
            )
        {
            return None;
        }
        Some(SocketAddr::new(ip, port))
    })();
    Callback {
        address,
        program,
        ident,
        direct_gss: None,
    }
}
fn client(state: &super::State, id: u64) -> NResult<&Client> {
    state
        .clients
        .get(&id)
        .filter(|c| c.minor_version == 0)
        .filter(|_| state.minor0.confirmed.contains_key(&id))
        .ok_or(Status::StaleClientId)
}
fn state_client(state: &super::State, id: StateId, uid: u32) -> Option<u64> {
    state
        .opens
        .get(&id.other)
        .filter(|o| o.identity.uid == uid)
        .map(|o| o.client)
        .or_else(|| {
            state
                .lock_states
                .get(&id.other)
                .filter(|o| o.uid == uid)
                .map(|o| o.client)
        })
        .or_else(|| state.delegations.client(id, uid))
        .or_else(|| {
            state.minor0.owners.iter().find_map(|(owner, record)| {
                (record.identity.uid == uid
                    && record
                        .last
                        .as_ref()
                        .is_some_and(|r| r.input_state == Some(id.other)))
                .then_some(owner.client)
            })
        })
}
fn request_client(state: &super::State, cred: &Credentials, request: &Request) -> Option<u64> {
    match &request.args {
        super::Args::Open(args) => Some(args.client),
        super::Args::State(id)
        | super::Args::Read(id, ..)
        | super::Args::Write(id, ..)
        | super::Args::SetAttr(id, _)
        | super::Args::Downgrade(id, ..) => state_client(state, *id, cred.uid),
        super::Args::Lock(args) => match &args.locker {
            Locker::New { lock_owner, .. } => Some(lock_owner.client_id),
            Locker::Existing { lock_stateid, .. } => state_client(state, *lock_stateid, cred.uid),
        },
        super::Args::LockUnlock(args) => state_client(state, args.lock_stateid, cred.uid),
        super::Args::LockTest(args) => Some(args.owner.client_id),
        super::Args::Minor0(Args::Renew(id) | Args::Purge(id)) => Some(*id),
        super::Args::Minor0(Args::Release(owner)) => Some(owner.client_id),
        _ => None,
    }
}
pub(super) fn infer_client(
    state: &super::State,
    cred: &Credentials,
    requests: &[Request],
) -> Option<u64> {
    requests
        .iter()
        .find_map(|r| request_client(state, cred, r))
        .filter(|id| client(state, *id).is_ok())
}
pub(super) fn expire_recovery(shared: &Shared, state: &mut super::State) -> NResult<()> {
    let unused: Vec<_> = state
        .minor0
        .owners
        .iter()
        .filter(|(owner, record)| {
            record.touched.elapsed() >= Duration::from_secs(LEASE.into())
                && (!record.confirmed
                    || if owner.lock {
                        !state
                            .lock_states
                            .values()
                            .any(|lock| lock.client == owner.client && lock.owner == owner.name)
                    } else {
                        !state
                            .opens
                            .values()
                            .any(|open| open.client == owner.client && open.owner == owner.name)
                    })
        })
        .map(|(owner, _)| owner.clone())
        .collect();
    for owner in unused {
        discard_owner(state, &owner);
    }
    if state.recovery.grace_ended() {
        let keys: Vec<_> = state
            .minor0
            .reclaimed
            .iter()
            .filter_map(|id| state.clients.get(id))
            .map(recovery::Key::from)
            .collect();
        for key in keys {
            state.recovery.complete(shared.recovery.as_deref(), key)?;
        }
        state.minor0.reclaimed.clear();
    }
    Ok(())
}
fn discard_owner(state: &mut super::State, owner: &Owner) {
    if !owner.lock {
        state
            .opens
            .retain(|_, open| open.client != owner.client || open.owner != owner.name);
    }
    state.minor0.owners.remove(owner);
}
fn control(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &mut Context,
    args: &Args,
    e: &mut Encoder,
) -> NResult<()> {
    match args {
        Args::Set(verifier, owner, program, netid, address, ident) => {
            if owner.is_empty() {
                return Err(Status::Inval);
            }
            let direct_gss = context.gss_service.and_then(|service| {
                shared.security.as_ref()?.direct_callback(
                    context.gss_principal.as_deref()?,
                    context.peer?.ip(),
                    service,
                )
            });
            let mut callback = callback(
                *program,
                netid,
                address,
                *ident,
                context.peer,
                context.gss_service.is_some() && direct_gss.is_none(),
            );
            callback.direct_gss = direct_gss;
            let existing = state
                .clients
                .iter()
                .find(|(_, c)| c.minor_version == 0 && c.owner == *owner)
                .map(|(id, c)| (*id, c.clone()));
            if let Some((id, old)) = &existing
                && !old.managed_by(cred, context)
                && state.has_client_state(*id)
            {
                enc(e.write_string("tcp", 32))?;
                enc(e.write_string("0.0.0.0.0.0", 1024))?;
                return Err(Status::ClidInUse);
            }
            if let Some((id, pending)) = state.minor0.pending.iter().find(|(_, p)| {
                p.client.owner == *owner
                    && p.client.verifier == *verifier
                    && p.client.managed_by(cred, context)
                    && p.callback == callback
            }) {
                e.write_u64(*id);
                e.write_fixed_opaque(&pending.confirm);
                return Ok(());
            }
            if state.minor0.pending.len() >= MAX_CLIENTS {
                return Err(Status::Resource);
            }
            state.reserve_client_slot(shared)?;
            let id = existing
                .filter(|(_, c)| c.verifier == *verifier && c.managed_by(cred, context))
                .map_or_else(|| state.allocate(), |(id, _)| id);
            let mut confirm = [0; 8];
            getrandom::fill(&mut confirm).map_err(|_| Status::ServerFault)?;
            state
                .minor0
                .pending
                .retain(|_, p| p.client.owner != *owner || !p.client.managed_by(cred, context));
            state.minor0.pending.insert(
                id,
                Pending {
                    client: Client {
                        minor_version: 0,
                        owner: owner.clone(),
                        verifier: *verifier,
                        uid: cred.uid,
                        principal: context.gss_principal.clone(),
                        service: context.gss_service,
                        machine_mechanism: None,
                        #[cfg(feature = "ssv")]
                        ssv: None,
                        create_sequence: 0,
                        create_identity: None,
                        create_request: Vec::new(),
                        create_reply: Vec::new(),
                        renewed: Instant::now(),
                        reclaimed: false,
                    },
                    confirm,
                    callback,
                },
            );
            e.write_u64(id);
            e.write_fixed_opaque(&confirm);
        }
        Args::Confirm(id, verifier) => {
            let Some(pending) = state.minor0.pending.get(id) else {
                let current = client(state, *id)?;
                if !current.managed_by(cred, context) {
                    return Err(Status::ClidInUse);
                }
                return if state.minor0.confirmed.get(id) == Some(verifier) {
                    Ok(())
                } else {
                    Err(Status::StaleClientId)
                };
            };
            if pending.confirm != *verifier {
                return Err(Status::StaleClientId);
            }
            if !pending.client.managed_by(cred, context) {
                return Err(Status::ClidInUse);
            }
            let displaced: HashSet<_> = state
                .clients
                .iter()
                .filter(|(other, c)| {
                    **other != *id && c.minor_version == 0 && c.owner == pending.client.owner
                })
                .map(|(id, _)| *id)
                .collect();
            // A different principal mapped to the same local uid can have
            // acquired live state between SETCLIENTID and confirmation.
            if displaced.iter().any(|other| {
                !state.clients[other].managed_by(cred, context) && state.has_client_state(*other)
            }) {
                return Err(Status::ClidInUse);
            }
            state.release_clients(shared, &displaced)?;
            let pending = state.minor0.pending.remove(id).ok_or(Status::ServerFault)?;
            state.clients.entry(*id).or_insert(pending.client);
            state.minor0.confirmed.insert(*id, *verifier);
            state
                .delegations
                .register_minor0(shared, *id, pending.callback, cred);
        }
        Args::Renew(id) => {
            // RFC 7530 §16.28 permits either the confirmed identity or
            // a credential currently holding an OPEN on this client.
            if !client(state, *id)?.managed_by(cred, context)
                && !state
                    .opens
                    .values()
                    .any(|open| open.client == *id && open.identity.matches(cred.uid, context))
            {
                return Err(Status::Access);
            }
            context.client = Some(*id);
            state
                .clients
                .get_mut(id)
                .ok_or(Status::StaleClientId)?
                .renewed = Instant::now();
            if state.delegations.callback_down(*id) {
                return Err(Status::CbPathDown);
            }
        }
        Args::Purge(id) => {
            if !client(state, *id)?.managed_by(cred, context) {
                return Err(Status::Access);
            }
            // DELEGPURGE only discards unreclaimed delegations. We persist
            // client eligibility, never delegation grants, so that set is
            // always empty. Do not drop active grants or lock reclaim rights.
            context.client = Some(*id);
        }
        Args::Release(owner) => {
            client(state, owner.client_id)?;
            let key = Owner {
                client: owner.client_id,
                name: owner.owner.clone(),
                lock: true,
            };
            if state
                .minor0
                .owners
                .get(&key)
                .is_some_and(|o| !o.identity.matches(cred.uid, context))
            {
                return Err(Status::BadStateId);
            }
            let ranges = shared.locks.lock().map_err(|_| Status::ServerFault)?;
            let entries: Vec<_> = state
                .lock_states
                .iter()
                .filter(|(_, lock)| lock.client == owner.client_id && lock.owner == owner.owner)
                .collect();
            if entries.iter().any(|(_, lock)| {
                ranges.has_owner(
                    lock.node,
                    &super::super::locks::Owner::Nfs4 {
                        client: owner.client_id,
                        owner: owner.owner.clone(),
                    },
                )
            }) {
                return Err(Status::LocksHeld);
            }
            drop(ranges);
            state
                .lock_states
                .retain(|_, lock| lock.client != owner.client_id || lock.owner != owner.owner);
            state.minor0.owners.remove(&key);
            context.client = Some(owner.client_id);
        }
    }
    Ok(())
}
fn open_owner(state: &super::State, id: StateId, uid: u32) -> NResult<Owner> {
    if let Some(open) = state.opens.get(&id.other) {
        if open.identity.uid != uid {
            return Err(Status::BadStateId);
        }
        return Ok(Owner {
            client: open.client,
            name: open.owner.clone(),
            lock: false,
        });
    }
    state
        .minor0
        .owners
        .iter()
        .find_map(|(key, o)| {
            (!key.lock
                && o.identity.uid == uid
                && o.last
                    .as_ref()
                    .is_some_and(|last| last.input_state == Some(id.other)))
            .then_some(key.clone())
        })
        .ok_or_else(|| missing_state(state, id))
}
pub(super) fn missing_state(state: &super::State, id: StateId) -> Status {
    if id.other[..4] != state.verifier[..4] {
        Status::StaleStateId
    } else {
        Status::BadStateId
    }
}
fn sequenced(
    state: &super::State,
    cred: &Credentials,
    request: &Request,
) -> NResult<Vec<(Owner, u32)>> {
    let pair = |owner, seq| vec![(owner, seq)];
    Ok(match &request.args {
        super::Args::Open(args) => pair(
            Owner {
                client: args.client,
                name: args.owner.clone(),
                lock: false,
            },
            args.seqid,
        ),
        super::Args::State(id) if matches!(request.code, 4 | 20) => pair(
            open_owner(state, *id, cred.uid)?,
            request.seqid.ok_or(Status::BadXdr)?,
        ),
        super::Args::Downgrade(id, ..) => pair(
            open_owner(state, *id, cred.uid)?,
            request.seqid.ok_or(Status::BadXdr)?,
        ),
        super::Args::Lock(args) => match &args.locker {
            Locker::New {
                open_seqid,
                open_stateid,
                lock_seqid,
                lock_owner,
            } => {
                let owner = open_owner(state, *open_stateid, cred.uid)?;
                if owner.client != lock_owner.client_id {
                    return Err(Status::BadStateId);
                }
                vec![
                    (owner, *open_seqid),
                    (
                        Owner {
                            client: lock_owner.client_id,
                            name: lock_owner.owner.clone(),
                            lock: true,
                        },
                        *lock_seqid,
                    ),
                ]
            }
            Locker::Existing {
                lock_stateid,
                lock_seqid,
            } => {
                let lock = state
                    .lock_states
                    .get(&lock_stateid.other)
                    .ok_or_else(|| missing_state(state, *lock_stateid))?;
                pair(
                    Owner {
                        client: lock.client,
                        name: lock.owner.clone(),
                        lock: true,
                    },
                    *lock_seqid,
                )
            }
        },
        super::Args::LockUnlock(args) => {
            let lock = state
                .lock_states
                .get(&args.lock_stateid.other)
                .ok_or_else(|| missing_state(state, args.lock_stateid))?;
            pair(
                Owner {
                    client: lock.client,
                    name: lock.owner.clone(),
                    lock: true,
                },
                args.seqid,
            )
        }
        _ => Vec::new(),
    })
}
fn advances(status: Status) -> bool {
    !matches!(
        status,
        Status::StaleClientId
            | Status::StaleStateId
            | Status::BadStateId
            | Status::BadSeqId
            | Status::BadXdr
            | Status::Resource
            | Status::NoFileHandle
            | Status::Moved
    )
}
pub(super) fn execute(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &mut Context,
    request: &Request,
    e: &mut Encoder,
) -> NResult<()> {
    if let super::Args::Minor0(args) = &request.args {
        return control(shared, cred, state, context, args, e);
    }
    if request.code > 39 {
        return Err(Status::OpIllegal);
    }
    if let Some(id) = request_client(state, cred, request) {
        client(state, id)?;
        context.client = Some(id);
    }
    if let super::Args::Open(args) = &request.args
        && (args.claim > 3 || args.access > 3)
    {
        return Err(Status::Inval);
    }
    let owners = sequenced(state, cred, request)?;
    let input = context.current;
    if let Some((key, seqid)) = owners.first()
        && let Some(record) = state.minor0.owners.get(key)
        && record.identity.matches(cred.uid, context)
        && !record.confirmed
        && let Some(last) = &record.last
    {
        let replay = *seqid == last.seqid && request.wire == last.wire && input == last.input;
        if !replay && *seqid != last.seqid.wrapping_add(1) {
            if request.code == 18 {
                discard_owner(state, key);
            } else if request.code == 20 {
                discard_owner(state, key);
                return Err(Status::BadSeqId);
            }
        }
    }
    for (index, (key, sequence)) in owners.iter().enumerate() {
        if let Some(record) = state.minor0.owners.get(key) {
            if !record.identity.matches(cred.uid, context) {
                return Err(Status::BadStateId);
            }
            if let Some(last) = &record.last {
                if *sequence == last.seqid {
                    if request.wire != last.wire
                        || input != last.input
                        || !last.identity.matches(shared, cred, context)
                    {
                        return Err(Status::BadSeqId);
                    }
                    if index == 0 {
                        e.write_fixed_opaque(&last.body);
                        context.current = last.output;
                        context.current_state = last.state;
                        return if last.status == Status::Ok {
                            Ok(())
                        } else {
                            Err(last.status)
                        };
                    }
                } else if *sequence != last.seqid.wrapping_add(1) {
                    return Err(Status::BadSeqId);
                }
            }
        } else if !matches!(request.args, super::Args::Open(_) | super::Args::Lock(_)) {
            return Err(Status::BadStateId);
        }
    }
    if state.minor0.owners.len()
        + owners
            .iter()
            .filter(|(key, _)| !state.minor0.owners.contains_key(key))
            .count()
        > MAX_OPENS * 2
    {
        return Err(Status::Resource);
    }
    for (key, _) in &owners {
        state
            .minor0
            .owners
            .entry(key.clone())
            .or_insert(OwnerState {
                identity: StateIdentity::new(cred.uid, context),
                confirmed: key.lock,
                last: None,
                touched: Instant::now(),
            });
    }
    let result = if request.code == 20 {
        let super::Args::State(id) = request.args else {
            return Err(Status::BadXdr);
        };
        let node = context.real()?;
        let key = &owners[0].0;
        if state.minor0.owners[key].confirmed {
            return Err(Status::BadStateId);
        }
        let missing = missing_state(state, id);
        let open = state.opens.get_mut(&id.other).ok_or(missing)?;
        if open.node != node
            || !open.identity.matches(cred.uid, context)
            || open.sequence != id.seqid
        {
            return Err(Status::BadStateId);
        }
        open.sequence = open.sequence.wrapping_add(1).max(1);
        let id = StateId {
            seqid: open.sequence,
            other: id.other,
        };
        state
            .minor0
            .owners
            .get_mut(key)
            .ok_or(Status::BadStateId)?
            .confirmed = true;
        context.current_state = Some(id);
        enc(id.encode(e))
    } else {
        super::execute(shared, cred, state, context, request, &request.wire, e)
    };
    let status = result.as_ref().err().copied().unwrap_or(Status::Ok);
    if status == Status::Ok
        && matches!(&request.args, super::Args::Open(args) if args.claim == 1)
        && let Some(id) = context.client
    {
        state.minor0.reclaimed.insert(id);
    }
    if advances(status) {
        for (key, seqid) in owners {
            let record = state
                .minor0
                .owners
                .get_mut(&key)
                .ok_or(Status::ServerFault)?;
            record.touched = Instant::now();
            if matches!(&request.args, super::Args::Open(args) if args.claim == 1 || args.claim == 2)
                && status == Status::Ok
            {
                record.confirmed = true;
            }
            record.last = Some(Replay {
                identity: ReplayIdentity::new(shared, cred, context),
                seqid,
                wire: request.wire.clone(),
                input,
                input_state: match request.args {
                    super::Args::State(id) | super::Args::Downgrade(id, ..) => Some(id.other),
                    _ => None,
                },
                output: context.current,
                state: context.current_state,
                status,
                body: e.as_slice().to_vec(),
            });
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gss_client_never_receives_an_auth_sys_callback() {
        let peer = Some("127.0.0.1:12345".parse().unwrap());
        let ordinary = callback(0x40000001, "tcp", "127.0.0.1.8.1", 7, peer, false);
        assert_eq!(ordinary.address, Some("127.0.0.1:2049".parse().unwrap()));
        let protected = callback(0x40000001, "tcp", "127.0.0.1.8.1", 7, peer, true);
        assert!(protected.address.is_none());
        let different_host = callback(0x40000001, "tcp", "127.0.0.2.8.1", 7, peer, false);
        assert!(different_host.address.is_none());
    }
}
