//! Opt-in file and directory delegations with synchronous recalls.
use super::*;
use crate::server::{OpenedFile, callback};
use std::net::SocketAddr;
use std::sync::Arc;

struct Backchannel {
    client: u64,
    minor_version: u32,
    peer: SocketAddr,
    program: u32,
    auth: callback::Auth,
    sequence: u32,
    pending: Option<callback::Ticket>,
    // One bounded CB_SEQUENCE slot. A lost reply leaves the sequence outcome
    // unknown, so a new binding must retry this exact COMPOUND first.
    replay: Option<Vec<u8>>,
    failed: bool,
    minor0: Option<u32>,
    probing: bool,
    operation: u32,
    tag: Option<[u8; 12]>,
}
struct Grant {
    client: u64,
    minor0: bool,
    identity: StateIdentity,
    node: u64,
    stateid: StateId,
    write: bool,
    // A directory grant protects namespace metadata, never an I/O descriptor.
    file: Option<Arc<dyn OpenedFile>>,
    handle: Vec<u8>,
    recalling: Option<Instant>,
    sent: bool,
}
#[derive(Default)]
pub(super) struct State {
    channels: HashMap<[u8; 16], Backchannel>,
    grants: HashMap<[u8; 12], Grant>,
    revoked: HashMap<[u8; 12], u64>,
    completed: Vec<([u8; 12], bool)>,
}

pub(super) struct CallbackParams {
    plain: Option<callback::Auth>,
    gss: Vec<(u32, Vec<u8>, Vec<u8>)>,
}
impl CallbackParams {
    pub fn resolve(
        &self,
        auth: Option<&crate::server::security::Authenticated<'_>>,
    ) -> NResult<Option<callback::Auth>> {
        if self.gss.is_empty() {
            return Ok(self.plain.clone());
        }
        let authenticated = auth.ok_or(Status::NoEnt)?;
        let mut contexts = Vec::new();
        for (service, fore, back) in &self.gss {
            use crate::rpcsec_gss::GssService;
            let service = match service {
                1 => GssService::None,
                2 => GssService::Integrity,
                3 => GssService::Privacy,
                _ => return Err(Status::Inval),
            };
            contexts.push(authenticated.callback(service, fore, back)?);
        }
        Ok(Some(callback::Auth {
            flavor: crate::rpcsec_gss::RPCSEC_GSS,
            body: vec![],
            gss: contexts,
            direct: None,
        }))
    }
}
pub(super) fn parse_callback(d: &mut Decoder<'_>) -> Result<CallbackParams, RpcError> {
    let count = d.read_u32()?;
    if count > 16 {
        return Err(RpcError::GarbageArgs);
    }
    let mut selected = None;
    let mut gss = Vec::new();
    for _ in 0..count {
        let flavor = d.read_u32()?;
        let auth = match flavor {
            0 => Some(callback::Auth::default()),
            1 => {
                let stamp = d.read_u32()?;
                let machine = d.read_opaque(255)?;
                let uid = d.read_u32()?;
                let gid = d.read_u32()?;
                let groups = d.read_array::<u32>(16)?;
                let mut e = Encoder::new();
                e.write_u32(stamp);
                e.write_opaque(machine, 255)?;
                e.write_u32(uid);
                e.write_u32(gid);
                e.write_array(&groups, 16)?;
                Some(callback::Auth {
                    flavor: 1,
                    body: e.into_bytes(),
                    gss: Vec::new(),
                    direct: None,
                })
            }
            6 => {
                gss.push((
                    d.read_u32()?,
                    d.read_opaque_vec(1024)?,
                    d.read_opaque_vec(1024)?,
                ));
                None
            }
            _ => return Err(RpcError::GarbageArgs),
        };
        if selected.is_none() {
            selected = auth;
        }
    }
    Ok(CallbackParams {
        plain: selected,
        gss,
    })
}

impl State {
    pub fn can_callback(&self, client: u64, minor_version: u32) -> bool {
        self.channels.values().any(|channel| {
            channel.client == client
                && channel.minor_version == minor_version
                && !channel.auth.expired()
                && !channel.failed
                && !channel.probing
        })
    }
    pub fn take_completed_callbacks(&mut self) -> Vec<([u8; 12], bool)> {
        std::mem::take(&mut self.completed)
    }
    pub fn client(&self, id: StateId, uid: u32) -> Option<u64> {
        self.grants
            .get(&id.other)
            .filter(|grant| grant.minor0 && grant.identity.uid == uid)
            .map(|grant| grant.client)
    }
    pub fn callback_down(&self, client: u64) -> bool {
        self.grants.values().any(|grant| grant.client == client)
            && !self
                .channels
                .values()
                .any(|channel| channel.client == client && !channel.failed && !channel.probing)
    }
    pub fn register_minor0(
        &mut self,
        shared: &Shared,
        client: u64,
        callback: minor0::Callback,
        cred: &Credentials,
    ) {
        self.channels
            .retain(|_, channel| channel.client != client || channel.minor0.is_none());
        #[cfg(feature = "tls")]
        if shared.options.tls.is_some() {
            return;
        }
        let Some(address) = callback.address else {
            return;
        };
        let mut body = Encoder::new();
        body.write_u32(0);
        if body.write_string("nfs-rs", 255).is_err() {
            return;
        }
        body.write_u32(cred.uid);
        body.write_u32(cred.gid);
        if body
            .write_array(&cred.groups[..cred.groups.len().min(16)], 16)
            .is_err()
        {
            return;
        }
        let auth = callback::Auth {
            flavor: if callback.direct_gss.is_some() {
                crate::rpcsec_gss::RPCSEC_GSS
            } else {
                1
            },
            body: body.into_bytes(),
            gss: Vec::new(),
            direct: callback.direct_gss,
        };
        let Ok(ticket) = shared
            .callbacks
            .call_direct(address, callback.program, 0, &auth, &[])
        else {
            return;
        };
        let mut key = [0; 16];
        if getrandom::fill(&mut key).is_err() {
            return;
        }
        self.channels.insert(
            key,
            Backchannel {
                client,
                peer: address,
                program: callback.program,
                auth,
                sequence: 1,
                pending: Some(ticket),
                replay: None,
                failed: false,
                minor_version: 0,
                minor0: Some(callback.ident),
                probing: true,
                operation: 0,
                tag: None,
            },
        );
    }
    pub fn has_backchannel(
        &self,
        peer: SocketAddr,
        sessions: &HashMap<[u8; 16], Session>,
        clients: &HashMap<u64, Client>,
    ) -> bool {
        self.channels.iter().any(|(session, channel)| {
            channel.peer == peer
                && !channel.failed
                && channel.minor0.is_none()
                && sessions.contains_key(session)
                && clients.get(&channel.client).is_some_and(|client| {
                    client.renewed.elapsed() < Duration::from_secs(u64::from(LEASE))
                })
        })
    }
    pub fn has_client(&self, client: u64) -> bool {
        self.grants.values().any(|grant| grant.client == client)
            || self.revoked.values().any(|owner| *owner == client)
    }
    pub fn retained(
        &self,
        client: u64,
        uid: u32,
        context: &Context,
        handle: &[u8],
    ) -> Option<(u64, Arc<dyn OpenedFile>)> {
        self.grants
            .values()
            .find(|grant| {
                grant.client == client
                    && grant.identity.matches(uid, context)
                    && grant.handle == handle
            })
            .and_then(|grant| Some((grant.node, grant.file.clone()?)))
    }
    pub fn retained_node(
        &self,
        client: u64,
        uid: u32,
        context: &Context,
        node: u64,
    ) -> Option<(Vec<u8>, Arc<dyn OpenedFile>)> {
        self.grants
            .values()
            .find(|grant| {
                grant.client == client && grant.identity.matches(uid, context) && grant.node == node
            })
            .and_then(|grant| Some((grant.handle.clone(), grant.file.clone()?)))
    }
    pub fn has_state(&self, id: &[u8; 12]) -> bool {
        self.grants.contains_key(id) || self.revoked.contains_key(id)
    }
    pub fn register(
        &mut self,
        session: [u8; 16],
        client: u64,
        minor_version: u32,
        peer: Option<SocketAddr>,
        program: u32,
        auth: Option<callback::Auth>,
    ) -> bool {
        let (Some(peer), Some(auth)) = (peer, auth) else {
            return false;
        };
        if program == 0 {
            return false;
        }
        self.channels.insert(
            session,
            Backchannel {
                client,
                peer,
                program,
                auth,
                sequence: 1,
                pending: None,
                replay: None,
                failed: false,
                minor_version,
                minor0: None,
                probing: false,
                operation: 4,
                tag: None,
            },
        );
        true
    }
    pub fn disconnect(&mut self, peer: SocketAddr) {
        for channel in self.channels.values_mut() {
            // v4.0 callbacks have their own listener and do not share this TCP
            // connection. A disconnected session keeps its slot until BIND.
            if channel.minor0.is_none() && channel.peer == peer {
                channel.failed = true;
                channel.pending = None;
            }
        }
    }
    pub fn bind(&mut self, shared: &Shared, session: &[u8; 16], peer: SocketAddr) -> NResult<bool> {
        let Some(channel) = self.channels.get_mut(session) else {
            return Ok(false);
        };
        if (channel.failed || channel.peer != peer)
            && let Some(request) = &channel.replay
        {
            let ticket = shared
                .callbacks
                .call(peer, channel.program, &channel.auth, request)
                .map_err(|error| match error.kind() {
                    std::io::ErrorKind::WouldBlock => Status::Delay,
                    _ => Status::CbPathDown,
                })?;
            channel.pending = Some(ticket);
        }
        channel.peer = peer;
        channel.failed = false;
        Ok(true)
    }
    pub fn remove_session(&mut self, session: &[u8; 16]) {
        if let Some(channel) = self.channels.remove(session)
            && let Some(tag) = channel.tag
        {
            self.completed.push((tag, false));
        }
    }
    pub fn update(&mut self, session: &[u8; 16], program: u32, auth: &callback::Auth) {
        if let Some(channel) = self.channels.get_mut(session) {
            // The pending ticket verifies replies with its own credentials.
            // Never replace the sequence slot or discard an unresolved replay.
            channel.program = program;
            channel.auth = auth.clone();
        }
    }
    pub fn retain_clients(&mut self, clients: &std::collections::HashSet<u64>) {
        self.channels.retain(|_, c| clients.contains(&c.client));
        self.grants.retain(|_, g| clients.contains(&g.client));
        self.revoked.retain(|_, c| clients.contains(c));
    }
    pub fn flags(&self, client: u64, session: &[u8; 16]) -> u32 {
        use crate::v4::proto::{
            SEQ4_STATUS_CB_PATH_DOWN_SESSION, SEQ4_STATUS_RECALLABLE_STATE_REVOKED,
        };
        let mut flags = 0;
        if self
            .channels
            .get(session)
            .is_some_and(|channel| channel.auth.expired())
        {
            flags |= crate::v4::proto::SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRED;
        }
        if self.revoked.values().any(|value| *value == client) {
            flags |= SEQ4_STATUS_RECALLABLE_STATE_REVOKED;
        }
        if self
            .channels
            .get(session)
            .is_some_and(|channel| channel.failed)
        {
            flags |= SEQ4_STATUS_CB_PATH_DOWN_SESSION;
        }
        flags
    }
    pub fn status(&self, client: u64, id: StateId) -> Option<Status> {
        if self.revoked.get(&id.other) == Some(&client) {
            return Some(Status::DelegRevoked);
        }
        self.grants.get(&id.other).map(|grant| {
            if grant.client != client {
                Status::BadStateId
            } else if (grant.minor0 || id.seqid != 0) && id.seqid != grant.stateid.seqid {
                if id.seqid < grant.stateid.seqid {
                    Status::OldStateId
                } else {
                    Status::BadStateId
                }
            } else {
                Status::Ok
            }
        })
    }
    pub fn free_revoked(&mut self, client: u64, id: StateId) -> bool {
        if self.revoked.get(&id.other) == Some(&client) {
            self.revoked.remove(&id.other);
            true
        } else {
            false
        }
    }
    pub fn file(
        &self,
        client: u64,
        uid: u32,
        context: &Context,
        node: u64,
        id: StateId,
        access: u32,
    ) -> Option<NResult<Arc<dyn OpenedFile>>> {
        if self.revoked.get(&id.other) == Some(&client) {
            return Some(Err(Status::DelegRevoked));
        }
        self.grants.get(&id.other).map(|grant| {
            if grant.client != client || !grant.identity.matches(uid, context) || grant.node != node
            {
                return Err(Status::BadStateId);
            }
            if (grant.minor0 || id.seqid != 0) && id.seqid != grant.stateid.seqid {
                return Err(if id.seqid < grant.stateid.seqid {
                    Status::OldStateId
                } else {
                    Status::BadStateId
                });
            }
            let file = grant.file.clone().ok_or(Status::BadStateId)?;
            if access & 2 != 0 && !grant.write {
                return Err(Status::OpenMode);
            }
            Ok(file)
        })
    }
    pub fn return_grant(&mut self, client: u64, node: u64, id: StateId) -> NResult<()> {
        if self.revoked.get(&id.other) == Some(&client) {
            return Err(Status::DelegRevoked);
        }
        let grant = self.grants.get(&id.other).ok_or(Status::BadStateId)?;
        if grant.client != client || grant.node != node {
            return Err(Status::BadStateId);
        }
        if (grant.minor0 || id.seqid != 0) && id.seqid != grant.stateid.seqid {
            return Err(if id.seqid < grant.stateid.seqid {
                Status::OldStateId
            } else {
                Status::BadStateId
            });
        }
        self.grants.remove(&id.other);
        Ok(())
    }
    fn poll(&mut self) {
        for (id, channel) in &mut self.channels {
            if let Some(ticket) = &channel.pending {
                match ticket.poll() {
                    Ok(None) => {}
                    Ok(Some(reply)) => {
                        channel.failed = if channel.probing {
                            !null_ok(&reply)
                        } else {
                            !callback_ok(
                                &reply,
                                id,
                                channel.sequence,
                                channel.minor0,
                                channel.operation,
                            )
                        };
                        if let Some(tag) = channel.tag.take() {
                            self.completed.push((tag, !channel.failed));
                        }
                        if !channel.probing {
                            channel.sequence = channel.sequence.wrapping_add(1);
                        }
                        channel.probing = false;
                        channel.pending = None;
                        channel.replay = None;
                    }
                    Err(_) => {
                        channel.failed = true;
                        channel.probing = false;
                        // A session keeps the callback and completion tag until
                        // BIND retries it, the session is destroyed, or the lease expires.
                        channel.pending = None;
                    }
                }
            }
        }
        let expired: Vec<_> = self
            .grants
            .iter()
            .filter_map(|(id, grant)| {
                grant
                    .recalling
                    .is_some_and(|when| when.elapsed() >= Duration::from_secs(LEASE.into()))
                    .then_some((*id, grant.client))
            })
            .collect();
        for (id, client) in expired {
            self.grants.remove(&id);
            if self.revoked.len() < MAX_OPENS {
                self.revoked.insert(id, client);
            }
        }
    }
    /// Recalls conflicting grants. No wait occurs while holding protocol state.
    fn recall(&mut self, shared: &Shared, conflicts: impl Fn(&Grant) -> bool) -> NResult<()> {
        self.poll();
        let ids: Vec<_> = self
            .grants
            .iter()
            .filter_map(|(id, grant)| conflicts(grant).then_some(*id))
            .collect();
        for id in &ids {
            let grant = self.grants.get_mut(id).ok_or(Status::ServerFault)?;
            grant.recalling.get_or_insert_with(Instant::now);
            if grant.sent {
                continue;
            }
            let Some((session, channel)) = self.channels.iter_mut().find(|(_, c)| {
                c.client == grant.client
                    && !c.failed
                    && !c.probing
                    && c.pending.is_none()
                    && !c.auth.expired()
            }) else {
                continue;
            };
            let mut e = Encoder::new();
            enc(e.write_string("recall", 1024))?;
            callback_header(&mut e, session, channel);
            e.write_u32(4); // CB_RECALL
            enc(grant.stateid.encode(&mut e))?;
            e.write_bool(false);
            enc(e.write_opaque(&grant.handle, 128))?;
            let call = if channel.minor0.is_some() {
                shared.callbacks.call_direct(
                    channel.peer,
                    channel.program,
                    1,
                    &channel.auth,
                    e.as_slice(),
                )
            } else {
                shared
                    .callbacks
                    .call(channel.peer, channel.program, &channel.auth, e.as_slice())
            };
            match call {
                Ok(ticket) => {
                    channel.operation = 4;
                    channel.pending = Some(ticket);
                    if channel.minor0.is_none() {
                        channel.replay = Some(e.into_bytes());
                    }
                    grant.sent = true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => channel.failed = true,
            }
        }
        if ids.is_empty() {
            Ok(())
        } else {
            Err(Status::Delay)
        }
    }
}

fn callback_header(e: &mut Encoder, session: &[u8; 16], channel: &Backchannel) {
    e.write_u32(channel.minor_version);
    e.write_u32(channel.minor0.unwrap_or(0));
    e.write_u32(if channel.minor0.is_some() { 1 } else { 2 });
    if channel.minor0.is_none() {
        e.write_u32(11);
        e.write_fixed_opaque(session);
        e.write_u32(channel.sequence);
        e.write_u32(0);
        e.write_u32(0);
        e.write_bool(false);
        e.write_u32(0);
    }
}
fn null_ok(reply: &[u8]) -> bool {
    let parse = || -> crate::xdr::Result<bool> {
        let mut d = Decoder::new(reply);
        d.read_u32()?;
        if d.read_u32()? != 1 || d.read_u32()? != 0 {
            return Ok(false);
        }
        d.read_u32()?;
        d.read_opaque(400)?;
        let ok = d.read_u32()? == 0;
        d.finish()?;
        Ok(ok)
    };
    parse().unwrap_or(false)
}
fn callback_ok(
    reply: &[u8],
    session: &[u8; 16],
    sequence: u32,
    minor0: Option<u32>,
    operation: u32,
) -> bool {
    let parse = || -> crate::xdr::Result<bool> {
        let mut d = Decoder::new(reply);
        d.read_u32()?;
        if d.read_u32()? != 1 || d.read_u32()? != 0 {
            return Ok(false);
        }
        if d.read_u32()? != 0 || !d.read_opaque(400)?.is_empty() || d.read_u32()? != 0 {
            return Ok(false);
        }
        let status = d.read_u32()?;
        d.read_opaque(1024)?;
        if d.read_u32()? != if minor0.is_some() { 1 } else { 2 } {
            return Ok(false);
        }
        if minor0.is_none() {
            if d.read_u32()? != 11 || d.read_u32()? != 0 {
                return Ok(false);
            }
            if d.read_fixed_opaque(16)? != session || d.read_u32()? != sequence {
                return Ok(false);
            }
            for _ in 0..3 {
                d.read_u32()?;
            }
        }
        if d.read_u32()? != operation {
            return Ok(false);
        }
        let recall = d.read_u32()?;
        d.finish()?;
        Ok(status == recall && matches!(recall, 0 | 10025))
    };
    parse().unwrap_or(false)
}

pub(super) fn poll(state: &mut super::State) {
    state.delegations.poll();
    for (tag, success) in state.delegations.take_completed_callbacks() {
        if state.pnfs.has_state(&tag) {
            state.pnfs.callback_done(tag, success);
        } else {
            state.offload.callback_done(tag, success);
        }
    }
}
pub(super) fn enqueue_callback(
    shared: &Shared,
    state: &mut super::State,
    client: u64,
    operation: u32,
    body: &[u8],
    tag: [u8; 12],
) -> NResult<()> {
    poll(state);
    let (session, channel) = state
        .delegations
        .channels
        .iter_mut()
        .find(|(_, c)| {
            c.client == client
                && !c.failed
                && !c.probing
                && !c.auth.expired()
                && c.pending.is_none()
                && (operation != 15 || c.minor_version == 2)
        })
        .ok_or(Status::Delay)?;
    let mut e = Encoder::new();
    enc(e.write_string("offload", 1024))?;
    callback_header(&mut e, session, channel);
    e.write_u32(operation);
    e.write_fixed_opaque(body);
    let ticket = if channel.minor0.is_some() {
        shared.callbacks.call_direct(
            channel.peer,
            channel.program,
            1,
            &channel.auth,
            e.as_slice(),
        )
    } else {
        shared
            .callbacks
            .call(channel.peer, channel.program, &channel.auth, e.as_slice())
    }
    .map_err(|error| {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            Status::Delay
        } else {
            Status::CbPathDown
        }
    })?;
    channel.operation = operation;
    channel.tag = Some(tag);
    channel.pending = Some(ticket);
    if channel.minor0.is_none() {
        channel.replay = Some(e.into_bytes());
    }
    Ok(())
}

fn recall_if(
    shared: &Shared,
    state: &mut super::State,
    conflicts: impl Fn(&Grant) -> bool,
) -> NResult<()> {
    let result = state.delegations.recall(shared, conflicts);
    // A revocation must be committed before another client can obtain
    // conflicting state. Otherwise a restart could resurrect stale grants.
    let revoked: std::collections::HashSet<_> =
        state.delegations.revoked.values().copied().collect();
    for client in revoked {
        if let Some(client) = state.clients.get(&client) {
            state.recovery.revoke(shared.recovery.as_deref(), client)?;
        }
    }
    result
}

pub(super) fn recall_external(
    shared: &Shared,
    state: &mut super::State,
    namespace_mutation: bool,
) -> NResult<()> {
    // NLM and v3 have no session client identity. A cross-protocol metadata
    // change conservatively recalls all directory clients before it executes.
    recall_if(shared, state, |g| g.file.is_some() || namespace_mutation)
}

pub(super) fn gate(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &Context,
    request: &Request,
) -> NResult<()> {
    if !shared.options.delegations {
        return Ok(());
    }
    let write = match &request.args {
        Args::OpenAttr(create) => *create,
        Args::Open(args) => args.access & 2 != 0 || args.create.is_some(),
        Args::Lock(args) => matches!(
            args.lock_type,
            crate::v4::proto::LockType::Write | crate::v4::proto::LockType::WriteBlocking
        ),
        Args::LockTest(args) => matches!(
            args.lock_type,
            crate::v4::proto::LockType::Write | crate::v4::proto::LockType::WriteBlocking
        ),
        Args::Pnfs(pnfs::Args::Get { iomode, .. }) => *iomode == 2,
        Args::Pnfs(pnfs::Args::Commit { .. }) => true,
        _ => matches!(
            request.code,
            6 | 11 | 28 | 29 | 34 | 38 | 59 | 60 | 62 | 70 | 71 | 73 | 75
        ),
    };
    if write
        || matches!(
            request.code,
            3 | 9 | 12 | 13 | 15 | 18 | 19 | 25 | 26 | 27 | 50 | 68 | 69
        )
    {
        let mut changed_dirs = Vec::new();
        let mut removed_dir = None;
        if state.delegations.grants.values().any(|g| g.file.is_none()) {
            let mut changed = |node| {
                if let Some(Node::Real(id)) = node {
                    changed_dirs.push(id);
                }
            };
            // Also recall a delegation on an overwritten directory itself,
            // including one held by the removing client (RFC 8881 §10.9.4).
            let target = |parent, name: &str| -> NResult<Option<u64>> {
                let Some(Node::Real(id)) = parent else {
                    return Ok(None);
                };
                valid_name(name)?;
                match shared.fs.lookup(id, name, cred) {
                    Ok(node) => Ok(Some(node)),
                    Err(NfsStatus::NoEnt) => Ok(None),
                    Err(status) => Err(nf(status)),
                }
            };
            match &request.args {
                Args::Create(..) | Args::SetAttr(..) | Args::Xattr(_) => changed(context.current),
                Args::Open(args) if args.create.is_some() => changed(context.current),
                Args::Name(name) if request.code == 28 => {
                    changed(context.current);
                    removed_dir = target(context.current, name)?;
                }
                Args::Name(_) if request.code == 11 => changed(context.current),
                Args::Rename(old, new) => {
                    changed(context.current);
                    changed(context.saved);
                    changed(target(context.saved, old)?.map(Node::Real));
                    removed_dir = target(context.current, new)?;
                }
                _ => {}
            }
        }
        recall_if(shared, state, |g| {
            if g.file.is_none() {
                Some(g.node) == removed_dir
                    || (Some(g.client) != context.client && changed_dirs.contains(&g.node))
            } else {
                Some(g.client) != context.client && (write || g.write)
            }
        })?;
    }
    Ok(())
}

/// RFC 8881 §18.49. A refusal includes a reason and never promises a later
/// push or availability notification. Existing OPEN state is left untouched.
pub(super) fn want(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &Context,
    (want, claim, previous): (u32, u32, Option<u32>),
    e: &mut Encoder,
) -> NResult<()> {
    fn decline(e: &mut Encoder, reason: u32) -> NResult<()> {
        e.write_u32(3); // OPEN_DELEGATE_NONE_EXT
        e.write_u32(reason);
        if matches!(reason, 1 | 2) {
            e.write_bool(false);
        }
        Ok(())
    }
    let client = context.client.ok_or(Status::OpNotInSession)?;
    let file = context.node()?;
    let preference = want & 0xff00;
    if want & !0x0003_ff03 != 0 || !matches!(preference, 0x100 | 0x200 | 0x300 | 0x500) {
        return Err(Status::Inval);
    }
    if preference == 0x500 {
        return decline(e, 7);
    }
    if claim == 1 {
        if !matches!(previous, Some(1 | 2)) {
            return Err(Status::Inval);
        }
        state
            .recovery
            .check_reclaim(state.clients.get(&client).ok_or(Status::StaleClientId)?)?;
        // We do not persist individual delegation grants across a restart.
        return Err(Status::ReclaimBad);
    }
    if claim == 6 {
        return Err(Status::ReclaimBad);
    }
    if ordinary_grace(shared, state)? {
        return Err(Status::Grace);
    }
    let attr = attributes(shared, cred, file)?;
    if attr.is_dir() {
        return decline(e, 8);
    }
    let write = preference == 0x200;
    if !attr.is_file() {
        return decline(e, if write { 4 } else { 3 });
    }
    let node = context.real()?;
    if !shared.options.delegations {
        return decline(e, 2);
    }
    if write {
        writable(shared, context)?;
    }
    let access = if write { 3 } else { 1 };
    if state
        .opens
        .values()
        .any(|o| o.node == node && o.deny & access != 0)
    {
        return decline(e, 1);
    }
    if let Some(g) = state
        .delegations
        .grants
        .values()
        .find(|g| g.node == node && g.client == client)
    {
        if !g.identity.matches(cred.uid, context) || g.recalling.is_some() {
            return decline(e, 1);
        }
        if g.write != write && preference != 0x300 {
            return decline(e, if write { 5 } else { 6 });
        }
        return GrantResult {
            stateid: g.stateid,
            write: g.write,
        }
        .encode(e);
    }
    let opened = shared.fs.open(node, true, write, cred).map_err(nf)?;
    let wire = shared.handle(node).map_err(nf)?;
    if state
        .opens
        .values()
        .any(|o| o.node == node && o.client != client && (write || o.access & 2 != 0))
        || state
            .delegations
            .grants
            .values()
            .any(|g| g.node == node && (write || g.write))
    {
        return decline(e, 1);
    }
    state.recovery.grant(
        shared.recovery.as_deref(),
        state.clients.get(&client).ok_or(Status::StaleClientId)?,
    )?;
    match grant(
        shared, state, context, node, cred.uid, access, want, opened, wire,
    ) {
        Some(granted) => granted.encode(e),
        None => decline(e, 2),
    }
}

pub(super) struct GrantResult {
    stateid: StateId,
    write: bool,
}
impl GrantResult {
    pub fn encode(&self, e: &mut Encoder) -> NResult<()> {
        e.write_u32(if self.write { 2 } else { 1 });
        enc(self.stateid.encode(e))?;
        e.write_bool(false);
        if self.write {
            e.write_u32(1);
            e.write_u64(i64::MAX as u64);
        }
        e.write_u32(0); // ALLOW
        e.write_u32(0);
        e.write_u32(if self.write { 0x001f_01ff } else { 0x0012_0089 });
        enc(e.write_string("OWNER@", 1024))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn grant(
    shared: &Shared,
    state: &mut super::State,
    context: &Context,
    node: u64,
    uid: u32,
    access: u32,
    want: u32,
    file: Arc<dyn OpenedFile>,
    handle: Vec<u8>,
) -> Option<GrantResult> {
    if !shared.options.delegations
        || state.offload.has_active_copy()
        || matches!(want & 0xff00, 0x400 | 0x500)
    {
        return None;
    }
    let client = context.client?;
    if state.delegations.grants.len() + state.delegations.revoked.len() >= MAX_OPENS
        || !state
            .delegations
            .channels
            .values()
            .any(|c| c.client == client && !c.failed && !c.probing && !c.auth.expired())
    {
        return None;
    }
    let write = access == 3 && want & 0xff00 != 0x100;
    if access & 1 == 0
        || state
            .opens
            .values()
            .any(|o| o.node == node && o.client != client && (write || o.access & 2 != 0))
    {
        return None;
    }
    if state
        .delegations
        .grants
        .values()
        .any(|g| g.node == node && g.client != client && (write || g.write))
    {
        return None;
    }
    if let Some(existing) = state.delegations.grants.values().find(|g| {
        g.node == node
            && g.client == client
            && g.identity.matches(uid, context)
            && g.recalling.is_none()
    }) {
        return Some(GrantResult {
            stateid: existing.stateid,
            write: existing.write,
        });
    }
    let stateid = new_stateid(state, context.minor_version)?;
    state.delegations.grants.insert(
        stateid.other,
        Grant {
            client,
            minor0: context.minor_version == 0,
            identity: StateIdentity::new(uid, context),
            node,
            stateid,
            write,
            file: Some(file),
            handle,
            recalling: None,
            sent: false,
        },
    );
    Some(GrantResult { stateid, write })
}

fn new_stateid(state: &super::State, minor_version: u32) -> Option<StateId> {
    let other = loop {
        let mut other = [0; 12];
        getrandom::fill(&mut other).ok()?;
        if minor_version == 0 {
            other[..4].copy_from_slice(&state.verifier[..4]);
        }
        if other != [0; 12]
            && other != [255; 12]
            && !state.delegations.has_state(&other)
            && !state.opens.contains_key(&other)
            && !state.lock_states.contains_key(&other)
            && !state.pnfs.has_state(&other)
            && !state.offload.has_state(&other)
        {
            break other;
        }
    };
    Some(StateId { seqid: 1, other })
}

/// RFC 8881 §18.39. Synchronous recalls provide directory consistency.
/// The three empty result bitmaps explicitly decline asynchronous notices.
pub(super) fn directory(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &Context,
    e: &mut Encoder,
) -> NResult<()> {
    if !shared.options.delegations {
        return Err(Status::NotSupported);
    }
    let client = context.client.ok_or(Status::OpNotInSession)?;
    let Node::Real(node) = context.node()? else {
        return Err(Status::DirDelegUnavailable);
    };
    let attr = shared.fs.getattr(node, cred).map_err(nf)?;
    if !attr.is_dir() {
        return Err(Status::NotDir);
    }
    if state
        .delegations
        .grants
        .values()
        .any(|g| g.file.is_none() && g.client == client && g.node == node)
    {
        e.write_u32(1); // GDD4_UNAVAIL leaves the existing state intact.
        e.write_bool(false);
        return Ok(());
    }
    shared.fs.check_access(node, cred, 5).map_err(nf)?;
    if !state
        .delegations
        .can_callback(client, context.minor_version)
        || state.delegations.grants.len() + state.delegations.revoked.len() >= MAX_OPENS
    {
        return Err(Status::DirDelegUnavailable);
    }
    let stateid = new_stateid(state, context.minor_version).ok_or(Status::ServerFault)?;
    let handle = shared.handle(node).map_err(nf)?;
    e.write_u32(0); // GDD4_OK
    e.write_fixed_opaque(&change(&attr).to_be_bytes());
    enc(stateid.encode(e))?;
    for _ in 0..3 {
        enc(Bitmap::empty().encode(e))?;
    }
    // A directory delegation cannot be reclaimed after restart (§10.9.5)
    // and GET_DIR_DELEGATION leaves the current stateid unchanged.
    state.delegations.grants.insert(
        stateid.other,
        Grant {
            client,
            minor0: false,
            identity: StateIdentity::new(cred.uid, context),
            node,
            stateid,
            write: false,
            file: None,
            handle,
            recalling: None,
            sent: false,
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recalled_directory_expires_without_authorizing_file_io() {
        let mut state = State::default();
        let stateid = StateId {
            seqid: 1,
            other: [8; 12],
        };
        state.grants.insert(
            stateid.other,
            Grant {
                client: 23,
                minor0: false,
                identity: StateIdentity {
                    uid: 5,
                    ..Default::default()
                },
                node: 11,
                stateid,
                write: false,
                file: None,
                handle: vec![1],
                recalling: Some(Instant::now() - Duration::from_secs(u64::from(LEASE) + 1)),
                sent: true,
            },
        );
        assert!(matches!(
            state.file(23, 5, &Context::default(), 11, stateid, 1),
            Some(Err(Status::BadStateId))
        ));
        state.poll();
        assert_eq!(state.status(23, stateid), Some(Status::DelegRevoked));
        assert_eq!(
            state.return_grant(23, 11, stateid),
            Err(Status::DelegRevoked)
        );
        assert!(!state.free_revoked(17, stateid));
        assert!(state.free_revoked(23, stateid));
        assert_eq!(state.status(23, stateid), None);
    }

    #[test]
    fn backchannel_preserves_the_negotiated_minor_version() {
        for minor_version in [1, 2] {
            let mut state = State::default();
            let session = [9; 16];
            assert!(state.register(
                session,
                7,
                minor_version,
                Some("127.0.0.1:2049".parse().unwrap()),
                0x40000001,
                Some(callback::Auth::default()),
            ));
            assert!(state.can_callback(7, minor_version));
            assert!(!state.can_callback(7, 3 - minor_version));
            let mut encoded = Encoder::new();
            callback_header(&mut encoded, &session, &state.channels[&session]);
            let mut decoded = Decoder::new(encoded.as_slice());
            assert_eq!(decoded.read_u32().unwrap(), minor_version);
            assert_eq!(decoded.read_u32().unwrap(), 0);
            assert_eq!(decoded.read_u32().unwrap(), 2);
            assert_eq!(decoded.read_u32().unwrap(), 11);
            assert_eq!(decoded.read_fixed_opaque(16).unwrap(), session);
        }
    }
}
