//! RFC 8881 file and RFC 8435 flexible file layouts on coherent storage.
use super::*;
mod storage;
use crate::server::distributed;
use crate::v4::proto::{Layout, LayoutContent, LayoutIomode, LayoutType, NetAddr};
use std::net::SocketAddr;

const FILE_LAYOUT: u32 = crate::v4::proto::LAYOUT4_NFSV4_1_FILES;
const FLEX_LAYOUT: u32 = crate::v4::proto::LAYOUT4_FLEX_FILES;
pub(super) const STRIPE_UNIT: u32 = 64 * 1024;
const END: u128 = 1u128 << 64;
const MAX_LAYOUTS: usize = 4096;
const MAX_EXTENTS: usize = 256;

pub(super) enum Args {
    DeviceInfo([u8; 16], u32, u32),
    DeviceList(u32, u32, u64, [u8; 8]),
    Get {
        layout_type: u32,
        iomode: u32,
        offset: u64,
        length: u64,
        minimum: u64,
        stateid: StateId,
        maximum: u32,
    },
    Commit {
        offset: u64,
        length: u64,
        reclaim: bool,
        stateid: StateId,
        last: Option<u64>,
        time: Option<crate::v4::NfsTime>,
        layout_type: u32,
        body: Vec<u8>,
    },
    Return {
        reclaim: bool,
        layout_type: u32,
        iomode: u32,
        scope: u32,
        file: Option<(u64, u64, StateId, Vec<u8>)>,
    },
}

pub(super) fn reply_budget(args: &Args) -> usize {
    match args {
        // At most sixteen independently addressed DS groups (including IPv6).
        Args::DeviceInfo(..) => 4096,
        Args::DeviceList(..) => 16 * 16 + 32,
        Args::Get {
            layout_type: FLEX_LAYOUT,
            ..
        } => 4096,
        Args::Get {
            layout_type: FILE_LAYOUT,
            ..
        } => 256,
        Args::Get { .. } => 16384 + 64,
        Args::Commit { .. } => 12,
        Args::Return { .. } => 24,
    }
}

pub(super) fn parse(code: u32, d: &mut Decoder<'_>, max_io: usize) -> Result<Args, RpcError> {
    Ok(match code {
        47 => {
            let device = fixed(d)?;
            let kind = d.read_u32()?;
            let maximum = d.read_u32()?;
            Bitmap::decode(d)?; // This fixed mapping does not offer device notifications.
            Args::DeviceInfo(device, kind, maximum)
        }
        48 => Args::DeviceList(d.read_u32()?, d.read_u32()?, d.read_u64()?, fixed(d)?),
        49 => Args::Commit {
            offset: d.read_u64()?,
            length: d.read_u64()?,
            reclaim: d.read_bool()?,
            stateid: StateId::decode(d)?,
            last: if d.read_bool()? {
                Some(d.read_u64()?)
            } else {
                None
            },
            time: if d.read_bool()? {
                Some(crate::v4::NfsTime::decode(d)?)
            } else {
                None
            },
            layout_type: d.read_u32()?,
            body: d.read_opaque_vec(max_io)?,
        },
        50 => {
            d.read_bool()?; // No asynchronous layout-availability notifications.
            Args::Get {
                layout_type: d.read_u32()?,
                iomode: d.read_u32()?,
                offset: d.read_u64()?,
                length: d.read_u64()?,
                minimum: d.read_u64()?,
                stateid: StateId::decode(d)?,
                maximum: d.read_u32()?,
            }
        }
        51 => {
            let reclaim = d.read_bool()?;
            let layout_type = d.read_u32()?;
            let iomode = d.read_u32()?;
            let scope = d.read_u32()?;
            let file = match scope {
                1 => Some((
                    d.read_u64()?,
                    d.read_u64()?,
                    StateId::decode(d)?,
                    d.read_opaque_vec(max_io)?,
                )),
                2 | 3 => None,
                _ => return Err(RpcError::GarbageArgs),
            };
            Args::Return {
                reclaim,
                layout_type,
                iomode,
                scope,
                file,
            }
        }
        _ => return Err(RpcError::GarbageArgs),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extent {
    start: u128,
    end: u128,
    iomode: u32,
}
struct Grant {
    layout_type: u32,
    client: u64,
    identity: StateIdentity,
    node: u64,
    fsid: u64,
    sequence: u32,
    sequence_issued: u64,
    sequence_window: u32,
    read: Option<Arc<dyn OpenedFile>>,
    write: Option<Arc<dyn OpenedFile>>,
    extents: Vec<Extent>,
    reported_errors: u64,
    reported_io: [u64; 4],
    remote: Option<distributed::Grant>,
    storage: Option<storage::Storage>,
    wire_handle: Vec<u8>,
    recalling: Option<Instant>,
    recall_sent: bool,
    recall_failed: bool,
    recall_acked: bool,
}
#[derive(Default)]
pub(super) struct State {
    grants: HashMap<[u8; 12], Grant>,
    revoked: Vec<[u8; 16]>,
    block_hints: HashMap<u64, u64>,
}
impl State {
    pub(super) fn busy(&self, matches: impl Fn(u64) -> bool) -> bool {
        self.grants.values().any(|g| matches(g.node))
    }
    pub(super) fn retain_clients(&mut self, clients: &HashMap<u64, Client>) {
        self.block_hints.retain(|id, _| clients.contains_key(id));
        self.grants.retain(|_, grant| {
            let live = clients.contains_key(&grant.client);
            if !live && let Some(remote) = &grant.remote {
                self.revoked.push(remote.token);
            }
            live
        });
    }
    fn expire_recalls(&mut self, now: Instant) {
        self.grants.retain(|_, grant| {
            let expired = grant.recalling.is_some_and(|start| {
                now.saturating_duration_since(start) >= Duration::from_secs(LEASE.into())
            });
            if expired && let Some(remote) = &grant.remote {
                self.revoked.push(remote.token);
            }
            !expired
        });
    }
    pub(super) fn callback_done(&mut self, tag: [u8; 12], success: bool) {
        if let Some(grant) = self.grants.get_mut(&tag) {
            grant.recall_failed = !success;
            grant.recall_acked = success;
        }
    }
    pub(super) fn has_client(&self, client: u64) -> bool {
        self.grants.values().any(|grant| grant.client == client)
    }
    pub(super) fn has_state(&self, id: &[u8; 12]) -> bool {
        self.grants.contains_key(id)
    }
    pub(super) fn test(&self, id: StateId, context: &Context, uid: u32) -> Status {
        match self.grants.get(&id.other) {
            Some(grant) => validate(grant, id, context, uid, None)
                .err()
                .unwrap_or(Status::Ok),
            None => Status::BadStateId,
        }
    }
}
/// Serialize MDS state publication against all in-flight DS I/O.
pub(super) fn transaction(shared: &Shared) -> NResult<Option<distributed::Transaction>> {
    shared
        .distributed
        .as_ref()
        .map_or(Ok(None), |runtime| runtime.transaction().map_err(nf))
}
fn remote_identity(
    client: &Client,
    cred: &Credentials,
    context: &Context,
) -> distributed::Identity {
    distributed::Identity {
        owner: client.owner.clone(),
        verifier: client.verifier,
        uid: cred.uid,
        principal: context.gss_principal.clone(),
        service: context.gss_service,
    }
}
fn authorities(
    state: &super::State,
    client: u64,
    node: u64,
    access: u32,
    identity: &distributed::Identity,
) -> Vec<distributed::Authority> {
    let authorized = |open: &super::Open| {
        open.client == client
            && open.node == node
            && open.identity.uid == identity.uid
            && open.identity.principal == identity.principal
            && open.identity.service == identity.service
    };
    let mut result: Vec<_> = state
        .opens
        .iter()
        .filter(|(_, open)| authorized(open))
        .map(|(id, open)| distributed::Authority {
            state: *id,
            access: open.access & access,
        })
        .collect();
    result.extend(
        state
            .lock_states
            .iter()
            .filter(|(_, lock)| lock.client == client && lock.node == node)
            .filter_map(|(id, lock)| {
                state
                    .opens
                    .get(&lock.open)
                    .filter(|open| authorized(open))
                    .map(|open| distributed::Authority {
                        state: *id,
                        access: open.access & access,
                    })
            }),
    );
    result.sort_by_key(|auth| auth.state);
    result
}
fn remote_extents(extents: &[Extent]) -> Vec<distributed::Extent> {
    extents
        .iter()
        .map(|extent| distributed::Extent {
            offset: extent.start as u64,
            length: if extent.end == END {
                u64::MAX
            } else {
                (extent.end - extent.start) as u64
            },
            access: if extent.iomode == 1 { 1 } else { 3 },
        })
        .collect()
}
/// Called under transaction() after every MDS operation, including state
/// changes. Publication failure releases the leader lock and fences every DS.
pub(super) fn synchronize(shared: &Shared, state: &mut super::State) -> NResult<()> {
    // RFC 8881 §12.5.5.2.1.4 permits concurrent layout operations. Preserve
    // the largest negotiated window so removing a session cannot invalidate
    // another session's already outstanding request.
    for grant in state.pnfs.grants.values_mut() {
        let window = state
            .sessions
            .values()
            .filter(|s| s.client == grant.client)
            .fold(0u32, |sum, session| {
                sum.saturating_add(session.max_operations.saturating_sub(1))
            });
        grant.sequence_window = grant.sequence_window.max(window);
    }
    let Some(runtime) = shared
        .distributed
        .as_ref()
        .filter(|runtime| runtime.is_metadata())
    else {
        return Ok(());
    };
    let result = (|| {
        for token in std::mem::take(&mut state.pnfs.revoked) {
            runtime.revoke(&token).map_err(nf)?;
        }
        let now = distributed::Runtime::now().map_err(nf)?;
        let updates: Vec<_> = state
            .pnfs
            .grants
            .iter()
            .filter_map(|(key, grant)| {
                grant.remote.as_ref().map(|remote| {
                    let mut updated = remote.clone();
                    updated.authorities = authorities(
                        state,
                        grant.client,
                        grant.node,
                        updated.access,
                        &remote.identity,
                    );
                    updated.extents = remote_extents(&grant.extents);
                    let remaining =
                        state
                            .clients
                            .get(&grant.client)
                            .map_or(Duration::ZERO, |client| {
                                Duration::from_secs(LEASE.into())
                                    .saturating_sub(client.renewed.elapsed())
                            });
                    if updated.expires < now.saturating_add(45_000) || remaining.is_zero() {
                        updated.expires = now.saturating_add(remaining.as_millis() as u64);
                    }
                    let changed = remote.authorities != updated.authorities
                        || remote.extents != updated.extents
                        || updated_expiry(remote.expires, now, remaining);
                    (*key, updated, changed)
                })
            })
            .collect();
        for (key, record, changed) in updates {
            if changed {
                runtime.issue(&record).map_err(nf)?;
                state
                    .pnfs
                    .grants
                    .get_mut(&key)
                    .ok_or(Status::ServerFault)?
                    .remote = Some(record);
            }
        }
        Ok(())
    })();
    if result.is_err() {
        runtime.fail_closed();
    }
    result
}
/// Driven by the server monitor even when no forechannel request arrives.
pub(super) fn tick(shared: &Shared, state: &mut super::State) {
    let Ok(_transaction) = transaction(shared) else {
        return;
    };
    state.pnfs.expire_recalls(Instant::now());
    let pending: Vec<_> = state
        .pnfs
        .grants
        .iter()
        .filter(|(_, grant)| {
            grant.recalling.is_some() && !grant.recall_sent && !grant.recall_failed
        })
        .map(|(id, grant)| {
            (
                *id,
                grant.client,
                next_sequence(grant.sequence),
                grant.wire_handle.clone(),
                grant.layout_type,
            )
        })
        .collect();
    for (id, client, sequence, handle, layout_type) in pending {
        let mut body = Encoder::new();
        body.write_u32(layout_type);
        body.write_u32(3);
        body.write_bool(false);
        body.write_u32(1);
        if body.write_opaque(&handle, 128).is_err() {
            continue;
        }
        body.write_u64(0);
        body.write_u64(u64::MAX);
        if (StateId {
            seqid: sequence,
            other: id,
        })
        .encode(&mut body)
        .is_err()
        {
            continue;
        }
        if delegations::enqueue_callback(shared, state, client, 5, body.as_slice(), id).is_ok()
            && let Some(grant) = state.pnfs.grants.get_mut(&id)
        {
            grant.advance_sequence();
            grant.recall_sent = true;
        }
    }
    let _ = synchronize(shared, state);
}

fn updated_expiry(expires: u64, now: u64, remaining: Duration) -> bool {
    expires < now.saturating_add(45_000) || remaining.is_zero()
}

/// DS-only personality: RFC 8881 section 13.6 prohibits namespace operations
/// and all special/nonzero-sequence stateids on these layout filehandles.
pub(super) fn data_operation(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &mut Context,
    request: &Request,
    e: &mut Encoder,
) -> Option<NResult<()>> {
    let runtime = shared
        .distributed
        .as_ref()
        .filter(|runtime| runtime.is_data())?;
    if matches!(request.code, 40..=44 | 53 | 54 | 57) {
        return None;
    }
    Some((|| {
        let client = state
            .clients
            .get(&context.client.ok_or(Status::OpNotInSession)?)
            .ok_or(Status::StaleClientId)?;
        let identity = remote_identity(client, cred, context);
        let local = |node| match &shared.view {
            Some(view) => view.grant_local(node).map_err(nf),
            None => Ok(node),
        };
        let error = |status| match status {
            NfsStatus::BadHandle => Status::BadStateId,
            NfsStatus::Nxio => Status::PnfsIoHole,
            other => nf(other),
        };
        match &request.args {
            super::Args::Number(style) if request.code == 52 => {
                let node = context.real()?;
                match style {
                    0 => {
                        let flavors = match &shared.view {
                            Some(view) => view.node_flavors(node).map_err(nf)?,
                            None => &[],
                        };
                        security_flavors(shared, e, flavors)?;
                    }
                    // A DS layout handle has no traversable namespace parent.
                    1 => return Err(Status::NotSupported),
                    _ => return Err(Status::Inval),
                }
                context.current = None;
            }
            super::Args::Handle(handle) => {
                let (node, locator) = runtime.resolve(handle, &identity).map_err(nf)?;
                context.current = Some(Node::Real(match &shared.view {
                    Some(view) => view.grant_node(&locator, node).map_err(nf)?,
                    None => node,
                }));
            }
            super::Args::Read(id, offset, count) => {
                if id.seqid != 0 || id.is_anonymous() || id.other == [255; 12] {
                    return Err(Status::BadStateId);
                }
                let count = (*count).min(shared.options.max_io_size);
                let (data, eof) = runtime
                    .io(
                        local(context.real()?)?,
                        &identity,
                        Some(id.other),
                        (*offset, count.into()),
                        1,
                        |file| file.read(*offset, count),
                    )
                    .map_err(error)?;
                shared.io(false, data.len());
                e.write_bool(eof);
                enc(e.write_opaque(&data, shared.options.max_io_size as usize))?;
            }
            super::Args::Write(id, offset, stability, data) => {
                writable(shared, context)?;
                if id.seqid != 0 || id.is_anonymous() || id.other == [255; 12] {
                    return Err(Status::BadStateId);
                }
                if *stability > 2 {
                    return Err(Status::Inval);
                }
                let count = runtime
                    .io(
                        local(context.real()?)?,
                        &identity,
                        Some(id.other),
                        (*offset, data.len() as u64),
                        2,
                        |file| file.write(*offset, data),
                    )
                    .map_err(error)?;
                shared.io(true, count as usize);
                e.write_u32(count);
                e.write_u32(2);
                e.write_fixed_opaque(&shared.verifier);
            }
            super::Args::Commit => {
                runtime
                    .io(
                        local(context.real()?)?,
                        &identity,
                        None,
                        (0, 0),
                        0,
                        |file| file.commit(),
                    )
                    .map_err(error)?;
                e.write_fixed_opaque(&shared.verifier);
            }
            _ => return Err(Status::NotSupported),
        }
        Ok(())
    })())
}

fn validate(
    grant: &Grant,
    id: StateId,
    context: &Context,
    uid: u32,
    node: Option<u64>,
) -> NResult<()> {
    if Some(grant.client) != context.client
        || !grant.identity.matches(uid, context)
        || node.is_some_and(|node| node != grant.node)
    {
        return Err(Status::BadStateId);
    }
    validate_sequence(
        grant.sequence,
        grant.sequence_issued,
        grant.sequence_window,
        id.seqid,
    )?;
    Ok(())
}
fn next_sequence(sequence: u32) -> u32 {
    sequence.wrapping_add(1).max(1)
}
impl Grant {
    fn advance_sequence(&mut self) {
        self.sequence = next_sequence(self.sequence);
        self.sequence_issued = self.sequence_issued.saturating_add(1);
    }
}
fn validate_sequence(current: u32, issued: u64, window: u32, received: u32) -> NResult<()> {
    if received == 0 {
        return Err(Status::BadStateId);
    }
    // Arithmetic on 1..=MAX: wrap deliberately skips the forbidden zero.
    let distance = if current >= received {
        current - received
    } else {
        u32::MAX - received + current
    };
    if u64::from(distance) < issued && distance <= window {
        return Ok(());
    }
    Err(Status::OldStateId)
}
fn interval(offset: u64, length: u64) -> NResult<(u128, u128)> {
    if length == 0 {
        return Err(Status::Inval);
    }
    let end = if length == u64::MAX {
        END
    } else {
        u128::from(offset) + u128::from(length)
    };
    if length != u64::MAX && end > u128::from(u64::MAX) {
        return Err(Status::Inval);
    }
    Ok((offset.into(), end))
}
fn subtract(extents: &[Extent], offset: u64, length: u64, iomode: u32) -> NResult<Vec<Extent>> {
    let (start, end) = interval(offset, length)?;
    let mut result = Vec::new();
    for extent in extents {
        if (iomode != 3 && extent.iomode != iomode) || end <= extent.start || start >= extent.end {
            result.push(*extent);
            continue;
        }
        if extent.start < start {
            result.push(Extent {
                end: start,
                ..*extent
            });
        }
        if end < extent.end {
            result.push(Extent {
                start: end,
                ..*extent
            });
        }
    }
    if result.len() > MAX_EXTENTS {
        return Err(Status::Resource);
    }
    Ok(result)
}
pub(super) fn set_block_hint(
    shared: &Shared,
    state: &mut super::State,
    context: &Context,
    cred: &Credentials,
    id: StateId,
    attrs: &Fattr,
    e: &mut Encoder,
) -> NResult<()> {
    if !shared
        .options
        .layout
        .as_ref()
        .is_some_and(|p| p.layout_type() == LayoutType::BlockVolume)
    {
        return Err(Status::AttrNotSupp);
    }
    let client = context.client.ok_or(Status::OpNotInSession)?;
    let node = context.real()?;
    check_state(state, context, cred, id, node, 0, true)?;
    let mut d = Decoder::new(&attrs.attr_vals);
    if d.read_u32().map_err(|_| Status::BadXdr)? != LayoutType::BlockVolume.as_u32() {
        return Err(Status::UnknownLayoutType);
    }
    let raw = d.read_opaque(8).map_err(|_| Status::BadXdr)?;
    let seconds = u64::from_be_bytes(raw.try_into().map_err(|_| Status::BadXdr)?);
    d.finish().map_err(|_| Status::BadXdr)?;
    state.pnfs.block_hints.insert(client, seconds);
    enc(Bitmap::from_known_attrs(&[63]).encode(e))
}

fn kind(shared: &Shared, value: u32) -> NResult<()> {
    if shared
        .options
        .layout
        .as_ref()
        .map_or(matches!(value, FILE_LAYOUT | FLEX_LAYOUT), |p| {
            p.layout_type().as_u32() == value
        })
    {
        Ok(())
    } else {
        Err(Status::UnknownLayoutType)
    }
}
fn device_id(shared: &Shared, layout_type: u32, index: usize) -> [u8; 16] {
    let mut value = [0; 16];
    value[..8].copy_from_slice(&shared.verifier);
    if shared.options.layout.is_some() {
        value[8..12].copy_from_slice(b"PNFS");
        value[12..].copy_from_slice(&layout_type.to_be_bytes());
    } else if layout_type == FILE_LAYOUT {
        value[8..].copy_from_slice(b"FILEDS01");
    } else {
        value[8..12].copy_from_slice(b"FLEX");
        value[12..].copy_from_slice(&(index as u32).to_be_bytes());
    }
    value
}

fn addresses(shared: &Shared) -> NResult<Vec<SocketAddr>> {
    if shared.options.layout.is_some() {
        return Ok(Vec::new());
    }
    if let Some(runtime) = shared
        .distributed
        .as_ref()
        .filter(|runtime| runtime.is_metadata())
    {
        Ok(runtime.addresses())
    } else {
        Ok(vec![shared.pnfs_address.ok_or(Status::LayoutUnavailable)?])
    }
}

fn device_count(layout_type: u32, addresses: &[SocketAddr]) -> usize {
    if layout_type == FILE_LAYOUT || addresses.is_empty() {
        1
    } else {
        addresses.len()
    }
}

fn device_matches(shared: &Shared, layout_type: u32, id: [u8; 16]) -> bool {
    addresses(shared).is_ok_and(|addresses| {
        (0..device_count(layout_type, &addresses))
            .any(|index| device_id(shared, layout_type, index) == id)
    })
}

fn network_address(address: SocketAddr) -> NetAddr {
    NetAddr {
        netid: if address.is_ipv4() { "tcp" } else { "tcp6" }.into(),
        addr: format!(
            "{}.{}.{}",
            address.ip(),
            address.port() / 256,
            address.port() % 256
        ),
    }
}

fn device_body(addresses: &[SocketAddr]) -> NResult<Vec<u8>> {
    let mut e = Encoder::new();
    e.write_u32(addresses.len() as u32);
    for index in 0..addresses.len() {
        e.write_u32(index as u32);
    }
    e.write_u32(addresses.len() as u32);
    for &address in addresses {
        e.write_u32(1);
        enc(network_address(address).encode(&mut e))?;
    }
    Ok(e.into_bytes())
}

fn flex_device_body(address: SocketAddr, max_io: u32) -> NResult<Vec<u8>> {
    let mut e = Encoder::new();
    e.write_u32(1);
    enc(network_address(address).encode(&mut e))?;
    // Each device offers the same two tightly coupled NFSv4 transports.
    e.write_u32(2);
    for minor in [2, 1] {
        e.write_u32(4);
        e.write_u32(minor);
        e.write_u32(max_io);
        e.write_u32(max_io);
        e.write_bool(true);
    }
    Ok(e.into_bytes())
}

struct Mapping<'a> {
    layout_type: u32,
    node: u64,
    iomode: u32,
    remote: Option<&'a [u8; 16]>,
    ds_count: usize,
    authority: StateId,
    can_read: bool,
}

fn layout(shared: &Shared, cred: &Credentials, mapping: Mapping<'_>) -> NResult<Layout> {
    let mut body = Encoder::new();
    let stripe = shared
        .distributed
        .as_ref()
        .map_or(STRIPE_UNIT, |runtime| runtime.stripe_unit());
    let handle = match mapping.remote {
        Some(token) => distributed::Runtime::wire_handle(token),
        None => shared.handle(mapping.node).map_err(nf)?,
    };
    if mapping.layout_type == FILE_LAYOUT {
        body.write_fixed_opaque(&device_id(shared, FILE_LAYOUT, 0));
        body.write_u32(stripe | 2); // sparse, commit via MDS
        body.write_u32(0);
        body.write_u64(0);
        body.write_u32(1);
        enc(body.write_opaque(&handle, 128))?;
    } else {
        // All paths reach the same inode. FF_FLAGS_WRITE_ONE_MIRROR
        // avoids duplicate writes and lets the storage handle replication.
        let mirrors = shared.options.flex_mirrors;
        let width = mapping.ds_count / mirrors;
        body.write_u64(if width == 1 { 0 } else { u64::from(stripe) });
        body.write_u32(mirrors as u32);
        for mirror in 0..mirrors {
            body.write_u32(width as u32);
            for column in 0..width {
                let index = mirror * width + column;
                body.write_fixed_opaque(&device_id(shared, FLEX_LAYOUT, index));
                body.write_u32(100);
                enc(mapping.authority.encode(&mut body))?;
                body.write_u32(2);
                for _ in 0..2 {
                    enc(body.write_opaque(&handle, 128))?;
                }
                enc(body.write_string(&cred.uid.to_string(), 10))?;
                enc(body.write_string(&cred.gid.to_string(), 10))?;
            }
        }
        let flags = if mapping.can_read { 0 } else { 4 };
        body.write_u32(if mirrors > 1 { flags | 8 } else { flags });
        body.write_u32(0); // no periodic statistics requested
    }
    Ok(Layout {
        offset: 0,
        length: u64::MAX,
        iomode: LayoutIomode::from_u32(mapping.iomode),
        content: LayoutContent {
            layout_type: LayoutType::from_u32(mapping.layout_type),
            body: body.into_bytes(),
        },
    })
}

fn report_grant<'a>(
    shared: &Shared,
    cred: &Credentials,
    state: &'a mut super::State,
    context: &Context,
    id: StateId,
) -> NResult<&'a mut Grant> {
    if shared.pnfs_address.is_none()
        && !shared
            .distributed
            .as_ref()
            .is_some_and(|runtime| runtime.is_metadata())
    {
        return Err(Status::LayoutUnavailable);
    }
    let node = context.real()?;
    let id = resolve_state(context, id, true)?;
    let grant = state
        .pnfs
        .grants
        .get_mut(&id.other)
        .ok_or(Status::BadStateId)?;
    validate(grant, id, context, cred.uid, Some(node))?;
    Ok(grant)
}
fn report_overlap(grant: &Grant, offset: u64, length: u64) -> bool {
    interval(offset, length).is_ok_and(|(start, end)| {
        grant
            .extents
            .iter()
            .any(|extent| extent.start < end && start < extent.end)
    })
}

// RFC 8435 §9.2.2. Statistics are advisory. The address and file handle
// describe the reporter's view and must never cause a lookup or connection.
fn flex_update(d: &mut Decoder<'_>) -> crate::xdr::Result<()> {
    NetAddr::decode(d)?;
    d.read_opaque(128)?;
    for _ in 0..2 {
        d.read_fixed_opaque(5 * 8 + 2 * 12)?; // ff_io_latency4
    }
    d.read_fixed_opaque(12)?; // sample duration
    d.read_bool()?;
    Ok(())
}

fn valid_update(layout_type: u32, body: &[u8]) -> bool {
    let mut d = Decoder::new(body);
    body.is_empty()
        || (layout_type == FLEX_LAYOUT && flex_update(&mut d).is_ok() && d.is_finished())
}

// Consume both optional report arrays atomically. Validate each referenced
// lease and device against this grant, and ignore unrelated telemetry.
fn flex_return(
    shared: &Shared,
    grant: &mut Grant,
    id: StateId,
    body: &[u8],
) -> crate::xdr::Result<()> {
    let mut d = Decoder::new(body);
    let mut errors = 0u64;
    let mut io = grant.reported_io;
    let relevant = |d: &mut Decoder<'_>| -> crate::xdr::Result<bool> {
        let offset = d.read_u64()?;
        let length = d.read_u64()?;
        let reported = StateId::decode(d)?;
        Ok(reported.other == id.other && report_overlap(grant, offset, length))
    };
    // Counts are bounded by the RPC length and each report consumes a
    // nonempty fixed prefix. No allocation depends on untrusted counts.
    for _ in 0..d.read_u32()? {
        let active = relevant(&mut d)?;
        for _ in 0..d.read_u32()? {
            let device = fixed(&mut d)?;
            let status = d.read_u32()?;
            d.read_u32()?; // opnum
            if active && status != 0 && device_matches(shared, FLEX_LAYOUT, device) {
                errors += 1;
            }
        }
    }
    for _ in 0..d.read_u32()? {
        let active = relevant(&mut d)?;
        let counters = [d.read_u64()?, d.read_u64()?, d.read_u64()?, d.read_u64()?];
        let device = fixed(&mut d)?;
        flex_update(&mut d)?;
        if active && device_matches(shared, FLEX_LAYOUT, device) {
            for (total, count) in io.iter_mut().zip(counters) {
                *total = (*total).max(count);
            }
        }
    }
    d.finish()?;
    grant.reported_io = io;
    grant.reported_errors = grant.reported_errors.saturating_add(errors);
    if errors != 0 {
        grant.recalling.get_or_insert_with(Instant::now);
    }
    Ok(())
}
pub(super) fn report_error(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &Context,
    args: &crate::v4::proto::LayoutErrorArgs,
) -> NResult<()> {
    let grant = report_grant(shared, cred, state, context, args.stateid)?;
    // RFC 7862 §15.6 forbids errors while processing the error payload: a
    // report must not prevent a following LAYOUTRETURN. Authenticate the state,
    // and ignore stale/unknown device hints rather than acting on them.
    if report_overlap(grant, args.offset, args.length) {
        let count = args
            .errors
            .iter()
            .filter(|error| {
                device_matches(shared, grant.layout_type, error.device_id)
                    && error.status != Status::Ok
            })
            .count();
        grant.reported_errors = grant.reported_errors.saturating_add(count as u64);
        if count != 0 {
            grant.recalling.get_or_insert_with(Instant::now);
        }
    }
    Ok(())
}
pub(super) fn report_stats(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &Context,
    args: &crate::v4::proto::LayoutStatsArgs,
) -> NResult<()> {
    let grant = report_grant(shared, cred, state, context, args.stateid)?;
    // §15.7 likewise makes statistics advisory, and counters are cumulative.
    if device_matches(shared, grant.layout_type, args.device_id)
        && args.layout_update.layout_type.as_u32() == grant.layout_type
        && valid_update(grant.layout_type, &args.layout_update.body)
        && report_overlap(grant, args.offset, args.length)
    {
        for (total, reported) in grant.reported_io.iter_mut().zip([
            args.read.count,
            args.read.bytes,
            args.write.count,
            args.write.bytes,
        ]) {
            *total = (*total).max(reported);
        }
    }
    Ok(())
}

pub(super) fn execute(
    shared: &Shared,
    cred: &Credentials,
    state: &mut super::State,
    context: &mut Context,
    args: &Args,
    e: &mut Encoder,
) -> NResult<()> {
    let addresses = addresses(shared)?;
    let client = context.client.ok_or(Status::OpNotInSession)?;
    match args {
        Args::DeviceInfo(device, layout_type, maximum) => {
            kind(shared, *layout_type)?;
            let index = (0..device_count(*layout_type, &addresses))
                .find(|&index| device == &device_id(shared, *layout_type, index))
                .ok_or(Status::NoEnt)?;
            let body = if *maximum == 0 {
                Vec::new()
            } else if let Some(provider) = &shared.options.layout {
                storage::device(provider.as_ref(), client, *device)?
            } else if *layout_type == FLEX_LAYOUT {
                flex_device_body(addresses[index], shared.options.max_io_size)?
            } else {
                device_body(&addresses)?
            };
            let minimum = 12 + body.len() as u32;
            if *maximum != 0 && *maximum < minimum {
                e.write_u32(minimum);
                return Err(Status::TooSmall);
            }
            e.write_u32(*layout_type);
            enc(e.write_opaque(&body, 4096))?;
            e.write_u32(0);
        }
        Args::DeviceList(layout_type, maximum, cookie, verifier) => {
            kind(shared, *layout_type)?;
            context.real()?;
            if *maximum == 0 {
                return Err(Status::Inval);
            }
            let total = device_count(*layout_type, &addresses);
            if *cookie > total as u64 || (*cookie != 0 && verifier != &shared.verifier) {
                return Err(Status::BadCookie);
            }
            let start = *cookie as usize;
            let end = total.min(start.saturating_add(*maximum as usize));
            e.write_u64(end as u64);
            e.write_fixed_opaque(&shared.verifier);
            e.write_u32((end - start) as u32);
            for index in start..end {
                e.write_fixed_opaque(&device_id(shared, *layout_type, index));
            }
            e.write_bool(end == total);
        }
        Args::Get {
            layout_type,
            iomode,
            offset,
            length,
            minimum,
            stateid,
            maximum,
        } => {
            kind(shared, *layout_type)?;
            if !matches!(iomode, 1 | 2) {
                return Err(Status::BadIoMode);
            }
            if state.recovery.in_grace() {
                return Err(Status::Grace);
            }
            if minimum > length {
                return Err(Status::Inval);
            }
            if *length != 0 {
                interval(*offset, *length)?;
            }
            if *iomode == 2 {
                writable(shared, context)?;
            }
            let node = context.real()?;
            let id = resolve_state(context, *stateid, true)?;
            let existing = state
                .pnfs
                .grants
                .iter()
                .find(|(_, g)| g.client == client && g.node == node)
                .map(|(k, _)| *k);
            if let Some(grant) = existing.and_then(|key| state.pnfs.grants.get(&key))
                && grant.recalling.is_some()
            {
                return Err(if grant.recall_acked {
                    Status::ReturnConflict
                } else {
                    Status::RecallConflict
                });
            }
            if existing.is_some_and(|key| state.pnfs.grants[&key].layout_type != *layout_type) {
                // One client may not hold overlapping layouts of different
                // types for the same file (RFC 8881 §12.2).
                return Err(Status::LayoutUnavailable);
            }
            let (read, write) = if let Some(grant) = state.pnfs.grants.get(&id.other) {
                validate(grant, id, context, cred.uid, Some(node))?;
                if (*iomode == 2 && grant.write.is_none()) || (*iomode == 1 && grant.read.is_none())
                {
                    return Err(Status::OpenMode);
                }
                (grant.read.clone(), grant.write.clone())
            } else {
                check_state(
                    state,
                    context,
                    cred,
                    id,
                    node,
                    if *iomode == 1 { 1 } else { 2 },
                    false,
                )?;
                let key = state
                    .lock_states
                    .get(&id.other)
                    .map_or(id.other, |lock| lock.open);
                let open = state.opens.get(&key).ok_or(Status::BadStateId)?;
                (open.read_file.clone(), open.write_file.clone())
            };
            let runtime = shared
                .distributed
                .as_ref()
                .filter(|runtime| runtime.is_metadata());
            let remote_token = if runtime.is_some() {
                Some(
                    existing
                        .and_then(|key| state.pnfs.grants.get(&key))
                        .and_then(|grant| grant.remote.as_ref())
                        .map_or_else(distributed::Runtime::token, |grant| Ok(grant.token))
                        .map_err(nf)?,
                )
            } else {
                None
            };
            let mut authority = StateId {
                seqid: 0,
                other: id.other,
            };
            let mut can_read = read.is_some();
            if *layout_type == FLEX_LAYOUT {
                // LAYOUTGET may extend a previous layout using its own
                // layout stateid. Re-resolve a live OPEN for DS I/O instead
                // of returning a layout stateid as the I/O authority.
                let need = if *iomode == 1 { 1 } else { 2 };
                if state.pnfs.grants.contains_key(&id.other) {
                    let (key, open) = state
                        .opens
                        .iter()
                        .find(|(_, open)| {
                            open.client == client
                                && open.identity.matches(cred.uid, context)
                                && open.node == node
                                && open.access & need == need
                        })
                        .ok_or(Status::OpenMode)?;
                    authority.other = *key;
                    can_read = open.access & 1 != 0;
                }
            }
            let (result, storage) = if let Some(provider) = &shared.options.layout {
                if *iomode == 2
                    && read.is_none()
                    && matches!(
                        provider.layout_type(),
                        LayoutType::BlockVolume | LayoutType::Scsi
                    )
                {
                    return Err(Status::OpenMode);
                }
                if existing.is_some()
                    || state.pnfs.grants.values().any(|grant| {
                        grant.node == node
                            && (*iomode == 2 || grant.extents.iter().any(|x| x.iomode == 2))
                    })
                {
                    return Err(Status::LayoutUnavailable);
                }
                let (result, storage) = storage::Storage::get(
                    provider.as_ref(),
                    crate::server::layout::Request {
                        node,
                        credentials: cred,
                        client_id: client,
                        device_id: device_id(shared, *layout_type, 0),
                        write: *iomode == 2,
                        offset: *offset,
                        length: *length,
                        minimum: *minimum,
                        maximum_io_time: state.pnfs.block_hints.get(&client).copied(),
                    },
                )?;
                (result, Some(storage))
            } else {
                let result = layout(
                    shared,
                    cred,
                    Mapping {
                        layout_type: *layout_type,
                        node,
                        iomode: *iomode,
                        remote: remote_token.as_ref(),
                        ds_count: addresses.len(),
                        authority,
                        can_read,
                    },
                )?;
                (result, None)
            };
            let (grant_start, grant_end) = interval(result.offset, result.length)?;
            let mut response = Encoder::new();
            result
                .encode(&mut response)
                .map_err(|_| Status::ServerFault)?;
            if response.as_slice().len() + 24 > *maximum as usize {
                return Err(Status::TooSmall);
            }
            if existing.is_none() && state.pnfs.grants.len() >= MAX_LAYOUTS {
                return Err(Status::Resource);
            }
            let other = if let Some(other) = existing {
                other
            } else {
                loop {
                    let mut other = [0; 12];
                    getrandom::fill(&mut other).map_err(|_| Status::ServerFault)?;
                    if !state.opens.contains_key(&other)
                        && !state.lock_states.contains_key(&other)
                        && !state.pnfs.grants.contains_key(&other)
                        && !state.delegations.has_state(&other)
                        && !state.offload.has_state(&other)
                    {
                        break other;
                    }
                }
            };
            if state
                .pnfs
                .grants
                .get(&other)
                .is_some_and(|grant| !grant.identity.matches(cred.uid, context))
            {
                return Err(Status::WrongCred);
            }
            let fsid = if let Some(view) = &shared.view {
                view.fsid(node).map_err(nf)?
            } else {
                read.as_ref()
                    .or(write.as_ref())
                    .ok_or(Status::OpenMode)?
                    .getattr()
                    .map_err(nf)?
                    .fsid
            };
            let remote = if let (Some(runtime), Some(token)) = (runtime, remote_token) {
                let access = u32::from(read.is_some())
                    | (u32::from(write.is_some()) << 1)
                    | state
                        .pnfs
                        .grants
                        .get(&other)
                        .and_then(|grant| grant.remote.as_ref())
                        .map_or(0, |remote| remote.access);
                let mut extents = state
                    .pnfs
                    .grants
                    .get(&other)
                    .map_or_else(Vec::new, |grant| grant.extents.clone());
                extents.retain(|extent| extent.iomode != *iomode);
                extents.push(Extent {
                    start: 0,
                    end: END,
                    iomode: *iomode,
                });
                let previous = state
                    .pnfs
                    .grants
                    .get(&other)
                    .and_then(|grant| grant.remote.as_ref());
                let file = read.as_ref().or(write.as_ref()).ok_or(Status::OpenMode)?;
                let identity = remote_identity(
                    state.clients.get(&client).ok_or(Status::StaleClientId)?,
                    cred,
                    context,
                );
                if previous.is_some_and(|grant| grant.identity != identity) {
                    return Err(Status::WrongCred);
                }
                let authorities = authorities(state, client, node, access, &identity);
                if authorities.is_empty() {
                    return Err(Status::WrongCred);
                }
                let mut record = distributed::Grant {
                    token,
                    revision: previous.map_or(1, |remote| {
                        remote.revision + u64::from(remote.access != access)
                    }),
                    identity,
                    expires: distributed::Runtime::now()
                        .map_err(nf)?
                        .saturating_add(u64::from(LEASE) * 1000),
                    authorities,
                    extents: remote_extents(&extents),
                    handle: {
                        let handle = file.shared_storage_handle().map_err(nf)?;
                        match &shared.view {
                            Some(view) => view.grant_handle(node, &handle).map_err(nf)?,
                            None => handle,
                        }
                    },
                    access,
                    stripe_unit: runtime.stripe_unit(),
                    mirrors: if *layout_type == FLEX_LAYOUT {
                        shared.options.flex_mirrors
                    } else {
                        1
                    },
                    servers: runtime.server_ids(),
                };
                if let Some(previous) = previous {
                    record.access |= previous.access;
                }
                runtime.issue(&record).map_err(nf)?;
                if let Err(error) = runtime.ready(&record) {
                    runtime.revoke(&token).map_err(nf)?;
                    return Err(nf(error));
                }
                Some(record)
            } else {
                None
            };
            let grant = state.pnfs.grants.entry(other).or_insert(Grant {
                layout_type: *layout_type,
                client,
                identity: StateIdentity::new(cred.uid, context),
                node,
                fsid,
                sequence: 0,
                sequence_issued: 0,
                sequence_window: 0,
                read: None,
                write: None,
                extents: Vec::new(),
                reported_errors: 0,
                reported_io: [0; 4],
                remote: None,
                storage,
                wire_handle: shared.handle(node).map_err(nf)?,
                recalling: None,
                recall_sent: false,
                recall_failed: false,
                recall_acked: false,
            });
            grant.remote = remote;
            grant.advance_sequence();
            if read.is_some() {
                grant.read = read;
            }
            if write.is_some() {
                grant.write = write;
            }
            // A new grant replaces same-mode fragments previously returned by this client.
            grant.extents.retain(|extent| extent.iomode != *iomode);
            grant.extents.push(Extent {
                start: grant_start,
                end: grant_end,
                iomode: *iomode,
            });
            let stateid = StateId {
                seqid: grant.sequence,
                other,
            };
            e.write_bool(false); // Layouts may outlive CLOSE until RETURN or lease expiry.
            enc(stateid.encode(e))?;
            e.write_u32(1);
            e.write_fixed_opaque(response.as_slice());
            context.current_state = Some(stateid);
        }
        Args::Commit {
            offset,
            length,
            reclaim,
            stateid,
            last,
            time,
            layout_type,
            body,
        } => {
            kind(shared, *layout_type)?;
            writable(shared, context)?;
            if *reclaim {
                return Err(if state.recovery.in_grace() {
                    Status::ReclaimBad
                } else {
                    Status::NoGrace
                });
            }
            if state.recovery.in_grace() {
                return Err(Status::Grace);
            }
            if shared.options.layout.is_none() && !body.is_empty() {
                return Err(Status::BadXdr);
            }
            let node = context.real()?;
            let id = resolve_state(context, *stateid, true)?;
            let grant = state.pnfs.grants.get(&id.other).ok_or(Status::BadStateId)?;
            validate(grant, id, context, cred.uid, Some(node))?;
            if grant.layout_type != *layout_type {
                return Err(Status::BadLayout);
            }
            // RFC 5664 §10.2 reserves the range. Validate the final byte
            // against the actual pinned segment when the hint is omitted.
            let (start, end) = if LayoutType::from_u32(*layout_type) == LayoutType::Osd2Objects
                && (*offset, *length) == (0, 0)
            {
                let segment = grant.extents.first().ok_or(Status::BadLayout)?;
                (segment.start, segment.end)
            } else {
                interval(*offset, *length)?
            };
            let matching: Vec<_> = grant
                .extents
                .iter()
                .filter(|range| range.start < end && start < range.end)
                .collect();
            if matching.is_empty() {
                return Err(Status::BadLayout);
            }
            if !matching.iter().any(|range| range.iomode == 2) {
                return Err(Status::BadIoMode);
            }
            let file = grant.write.as_ref().ok_or(Status::BadIoMode)?;
            // DS WRITE has already updated size and mtime on this exact inode.
            // File-layout LAYOUTCOMMIT carries hints, not a request to fabricate
            // unwritten bytes or reset time after a newer DS write.
            if last.is_some_and(|value| {
                value == u64::MAX || u128::from(value) < start || u128::from(value) >= end
            }) {
                return Err(Status::Inval);
            }
            if time.is_some_and(|value| value.nseconds >= 1_000_000_000) {
                return Err(Status::Inval);
            }
            if let Some(storage) = &grant.storage {
                if !matching
                    .iter()
                    .any(|x| x.start <= start && end <= x.end && x.iomode == 2)
                {
                    return Err(Status::BadLayout);
                }
                storage.commit(*offset, *length, *last, body)?;
            }
            file.commit().map_err(nf)?;
            e.write_bool(false);
        }
        Args::Return {
            reclaim,
            layout_type,
            iomode,
            scope,
            file,
        } => {
            kind(shared, *layout_type)?;
            if !matches!(iomode, 1..=3) {
                return Err(Status::BadIoMode);
            }
            if *reclaim {
                return Err(if state.recovery.in_grace() {
                    Status::ReclaimBad
                } else {
                    Status::NoGrace
                });
            }
            if let Some((offset, length, stateid, body)) = file {
                if *layout_type == FILE_LAYOUT && !body.is_empty() {
                    return Err(Status::BadXdr);
                }
                let node = context.real()?;
                let id = resolve_state(context, *stateid, true)?;
                let grant = state
                    .pnfs
                    .grants
                    .get_mut(&id.other)
                    .ok_or(Status::BadStateId)?;
                validate(grant, id, context, cred.uid, Some(node))?;
                if grant.layout_type != *layout_type {
                    return Err(Status::BadLayout);
                }
                let remaining = subtract(&grant.extents, *offset, *length, *iomode)?;
                // Object segments cannot be split by a partial return.
                if LayoutType::from_u32(*layout_type) == LayoutType::Osd2Objects
                    && !remaining.is_empty()
                {
                    return Err(Status::BadLayout);
                }
                if *layout_type == FLEX_LAYOUT && !body.is_empty() {
                    flex_return(shared, grant, id, body).map_err(|_| Status::BadXdr)?;
                }
                if let Some(storage) = &grant.storage {
                    if matches!(
                        LayoutType::from_u32(*layout_type),
                        LayoutType::BlockVolume | LayoutType::Scsi
                    ) && !body.is_empty()
                    {
                        return Err(Status::BadXdr);
                    }
                    storage.report(body)?;
                }
                grant.extents = remaining;
                if grant.extents.is_empty() {
                    if let Some(remote) = &grant.remote {
                        state.pnfs.revoked.push(remote.token);
                    }
                    state.pnfs.grants.remove(&id.other);
                    e.write_bool(false);
                    context.current_state = None;
                } else {
                    grant.advance_sequence();
                    let id = StateId {
                        seqid: grant.sequence,
                        ..id
                    };
                    e.write_bool(true);
                    enc(id.encode(e))?;
                    context.current_state = Some(id);
                }
            } else {
                let fsid = if *scope == 2 {
                    Some(shared.fs.getattr(context.real()?, cred).map_err(nf)?.fsid)
                } else {
                    None
                };
                for grant in state.pnfs.grants.values_mut().filter(|grant| {
                    grant.client == client
                        && grant.identity.matches(cred.uid, context)
                        && grant.layout_type == *layout_type
                        && fsid.is_none_or(|fsid| fsid == grant.fsid)
                }) {
                    grant
                        .extents
                        .retain(|extent| *iomode != 3 && extent.iomode != *iomode);
                }
                state.pnfs.grants.retain(|_, grant| {
                    if grant.extents.is_empty() {
                        if let Some(remote) = &grant.remote {
                            state.pnfs.revoked.push(remote.token);
                        }
                        false
                    } else {
                        true
                    }
                });
                e.write_bool(false);
                context.current_state = None;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_sequences_allow_parallel_requests_and_skip_zero_at_wrap() {
        assert_eq!(validate_sequence(10, 10, 3, 7), Ok(()));
        assert_eq!(validate_sequence(10, 10, 3, 6), Err(Status::OldStateId));
        assert_eq!(validate_sequence(10, 10, 3, 11), Err(Status::OldStateId));
        assert_eq!(
            validate_sequence(1, 1, 3, u32::MAX),
            Err(Status::OldStateId)
        );
        assert_eq!(
            validate_sequence(1, u64::from(u32::MAX) + 1, 3, u32::MAX),
            Ok(())
        );
        assert_eq!(validate_sequence(1, 10, 3, 0), Err(Status::BadStateId));
        assert_eq!(next_sequence(u32::MAX), 1);
    }
    #[test]
    fn recall_timeout_queues_fencing_even_after_callback_failure() {
        let now = Instant::now();
        let mut state = State::default();
        let token = [8; 16];
        state.grants.insert(
            [7; 12],
            Grant {
                layout_type: FILE_LAYOUT,
                client: 1,
                identity: StateIdentity::default(),
                node: 1,
                fsid: 1,
                sequence: 1,
                sequence_issued: 1,
                sequence_window: 63,
                read: None,
                write: None,
                extents: vec![],
                reported_errors: 0,
                reported_io: [0; 4],
                wire_handle: vec![],
                recalling: Some(now),
                recall_sent: true,
                recall_failed: true,
                recall_acked: false,
                storage: None,
                remote: Some(distributed::Grant {
                    token,
                    revision: 1,
                    identity: distributed::Identity {
                        principal: None,
                        service: None,
                        owner: vec![],
                        verifier: [0; 8],
                        uid: 0,
                    },
                    expires: 0,
                    authorities: vec![],
                    extents: vec![],
                    handle: vec![],
                    access: 3,
                    stripe_unit: STRIPE_UNIT,
                    mirrors: 1,
                    servers: vec![[1; 16]],
                }),
            },
        );
        state.expire_recalls(now + Duration::from_secs(u64::from(LEASE) - 1));
        assert!(state.has_state(&[7; 12]));
        state.expire_recalls(now + Duration::from_secs(LEASE.into()));
        assert!(!state.has_state(&[7; 12]));
        assert_eq!(state.revoked, vec![token]);
    }
    #[test]
    fn partial_returns_split_exact_ranges_and_preserve_other_modes() {
        let extents = vec![
            Extent {
                start: 0,
                end: END,
                iomode: 1,
            },
            Extent {
                start: 0,
                end: END,
                iomode: 2,
            },
        ];
        let remaining = subtract(&extents, 10, 20, 2).unwrap();
        assert_eq!(
            remaining,
            vec![
                Extent {
                    start: 0,
                    end: END,
                    iomode: 1
                },
                Extent {
                    start: 0,
                    end: 10,
                    iomode: 2
                },
                Extent {
                    start: 30,
                    end: END,
                    iomode: 2
                }
            ]
        );
        assert_eq!(subtract(&remaining, 0, u64::MAX, 3).unwrap(), vec![]);
        assert_eq!(interval(u64::MAX, 2), Err(Status::Inval));
        assert_eq!(
            interval(u64::MAX, u64::MAX),
            Ok((u128::from(u64::MAX), END))
        );
    }

    #[cfg(all(feature = "blocking", target_os = "linux"))]
    #[test]
    fn colocated_pnfs_wire_read_write_layout_lifecycle_and_identity() {
        use crate::server::{LocalFileSystem, Server};
        use crate::v4::blocking::Client;
        use crate::v4::{Bitmap, LayoutUpdate};
        let path = std::env::temp_dir().join(format!(
            "nfs-pnfs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let payload: Vec<u8> = (0..180_013).map(|value| (value % 251) as u8).collect();
        std::fs::write(path.join("file"), &payload).unwrap();
        let server = Server::builder(LocalFileSystem::new(&path).unwrap())
            .root_squash(false)
            .pnfs(true)
            .export_path("/export")
            .bind("127.0.0.1:0")
            .unwrap();
        let connect = || {
            Client::builder("127.0.0.1")
                .port(server.local_addr().port())
                .initial_path("/export")
                // This test exercises durable metadata in parallel with other
                // filesystem tests; framing deadlines have separate regressions.
                .timeout(Some(Duration::from_secs(30)))
                .connect()
                .unwrap()
        };
        let mut client = connect();
        let devices = client.list_devices(LayoutType::NfsV4_1Files).unwrap();
        assert_eq!(devices.len(), 1);
        let device = client
            .get_device_info(devices[0], LayoutType::NfsV4_1Files)
            .unwrap();
        let device = crate::v4::pnfs::FileDevice::decode(&device.device_addr).unwrap();
        assert_eq!(device.stripe_indices, vec![0]);
        assert!(
            client
                .get_device_info_with_notify(
                    devices[0],
                    LayoutType::NfsV4_1Files,
                    1,
                    Bitmap::empty()
                )
                .is_err()
        );
        let layout = client
            .layout_get(
                "/export/file",
                LayoutType::NfsV4_1Files,
                LayoutIomode::ReadWrite,
                0,
                0,
                0,
            )
            .unwrap();
        assert!(!layout.return_on_close);
        assert_eq!(client.test_stateid(layout.stateid).unwrap(), Status::Ok);
        assert!(client.free_stateid(layout.stateid).is_err());
        let decoded = crate::v4::pnfs::FileLayout::decode(&layout.layouts[0].content).unwrap();
        decoded.validate_device(&device).unwrap();
        assert!(decoded.commit_through_mds && !decoded.dense);
        client
            .layout_stats(
                "/export/file",
                0,
                100,
                layout.stateid,
                crate::v4::IoInfo {
                    count: 2,
                    bytes: 80,
                },
                crate::v4::IoInfo {
                    count: 1,
                    bytes: 20,
                },
                decoded.device_id,
                LayoutUpdate {
                    layout_type: LayoutType::NfsV4_1Files,
                    body: vec![],
                },
            )
            .unwrap();
        client
            .layout_error(
                "/export/file",
                0,
                100,
                layout.stateid,
                vec![crate::v4::DeviceError {
                    device_id: decoded.device_id,
                    status: Status::Io,
                    opnum: crate::v4::proto::OpCode::Read,
                }],
            )
            .unwrap();
        client
            .layout_stats(
                "/export/file",
                0,
                100,
                layout.stateid,
                crate::v4::IoInfo { count: 0, bytes: 0 },
                crate::v4::IoInfo { count: 0, bytes: 0 },
                [0; 16],
                LayoutUpdate {
                    layout_type: LayoutType::NfsV4_1Files,
                    body: vec![],
                },
            )
            .unwrap();
        let mut other = connect();
        assert_eq!(
            other.test_stateid(layout.stateid).unwrap(),
            Status::BadStateId
        );
        assert!(
            other
                .layout_error(
                    "/export/file",
                    0,
                    100,
                    layout.stateid,
                    vec![crate::v4::DeviceError {
                        device_id: decoded.device_id,
                        status: Status::Io,
                        opnum: crate::v4::proto::OpCode::Read
                    }]
                )
                .is_err()
        );
        let partial = client
            .layout_return_file(
                "/export/file",
                LayoutType::NfsV4_1Files,
                LayoutIomode::ReadWrite,
                10,
                20,
                layout.stateid,
                vec![],
            )
            .unwrap()
            .stateid
            .unwrap();
        // Parallel requests may still carry the preceding issued sequence.
        assert_eq!(client.test_stateid(layout.stateid).unwrap(), Status::Ok);
        assert_eq!(
            client
                .test_stateid(StateId {
                    seqid: 0,
                    ..layout.stateid
                })
                .unwrap(),
            Status::BadStateId
        );
        assert!(
            client
                .layout_commit(
                    "/export/file",
                    10,
                    20,
                    partial,
                    LayoutUpdate {
                        layout_type: LayoutType::NfsV4_1Files,
                        body: vec![]
                    }
                )
                .is_err()
        );
        client
            .layout_commit(
                "/export/file",
                30,
                5,
                partial,
                LayoutUpdate {
                    layout_type: LayoutType::NfsV4_1Files,
                    body: vec![],
                },
            )
            .unwrap();
        let returned = client
            .layout_return_file(
                "/export/file",
                LayoutType::NfsV4_1Files,
                LayoutIomode::Any,
                0,
                u64::MAX,
                partial,
                vec![],
            )
            .unwrap();
        assert!(returned.stateid.is_none());
        assert_eq!(client.test_stateid(partial).unwrap(), Status::BadStateId);
        let read_layout = client
            .layout_get(
                "/export/file",
                LayoutType::NfsV4_1Files,
                LayoutIomode::Read,
                0,
                u64::MAX,
                1,
            )
            .unwrap();
        assert!(
            client
                .layout_commit(
                    "/export/file",
                    0,
                    100,
                    read_layout.stateid,
                    LayoutUpdate {
                        layout_type: LayoutType::NfsV4_1Files,
                        body: vec![]
                    }
                )
                .is_err()
        );
        client
            .layout_return_all(LayoutType::NfsV4_1Files, LayoutIomode::Any)
            .unwrap();
        assert_eq!(
            client.read_pnfs_range("/export/file", 7, 150_000).unwrap(),
            payload[7..150_007]
        );
        client
            .write_pnfs_at("/export/file", 17, b"actual DS write")
            .unwrap();
        assert_eq!(
            &std::fs::read(path.join("file")).unwrap()[17..32],
            b"actual DS write"
        );
        client.shutdown().unwrap();
        other.shutdown().unwrap();
        server.shutdown().unwrap();
    }
}
