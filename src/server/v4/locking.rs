//! NFSv4 lock stateids. Byte ranges live in the shared NLM/NFSv4 lock manager.
use super::*;
use crate::server::locks::{Conflict, LockError, Owner, Range};
use crate::v4::proto::{LockArgs, LockTestArgs, LockType, LockUnlockArgs, Locker};

pub(super) struct LockState {
    pub client: u64,
    pub uid: u32,
    pub node: u64,
    pub owner: Vec<u8>,
    pub open: [u8; 12],
    pub sequence: u32,
}
impl LockState {
    fn owner(&self) -> Owner {
        Owner::Nfs4 {
            client: self.client,
            owner: self.owner.clone(),
        }
    }
}
fn write(kind: LockType) -> bool {
    matches!(kind, LockType::Write | LockType::WriteBlocking)
}
fn range(offset: u64, length: u64) -> NResult<Range> {
    Range::new(offset, length).map_err(|_| Status::BadRange)
}
pub(super) fn validate<'a>(
    state: &'a State,
    context: &Context,
    cred: &Credentials,
    id: StateId,
    node: Option<u64>,
) -> NResult<&'a LockState> {
    let entry = state.lock_states.get(&id.other).ok_or(Status::BadStateId)?;
    if Some(entry.client) != context.client
        || entry.uid != cred.uid
        || !state
            .opens
            .get(&entry.open)
            .is_some_and(|o| o.identity.matches(cred.uid, context))
        || node.is_some_and(|node| entry.node != node)
    {
        return Err(Status::BadStateId);
    }
    if (context.minor_version == 0 || id.seqid != 0) && id.seqid != entry.sequence {
        return Err(if id.seqid < entry.sequence {
            Status::OldStateId
        } else {
            Status::BadStateId
        });
    }
    Ok(entry)
}
fn denied(e: &mut Encoder, conflict: &Conflict) -> NResult<()> {
    e.write_u64(conflict.range.start);
    e.write_u64(conflict.range.length());
    e.write_u32(if conflict.write { 2 } else { 1 });
    let (client, owner) = match &conflict.owner {
        Owner::Nfs4 { client, owner } => (*client, owner.as_slice()),
        Owner::Nlm { owner, .. } => (0, owner.as_slice()),
    };
    e.write_u64(client);
    enc(e.write_opaque(&owner[owner.len().saturating_sub(1024)..], 1024))?;
    Err(Status::Denied)
}
fn error(e: &mut Encoder, error: LockError) -> NResult<()> {
    match error {
        LockError::Range => Err(Status::BadRange),
        LockError::Resources => Err(Status::Resource),
        LockError::Denied(conflict) => denied(e, &conflict),
    }
}
pub(super) fn lock(
    shared: &Shared,
    cred: &Credentials,
    state: &mut State,
    context: &mut Context,
    args: &LockArgs,
    e: &mut Encoder,
) -> NResult<()> {
    let node = context.real()?;
    let client = context.client.ok_or(Status::OpNotInSession)?;
    let range = range(args.offset, args.length)?;
    let writing = write(args.lock_type);
    if writing && shared.readonly(node) {
        return Err(Status::ReadOnlyFs);
    }
    let access = if writing { 2 } else { 1 };
    if args.reclaim {
        state
            .recovery
            .check_reclaim(state.clients.get(&client).ok_or(Status::StaleClientId)?)?;
    } else if ordinary_grace(shared, state)? {
        return Err(Status::Grace);
    }
    let (key, owner, open_key, new) = match &args.locker {
        Locker::New {
            open_stateid,
            lock_owner,
            ..
        } => {
            let id = check_state(state, context, cred, *open_stateid, node, access, false)?;
            if !state.opens.contains_key(&id.other) {
                return Err(Status::BadStateId);
            }
            if let Some((key, entry)) = state.lock_states.iter().find(|(_, entry)| {
                entry.client == client && entry.node == node && entry.owner == lock_owner.owner
            }) {
                if entry.uid != cred.uid || entry.open != id.other {
                    return Err(Status::BadStateId);
                }
                (*key, entry.owner.clone(), entry.open, false)
            } else {
                if state.lock_states.len() >= MAX_OPENS {
                    return Err(Status::Resource);
                }
                let key = loop {
                    let mut value = [0; 12];
                    getrandom::fill(&mut value).map_err(|_| Status::ServerFault)?;
                    if context.minor_version == 0 {
                        value[..4].copy_from_slice(&state.verifier[..4]);
                    }
                    if value != [0; 12]
                        && value != [255; 12]
                        && !state.lock_states.contains_key(&value)
                        && !state.opens.contains_key(&value)
                        && !state.pnfs.has_state(&value)
                        && !state.delegations.has_state(&value)
                        && !state.offload.has_state(&value)
                    {
                        break value;
                    }
                };
                (key, lock_owner.owner.clone(), id.other, true)
            }
        }
        Locker::Existing { lock_stateid, .. } => {
            let id = resolve_state(context, *lock_stateid, false)?;
            let entry = validate(state, context, cred, id, Some(node))?;
            let open = state.opens.get(&entry.open).ok_or(Status::BadStateId)?;
            if open.access & access != access {
                return Err(Status::OpenMode);
            }
            (id.other, entry.owner.clone(), entry.open, false)
        }
    };
    state.recovery.grant(
        shared.recovery.as_deref(),
        state.clients.get(&client).ok_or(Status::StaleClientId)?,
    )?;
    let mut locks = shared.locks.lock().map_err(|_| Status::ServerFault)?;
    if let Err(failure) = locks.lock(
        node,
        Owner::Nfs4 {
            client,
            owner: owner.clone(),
        },
        writing,
        range,
    ) {
        return error(e, failure);
    }
    let sequence = if new {
        1
    } else {
        state.lock_states[&key].sequence.wrapping_add(1).max(1)
    };
    state.lock_states.insert(
        key,
        LockState {
            client,
            uid: cred.uid,
            node,
            owner,
            open: open_key,
            sequence,
        },
    );
    let id = StateId {
        seqid: sequence,
        other: key,
    };
    enc(id.encode(e))?;
    context.current_state = Some(id);
    Ok(())
}
pub(super) fn test(
    shared: &Shared,
    cred: &Credentials,
    state: &State,
    context: &Context,
    args: &LockTestArgs,
    e: &mut Encoder,
) -> NResult<()> {
    if ordinary_grace(shared, state)? {
        return Err(Status::Grace);
    }
    let node = context.real()?;
    let client = context.client.ok_or(Status::OpNotInSession)?;
    let range = range(args.offset, args.length)?;
    let writing = write(args.lock_type);
    if writing && shared.readonly(node) {
        return Err(Status::ReadOnlyFs);
    }
    let attr = shared.fs.getattr(node, cred).map_err(nf)?;
    if !attr.is_file() {
        return Err(if attr.is_dir() {
            Status::IsDir
        } else {
            Status::WrongType
        });
    }
    shared
        .fs
        .check_access(node, cred, if writing { 2 } else { 4 })
        .map_err(nf)?;
    let locks = shared.locks.lock().map_err(|_| Status::ServerFault)?;
    if let Some(conflict) = locks.test(
        node,
        &Owner::Nfs4 {
            client,
            owner: args.owner.owner.clone(),
        },
        writing,
        range,
    ) {
        denied(e, &conflict)
    } else {
        Ok(())
    }
}
pub(super) fn unlock(
    shared: &Shared,
    cred: &Credentials,
    state: &mut State,
    context: &mut Context,
    args: &LockUnlockArgs,
    e: &mut Encoder,
) -> NResult<()> {
    let node = context.real()?;
    let id = resolve_state(context, args.lock_stateid, false)?;
    let entry = validate(state, context, cred, id, Some(node))?;
    let owner = entry.owner();
    let range = range(args.offset, args.length)?;
    if let Err(failure) = shared
        .locks
        .lock()
        .map_err(|_| Status::ServerFault)?
        .unlock(node, &owner, range)
    {
        return error(e, failure);
    }
    let entry = state
        .lock_states
        .get_mut(&id.other)
        .ok_or(Status::BadStateId)?;
    entry.sequence = entry.sequence.wrapping_add(1).max(1);
    let id = StateId {
        seqid: entry.sequence,
        other: id.other,
    };
    enc(id.encode(e))?;
    context.current_state = Some(id);
    Ok(())
}
pub(super) fn free(
    shared: &Shared,
    cred: &Credentials,
    state: &mut State,
    context: &Context,
    id: StateId,
) -> NResult<()> {
    let entry = validate(state, context, cred, id, None)?;
    if shared
        .locks
        .lock()
        .map_err(|_| Status::ServerFault)?
        .has_owner(entry.node, &entry.owner())
    {
        return Err(Status::LocksHeld);
    }
    shared
        .locks
        .lock()
        .map_err(|_| Status::ServerFault)?
        .release_owner(Some(entry.node), &entry.owner());
    state.lock_states.remove(&id.other);
    Ok(())
}
pub(super) fn close(shared: &Shared, state: &mut State, open: [u8; 12]) -> NResult<()> {
    let locks = shared.locks.lock().map_err(|_| Status::ServerFault)?;
    if state
        .lock_states
        .values()
        .any(|entry| entry.open == open && locks.has_owner(entry.node, &entry.owner()))
    {
        return Err(Status::LocksHeld);
    }
    state.lock_states.retain(|_, entry| entry.open != open);
    Ok(())
}
