//! NFSv4 callback listener and session backchannel.
//!
//! A handler must invalidate cached state before acknowledging a recall. The
//! callback runs on a dedicated worker, including while the foreground is idle.
//! Implementations must not wait for the foreground RPC which caused a recall.

use std::sync::{Arc, Mutex};

use super::proto::*;
use crate::xdr::{Decode, Decoder, Encode, Encoder};
use crate::{Error, Result};

mod server;
pub use server::CallbackServer;
#[cfg(test)]
mod tests;

/// Dynamically assigned RPC program used by the built-in callback listener.
pub const CALLBACK_PROGRAM: u32 = 0x4000_0000;
const MAX_RECORD: usize = 1024 * 1024;
const MAX_OPS: u32 = 16;

/// Scope of a server request to return layouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutRecall {
    File {
        handle: FileHandle,
        offset: u64,
        length: u64,
        stateid: StateId,
    },
    Filesystem {
        major: u64,
        minor: u64,
    },
    All,
}

/// Application actions for callbacks. Unimplemented operations are rejected.
///
/// Return `Ok` only after recording the recall; return state to the server on a
/// separate forechannel. Do not perform blocking forechannel calls inside these
/// methods, since the server may be waiting for the callback reply.
pub trait CallbackHandler: Send + Sync + 'static {
    /// Called after the complete RPC reply has been written to the channel.
    /// Stateids supplied by a layout recall must not be used before this hook.
    fn reply_sent(&self) {}
    fn getattr(
        &self,
        _handle: &FileHandle,
        _requested: &Bitmap,
    ) -> std::result::Result<Fattr, Status> {
        Err(Status::BadHandle)
    }
    fn recall(&self, _handle: &FileHandle, _stateid: StateId, _truncate: bool) -> Status {
        Status::BadStateId
    }
    fn layout_recall(
        &self,
        _layout_type: LayoutType,
        _iomode: LayoutIomode,
        _changed: bool,
        _recall: LayoutRecall,
    ) -> Status {
        Status::NoMatchingLayout
    }
    fn recall_any(&self, _objects_to_keep: u32, _types: &Bitmap) -> Status {
        Status::Ok
    }
    /// Device notifications are opaque RFC 8881 notify4 values.
    fn notify_device(&self, _notifications: &[(Bitmap, Vec<u8>)]) -> Status {
        Status::NotSupported
    }
    /// Directory delegation notifications are opaque RFC 8881 notify4 values.
    fn notify(
        &self,
        _stateid: StateId,
        _handle: &FileHandle,
        _notifications: &[(Bitmap, Vec<u8>)],
    ) -> Status {
        Status::NotSupported
    }
}

#[derive(Default)]
struct Slot {
    sequence: u32,
    request: Vec<u8>,
    response: Vec<u8>,
}

/// Stateful callback RPC dispatcher, including one backchannel replay slot.
pub struct CallbackDispatcher {
    send_lock: Mutex<()>,
    program: u32,
    ident: u32,
    session: Option<SessionId>,
    handler: Arc<dyn CallbackHandler>,
    slot: Mutex<Slot>,
}

impl CallbackDispatcher {
    pub fn new(
        program: u32,
        ident: u32,
        session: Option<SessionId>,
        handler: Arc<dyn CallbackHandler>,
    ) -> Self {
        Self {
            send_lock: Mutex::new(()),
            program,
            ident,
            session,
            handler,
            slot: Mutex::new(Slot::default()),
        }
    }

    /// Acknowledges transmission when embedding this dispatcher in a transport.
    /// Serialize dispatch, transmission and this notification across connections
    /// so a later callback cannot publish state before its own reply is sent.
    pub fn reply_sent(&self) {
        self.handler.reply_sent();
    }

    /// Processes one complete RPC record (without its TCP record marker).
    pub fn dispatch(&self, record: &[u8]) -> Result<Vec<u8>> {
        if record.len() > MAX_RECORD {
            return Err(Error::RpcRecordTooLarge {
                len: record.len(),
                max: MAX_RECORD,
            });
        }
        let mut d = Decoder::new(record);
        let xid = d.read_u32()?;
        if d.read_u32()? != 0 {
            return Err(Error::Protocol("callback is not an RPC CALL".into()));
        }
        if d.read_u32()? != 2 {
            let mut e = Encoder::new();
            for n in [xid, 1, 1, 0, 2, 2] {
                e.write_u32(n);
            }
            return Ok(e.into_bytes());
        }
        let program = d.read_u32()?;
        let version = d.read_u32()?;
        let procedure = d.read_u32()?;
        let flavor = d.read_u32()?;
        let credentials = d.read_opaque(400)?;
        let verifier_flavor = d.read_u32()?;
        let verifier = d.read_opaque(400)?;
        // The caller advertises AUTH_SYS/AUTH_NONE for this callback channel.
        if !matches!(flavor, 0 | 1) || (flavor == 0 && !credentials.is_empty()) {
            return Ok(auth_error(xid, 1)); // AUTH_BADCRED
        }
        if verifier_flavor != 0 || !verifier.is_empty() {
            return Ok(auth_error(xid, 3)); // AUTH_BADVERF
        }
        if flavor == 1 {
            let valid = (|| -> crate::xdr::Result<()> {
                let mut auth = Decoder::new(credentials);
                auth.read_u32()?;
                auth.read_opaque(255)?;
                auth.read_u32()?;
                auth.read_u32()?;
                auth.read_array::<u32>(16)?;
                auth.finish()
            })();
            if valid.is_err() {
                return Ok(auth_error(xid, 1));
            }
        }
        if program != self.program {
            return Ok(rpc_reply(xid, 1, &[]));
        }
        if version != 1 {
            let mut e = Encoder::new();
            e.write_u32(1);
            e.write_u32(1);
            return Ok(rpc_reply(xid, 2, e.as_slice()));
        }
        match procedure {
            0 => {
                d.finish()?;
                Ok(rpc_reply(xid, 0, &[]))
            }
            1 => {
                let payload = &record[d.position()..];
                match self.compound(payload) {
                    Ok(reply) => Ok(rpc_reply(xid, 0, &reply)),
                    Err(Error::Xdr(_) | Error::Protocol(_)) => Ok(rpc_reply(xid, 4, &[])),
                    Err(err) => Err(err),
                }
            }
            _ => Ok(rpc_reply(xid, 3, &[])),
        }
    }

    fn compound(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut d = Decoder::new(payload);
        let tag = d.read_string(1024)?;
        let minor = d.read_u32()?;
        let ident = d.read_u32()?;
        let count = d.read_u32()?;
        if minor > 2 || (minor == 0) != self.session.is_none() {
            return compound_reply(Status::MinorVersionMismatch, &tag, 0, &[]);
        }
        if minor == 0 && ident != self.ident {
            return compound_reply(Status::BadHandle, &tag, 0, &[]);
        }
        if count > MAX_OPS {
            return compound_reply(Status::TooManyOps, &tag, 0, &[]);
        }
        // Validate the complete XDR request before any application callback is
        // invoked. Otherwise a truncated later operation could cause a recall
        // to execute and then lose its replay-slot response.
        validate_operations(&payload[d.position()..], count, minor)?;
        let mut slot = self
            .slot
            .lock()
            .map_err(|_| Error::Protocol("callback slot poisoned".into()))?;
        let mut output = Encoder::new();
        let mut status = Status::Ok;
        let mut completed = 0;
        let mut accepted_sequence = None;
        for index in 0..count {
            let op = d.read_u32()?;
            let mut result = Encoder::new();
            if minor > 0 && index == 0 && op != 11 {
                status = Status::OpNotInSession;
            } else if op == 11 {
                let session: [u8; 16] = d.read_fixed_opaque(16)?.try_into().unwrap();
                let sequence = d.read_u32()?;
                let slot_id = d.read_u32()?;
                let _highest = d.read_u32()?;
                let _cache = d.read_bool()?;
                let lists = d.read_u32()?;
                if lists > 64 {
                    return Err(Error::Protocol("too many callback referring lists".into()));
                }
                for _ in 0..lists {
                    d.read_fixed_opaque(16)?;
                    let calls = d.read_u32()?;
                    if calls > 1024 {
                        return Err(Error::Protocol("too many callback referring calls".into()));
                    }
                    for _ in 0..calls {
                        d.read_u32()?;
                        d.read_u32()?;
                    }
                }
                status = if minor == 0 || index != 0 {
                    Status::SequencePos
                } else if self.session != Some(session) {
                    Status::BadSession
                } else if slot_id != 0 {
                    Status::BadSlot
                } else if sequence == slot.sequence && !slot.response.is_empty() {
                    if payload == slot.request {
                        return Ok(slot.response.clone());
                    }
                    Status::SeqMisordered
                } else if sequence != slot.sequence.wrapping_add(1) {
                    Status::SeqMisordered
                } else {
                    accepted_sequence = Some(sequence);
                    result.write_fixed_opaque(&session);
                    for n in [sequence, 0, 0, 0] {
                        result.write_u32(n);
                    }
                    Status::Ok
                };
            } else {
                status = match op {
                    3 => {
                        let handle = FileHandle::decode(&mut d)?;
                        let requested = Bitmap::decode(&mut d)?;
                        match self.handler.getattr(&handle, &requested) {
                            Ok(attrs) => {
                                attrs.encode(&mut result)?;
                                Status::Ok
                            }
                            Err(status) => status,
                        }
                    }
                    4 => {
                        let stateid = StateId::decode(&mut d)?;
                        let truncate = d.read_bool()?;
                        let handle = FileHandle::decode(&mut d)?;
                        self.handler.recall(&handle, stateid, truncate)
                    }
                    5 if minor > 0 => {
                        let layout_type = LayoutType::decode(&mut d)?;
                        let iomode = LayoutIomode::decode(&mut d)?;
                        let changed = d.read_bool()?;
                        let recall = match d.read_u32()? {
                            1 => LayoutRecall::File {
                                handle: FileHandle::decode(&mut d)?,
                                offset: d.read_u64()?,
                                length: d.read_u64()?,
                                stateid: StateId::decode(&mut d)?,
                            },
                            2 => LayoutRecall::Filesystem {
                                major: d.read_u64()?,
                                minor: d.read_u64()?,
                            },
                            3 => LayoutRecall::All,
                            value => {
                                return Err(Error::Protocol(format!(
                                    "invalid layout recall {value}"
                                )));
                            }
                        };
                        self.handler
                            .layout_recall(layout_type, iomode, changed, recall)
                    }
                    6 if minor > 0 => {
                        let stateid = StateId::decode(&mut d)?;
                        let handle = FileHandle::decode(&mut d)?;
                        self.handler
                            .notify(stateid, &handle, &notifications(&mut d)?)
                    }
                    8 if minor > 0 => {
                        let keep = d.read_u32()?;
                        self.handler.recall_any(keep, &Bitmap::decode(&mut d)?)
                    }
                    10 if minor > 0 => {
                        d.read_u32()?;
                        Status::Ok
                    }
                    14 if minor > 0 => self.handler.notify_device(&notifications(&mut d)?),
                    _ => Status::OpIllegal,
                };
            }
            output.write_u32(if status == Status::OpIllegal {
                10044
            } else {
                op
            });
            output.write_u32(status.as_u32());
            if status.is_ok() {
                output.write_fixed_opaque(result.as_slice());
            }
            completed += 1;
            if !status.is_ok() {
                break;
            }
        }
        if status.is_ok() {
            d.finish()?;
        }
        let reply = compound_reply(status, &tag, completed, output.as_slice())?;
        if let Some(sequence) = accepted_sequence {
            slot.sequence = sequence;
            slot.request = payload.to_vec();
            slot.response = reply.clone();
        }
        Ok(reply)
    }
}

fn auth_error(xid: u32, status: u32) -> Vec<u8> {
    let mut encoder = Encoder::new();
    for value in [xid, 1, 1, 1, status] {
        encoder.write_u32(value);
    }
    encoder.into_bytes()
}

fn validate_operations(bytes: &[u8], count: u32, minor: u32) -> Result<()> {
    let mut d = Decoder::new(bytes);
    for _ in 0..count {
        match d.read_u32()? {
            3 => {
                FileHandle::decode(&mut d)?;
                Bitmap::decode(&mut d)?;
            }
            4 => {
                StateId::decode(&mut d)?;
                d.read_bool()?;
                FileHandle::decode(&mut d)?;
            }
            5 if minor > 0 => {
                LayoutType::decode(&mut d)?;
                LayoutIomode::decode(&mut d)?;
                d.read_bool()?;
                match d.read_u32()? {
                    1 => {
                        FileHandle::decode(&mut d)?;
                        d.read_u64()?;
                        d.read_u64()?;
                        StateId::decode(&mut d)?;
                    }
                    2 => {
                        d.read_u64()?;
                        d.read_u64()?;
                    }
                    3 => {}
                    _ => return Err(Error::Protocol("invalid layout recall discriminant".into())),
                }
            }
            6 if minor > 0 => {
                StateId::decode(&mut d)?;
                FileHandle::decode(&mut d)?;
                notifications(&mut d)?;
            }
            8 if minor > 0 => {
                d.read_u32()?;
                Bitmap::decode(&mut d)?;
            }
            10 if minor > 0 => {
                d.read_u32()?;
            }
            11 => {
                d.read_fixed_opaque(16)?;
                for _ in 0..3 {
                    d.read_u32()?;
                }
                d.read_bool()?;
                let lists = d.read_u32()?;
                if lists > 64 {
                    return Err(Error::Protocol("too many callback referring lists".into()));
                }
                for _ in 0..lists {
                    d.read_fixed_opaque(16)?;
                    let calls = d.read_u32()?;
                    if calls > 1024 {
                        return Err(Error::Protocol("too many callback referring calls".into()));
                    }
                    for _ in 0..calls {
                        d.read_u32()?;
                        d.read_u32()?;
                    }
                }
            }
            14 if minor > 0 => {
                notifications(&mut d)?;
            }
            // Unknown operations have no known argument layout. Execution will
            // stop at this operation with OP_ILLEGAL.
            _ => return Ok(()),
        }
    }
    d.finish()?;
    Ok(())
}

fn notifications(d: &mut Decoder<'_>) -> Result<Vec<(Bitmap, Vec<u8>)>> {
    let count = d.read_u32()?;
    if count > 1024 {
        return Err(Error::Protocol("too many callback notifications".into()));
    }
    (0..count)
        .map(|_| Ok((Bitmap::decode(d)?, d.read_opaque_vec(MAX_RECORD)?)))
        .collect()
}

fn rpc_reply(xid: u32, status: u32, payload: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new();
    for n in [xid, 1, 0, 0, 0, status] {
        e.write_u32(n);
    }
    e.write_fixed_opaque(payload);
    e.into_bytes()
}

fn compound_reply(status: Status, tag: &str, count: u32, payload: &[u8]) -> Result<Vec<u8>> {
    let mut e = Encoder::new();
    e.write_u32(status.as_u32());
    e.write_string(tag, 1024)?;
    e.write_u32(count);
    e.write_fixed_opaque(payload);
    Ok(e.into_bytes())
}
