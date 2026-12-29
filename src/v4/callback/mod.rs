//! NFSv4 callback listener and session backchannel.
//!
//! A handler must invalidate cached state before acknowledging a recall. The
//! callback runs on a dedicated worker, including while the foreground is idle.
//! Implementations must not wait for the foreground RPC which caused a recall.
//!
//! Use [`CallbackServer::listen`] for an NFSv4.0 listener and
//! [`CallbackServer::backchannel`] to bind a connection to an existing
//! session. For a custom transport, share one [`CallbackDispatcher`] for
//! the session and call [`CallbackDispatcher::reply_sent`] after transmission.
//!
//! Managed callbacks on NFSv4.1 and v4.2 negotiate RPCSEC_GSS automatically
//! when the client uses GSS. They share the forechannel security context,
//! with a separate handle and replay window. On NFSv4.0 the server initiates
//! an independent context. Configure [`DirectGss`] using `ClientBuilder::callback_gss`
//! or [`CallbackServer::listen_gss`] with the exact server principal.
//!
//! # Recording a delegation recall
//!
//! Invalidate a matching grant before acknowledging it. A separate worker can
//! drain the pending queue and return grants on the forechannel. If the
//! registry is busy, ask the server to retry.
//!
//! ```
//! use nfs::v4::{FileHandle, StateId, Status, callback::CallbackHandler};
//! use std::sync::Mutex;
//!
//! struct Recall {
//!     active: Mutex<Option<(FileHandle, StateId)>>,
//!     pending: Mutex<Vec<(FileHandle, StateId)>>,
//! }
//!
//! impl CallbackHandler for Recall {
//!     fn recall(&self, file: &FileHandle, id: StateId, _: bool) -> Status {
//!         let Ok(mut active) = self.active.try_lock() else { return Status::Delay };
//!         if active.as_ref().is_none_or(|(fh, state)| fh != file || *state != id) {
//!             return Status::BadStateId;
//!         }
//!         let Ok(mut pending) = self.pending.try_lock() else { return Status::Delay };
//!         *active = None;
//!         pending.push((file.clone(), id));
//!         Status::Ok
//!     }
//! }
//! ```

use std::sync::{Arc, Mutex};

use super::proto::*;
use crate::rpcsec_gss::{
    Credential, RPCSEC_GSS, SequenceWindow, SharedSession, protect, unprotect,
};
use crate::xdr::{Decode, Decoder, Encode, Encoder};
use crate::{Error, Result};

mod gss;
pub use gss::DirectGss;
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
    /// Recall a range of one file's layout.
    File {
        /// File handle issued by the metadata server.
        handle: FileHandle,
        /// First byte of the range to return.
        offset: u64,
        /// Range length in bytes. The value `u64::MAX` extends through EOF.
        length: u64,
        /// Layout state ID from the recall. Use it only after sending the callback reply.
        stateid: StateId,
    },
    /// Recall all matching layouts in one filesystem.
    Filesystem {
        /// Major component of the filesystem identifier.
        major: u64,
        /// Minor component of the filesystem identifier.
        minor: u64,
    },
    /// Recall matching layouts across all filesystems.
    All,
}

/// Application actions for callbacks. By default, operations requiring known
/// state are rejected and CB_RECALL_ANY is acknowledged.
///
/// Return `Ok` only after recording the recall; return state to the server on a
/// separate forechannel. Do not perform blocking forechannel calls inside these
/// methods, since the server may be waiting for the callback reply.
pub trait CallbackHandler: Send + Sync + 'static {
    /// Called after the complete RPC reply has been written to the channel.
    /// Stateids supplied by a layout recall must not be used before this hook.
    fn reply_sent(&self) {}
    /// Records completion before acknowledging CB_OFFLOAD. The stateid and
    /// filehandle together identify the asynchronous operation.
    fn offload(
        &self,
        _handle: &FileHandle,
        _stateid: StateId,
        _result: OffloadStatusResult,
    ) -> Status {
        Status::NotSupported
    }
    /// Supplies locally cached attributes requested by CB_GETATTR.
    ///
    /// # Errors
    ///
    /// Return an NFSv4 status if the delegated file or requested information cannot be served.
    /// The default returns [`Status::BadHandle`].
    fn getattr(
        &self,
        _handle: &FileHandle,
        _requested: &Bitmap,
    ) -> std::result::Result<Fattr, Status> {
        Err(Status::BadHandle)
    }
    /// Records CB_RECALL for a delegation. The truncate flag signals a pending truncation. Stop
    /// using the grant before acknowledging the recall.
    fn recall(&self, _handle: &FileHandle, _stateid: StateId, _truncate: bool) -> Status {
        Status::BadStateId
    }
    /// Records CB_LAYOUTRECALL for the indicated layout type, I/O mode and scope. The change
    /// flag indicates that layout information has changed.
    fn layout_recall(
        &self,
        _layout_type: LayoutType,
        _iomode: LayoutIomode,
        _changed: bool,
        _recall: LayoutRecall,
    ) -> Status {
        Status::NoMatchingLayout
    }
    /// Handles CB_RECALL_ANY by reducing the selected classes of cached objects toward the
    /// requested retention count. The default acknowledges without retaining any callback state.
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
    channel: Option<gss::Channel>,
    window: Mutex<SequenceWindow>,
    send_lock: Mutex<()>,
    program: u32,
    ident: u32,
    session: Option<SessionId>,
    handler: Arc<dyn CallbackHandler>,
    slot: Mutex<Slot>,
}

impl CallbackDispatcher {
    /// Creates a dispatcher for a callback program and handler.
    ///
    /// Pass no session and the negotiated callback identifier for NFSv4.0. For NFSv4.1 and
    /// later, supply the session ID used by CB_SEQUENCE. Share the dispatcher across connections
    /// of the same backchannel to preserve replay protection.
    pub fn new(
        program: u32,
        ident: u32,
        session: Option<SessionId>,
        handler: Arc<dyn CallbackHandler>,
    ) -> Self {
        Self {
            send_lock: Mutex::new(()),
            channel: None,
            window: Mutex::new(SequenceWindow::default()),
            program,
            ident,
            session,
            handler,
            slot: Mutex::new(Slot::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_reverse(mut self, session: SharedSession) -> Self {
        self.channel = Some(gss::Channel::Reverse(session));
        self
    }

    /// Acknowledges transmission when embedding this dispatcher in a transport.
    /// Serialize dispatch, transmission and this notification across connections
    /// so a later callback cannot publish state before its own reply is sent.
    pub fn reply_sent(&self) {
        self.handler.reply_sent();
    }

    /// Processes one complete RPC record (without its TCP record marker).
    ///
    /// Write the encoded reply before calling [`Self::reply_sent`]. An RPC or
    /// NFS error sent to the peer can itself be a successful dispatch.
    /// An empty result discards a replay. Skip transmission and the reply hook.
    ///
    /// # Errors
    ///
    /// Returns an error if the record exceeds the size limit, cannot be
    /// decoded as a call or the response cannot be encoded.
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
        let header = &record[..d.position()];
        let verifier_flavor = d.read_u32()?;
        let verifier = d.read_opaque(400)?;
        let payload = &record[d.position()..];
        if let Some(channel) = &self.channel {
            let Some(cred) = Credential::decode(credentials)
                .filter(|c| flavor == RPCSEC_GSS && c.sequence < 0x80000000)
            else {
                return Ok(auth_error(xid, 1));
            };
            let mut window = self
                .window
                .lock()
                .map_err(|_| Error::Protocol("callback replay window unavailable".into()))?;
            if let gss::Channel::Direct(inner) = channel
                && matches!(cred.control, 1 | 2)
            {
                if program != self.program
                    || version != 1
                    || procedure != 0
                    || verifier_flavor != 0
                    || !verifier.is_empty()
                {
                    return Ok(auth_error(xid, 1));
                }
                let mut direct = inner
                    .lock()
                    .map_err(|_| Error::Protocol("callback GSS lock failed".into()))?;
                return match direct.establish(xid, &cred, payload) {
                    Ok(reply) => Ok(reply),
                    Err(_) => {
                        direct.destroy();
                        Ok(auth_error(xid, 13))
                    }
                };
            }
            let destroy = cred.control == 3;
            if verifier_flavor != RPCSEC_GSS
                || (destroy
                    && (program != self.program
                        || version != 1
                        || procedure != 0
                        || !payload.is_empty()))
            {
                return Ok(auth_error(xid, 3));
            }
            if window.seen(cred.sequence) {
                return Ok(Vec::new());
            }
            let Ok(plain) = channel.callback(&cred, |ctx| {
                ctx.verify_mic(header, verifier)?;
                window.accept(cred.sequence);
                Ok(if destroy {
                    Ok(Vec::new())
                } else {
                    unprotect(ctx, cred.service, cred.sequence, payload)
                })
            }) else {
                return Ok(auth_error(xid, 13));
            };
            drop(window);
            let (status, body) = match plain {
                Ok(body) => self.process(program, version, procedure, &body)?,
                Err(_) => (4, Vec::new()),
            };
            let reply = channel.callback(&cred, |ctx| {
                let mut e = Encoder::new();
                for n in [xid, 1, 0, RPCSEC_GSS] {
                    e.write_u32(n);
                }
                e.write_opaque(&ctx.get_mic(&cred.sequence.to_be_bytes())?, 400)?;
                e.write_u32(status);
                if status == 0 {
                    e.write_fixed_opaque(&protect(ctx, cred.service, cred.sequence, &body)?);
                } else {
                    e.write_fixed_opaque(&body);
                }
                Ok(e.into_bytes())
            })?;
            if destroy && let gss::Channel::Direct(inner) = channel {
                inner
                    .lock()
                    .map_err(|_| Error::Protocol("callback GSS lock failed".into()))?
                    .destroy();
                *self
                    .window
                    .lock()
                    .map_err(|_| Error::Protocol("callback replay window unavailable".into()))? =
                    SequenceWindow::default();
            }
            return Ok(reply);
        }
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
        let (status, body) = self.process(program, version, procedure, payload)?;
        Ok(rpc_reply(xid, status, &body))
    }

    fn process(
        &self,
        program: u32,
        version: u32,
        procedure: u32,
        payload: &[u8],
    ) -> Result<(u32, Vec<u8>)> {
        if program != self.program {
            return Ok((1, Vec::new()));
        }
        if version != 1 {
            let mut e = Encoder::new();
            e.write_u32(1);
            e.write_u32(1);
            return Ok((2, e.into_bytes()));
        }
        match procedure {
            0 if payload.is_empty() => Ok((0, Vec::new())),
            0 => Ok((4, Vec::new())),
            1 => match self.compound(payload) {
                Ok(reply) => Ok((0, reply)),
                Err(Error::Xdr(_) | Error::Protocol(_)) => Ok((4, Vec::new())),
                Err(err) => Err(err),
            },
            _ => Ok((3, Vec::new())),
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
                    15 if minor == 2 => {
                        let (handle, stateid, result) = decode_offload(&mut d)?;
                        self.handler.offload(&handle, stateid, result)
                    }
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
            15 if minor == 2 => {
                decode_offload(&mut d)?;
            }
            // Unknown operations have no known argument layout. Execution will
            // stop at this operation with OP_ILLEGAL.
            _ => return Ok(()),
        }
    }
    d.finish()?;
    Ok(())
}

fn decode_offload(d: &mut Decoder<'_>) -> Result<(FileHandle, StateId, OffloadStatusResult)> {
    let handle = FileHandle::decode(d)?;
    let stateid = StateId::decode(d)?;
    let status = Status::from_u32(d.read_u32()?);
    let count = if status == Status::Ok {
        let result = WriteResponse::decode(d)?;
        if result.callback_id.is_some() {
            return Err(Error::Protocol(
                "CB_OFFLOAD must not include another callback stateid".into(),
            ));
        }
        result.count
    } else {
        d.read_u64()?
    };
    Ok((
        handle,
        stateid,
        OffloadStatusResult {
            count,
            complete: Some(status),
        },
    ))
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
