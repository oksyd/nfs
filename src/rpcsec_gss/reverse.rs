//! Common framing for server acceptance and reverse RPCSEC_GSS calls.
use super::*;
use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicU64, Ordering},
};

pub(crate) const WINDOW: u32 = 64;
#[derive(Default)]
pub(crate) struct SequenceWindow {
    highest: u32,
    seen: u64,
}
impl SequenceWindow {
    pub(crate) fn seen(&self, sequence: u32) -> bool {
        sequence <= self.highest
            && (self.highest - sequence >= WINDOW
                || self.seen & (1 << (self.highest - sequence)) != 0)
    }
    pub(crate) fn accept(&mut self, sequence: u32) {
        if sequence > self.highest {
            let advance = sequence - self.highest;
            self.seen = if advance >= WINDOW {
                0
            } else {
                self.seen << advance
            };
            self.highest = sequence;
        }
        self.seen |= 1 << (self.highest - sequence);
    }
}

pub(crate) struct Credential<'a> {
    pub(crate) control: u32,
    pub(crate) sequence: u32,
    pub(crate) service: GssService,
    pub(crate) handle: &'a [u8],
}
impl<'a> Credential<'a> {
    pub(crate) fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut d = Decoder::new(bytes);
        if d.read_u32().ok()? != 1 {
            return None;
        }
        let control = d.read_u32().ok()?;
        let sequence = d.read_u32().ok()?;
        let service = match d.read_u32().ok()? {
            1 => GssService::None,
            2 => GssService::Integrity,
            3 => GssService::Privacy,
            _ => return None,
        };
        let handle = d.read_opaque(380).ok()?;
        d.finish().ok()?;
        Some(Self {
            control,
            sequence,
            service,
            handle,
        })
    }
}

pub(crate) fn unprotect(
    context: &mut dyn GssContext,
    service: GssService,
    sequence: u32,
    args: &[u8],
) -> crate::Result<Vec<u8>> {
    if service == GssService::None {
        return Ok(args.to_vec());
    }
    let mut d = Decoder::new(args);
    let protected = match service {
        GssService::Integrity => {
            let data = d.read_opaque(MAX_TOKEN)?;
            let mic = d.read_opaque(MAX_TOKEN)?;
            context.verify_mic(data, mic)?;
            data.to_vec()
        }
        GssService::Privacy => context.unwrap(d.read_opaque(MAX_TOKEN)?)?,
        GssService::None => unreachable!(),
    };
    d.finish()?;
    let mut data = Decoder::new(&protected);
    if data.read_u32()? != sequence {
        return Err(crate::Error::Protocol(
            "RPCSEC_GSS argument sequence mismatch".into(),
        ));
    }
    Ok(protected[4..].to_vec())
}
pub(crate) fn protect(
    context: &mut dyn GssContext,
    service: GssService,
    sequence: u32,
    body: &[u8],
) -> crate::Result<Vec<u8>> {
    if service == GssService::None {
        return Ok(body.to_vec());
    }
    let mut data = sequence.to_be_bytes().to_vec();
    data.extend_from_slice(body);
    let mut e = Encoder::new();
    match service {
        GssService::Integrity => {
            e.write_opaque(&data, MAX_TOKEN)?;
            e.write_opaque(&context.get_mic(&data)?, MAX_TOKEN)?;
        }
        GssService::Privacy => e.write_opaque(&context.wrap(&data)?, MAX_TOKEN)?,
        GssService::None => unreachable!(),
    }
    Ok(e.into_bytes())
}

/// The two directions share a GSS context, but never RPC sequence numbers.
/// Neither lock is held across socket I/O, callbacks or async suspension.
#[derive(Clone, Debug)]
pub(crate) struct SharedSession {
    inner: Arc<Mutex<GssSession>>,
    reverse_handle: [u8; 8],
}
pub(crate) fn new_handle() -> [u8; 8] {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes()
}
impl SharedSession {
    pub(crate) fn new(session: GssSession) -> Self {
        Self {
            inner: Arc::new(Mutex::new(session)),
            reverse_handle: new_handle(),
        }
    }
    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, GssSession>> {
        self.inner
            .lock()
            .map_err(|_| protocol("unavailable RPCSEC_GSS context"))
    }
    pub(crate) fn parms(&self) -> Result<crate::v4::CallbackSecParms> {
        let session = self.lock()?;
        Ok(crate::v4::CallbackSecParms::RpcSecGss {
            service: crate::v4::proto::RpcGssService::from_u32(session.service as u32),
            handle_from_server: session.handle.clone(),
            handle_from_client: self.reverse_handle.to_vec(),
        })
    }
    pub(crate) fn callback<T>(
        &self,
        credential: &Credential<'_>,
        op: impl FnOnce(&mut dyn GssContext) -> Result<T>,
    ) -> Result<T> {
        let mut session = self.lock()?;
        if credential.handle != self.reverse_handle
            || credential.service != session.service
            || credential.control != 0
            || session.context.needs_refresh()
        {
            return Err(protocol("unavailable RPCSEC_GSS callback context"));
        }
        op(session.context.as_mut())
    }
}
