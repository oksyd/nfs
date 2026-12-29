//! NFSv4.0 opens a second GSS context as initiator. v4.1 and later
//! share the existing forechannel context via CREATE_SESSION.
use super::*;
use crate::rpcsec_gss::{
    GssAcceptor, GssAcceptorContext, GssContext, GssService, WINDOW, new_handle,
};

/// Acceptor credentials and the exact authenticated identity of a trusted
/// NFSv4.0 server. The callback listener still restricts the TCP peer address.
#[derive(Clone, Debug)]
pub struct DirectGss {
    acceptor: Arc<dyn GssAcceptor>,
    principal: String,
    pub(super) service: GssService,
}

impl DirectGss {
    /// Accepts only this server principal and protection level. For example,
    /// `nfs/files.example.org@EXAMPLE.ORG` and [`GssService::Privacy`].
    /// Supply credentials for this **client** from [`crate::rpcsec_gss::GssAcceptor`].
    pub fn new(
        acceptor: Arc<dyn GssAcceptor>,
        server_principal: impl Into<String>,
        service: GssService,
    ) -> Self {
        Self {
            acceptor,
            principal: server_principal.into(),
            service,
        }
    }
    pub(crate) fn validate(&self, service: GssService) -> Result<()> {
        if self.principal.is_empty() || self.service != service {
            return Err(Error::Protocol("v4.0 callback requires a server principal and the forechannel GSS protection level".into()));
        }
        Ok(())
    }
}

pub(super) enum Channel {
    Reverse(SharedSession),
    Direct(Mutex<DirectContext>),
}

impl Channel {
    pub fn direct(config: DirectGss) -> Self {
        Self::Direct(Mutex::new(DirectContext {
            config,
            handle: new_handle(),
            context: None,
            complete: false,
            rounds: 0,
        }))
    }
    pub fn callback<T>(
        &self,
        cred: &Credential<'_>,
        op: impl FnOnce(&mut dyn GssContext) -> Result<T>,
    ) -> Result<T> {
        match self {
            Self::Reverse(session) => session.callback(cred, op),
            Self::Direct(inner) => {
                let mut direct = inner.lock().map_err(|_| invalid())?;
                if cred.handle != direct.handle
                    || cred.service != direct.config.service
                    || !matches!(cred.control, 0 | 3)
                    || !direct.complete
                {
                    return Err(invalid());
                }
                let ctx = direct.context.as_mut().ok_or_else(invalid)?;
                if ctx.needs_refresh() {
                    return Err(invalid());
                }
                op(ctx.as_mut())
            }
        }
    }
}

fn invalid() -> Error {
    Error::Protocol("invalid direct GSS callback context".into())
}

/// One context per accepted connection, bounded by the listener's worker limit.
pub(super) struct DirectContext {
    config: DirectGss,
    handle: [u8; 8],
    context: Option<Box<dyn GssAcceptorContext>>,
    complete: bool,
    rounds: u32,
}
impl DirectContext {
    pub fn destroy(&mut self) {
        self.complete = false;
        self.context = None;
        self.handle = new_handle();
        self.rounds = 0;
    }
    pub fn establish(
        &mut self,
        xid: u32,
        cred: &Credential<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        if cred.service != self.config.service
            || self.complete
            || self.rounds >= 16
            || cred.sequence != 0
        {
            return Err(invalid());
        }
        match cred.control {
            1 if cred.handle.is_empty() && self.context.is_none() => {
                self.context = Some(self.config.acceptor.create()?)
            }
            2 if cred.handle == self.handle => (),
            _ => return Err(invalid()),
        }
        self.rounds += 1;
        let mut d = Decoder::new(payload);
        let token = d.read_opaque(MAX_RECORD)?;
        d.finish()?;
        let context = self.context.as_mut().ok_or_else(invalid)?;
        let step = context.step(Some(token))?;
        let mut e = Encoder::new();
        for n in [xid, 1, 0] {
            e.write_u32(n);
        }
        if step.complete {
            if self.config.principal.is_empty()
                || context.principal() != Some(self.config.principal.as_str())
            {
                return Err(invalid());
            }
            e.write_u32(RPCSEC_GSS);
            e.write_opaque(&context.get_mic(&WINDOW.to_be_bytes())?, 400)?;
        } else {
            e.write_u32(0);
            e.write_u32(0);
        }
        e.write_u32(0);
        e.write_opaque(&self.handle, 380)?;
        e.write_u32(u32::from(!step.complete));
        e.write_u32(0);
        e.write_u32(WINDOW);
        e.write_opaque(&step.token, MAX_RECORD)?;
        self.complete = step.complete;
        Ok(e.into_bytes())
    }
}
