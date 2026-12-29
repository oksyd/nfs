//! RPCSEC_GSS acceptor policy and principal mapping for an embedded NFS server.
//!
//! The default policy accepts Kerberos authentication, integrity, and privacy,
//! and requires GSS for NFS operations. MOUNT discovery remains available with
//! AUTH_SYS. Mapped identities still obey the export's root-squash policy.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use super::{Credentials, Shared, rpc};
use crate::rpcsec_gss::{
    Credential, GssAcceptor, GssAcceptorContext, GssConfig, GssService, RPCSEC_GSS, SequenceWindow,
    WINDOW, protect, unprotect,
};
use crate::xdr::{Decoder, Encoder};

const MAX_TOKEN: usize = 16 * 1024 * 1024;
const CONTEXT_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);
const HANDSHAKE_LIFETIME: Duration = Duration::from_secs(30);
pub(super) const MAX_CONTEXTS: usize = 256;
pub(super) const MAX_PRINCIPAL: usize = 4096;
const MAX_REPLAY_BYTES: usize = 256 * 1024;

/// Maps an authenticated Kerberos principal (including its realm) to a local
/// account. Reject unknown principals explicitly.
/// A closure implementing this signature can be passed directly to the config.
pub trait PrincipalMapper: Send + Sync {
    /// Resolves one authenticated initiator to filesystem credentials.
    ///
    /// # Errors
    ///
    /// Return an error to refuse the context if the principal has no
    /// authorized local identity or the account lookup fails.
    fn credentials(&self, principal: &str) -> crate::Result<Credentials>;
}
impl<F> PrincipalMapper for F
where
    F: Fn(&str) -> crate::Result<Credentials> + Send + Sync,
{
    fn credentials(&self, principal: &str) -> crate::Result<Credentials> {
        self(principal)
    }
}

/// Authentication policy for [`super::ServerBuilder::rpcsec_gss`].
#[derive(Clone)]
pub struct GssServerConfig {
    acceptor: Arc<dyn GssAcceptor>,
    mapper: Arc<dyn PrincipalMapper>,
    services: Vec<GssService>,
    require_gss: bool,
    direct_callbacks: HashMap<(String, std::net::IpAddr, u32), GssConfig>,
}
impl fmt::Debug for GssServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GssServerConfig")
            .field("services", &self.services)
            .field("require_gss", &self.require_gss)
            .finish_non_exhaustive()
    }
}
impl GssServerConfig {
    /// Uses a custom acceptor. The mapper is called only after cryptographic
    /// context establishment and its result is bound to that context's lifetime.
    pub fn new(acceptor: Arc<dyn GssAcceptor>, mapper: impl PrincipalMapper + 'static) -> Self {
        Self {
            acceptor,
            mapper: Arc::new(mapper),
            services: vec![GssService::None, GssService::Integrity, GssService::Privacy],
            require_gss: true,
            direct_callbacks: HashMap::new(),
        }
    }
    /// Acquires system MIT/Heimdal acceptor credentials for `nfs@hostname`.
    /// An explicit keytab is private to these credentials. Requires a system
    /// GSS library at runtime.
    ///
    /// # Errors
    ///
    /// Fails if the runtime cannot load GSS, import the service name or
    /// acquire acceptor credentials from the supplied keytab or defaults.
    ///
    /// # Examples
    ///
    /// Accept one principal with privacy protection and reject other accounts.
    ///
    /// ```no_run
    /// use nfs::rpcsec_gss::GssService;
    /// use nfs::server::{Credentials, GssServerConfig};
    ///
    /// let security = GssServerConfig::kerberos(
    ///     "nfs@files.example.com",
    ///     Some(std::path::Path::new("/etc/nfs.keytab")),
    ///     |principal: &str| match principal {
    ///         "reader@EXAMPLE.COM" => Ok(Credentials { uid: 1001, gid: 1001, groups: vec![] }),
    ///         _ => Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()),
    ///     },
    /// )?.services([GssService::Privacy])?;
    /// # Ok::<(), nfs::Error>(())
    /// ```
    #[cfg(feature = "kerberos")]
    pub fn kerberos(
        service_name: impl Into<String>,
        keytab: Option<&std::path::Path>,
        mapper: impl PrincipalMapper + 'static,
    ) -> crate::Result<Self> {
        Ok(Self::new(
            crate::rpcsec_gss::kerberos_acceptor(service_name, keytab)?,
            mapper,
        ))
    }
    /// Allows AUTH_SYS alongside GSS when false. Defaults to true.
    pub fn require_gss(mut self, required: bool) -> Self {
        self.require_gss = required;
        self
    }
    /// Enable authenticated NFSv4.0 callbacks for one trusted SETCLIENTID
    /// principal, address and protection level. The provider must initiate
    /// as this server's NFS service principal and mutually authenticate the
    /// exact client principal (RFC 7530 §3.3.3). The system provider uses the
    /// process credential cache, not the acceptor's keytab. An absent mapping
    /// disables delegation grants to that client, with no AUTH_SYS fallback.
    /// NFSv4.1+ instead negotiates reverse handles during CREATE_SESSION.
    pub fn direct_callback(
        mut self,
        client_principal: impl Into<String>,
        address: std::net::IpAddr,
        initiator: GssConfig,
    ) -> Self {
        self.direct_callbacks.insert(
            (client_principal.into(), address, initiator.service() as u32),
            initiator,
        );
        self
    }
    /// Selects advertised and accepted protection modes. Duplicates are
    /// removed while preserving the supplied order.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Protocol`] if no services are supplied.
    pub fn services(
        mut self,
        services: impl IntoIterator<Item = GssService>,
    ) -> crate::Result<Self> {
        self.services.clear();
        for service in services {
            if !self.services.contains(&service) {
                self.services.push(service);
            }
        }
        if self.services.is_empty() {
            return Err(crate::Error::Protocol(
                "at least one GSS service is required".into(),
            ));
        }
        Ok(self)
    }
}

pub(super) struct SecurityState {
    config: GssServerConfig,
    contexts: Mutex<HashMap<Vec<u8>, Arc<Mutex<Context>>>>,
}
struct Context {
    #[cfg(feature = "ssv")]
    ssv: Option<(u64, crate::rpcsec_gss::ssv::WeakSecret)>,
    gss: Box<dyn GssAcceptorContext>,
    credentials: Option<Credentials>,
    created: Instant,
    program: u32,
    version: u32,
    rounds: u8,
    window: SequenceWindow,
    callback_sequence: u32,
    destroyed: bool,
    replay: VecDeque<Replay>,
    replay_bytes: usize,
}

/// Identity verified on a forechannel call. Only the same GSS principal
/// may designate a context for the reverse direction.
pub(super) struct Authenticated<'a> {
    pub service: GssService,
    pub ssv_client: Option<u64>,
    security: &'a SecurityState,
    current: &'a Arc<Mutex<Context>>,
    pub principal: &'a str,
    pub mechanism_oid: Option<&'a [u8]>,
}

/// A session must not extend the lifetime of a destroyed GSS context.
#[derive(Clone)]
pub(super) struct CallbackSecurity {
    context: Weak<Mutex<Context>>,
    handle: Vec<u8>,
    service: GssService,
}

impl Authenticated<'_> {
    pub fn callback(
        &self,
        service: GssService,
        fore: &[u8],
        back: &[u8],
    ) -> Result<CallbackSecurity, crate::v4::Status> {
        use crate::v4::Status;
        if back.is_empty() || back.len() > 380 || !self.security.services().contains(&service) {
            return Err(Status::Inval);
        }
        let context = self
            .security
            .contexts
            .lock()
            .map_err(|_| Status::ServerFault)?
            .get(fore)
            .cloned()
            .ok_or(Status::NoEnt)?;
        // Dispatch owns the current context lock. Never wait for a different
        // context, since another connection could be making the inverse call.
        if !Arc::ptr_eq(&context, self.current) {
            let other = context.try_lock().map_err(|_| Status::Delay)?;
            if other.expired()
                || other.credentials.is_none()
                || (other.program, other.version) != (100003, 4)
                || other.gss.principal() != Some(self.principal)
                || other.gss.mechanism_oid() != self.mechanism_oid
            {
                return Err(Status::NoEnt);
            }
        }
        Ok(CallbackSecurity {
            context: Arc::downgrade(&context),
            handle: back.to_vec(),
            service,
        })
    }
}

impl CallbackSecurity {
    pub fn same_mapping(&self, other: &Self) -> bool {
        self.context.ptr_eq(&other.context)
            && self.handle == other.handle
            && self.service == other.service
    }

    pub fn expired(&self) -> bool {
        self.context.upgrade().is_none_or(|entry| {
            entry
                .try_lock()
                .is_ok_and(|c| c.expired() || c.callback_sequence >= 0x7fff_ffff)
        })
    }

    /// Called from the callback worker only. Drop the context lock before
    /// touching the socket or waiting for the peer to respond.
    pub fn request(
        &self,
        xid: u32,
        program: u32,
        args: &[u8],
    ) -> crate::Result<(Vec<u8>, CallbackReply)> {
        let entry = self.context.upgrade().ok_or_else(callback_expired)?;
        let mut context = entry.lock().map_err(|_| callback_expired())?;
        if context.expired() || context.callback_sequence >= 0x7fff_ffff {
            return Err(callback_expired());
        }
        // RFC 8881 §18.36.3 shares the GSS context but not RPCSEC_GSS
        // sequence numbers. CB_SEQUENCE is yet another independent counter.
        context.callback_sequence += 1;
        let sequence = context.callback_sequence;
        let mut e = crate::rpcsec_gss::header(xid, program, 1, 1);
        crate::rpcsec_gss::credential(&mut e, 0, sequence, self.service, &self.handle)?;
        let mic = context.gss.get_mic(e.as_slice())?;
        e.write_u32(RPCSEC_GSS);
        e.write_opaque(&mic, 400)?;
        let body = protect(context.gss.as_mut(), self.service, sequence, args)?;
        let mut request = e.into_bytes();
        request.extend(body);
        Ok((
            request,
            CallbackReply {
                xid,
                sequence,
                security: self.clone(),
            },
        ))
    }
}

fn callback_expired() -> crate::Error {
    crate::Error::Protocol("unavailable RPCSEC_GSS backchannel context".into())
}

pub(super) struct CallbackReply {
    xid: u32,
    sequence: u32,
    security: CallbackSecurity,
}
impl CallbackReply {
    pub fn verify(&self, reply: &[u8]) -> crate::Result<Vec<u8>> {
        let Some((RPCSEC_GSS, mic)) = crate::rpcsec_gss::reply_verifier(self.xid, reply)? else {
            return Err(crate::Error::Protocol(
                "unsigned RPCSEC_GSS callback reply".into(),
            ));
        };
        let entry = self
            .security
            .context
            .upgrade()
            .ok_or_else(callback_expired)?;
        let mut context = entry.lock().map_err(|_| callback_expired())?;
        if context.expired() {
            return Err(callback_expired());
        }
        context.gss.verify_mic(&self.sequence.to_be_bytes(), &mic)?;
        let payload = crate::rpc::decode_reply(self.xid, reply)?;
        let body = unprotect(
            context.gss.as_mut(),
            self.security.service,
            self.sequence,
            &payload,
        )?;
        // The existing callback response parser accepts only normalized,
        // fully verified ONC RPC success records.
        Ok(rpc::accepted(self.xid, 0, &body))
    }
}

struct Replay {
    generation: u64,
    peer: std::net::SocketAddr,
    xid: u32,
    service: GssService,
    args: Vec<u8>,
    status: u32,
    body: Vec<u8>,
}

fn minor0_namespace_call(call: &Call<'_>, args: &[u8]) -> bool {
    if (call.program, call.version, call.procedure) != (100003, 4, 1) {
        return false;
    }
    let mut decoder = Decoder::new(args);
    decoder.read_opaque(1024).is_ok() && decoder.read_u32().ok() == Some(0)
}
impl Context {
    fn expired(&self) -> bool {
        self.destroyed
            || self.gss.needs_refresh()
            || self.created.elapsed()
                >= if self.credentials.is_some() {
                    CONTEXT_LIFETIME
                } else {
                    HANDSHAKE_LIFETIME
                }
    }
}
pub(super) struct Call<'a> {
    pub peer: std::net::SocketAddr,
    pub xid: u32,
    pub program: u32,
    pub version: u32,
    pub procedure: u32,
    pub credential: &'a [u8],
    pub signed_header: &'a [u8],
    pub verifier_flavor: u32,
    pub verifier: &'a [u8],
    pub args: &'a [u8],
}
impl SecurityState {
    pub(super) fn direct_callback(
        &self,
        client_principal: &str,
        address: std::net::IpAddr,
        service: GssService,
    ) -> Option<GssConfig> {
        self.config
            .direct_callbacks
            .get(&(client_principal.to_owned(), address, service as u32))
            .cloned()
    }
    pub(super) fn new(config: GssServerConfig) -> Self {
        Self {
            config,
            contexts: Mutex::new(HashMap::new()),
        }
    }
    pub(super) fn services(&self) -> &[GssService] {
        &self.config.services
    }
    pub(super) fn allows_auth_sys(&self) -> bool {
        !self.config.require_gss
    }
    pub(super) fn auth_flavors(&self) -> Vec<u32> {
        let mut result: Vec<u32> = self
            .services()
            .iter()
            .map(|service| 390002 + *service as u32)
            .collect();
        if self.allows_auth_sys() {
            result.push(1);
        }
        result
    }
    #[cfg(feature = "ssv")]
    pub(super) fn ssv_handle(
        &self,
        client: u64,
        secret: &crate::rpcsec_gss::ssv::Secret,
        principal: &str,
        credentials: &Credentials,
    ) -> Result<Vec<u8>, crate::v4::Status> {
        use crate::v4::Status;
        let mut contexts = self.contexts.lock().map_err(|_| Status::ServerFault)?;
        contexts.retain(|_, entry| entry.try_lock().map_or(true, |context| !context.expired()));
        if contexts.len() >= MAX_CONTEXTS {
            return Err(Status::Delay);
        }
        let mut handle = vec![0; 32];
        getrandom::fill(&mut handle).map_err(|_| Status::ServerFault)?;
        if contexts.contains_key(&handle) {
            return Err(Status::ServerFault);
        }
        contexts.insert(
            handle.clone(),
            Arc::new(Mutex::new(Context {
                ssv: Some((client, secret.weak())),
                gss: secret.acceptor(principal.to_owned()),
                credentials: Some(credentials.clone()),
                created: Instant::now(),
                program: 100003,
                version: 4,
                rounds: 0,
                window: SequenceWindow::default(),
                callback_sequence: 0,
                destroyed: false,
                replay: VecDeque::new(),
                replay_bytes: 0,
            })),
        );
        Ok(handle)
    }

    pub(super) fn dispatch(&self, shared: &Shared, call: Call<'_>) -> Vec<u8> {
        let Some(cred) = Credential::decode(call.credential) else {
            return rpc::denied(call.xid, 1, &[1]);
        };
        if !self.services().contains(&cred.service) {
            return rpc::denied(call.xid, 1, &[5]);
        }
        if matches!(cred.control, 1 | 2) {
            return self.establish(&call, &cred);
        }
        if !matches!(cred.control, 0 | 3) {
            return rpc::denied(call.xid, 1, &[1]);
        }
        if cred.sequence >= 0x8000_0000 {
            return rpc::denied(call.xid, 1, &[14]);
        }
        let entry = match self.contexts.lock() {
            Ok(contexts) => contexts.get(cred.handle).cloned(),
            Err(_) => None,
        };
        let Some(entry) = entry else {
            return rpc::denied(call.xid, 1, &[13]);
        };
        let Ok(mut context) = entry.lock() else {
            return rpc::denied(call.xid, 1, &[14]);
        };
        if context.expired()
            || context.credentials.is_none()
            || context.program != call.program
            || context.version != call.version
        {
            return rpc::denied(call.xid, 1, &[14]);
        }
        // Keep the keys alive through the final DESTROY_CLIENTID reply.
        #[cfg(feature = "ssv")]
        let (ssv_client, _pin) = match &context.ssv {
            Some((id, secret)) => {
                let Some(pin) = secret.pin() else {
                    return rpc::denied(call.xid, 1, &[14]);
                };
                if cred.service == GssService::None || shared.options.rdma {
                    return rpc::denied(call.xid, 1, &[5]);
                }
                (Some(*id), Some(pin))
            }
            None => (None, None),
        };
        #[cfg(not(feature = "ssv"))]
        let ssv_client = None;
        // RFC 2203 requires silent discard, not retransmission of a cached reply.
        if context.window.seen(cred.sequence) {
            return Vec::new();
        }
        if call.verifier_flavor != RPCSEC_GSS
            || context
                .gss
                .verify_mic(call.signed_header, call.verifier)
                .is_err()
        {
            return rpc::denied(call.xid, 1, &[13]);
        }
        context.window.accept(cred.sequence);
        let destroy = cred.control == 3;
        let args = if destroy {
            if call.procedure != 0 || !call.args.is_empty() {
                return rpc::denied(call.xid, 1, &[13]);
            }
            Vec::new()
        } else {
            match unprotect(context.gss.as_mut(), cred.service, cred.sequence, call.args) {
                Ok(args) => args,
                Err(_) => return response(context.gss.as_mut(), &call, &cred, 4, &[]),
            }
        };
        // The GSS sequence replay window still discards an identical protected
        // request above. A retry with a NEW security sequence and the same RPC
        // XID must not repeat a v4.0 namespace mutation. Cache plaintext only,
        // scoped to this authenticated context and TCP peer, and protect the
        // reply afresh using the retry's sequence and service.
        let cacheable = !destroy && minor0_namespace_call(&call, &args);
        let generation = shared.generation();
        let cached = cacheable
            .then(|| {
                context.replay.iter().find(|entry| {
                    entry.generation == generation
                        && entry.peer == call.peer
                        && entry.xid == call.xid
                        && entry.service == cred.service
                        && entry.args == args
                })
            })
            .flatten()
            .map(|entry| (entry.status, entry.body.clone()));
        let duplicate = cached.is_some();
        let (status, body) = if let Some(cached) = cached {
            cached
        } else if destroy {
            (0, Vec::new())
        } else {
            let mut identity = context.credentials.clone().expect("checked above");
            rpc::squash(shared, &mut identity);
            let Some(principal) = context.gss.principal() else {
                return rpc::denied(call.xid, 1, &[14]);
            };
            rpc::application_authenticated(
                shared,
                call.peer,
                &identity,
                call.program,
                call.version,
                call.procedure,
                &args,
                Some(Authenticated {
                    service: cred.service,
                    security: self,
                    current: &entry,
                    ssv_client,
                    principal,
                    mechanism_oid: context.gss.mechanism_oid(),
                }),
            )
        };
        if cacheable && !duplicate && args.len() + body.len() <= MAX_REPLAY_BYTES {
            let size = args.len() + body.len();
            while context.replay.len() >= 32 || context.replay_bytes + size > MAX_REPLAY_BYTES {
                if let Some(old) = context.replay.pop_front() {
                    context.replay_bytes -= old.args.len() + old.body.len();
                }
            }
            context.replay_bytes += size;
            context.replay.push_back(Replay {
                generation,
                peer: call.peer,
                xid: call.xid,
                service: cred.service,
                args,
                status,
                body: body.clone(),
            });
        }
        let reply = response(context.gss.as_mut(), &call, &cred, status, &body);
        if destroy {
            context.destroyed = true;
            drop(context);
            if let Ok(mut contexts) = self.contexts.lock() {
                contexts.remove(cred.handle);
            }
        }
        reply
    }

    fn establish(&self, call: &Call<'_>, cred: &Credential<'_>) -> Vec<u8> {
        if call.procedure != 0
            || call.verifier_flavor != 0
            || !call.verifier.is_empty()
            || (cred.control == 1 && !cred.handle.is_empty())
        {
            return rpc::denied(call.xid, 1, &[1]);
        }
        let mut decoder = Decoder::new(call.args);
        let Ok(token) = decoder.read_opaque(MAX_TOKEN) else {
            return rpc::accepted(call.xid, 4, &[]);
        };
        if decoder.finish().is_err() || token.is_empty() {
            return rpc::accepted(call.xid, 4, &[]);
        }
        let (handle, entry) = {
            let Ok(mut contexts) = self.contexts.lock() else {
                return rpc::accepted(call.xid, 5, &[]);
            };
            contexts.retain(|_, entry| entry.try_lock().map_or(true, |context| !context.expired()));
            if cred.control == 1 {
                if contexts.len() >= MAX_CONTEXTS {
                    return rpc::accepted(call.xid, 5, &[]);
                }
                let Ok(gss) = self.config.acceptor.create() else {
                    return failed_establishment(call.xid);
                };
                let mut handle = vec![0; 32];
                if getrandom::fill(&mut handle).is_err() || contexts.contains_key(&handle) {
                    return rpc::accepted(call.xid, 5, &[]);
                }
                let entry = Arc::new(Mutex::new(Context {
                    gss,
                    #[cfg(feature = "ssv")]
                    ssv: None,
                    credentials: None,
                    created: Instant::now(),
                    program: call.program,
                    version: call.version,
                    rounds: 0,
                    window: SequenceWindow::default(),
                    callback_sequence: 0,
                    destroyed: false,
                    replay: VecDeque::new(),
                    replay_bytes: 0,
                }));
                contexts.insert(handle.clone(), entry.clone());
                (handle, entry)
            } else {
                let Some(entry) = contexts.get(cred.handle).cloned() else {
                    return rpc::denied(call.xid, 1, &[14]);
                };
                (cred.handle.to_vec(), entry)
            }
        };
        let Ok(mut context) = entry.lock() else {
            return rpc::accepted(call.xid, 5, &[]);
        };
        if context.expired()
            || context.credentials.is_some()
            || context.program != call.program
            || context.version != call.version
            || context.rounds >= 16
        {
            return rpc::denied(call.xid, 1, &[14]);
        }
        context.rounds += 1;
        let result = (|| -> crate::Result<Vec<u8>> {
            let step = context.gss.step(Some(token))?;
            let verifier = if step.complete {
                let principal = context.gss.principal().ok_or_else(|| {
                    crate::Error::Protocol("acceptor omitted authenticated principal".into())
                })?;
                if principal.is_empty() || principal.len() > MAX_PRINCIPAL {
                    return Err(crate::Error::Protocol(
                        "invalid GSS principal length".into(),
                    ));
                }
                let identity = self.config.mapper.credentials(principal)?;
                if identity.uid == u32::MAX
                    || identity.gid == u32::MAX
                    || identity.groups.contains(&u32::MAX)
                {
                    return Err(crate::Error::Protocol("invalid mapped identity".into()));
                }
                context.credentials = Some(identity);
                context.gss.get_mic(&WINDOW.to_be_bytes())?
            } else {
                Vec::new()
            };
            let mut body = Encoder::new();
            body.write_opaque(&handle, 380)?;
            body.write_u32(if step.complete { 0 } else { 1 });
            body.write_u32(0);
            body.write_u32(WINDOW);
            body.write_opaque(&step.token, MAX_TOKEN)?;
            Ok(rpc::accepted_with_verifier(
                call.xid,
                0,
                if step.complete { RPCSEC_GSS } else { 0 },
                &verifier,
                body.as_slice(),
            ))
        })();
        if result.is_err() {
            context.destroyed = true;
            drop(context);
            if let Ok(mut contexts) = self.contexts.lock() {
                contexts.remove(&handle);
            }
        }
        result.unwrap_or_else(|_| failed_establishment(call.xid))
    }
}

fn failed_establishment(xid: u32) -> Vec<u8> {
    let mut body = Encoder::new();
    // Empty handle/token, GSS_S_FAILURE, mechanism-specific status omitted.
    for value in [0, 0x000d_0000, 0, 0, 0] {
        body.write_u32(value);
    }
    rpc::accepted(xid, 0, body.as_slice())
}

fn response(
    context: &mut dyn GssAcceptorContext,
    call: &Call<'_>,
    cred: &Credential<'_>,
    status: u32,
    body: &[u8],
) -> Vec<u8> {
    let Ok(verifier) = context.get_mic(&cred.sequence.to_be_bytes()) else {
        return rpc::denied(call.xid, 1, &[14]);
    };
    if status != 0 {
        return rpc::accepted_with_verifier(call.xid, status, RPCSEC_GSS, &verifier, body);
    }
    // RFC 2203 5.3.3.4: a result MIC/encryption failure must not emit plaintext
    // or an unsigned replacement reply after the application has run.
    match protect(context, cred.service, cred.sequence, body) {
        Ok(body) => rpc::accepted_with_verifier(call.xid, status, RPCSEC_GSS, &verifier, &body),
        Err(_) => Vec::new(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_window_allows_reordering_and_rejects_duplicates_and_old_calls() {
        let mut window = SequenceWindow::default();
        assert!(!window.seen(1));
        window.accept(1);
        window.accept(64);
        assert!(window.seen(1));
        assert!(!window.seen(2));
        window.accept(2);
        assert!(window.seen(2));
        window.accept(65);
        assert!(window.seen(1));
        assert!(window.seen(2));
        window.accept(200);
        assert!(window.seen(65));
        assert!(!window.seen(199));
    }

    #[cfg(all(feature = "kerberos", target_os = "linux"))]
    #[test]
    #[ignore = "requires the disposable docker Kerberos realm"]
    fn kerberos_rpc_rejects_tampering_replays_and_destroyed_contexts() {
        use super::super::{LocalFileSystem, Server};
        use crate::rpcsec_gss::{GssConfig, GssNegotiation};
        use std::io::{Read, Write};
        use std::net::TcpStream;
        fn send(stream: &mut TcpStream, bytes: &[u8]) {
            stream
                .write_all(&(0x8000_0000 | bytes.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(bytes).unwrap();
        }
        fn receive(stream: &mut TcpStream) -> Vec<u8> {
            let mut marker = [0; 4];
            stream.read_exact(&mut marker).unwrap();
            let marker = u32::from_be_bytes(marker);
            assert_ne!(marker & 0x8000_0000, 0);
            let mut bytes = vec![0; (marker & 0x7fff_ffff) as usize];
            stream.read_exact(&mut bytes).unwrap();
            bytes
        }
        let root = std::env::temp_dir().join(format!("nfs-gss-wire-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
        let config = GssServerConfig::kerberos(
            "nfs@nfs-kerberos.test",
            Some(std::path::Path::new("/etc/krb5.keytab")),
            |principal: &str| {
                assert_eq!(principal, "root@NFS.TEST");
                Ok(Credentials {
                    uid: 12345,
                    gid: 23456,
                    groups: vec![],
                })
            },
        )
        .unwrap();
        let server = Server::builder(LocalFileSystem::new(&root).unwrap())
            .rpcsec_gss(config)
            .bind("127.0.0.1:0")
            .unwrap();
        for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let config = GssConfig::kerberos("nfs@nfs-kerberos.test", service).unwrap();
            let mut negotiation = GssNegotiation::new(&config, 100003, 3).unwrap();
            loop {
                send(&mut stream, &negotiation.request(1).unwrap());
                if negotiation.accept(1, &receive(&mut stream)).unwrap() {
                    break;
                }
            }
            let mut session = negotiation.finish();
            let call = session.encode(2, 0, &()).unwrap();
            let mut forged = call.clone();
            // Change the signed sequence to a much higher number. Rejection
            // must not advance the window or prevent the valid call afterward.
            forged[40] ^= 1;
            send(&mut stream, &forged);
            assert!(crate::rpc::decode_reply(2, &receive(&mut stream)).is_err());
            send(&mut stream, &call);
            assert!(session.decode(2, &receive(&mut stream)).unwrap().is_empty());
            send(&mut stream, &call);
            stream
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut byte = [0];
            let error = stream.read(&mut byte).unwrap_err();
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            if service != GssService::None {
                let mut corrupt = session.encode(3, 0, &()).unwrap();
                // Corrupt the protected argument token, leaving the valid
                // header MIC intact; the signed RPC error must be GARBAGE_ARGS.
                let end = corrupt.len() - 4;
                corrupt[end] ^= 1;
                send(&mut stream, &corrupt);
                let error = session.decode(3, &receive(&mut stream)).unwrap_err();
                assert!(
                    matches!(error, crate::Error::RpcAcceptedError { accept_stat: 4 }),
                    "{error:?}"
                );
            }
            let next = session.encode(4, 0, &()).unwrap();
            send(&mut stream, &next);
            session.decode(4, &receive(&mut stream)).unwrap();
            let destroy = session.destroy(5).unwrap();
            send(&mut stream, &destroy);
            session.decode_destroy(5, &receive(&mut stream)).unwrap();
            send(&mut stream, &session.encode(6, 0, &()).unwrap());
            assert!(session.decode(6, &receive(&mut stream)).is_err());

            // A v4.0 retransmission can use the same RPC XID with a fresh GSS
            // sequence. Re-encrypt its cached plaintext reply without issuing
            // REMOVE a second time, including for krb5i and krb5p.
            let config = GssConfig::kerberos("nfs@nfs-kerberos.test", service).unwrap();
            let mut negotiation = GssNegotiation::new(&config, 100003, 4).unwrap();
            loop {
                send(&mut stream, &negotiation.request(10).unwrap());
                if negotiation.accept(10, &receive(&mut stream)).unwrap() {
                    break;
                }
            }
            let mut session = negotiation.finish();
            std::fs::write(root.join("replay-victim"), b"remove once").unwrap();
            use crate::v4::proto::{CompoundArgs, CompoundResponse, Operation, Status};
            let args = CompoundArgs {
                tag: "protected-replay".into(),
                minor_version: 0,
                operations: vec![
                    Operation::PutRootFh,
                    Operation::Lookup("export".into()),
                    Operation::Remove("replay-victim".into()),
                ],
            };
            send(&mut stream, &session.encode(11, 1, &args).unwrap());
            let first = session.decode(11, &receive(&mut stream)).unwrap();
            let result: CompoundResponse = crate::xdr::from_bytes(&first).unwrap();
            assert_eq!(result.status, Status::Ok);
            assert!(!root.join("replay-victim").exists());
            send(&mut stream, &session.encode(11, 1, &args).unwrap());
            assert_eq!(session.decode(11, &receive(&mut stream)).unwrap(), first);
            // The same XID is insufficient: changing the plaintext must not
            // return an unrelated cached successful result.
            let changed = CompoundArgs {
                tag: "different-request".into(),
                ..args
            };
            send(&mut stream, &session.encode(11, 1, &changed).unwrap());
            let result: CompoundResponse =
                crate::xdr::from_bytes(&session.decode(11, &receive(&mut stream)).unwrap())
                    .unwrap();
            assert_eq!(result.status, Status::NoEnt);
        }
        server.shutdown().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, feature = "kerberos", target_os = "linux"))]
mod backchannel_tests;
