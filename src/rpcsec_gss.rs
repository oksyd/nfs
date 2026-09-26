//! RPCSEC_GSS version 1 authentication, integrity, and privacy (RFC 2203).
//!
//! Wire framing is implemented in Rust. Applications can supply a GSS provider,
//! or enable `kerberos` to use the system MIT/Heimdal GSS implementation and its
//! credential cache. The latter loads a shared library at runtime; it introduces
//! no native link dependency. A fully static executable needs a custom provider.

#![cfg_attr(not(any(feature = "blocking", feature = "tokio")), allow(dead_code))]

use std::fmt;
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::rpc::{self, Auth};
use crate::xdr::{Decoder, Encode, Encoder};

#[cfg(feature = "kerberos")]
mod system;
#[cfg(test)]
mod tests;

/// ONC RPC authentication flavor assigned to RPCSEC_GSS.
pub const RPCSEC_GSS: u32 = 6;
const MAX_TOKEN: usize = 16 * 1024 * 1024;
const MAX_HANDLE: usize = 380;
const MAX_SEQ: u32 = 0x8000_0000;

/// Protection of procedure arguments and results. All modes authenticate headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GssService {
    /// Kerberos authentication (`sec=krb5`); procedure data is not protected.
    None = 1,
    /// Authentication and data integrity (`sec=krb5i`).
    Integrity = 2,
    /// Authentication, data integrity, and encryption (`sec=krb5p`).
    Privacy = 3,
}

/// Result of one `GSS_Init_sec_context` step.
#[derive(Debug)]
pub struct GssStep {
    /// Token to send to the peer; it can be empty when the context is complete.
    pub token: Vec<u8>,
    /// Whether the local security context is established.
    pub complete: bool,
}

/// Cryptographic GSS operations used by RPCSEC_GSS.
///
/// Implementations must require mutual authentication and integrity, disable GSS
/// replay/sequence checks (RPCSEC_GSS supplies its own), and enforce encryption in
/// both `wrap` and `unwrap`. Never return plaintext from `unwrap` for a token that
/// was signed but not encrypted. MIC operations use the default GSS QOP (zero).
pub trait GssContext: Send + fmt::Debug {
    /// Reports when a new context should be established before another request.
    /// Providers with expiring contexts should override this method. Credentials
    /// are reacquired through [`GssProvider::create`], without replaying a call.
    fn needs_refresh(&self) -> bool {
        false
    }
    /// Advances context establishment, starting with `None`.
    fn step(&mut self, token: Option<&[u8]>) -> Result<GssStep>;
    /// Produces a GSS MIC token for the exact supplied bytes.
    fn get_mic(&mut self, message: &[u8]) -> Result<Vec<u8>>;
    /// Verifies a GSS MIC token, rejecting altered messages and invalid tokens.
    fn verify_mic(&mut self, message: &[u8], mic: &[u8]) -> Result<()>;
    /// Encrypts and authenticates a message using `GSS_Wrap`.
    fn wrap(&mut self, message: &[u8]) -> Result<Vec<u8>>;
    /// Authenticates and decrypts a `GSS_Wrap` token, requiring confidentiality.
    fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>>;
}

/// Creates independent client contexts, including on reconnect and lease renewal.
pub trait GssProvider: Send + Sync + fmt::Debug {
    /// Creates a new context for this provider's service principal and credentials.
    fn create(&self) -> Result<Box<dyn GssContext>>;

    /// Selects credentials and a service principal for a different server.
    ///
    /// pNFS uses this when opening data-server connections. The default rejects
    /// redirection so a metadata-server principal is never silently reused.
    /// Providers using a shared cluster principal must opt in explicitly here.
    fn for_server(&self, _host: &str) -> Result<Arc<dyn GssProvider>> {
        Err(protocol(
            "GSS provider does not support selecting a data-server principal",
        ))
    }
}

/// Cloneable authentication configuration. Clones retain the provider, not a live context.
#[derive(Debug, Clone)]
pub struct GssConfig {
    provider: Arc<dyn GssProvider>,
    service: GssService,
}

impl PartialEq for GssConfig {
    fn eq(&self, other: &Self) -> bool {
        self.service == other.service && Arc::ptr_eq(&self.provider, &other.provider)
    }
}

impl Eq for GssConfig {}

impl GssConfig {
    /// Uses an application-supplied provider. Configuration equality compares provider identity.
    pub fn new(provider: Arc<dyn GssProvider>, service: GssService) -> Self {
        Self { provider, service }
    }

    /// Uses the system Kerberos credential cache for a host-based service name,
    /// for example `nfs@files.example.com`.
    ///
    /// Requires a system GSS shared library at runtime and existing credentials
    /// (typically obtained with `kinit`). No password is stored in this config.
    #[cfg(feature = "kerberos")]
    pub fn kerberos(service_name: impl Into<String>, service: GssService) -> Result<Self> {
        let provider = system::SystemProvider::new(service_name.into())?;
        Ok(Self::new(Arc::new(provider), service))
    }

    /// Returns the selected procedure data protection.
    pub fn service(&self) -> GssService {
        self.service
    }

    /// Selects the same protection level for another server, for example a pNFS
    /// data server. The provider must explicitly support selecting its identity.
    pub fn for_server(&self, host: &str) -> Result<Self> {
        Ok(Self::new(self.provider.for_server(host)?, self.service))
    }
}

pub(crate) struct GssNegotiation {
    session: GssSession,
    token: Vec<u8>,
    local_complete: bool,
    rounds: usize,
}

impl GssNegotiation {
    pub(crate) fn new(config: &GssConfig, program: u32, version: u32) -> Result<Self> {
        let mut context = config.provider.create()?;
        let first = context.step(None)?;
        if first.token.is_empty() {
            return Err(protocol("GSS provider returned no initial token"));
        }
        Ok(Self {
            session: GssSession {
                context,
                handle: Vec::new(),
                service: config.service,
                sequence: 0,
                program,
                version,
            },
            token: first.token,
            local_complete: first.complete,
            rounds: 0,
        })
    }

    pub(crate) fn request(&mut self, xid: u32) -> Result<Vec<u8>> {
        if self.rounds >= 16 {
            return Err(protocol(
                "RPCSEC_GSS context negotiation exceeded 16 exchanges",
            ));
        }
        let control = if self.rounds == 0 { 1 } else { 2 };
        self.rounds += 1;
        let mut encoder = header(xid, self.session.program, self.session.version, 0);
        credential(
            &mut encoder,
            control,
            0,
            self.session.service,
            &self.session.handle,
        )?;
        Auth::none().encode_opaque_auth(&mut encoder)?;
        encoder.write_opaque(&self.token, MAX_TOKEN)?;
        Ok(encoder.into_bytes())
    }

    /// Returns true only when both peers are complete and the window MIC verifies.
    pub(crate) fn accept(&mut self, xid: u32, reply: &[u8]) -> Result<bool> {
        let (flavor, verifier, payload) = accepted_payload(xid, reply)?;
        let mut decoder = Decoder::new(&payload);
        let handle = decoder.read_opaque(MAX_HANDLE)?.to_vec();
        let major = decoder.read_u32()?;
        let minor = decoder.read_u32()?;
        let window = decoder.read_u32()?;
        let token = decoder.read_opaque(MAX_TOKEN)?;
        finished(&decoder)?;
        if major != 0 && major != 1 {
            return Err(protocol(format!(
                "GSS accept failed: major={major:#x}, minor={minor:#x}"
            )));
        }
        if handle.is_empty() || (!self.session.handle.is_empty() && self.session.handle != handle) {
            return Err(protocol(
                "RPCSEC_GSS returned an empty or changed context handle",
            ));
        }
        self.session.handle = handle;
        if !self.local_complete {
            let step = self.session.context.step(Some(token))?;
            self.local_complete = step.complete;
            self.token = step.token;
        } else if !token.is_empty() {
            return Err(protocol(
                "RPCSEC_GSS returned a token after the local context completed",
            ));
        } else {
            self.token.clear();
        }
        if major == 1 {
            if flavor != 0 || !verifier.is_empty() || self.token.is_empty() {
                return Err(protocol("invalid RPCSEC_GSS continuation response"));
            }
            return Ok(false);
        }
        if !self.local_complete || !self.token.is_empty() || window == 0 || flavor != RPCSEC_GSS {
            return Err(protocol("incomplete or unauthenticated RPCSEC_GSS context"));
        }
        self.session
            .context
            .verify_mic(&window.to_be_bytes(), &verifier)?;
        Ok(true)
    }

    pub(crate) fn finish(self) -> GssSession {
        self.session
    }
}

#[derive(Debug)]
pub(crate) struct GssSession {
    context: Box<dyn GssContext>,
    handle: Vec<u8>,
    service: GssService,
    sequence: u32,
    program: u32,
    version: u32,
}

impl GssSession {
    pub(crate) fn matches(&self, program: u32, version: u32) -> bool {
        self.program == program
            && self.version == version
            && self.sequence < MAX_SEQ - 1
            && !self.context.needs_refresh()
    }

    pub(crate) fn encode<T: Encode + ?Sized>(
        &mut self,
        xid: u32,
        procedure: u32,
        args: &T,
    ) -> Result<Vec<u8>> {
        let args = crate::xdr::to_bytes(args)?;
        self.encode_inner(xid, procedure, 0, &args)
    }

    pub(crate) fn destroy(&mut self, xid: u32) -> Result<Vec<u8>> {
        self.encode_inner(xid, 0, 3, &[])
    }

    fn encode_inner(
        &mut self,
        xid: u32,
        procedure: u32,
        control: u32,
        args: &[u8],
    ) -> Result<Vec<u8>> {
        if self.sequence >= MAX_SEQ - 1 {
            return Err(protocol(
                "RPCSEC_GSS sequence exhausted; reconnect required",
            ));
        }
        self.sequence += 1;
        let mut encoder = header(xid, self.program, self.version, procedure);
        credential(
            &mut encoder,
            control,
            self.sequence,
            self.service,
            &self.handle,
        )?;
        let mic = self.context.get_mic(encoder.as_slice())?;
        encoder.write_u32(RPCSEC_GSS);
        encoder.write_opaque(&mic, 400)?;
        if control == 3 || self.service == GssService::None {
            encoder.write_fixed_opaque(args);
        } else {
            let mut protected = self.sequence.to_be_bytes().to_vec();
            protected.extend_from_slice(args);
            match self.service {
                GssService::Integrity => {
                    let mic = self.context.get_mic(&protected)?;
                    encoder.write_opaque(&protected, u32::MAX as usize)?;
                    encoder.write_opaque(&mic, MAX_TOKEN)?;
                }
                GssService::Privacy => {
                    let token = self.context.wrap(&protected)?;
                    encoder.write_opaque(&token, u32::MAX as usize)?;
                }
                GssService::None => unreachable!(),
            }
        }
        Ok(encoder.into_bytes())
    }

    pub(crate) fn decode(&mut self, xid: u32, reply: &[u8]) -> Result<Vec<u8>> {
        self.decode_inner(xid, reply)
    }

    pub(crate) fn decode_destroy(&mut self, xid: u32, reply: &[u8]) -> Result<()> {
        let payload = self.decode_inner(xid, reply)?;
        if !payload.is_empty() {
            return Err(protocol(
                "RPCSEC_GSS destroy response contained unexpected data",
            ));
        }
        Ok(())
    }

    fn decode_inner(&mut self, xid: u32, reply: &[u8]) -> Result<Vec<u8>> {
        // Authenticate accepted RPC errors as well as successful replies.
        let verifier = reply_verifier(xid, reply)?;
        if let Some((flavor, mic)) = verifier {
            if flavor != RPCSEC_GSS {
                return Err(protocol("RPCSEC_GSS reply omitted its verifier"));
            }
            self.context
                .verify_mic(&self.sequence.to_be_bytes(), &mic)?;
        }
        let payload = rpc::decode_reply(xid, reply)?;
        if self.service == GssService::None {
            return Ok(payload);
        }
        let mut decoder = Decoder::new(&payload);
        let protected = match self.service {
            GssService::Integrity => {
                let data = decoder.read_opaque(u32::MAX as usize)?;
                let mic = decoder.read_opaque(MAX_TOKEN)?;
                self.context.verify_mic(data, mic)?;
                data.to_vec()
            }
            GssService::Privacy => self
                .context
                .unwrap(decoder.read_opaque(u32::MAX as usize)?)?,
            GssService::None => unreachable!(),
        };
        finished(&decoder)?;
        let mut data = Decoder::new(&protected);
        if data.read_u32()? != self.sequence {
            return Err(protocol("RPCSEC_GSS reply sequence mismatch"));
        }
        Ok(data.read_fixed_opaque_unpadded(data.remaining())?.to_vec())
    }
}

fn header(xid: u32, program: u32, version: u32, procedure: u32) -> Encoder {
    let mut encoder = Encoder::new();
    for value in [xid, 0, 2, program, version, procedure] {
        encoder.write_u32(value);
    }
    encoder
}

fn credential(
    encoder: &mut Encoder,
    control: u32,
    sequence: u32,
    service: GssService,
    handle: &[u8],
) -> Result<()> {
    let mut body = Encoder::new();
    for value in [1, control, sequence, service as u32] {
        body.write_u32(value);
    }
    body.write_opaque(handle, MAX_HANDLE)?;
    encoder.write_u32(RPCSEC_GSS);
    encoder.write_opaque(body.as_slice(), 400)?;
    Ok(())
}

fn reply_verifier(xid: u32, reply: &[u8]) -> Result<Option<(u32, Vec<u8>)>> {
    let mut decoder = Decoder::new(reply);
    let actual = decoder.read_u32()?;
    if xid != actual {
        return Err(Error::RpcMismatch {
            expected: xid,
            actual,
        });
    }
    let message_type = decoder.read_u32()?;
    if message_type != 1 {
        return Err(Error::RpcUnexpectedMessageType(message_type));
    }
    match decoder.read_u32()? {
        0 => Ok(Some(rpc::read_opaque_auth(&mut decoder)?)),
        1 => Ok(None),
        _ => Err(protocol("invalid RPCSEC_GSS reply disposition")),
    }
}

fn accepted_payload(xid: u32, reply: &[u8]) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    let verifier = reply_verifier(xid, reply)?;
    let payload = rpc::decode_reply(xid, reply)?;
    let (flavor, mic) = verifier.ok_or_else(|| protocol("RPCSEC_GSS negotiation was denied"))?;
    Ok((flavor, mic, payload))
}

fn finished(decoder: &Decoder<'_>) -> Result<()> {
    if !decoder.is_finished() {
        return Err(protocol("RPCSEC_GSS data contained trailing bytes"));
    }
    Ok(())
}

fn protocol(message: impl Into<String>) -> Error {
    Error::Protocol(message.into())
}
