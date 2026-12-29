//! RPC-over-RDMA version 1 for application-owned reliable connections.
//!
//! Supply an [`Endpoint`] backed by a queue pair. This crate owns RPC/XDR,
//! credits and chunk validation. The provider owns connection management,
//! registered buffers, access keys, completion polling and deadlines.
//! There is one outstanding exchange per client. Small calls travel inline,
//! large calls use a position-zero Read chunk, and replies use a Reply chunk.
//! The responder also accepts per-field direct placement for NFS data.
//! No RDMA backchannel is negotiated.
//!
//! For path-based access, configure `rdma` on the blocking v3 or v4 client
//! builder. NFSv3 continues to use TCP for MOUNT and NLM. The NFS service
//! defaults to port 20049. Each reconnect opens a fresh endpoint.
//!
//! Use `v3::protocol::MountClient::from_rdma` or
//! `v3::protocol::Nfs3Client::from_rdma` for typed v3 operations, or
//! [`Client::compound`] for NFSv4. The server entry point with `server`
//! enabled is `server::Server::handle_rdma`.

use crate::rpc::{decode_reply, default_stamp, encode_call};
use crate::rpcsec_gss::{GssNegotiation, GssSession};
use crate::v4::protocol::{CompoundArgs, CompoundResponse, Operation};
use crate::xdr::{Decoder, Encode, Encoder, from_bytes};
use crate::{Auth, Error, Result};
use std::time::Duration;

/// Well-known NFS/RDMA port.
pub const NFS_PORT: u16 = 20049;

/// Connection factory for path-oriented blocking NFS clients. Use a
/// dedicated reliable queue pair per connection. Apply the requested local
/// port policy before connecting and report the observed addresses.
pub trait Connector: std::fmt::Debug + Send + Sync + 'static {
    /// Opens a new queue pair and configures deadlines for setup and I/O.
    ///
    /// # Errors
    /// Reject unavailable endpoints, unsupported policies and failed handshakes.
    fn connect(
        &self,
        host: &str,
        port: u16,
        timeout: Option<Duration>,
        reserved_port: bool,
    ) -> Result<Connection>;
}

/// A fully connected provider endpoint, with its connection metadata.
#[derive(Debug)]
pub struct Connection {
    /// Local address as reported by the connection manager.
    pub local: std::net::SocketAddr,
    /// Remote address as reported by the connection manager.
    pub peer: std::net::SocketAddr,
    /// Queue pair and associated registered memory provider.
    pub endpoint: Box<dyn Endpoint>,
    /// Negotiated inline transfer limit. Use 1024 absent explicit negotiation.
    pub inline_limit: usize,
}
impl Connection {
    pub(crate) fn into_client(
        self,
        auth: Auth,
        timeout: Option<Duration>,
        reserved: bool,
    ) -> Result<Client> {
        if reserved && !(1..1024).contains(&self.local.port()) {
            return Err(invalid(
                "provider did not reserve the requested source port",
            ));
        }
        let mut client = Client::with_endpoint(self.endpoint, auth);
        client.set_inline_limit(self.inline_limit)?;
        client.set_timeout(timeout)?;
        Ok(client)
    }
}

pub(crate) const MSG: u32 = 0;
pub(crate) const NOMSG: u32 = 1;
pub(crate) const ERROR: u32 = 4;

/// A remote memory region. An offset is opaque to the RPC layer and must
/// never be dereferenced locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Remote access key for this specific registration.
    pub key: u32,
    /// Capacity on a call, actual transfer length on a reply.
    pub length: u32,
    /// Starting offset in the provider's address space.
    pub offset: u64,
}
impl Segment {
    pub(crate) fn check(self) -> Result<()> {
        if self.length == 0
            || self
                .offset
                .checked_add(u64::from(self.length) - 1)
                .is_none()
        {
            return Err(invalid("empty or overflowing segment"));
        }
        Ok(())
    }
    pub(crate) fn put(self, e: &mut Encoder) {
        e.write_u32(self.key);
        e.write_u32(self.length);
        e.write_u64(self.offset);
    }
    pub(crate) fn get(d: &mut Decoder<'_>) -> Result<Self> {
        let s = Self {
            key: d.read_u32()?,
            length: d.read_u32()?,
            offset: d.read_u64()?,
        };
        s.check()?;
        Ok(s)
    }
}

/// Requester interface to registered, provider-owned memory. Never expose
/// unrelated memory or reuse a region until its remote access is revoked.
pub trait Endpoint: std::fmt::Debug + Send + Sync {
    /// Registers a read-only copy of a complete RPC call.
    ///
    /// # Errors
    /// Return an error if registration or copying fails.
    fn register_call(&mut self, bytes: &[u8]) -> Result<Segment>;
    /// Registers exactly `capacity` bytes for remote write access.
    ///
    /// # Errors
    /// Return an error if the memory cannot be isolated or registered.
    fn register_reply(&mut self, capacity: usize) -> Result<Segment>;
    /// Posts an RDMA Send and waits for the corresponding Receive completion.
    ///
    /// # Errors
    /// Return an error on timeout, flush, or any unsuccessful completion.
    fn send_receive(&mut self, message: &[u8]) -> Result<Vec<u8>>;
    /// Copies the completed Reply chunk out of registered memory.
    ///
    /// # Errors
    /// Return an error if the transfer cannot be confirmed.
    fn read_reply(&mut self, length: usize) -> Result<Vec<u8>>;
    /// Revoke both registrations on every exit, including partial setup
    /// and timeouts. Drain or close a failed connection before reuse.
    fn release(&mut self);
    /// Updates the provider's completion deadline.
    ///
    /// # Errors
    /// Return an error if this timeout cannot be enforced.
    fn set_timeout(&self, timeout: Option<Duration>) -> Result<()>;
}

/// Responder-side remote access restricted to one trusted connection.
/// Implement these operations with the provider's RDMA Read and Write verbs.
pub trait RemoteMemory {
    /// Fetches exactly the specified bytes.
    ///
    /// # Errors
    /// Return an error on an invalid key, out-of-bounds access or failed completion.
    fn read(&mut self, source: Segment) -> Result<Vec<u8>>;
    /// Writes the given bytes and waits for completion before returning.
    ///
    /// # Errors
    /// Return an error on an invalid key, out-of-bounds access or failed completion.
    fn write(&mut self, target: Segment, bytes: &[u8]) -> Result<()>;
}

pub(crate) fn header(xid: u32, version: u32, procedure: u32) -> Encoder {
    let mut e = Encoder::new();
    for word in [xid, version, 1, procedure] {
        e.write_u32(word);
    }
    e
}
fn invalid(what: &str) -> Error {
    Error::Protocol(format!("RPC-over-RDMA: {what}"))
}

/// A synchronous requester using RPC-over-RDMA version 1.
#[derive(Debug)]
pub struct Client {
    endpoint: Box<dyn Endpoint>,
    auth: Auth,
    gss: Option<GssSession>,
    xid: u32,
    max: usize,
    inline: usize,
}
impl Client {
    /// Uses a 1024-byte inline threshold and a 4 MiB RPC record limit.
    pub fn new(endpoint: impl Endpoint + 'static, auth: Auth) -> Self {
        Self::with_endpoint(Box::new(endpoint), auth)
    }
    fn with_endpoint(endpoint: Box<dyn Endpoint>, auth: Auth) -> Self {
        Self {
            endpoint,
            auth,
            gss: None,
            xid: default_stamp(),
            max: 4 * 1024 * 1024,
            inline: 1024,
        }
    }
    /// Configures the negotiated maximum Send size, including transport headers.
    ///
    /// # Errors
    /// Rejects values below the default 1024-byte interoperability minimum.
    pub fn set_inline_limit(&mut self, bytes: usize) -> Result<()> {
        if bytes < 1024 {
            return Err(invalid("inline limit below 1024"));
        }
        self.inline = bytes;
        Ok(())
    }
    /// Sets the maximum whole RPC call and reply size before registration.
    ///
    /// # Errors
    /// Rejects empty buffers and lengths outside one segment.
    pub fn set_max_record_size(&mut self, bytes: usize) -> Result<()> {
        crate::rpc::validate_max_record_size(bytes)?;
        u32::try_from(bytes).map_err(|_| Error::LengthOutOfRange { len: bytes })?;
        self.max = bytes;
        Ok(())
    }
    /// Sets the time limit on provider completions.
    ///
    /// # Errors
    /// Propagates provider configuration errors.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.endpoint.set_timeout(timeout)
    }
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        if request.len() > self.max {
            return Err(Error::RpcRecordTooLarge {
                len: request.len(),
                max: self.max,
            });
        }
        let region = Registration(&mut *self.endpoint);
        let long = request.len() > self.inline - 48;
        let mut e = header(self.xid, 1, if long { NOMSG } else { MSG });
        if long {
            let read = region.0.register_call(request)?;
            read.check()?;
            if read.length as usize != request.len() {
                return Err(invalid("wrong call registration size"));
            }
            e.write_bool(true);
            e.write_u32(0);
            read.put(&mut e);
        }
        e.write_bool(false);
        e.write_bool(false);
        let reply = region.0.register_reply(self.max)?;
        reply.check()?;
        if reply.length as usize != self.max {
            return Err(invalid("wrong reply registration size"));
        }
        e.write_bool(true);
        e.write_u32(1);
        reply.put(&mut e);
        if !long {
            e.write_fixed_opaque(request);
        }
        let response = region.0.send_receive(e.as_slice())?;
        let mut d = Decoder::new(&response);
        let xid = d.read_u32()?;
        if xid != self.xid {
            return Err(Error::RpcMismatch {
                expected: self.xid,
                actual: xid,
            });
        }
        if d.read_u32()? != 1 || d.read_u32()? == 0 {
            return Err(invalid("bad version or credit grant"));
        }
        let procedure = d.read_u32()?;
        if procedure == ERROR {
            return Err(match d.read_u32()? {
                1 => invalid("peer rejected transport version"),
                2 => invalid("peer rejected chunks"),
                _ => invalid("unknown transport error"),
            });
        }
        if procedure == MSG {
            // A small reply may be sent inline even when a Reply chunk
            // was offered. Some transports echo its unused segment.
            if response.len() > self.inline || d.read_bool()? || d.read_bool()? {
                return Err(invalid("unexpected short reply chunks"));
            }
            if d.read_bool()?
                && (d.read_u32()? != 1
                    || d.read_u32()? != reply.key
                    || d.read_u32()? != 0
                    || d.read_u64()? != reply.offset)
            {
                return Err(invalid("invalid unused Reply chunk"));
            }
            if d.remaining() > self.max || !d.remaining().is_multiple_of(4) {
                return Err(invalid("invalid inline RPC result length"));
            }
            return Ok(response[d.position()..].to_vec());
        }
        if procedure != NOMSG
            || d.read_bool()?
            || d.read_bool()?
            || !d.read_bool()?
            || d.read_u32()? != 1
        {
            return Err(invalid("expected one Reply chunk"));
        }
        let result = Segment::get(&mut d)?;
        d.finish()?;
        if result.key != reply.key
            || result.offset != reply.offset
            || result.length > reply.length
            || !result.length.is_multiple_of(4)
        {
            return Err(invalid("Reply chunk outside registration"));
        }
        let bytes = region.0.read_reply(result.length as usize)?;
        if bytes.len() != result.length as usize {
            return Err(invalid("incomplete Reply chunk"));
        }
        Ok(bytes)
    }
    /// Executes an ONC RPC procedure, returning its unwrapped XDR result.
    ///
    /// # Errors
    /// Returns errors from registration, RPCSEC_GSS negotiation or RPC.
    /// Reconcile mutations before retrying an [`Error::OutcomeUnknown`].
    pub fn call<T: Encode + ?Sized>(
        &mut self,
        program: u32,
        version: u32,
        procedure: u32,
        args: &T,
    ) -> Result<Vec<u8>> {
        if let Auth::Gss(config) = &self.auth
            && !self
                .gss
                .as_ref()
                .is_some_and(|g| g.matches(program, version))
        {
            let mut negotiation = GssNegotiation::new(config, program, version)?;
            self.destroy_gss_context()?;
            loop {
                self.xid = self.xid.wrapping_add(1).max(1);
                let request = negotiation.request(self.xid)?;
                let reply = self.exchange(&request)?;
                if negotiation.accept(self.xid, &reply)? {
                    break;
                }
            }
            self.gss = Some(negotiation.finish());
        }
        self.xid = self.xid.wrapping_add(1).max(1);
        let request = match &mut self.gss {
            Some(g) => g.encode(self.xid, procedure, args)?,
            None => encode_call(self.xid, program, version, procedure, &self.auth, args)?,
        };
        let result = self
            .exchange(&request)
            .and_then(|reply| match &mut self.gss {
                Some(g) => g.decode(self.xid, &reply),
                None => decode_reply(self.xid, &reply),
            });
        result.map_err(|err| match err {
            Error::RpcDenied { .. }
            | Error::RpcAcceptedError { .. }
            | Error::RpcProgramMismatch { .. }
            | Error::OutcomeUnknown(_) => err,
            _ => Error::OutcomeUnknown(Box::new(err)),
        })
    }
    /// Sends an NFSv4 COMPOUND. The caller owns session and state identifiers.
    ///
    /// # Errors
    /// Returns transport, authentication, XDR and result-shape errors. Check
    /// [`CompoundResponse::ensure_ok`] for NFS statuses.
    pub fn compound(&mut self, args: &CompoundArgs) -> Result<CompoundResponse> {
        let reply = from_bytes(&self.call(100003, 4, 1, args)?)?;
        let ops = args
            .operations
            .iter()
            .map(Operation::op_code)
            .collect::<Vec<_>>();
        crate::v4::client::validate_compound_response_shape(&args.tag, &ops, &reply)?;
        Ok(reply)
    }
    /// Releases a negotiated RPCSEC_GSS security context.
    ///
    /// # Errors
    /// Returns provider, transport or verifier errors during destruction.
    pub fn destroy_gss_context(&mut self) -> Result<()> {
        if let Some(mut gss) = self.gss.take() {
            self.xid = self.xid.wrapping_add(1).max(1);
            let request = gss.destroy(self.xid)?;
            let response = self.exchange(&request)?;
            gss.decode_destroy(self.xid, &response)?;
        }
        Ok(())
    }
}

struct Registration<'a>(&'a mut dyn Endpoint);
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}
