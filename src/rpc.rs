#![cfg_attr(not(feature = "blocking"), allow(dead_code))]

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::rpcsec_gss::{GssConfig, GssNegotiation, SharedSession};
use crate::xdr::{Decoder, Encode, Encoder};

pub const RPC_VERSION: u32 = 2;
pub const AUTH_NONE: u32 = 0;
pub const AUTH_SYS: u32 = 1;
/// Maximum UTF-8 byte length of an AUTH_SYS machine name.
pub const AUTH_SYS_MACHINE_NAME_MAX: usize = 255;
/// Maximum number of auxiliary groups carried by AUTH_SYS credentials.
pub const AUTH_SYS_MAX_GROUPS: usize = 16;

const MSG_CALL: u32 = 0;
const MSG_REPLY: u32 = 1;
const REPLY_ACCEPTED: u32 = 0;
const REPLY_DENIED: u32 = 1;
const ACCEPT_SUCCESS: u32 = 0;
const ACCEPT_PROG_MISMATCH: u32 = 2;
const REJECT_RPC_MISMATCH: u32 = 0;
const REJECT_AUTH_ERROR: u32 = 1;
pub(crate) const LAST_FRAGMENT: u32 = 0x8000_0000;
pub(crate) const FRAGMENT_LEN_MASK: u32 = 0x7fff_ffff;
pub(crate) const DEFAULT_MAX_RECORD_SIZE: usize = 64 * 1024 * 1024;
const MAX_RECORD_HEADROOM: usize = 1024 * 1024;

/// Authentication mechanism for an ONC RPC connection.
///
/// Use [`AuthSys::current`] with [`Auth::sys`] for a trusted host or supply a
/// [`GssConfig`](crate::rpcsec_gss::GssConfig) to negotiate per-connection RPCSEC_GSS
/// protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    /// AUTH_NONE sends no caller identity, as used for portmapper queries.
    None,
    /// AUTH_SYS sends the numeric user and group IDs supplied by the client.
    Sys(AuthSys),
    /// RPCSEC_GSS negotiates a context and applies the configured protection to calls.
    Gss(GssConfig),
}

impl Auth {
    /// Selects anonymous RPC credentials.
    pub fn none() -> Self {
        Self::None
    }

    /// Uses the supplied AUTH_SYS identity for RPC calls.
    pub fn sys(auth: AuthSys) -> Self {
        Self::Sys(auth)
    }

    pub(crate) fn encode_opaque_auth(&self, encoder: &mut Encoder) -> Result<()> {
        match self {
            Self::None => {
                encoder.write_u32(AUTH_NONE);
                encoder.write_opaque(&[], 400)?;
            }
            Self::Sys(auth) => {
                let body = crate::xdr::to_bytes(auth)?;
                encoder.write_u32(AUTH_SYS);
                encoder.write_opaque(&body, 400)?;
            }
            Self::Gss(_) => {
                return Err(Error::Protocol(
                    "RPCSEC_GSS requires an established security context".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// AUTH_SYS credential used for ONC RPC calls.
///
/// AUTH_SYS carries a machine name, uid, primary gid, and supplementary gids.
/// It is the default authentication flavor for the high-level clients. It is
/// not cryptographically secure; use [`crate::rpcsec_gss::GssConfig`] for
/// deployments requiring authenticated or encrypted RPC traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSys {
    /// Credential stamp used by the RPC request.
    pub stamp: u32,
    /// Caller machine name.
    pub machine_name: String,
    /// Caller uid.
    pub uid: u32,
    /// Caller primary gid.
    pub gid: u32,
    /// Caller supplementary gids.
    pub gids: Vec<u32>,
}

impl AuthSys {
    /// Builds an AUTH_SYS credential from explicit identity fields.
    ///
    /// Credential fields are normalized to AUTH_SYS wire limits. The machine
    /// name is truncated at a UTF-8 boundary to [`AUTH_SYS_MACHINE_NAME_MAX`]
    /// bytes. Supplementary groups have the primary gid removed, duplicates
    /// removed, and at most [`AUTH_SYS_MAX_GROUPS`] groups retained.
    ///
    /// ```
    /// use nfs::AuthSys;
    ///
    /// let auth = AuthSys::new("worker", 1000, 100, vec![100, 200, 200]);
    /// assert_eq!(auth.gids, vec![200]);
    /// ```
    pub fn new(machine_name: impl Into<String>, uid: u32, gid: u32, gids: Vec<u32>) -> Self {
        Self {
            stamp: default_stamp(),
            machine_name: normalize_machine_name(machine_name.into()),
            uid,
            gid,
            gids: normalize_auxiliary_gids(gid, gids),
        }
    }

    /// Builds an AUTH_SYS credential from the current process identity.
    ///
    /// On Unix this reads the current uid, primary gid, and supplementary
    /// groups. On unsupported platforms the platform shims provide the best
    /// available values.
    pub fn current() -> Self {
        let machine_name = std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".to_owned());
        let gid = current_gid();
        Self::new(
            machine_name,
            current_uid(),
            gid,
            current_auxiliary_gids(gid),
        )
    }
}

impl Default for AuthSys {
    fn default() -> Self {
        Self::current()
    }
}

impl Encode for AuthSys {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        let gids = normalize_auxiliary_gids(self.gid, self.gids.iter().copied());
        encoder.write_u32(self.stamp);
        encoder.write_string(
            normalized_machine_name_ref(&self.machine_name),
            AUTH_SYS_MACHINE_NAME_MAX,
        )?;
        encoder.write_u32(self.uid);
        encoder.write_u32(self.gid);
        encoder.write_array(&gids, AUTH_SYS_MAX_GROUPS)?;
        Ok(())
    }
}

#[cfg(not(feature = "tls"))]
type Stream = TcpStream;
#[cfg(feature = "tls")]
#[derive(Debug)]
enum Stream {
    Plain(TcpStream),
    Secure(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}
#[cfg(feature = "tls")]
impl From<TcpStream> for Stream {
    fn from(stream: TcpStream) -> Self {
        Self::Plain(stream)
    }
}
#[cfg(feature = "tls")]
impl std::ops::Deref for Stream {
    type Target = TcpStream;
    fn deref(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Secure(s) => s.get_ref(),
        }
    }
}
#[cfg(feature = "tls")]
impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Secure(s) => s.read(buf),
        }
    }
}
#[cfg(feature = "tls")]
impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Secure(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Secure(s) => s.flush(),
        }
    }
}

#[derive(Debug)]
enum Channel {
    Tcp(Stream),
    #[cfg(feature = "rdma")]
    Rdma {
        local: std::net::SocketAddr,
        peer: std::net::SocketAddr,
        client: Box<crate::rdma::Client>,
    },
}
impl Channel {
    fn tcp(&mut self) -> io::Result<&mut Stream> {
        match self {
            Self::Tcp(s) => Ok(s),
            #[cfg(feature = "rdma")]
            Self::Rdma { .. } => Err(io::Error::other("RPC record framing requires TCP")),
        }
    }
}

#[derive(Debug)]
pub struct RpcClient {
    channel: Channel,
    xid: u32,
    auth: Auth,
    max_record_size: usize,
    interrupted: bool,
    gss: Option<SharedSession>,
    #[cfg(feature = "ssv")]
    pub(crate) ssv: Option<SharedSession>,
    #[cfg(feature = "ssv")]
    use_ssv: bool,
    operation_timeout: Option<Duration>,
    operation_deadline: Option<Instant>,
}

impl RpcClient {
    #[cfg(feature = "ssv")]
    pub(crate) fn select_protection(&mut self, ops: &[crate::v4::OpCode]) {
        use crate::v4::OpCode;
        self.use_ssv = self.ssv.is_some()
            && ops.iter().any(|op| {
                matches!(
                    op,
                    OpCode::CreateSession
                        | OpCode::BindConnToSession
                        | OpCode::DestroySession
                        | OpCode::DestroyClientId
                        | OpCode::BackchannelCtl
                        | OpCode::DelegPurge
                )
            });
    }
    pub(crate) fn callback_security(&self) -> Option<SharedSession> {
        self.gss.clone()
    }

    #[cfg(feature = "tls")]
    pub(crate) fn secure(
        mut self,
        tls: Option<&crate::tls::ClientConfig>,
        program: u32,
        version: u32,
    ) -> Result<Self> {
        let Some(tls) = tls else {
            return Ok(self);
        };
        if matches!(self.auth, Auth::Gss(_)) {
            return Err(Error::Protocol(
                "RPC-with-TLS does not support RPCSEC_GSS channel binding".into(),
            ));
        }
        let xid = self.next_xid();
        let cap = self.max_record_size;
        self.max_record_size = 1024;
        self.write_record(&crate::tls::probe(xid, program, version))?;
        let reply = self.read_record()?;
        self.max_record_size = cap;
        crate::tls::verify(xid, &reply)?;
        let Channel::Tcp(Stream::Plain(mut socket)) = self.channel else {
            return Err(Error::Protocol("duplicate RPC-with-TLS negotiation".into()));
        };
        let mut conn = rustls::ClientConnection::new(tls.config.clone(), tls.name.clone())
            .map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut socket)?;
        }
        crate::tls::check(&conn)?;
        let stream = rustls::StreamOwned::new(conn, socket);
        self.channel = Channel::Tcp(Stream::Secure(Box::new(stream)));
        Ok(self)
    }

    pub(crate) fn local_addr(&self) -> Result<std::net::SocketAddr> {
        match &self.channel {
            Channel::Tcp(stream) => Ok(stream.local_addr()?),
            #[cfg(feature = "rdma")]
            Channel::Rdma { local, .. } => Ok(*local),
        }
    }
    pub(crate) fn peer_addr(&self) -> Result<std::net::SocketAddr> {
        match &self.channel {
            Channel::Tcp(stream) => Ok(stream.peer_addr()?),
            #[cfg(feature = "rdma")]
            Channel::Rdma { peer, .. } => Ok(*peer),
        }
    }

    pub fn connect_with_timeout<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::connect_with_reserved_port(addr, auth, timeout, false)
    }

    pub fn connect_with_reserved_port<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
        reserved_port: bool,
    ) -> Result<Self> {
        let stream = connect_tcp_stream(addr, timeout, reserved_port)?;
        let client = Self::new(stream, auth)?;
        client.set_timeout(timeout)?;
        Ok(client)
    }

    pub fn new(stream: TcpStream, auth: Auth) -> Result<Self> {
        stream.set_nodelay(true)?;
        #[cfg(feature = "tls")]
        let stream = stream.into();
        Ok(Self::from_channel(Channel::Tcp(stream), auth))
    }
    #[cfg(feature = "rdma")]
    pub(crate) fn rdma(
        connection: crate::rdma::Connection,
        auth: Auth,
        timeout: Option<Duration>,
        reserved: bool,
    ) -> Result<Self> {
        let channel = Channel::Rdma {
            local: connection.local,
            peer: connection.peer,
            client: Box::new(connection.into_client(auth.clone(), timeout, reserved)?),
        };
        Ok(Self::from_channel(channel, auth))
    }
    fn from_channel(channel: Channel, auth: Auth) -> Self {
        Self {
            channel,
            xid: default_stamp(),
            auth,
            max_record_size: DEFAULT_MAX_RECORD_SIZE,
            interrupted: false,
            gss: None,
            #[cfg(feature = "ssv")]
            ssv: None,
            #[cfg(feature = "ssv")]
            use_ssv: false,
            operation_timeout: None,
            operation_deadline: None,
        }
    }

    pub fn set_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        match &self.channel {
            Channel::Tcp(stream) => {
                stream.set_read_timeout(timeout)?;
                stream.set_write_timeout(timeout)?;
                Ok(())
            }
            #[cfg(feature = "rdma")]
            Channel::Rdma { client, .. } => client.set_timeout(timeout),
        }
    }

    /// An opt-in total deadline, including GSS negotiation and all record
    /// fragments. Server copy workers use it to guarantee bounded shutdown.
    #[cfg(any(test, feature = "server"))]
    pub(crate) fn set_operation_timeout(&mut self, timeout: Duration) {
        self.operation_timeout = Some(timeout);
    }
    fn begin_operation(&mut self) -> Result<()> {
        self.operation_deadline = self
            .operation_timeout
            .map(|timeout| {
                Instant::now()
                    .checked_add(timeout)
                    .ok_or_else(|| Error::Protocol("RPC operation deadline overflow".into()))
            })
            .transpose()?;
        Ok(())
    }
    pub fn set_max_record_size(&mut self, max_record_size: usize) -> Result<()> {
        validate_max_record_size(max_record_size)?;
        #[cfg(feature = "rdma")]
        if let Channel::Rdma { client, .. } = &mut self.channel {
            client.set_max_record_size(max_record_size)?;
        }
        self.max_record_size = max_record_size;
        Ok(())
    }

    pub fn call<T: Encode + ?Sized>(
        &mut self,
        program: u32,
        version: u32,
        procedure: u32,
        args: &T,
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "rdma")]
        if let Channel::Rdma { client, .. } = &mut self.channel {
            return client.call(program, version, procedure, args);
        }
        if self.interrupted {
            return Err(Error::RpcConnectionInvalid);
        }
        self.begin_operation()?;
        #[cfg(feature = "ssv")]
        let use_ssv = std::mem::take(&mut self.use_ssv);
        #[cfg(not(feature = "ssv"))]
        let use_ssv = false;
        if !use_ssv {
            self.ensure_gss_context(program, version)?;
        }
        let xid = self.next_xid();
        #[cfg(feature = "ssv")]
        let security = if use_ssv {
            self.ssv.clone()
        } else {
            self.gss.clone()
        };
        #[cfg(not(feature = "ssv"))]
        let security = self.gss.clone();
        let request = match &security {
            Some(gss) => gss.lock()?.encode(xid, procedure, args)?,
            None => encode_call(xid, program, version, procedure, &self.auth, args)?,
        };
        self.interrupted = true;
        self.write_record(&request)
            .map_err(|err| Error::OutcomeUnknown(Box::new(err)))?;
        let reply = self
            .read_record()
            .map_err(|err| Error::OutcomeUnknown(Box::new(err)))?;
        let decoded = match &security {
            Some(gss) => gss.lock()?.decode(xid, &reply),
            None => decode_reply(xid, &reply),
        };
        match decoded {
            Ok(payload) => {
                self.interrupted = false;
                Ok(payload)
            }
            Err(
                err @ (Error::RpcDenied { .. }
                | Error::RpcAcceptedError { .. }
                | Error::RpcProgramMismatch { .. }),
            ) => {
                self.interrupted = false;
                Err(err)
            }
            Err(err) => Err(Error::OutcomeUnknown(Box::new(err))),
        }
    }

    fn ensure_gss_context(&mut self, program: u32, version: u32) -> Result<()> {
        let Auth::Gss(config) = &self.auth else {
            return Ok(());
        };
        if self.gss.as_ref().is_some_and(|gss| {
            gss.lock()
                .is_ok_and(|session| session.matches(program, version))
        }) {
            return Ok(());
        }
        let mut negotiation = GssNegotiation::new(config, program, version)?;
        self.interrupted = true;
        loop {
            let xid = self.next_xid();
            let request = negotiation.request(xid)?;
            self.write_record(&request)?;
            let reply = self.read_record()?;
            if negotiation.accept(xid, &reply)? {
                break;
            }
        }
        self.gss = Some(SharedSession::new(negotiation.finish()));
        self.interrupted = false;
        Ok(())
    }

    /// Destroys the server-side GSS context. Subsequent calls negotiate a new one.
    pub(crate) fn destroy_gss_context(&mut self) -> Result<()> {
        #[cfg(feature = "rdma")]
        if let Channel::Rdma { client, .. } = &mut self.channel {
            return client.destroy_gss_context();
        }
        let Some(gss) = self.gss.take() else {
            return Ok(());
        };
        if self.interrupted {
            return Err(Error::RpcConnectionInvalid);
        }
        self.begin_operation()?;
        let xid = self.next_xid();
        let request = gss.lock()?.destroy(xid)?;
        self.interrupted = true;
        self.write_record(&request)?;
        let reply = self.read_record()?;
        gss.lock()?.decode_destroy(xid, &reply)?;
        self.interrupted = false;
        Ok(())
    }

    fn next_xid(&mut self) -> u32 {
        self.xid = self.xid.wrapping_add(1);
        if self.xid == 0 {
            self.xid = 1;
        }
        self.xid
    }

    fn write_record(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > FRAGMENT_LEN_MASK as usize {
            return Err(Error::RpcRecordTooLarge {
                len: payload.len(),
                max: FRAGMENT_LEN_MASK as usize,
            });
        }

        let len = u32::try_from(payload.len()).map_err(|_| Error::RpcRecordTooLarge {
            len: payload.len(),
            max: FRAGMENT_LEN_MASK as usize,
        })?;
        let header = LAST_FRAGMENT | len;
        self.write_all_deadline(&header.to_be_bytes())?;
        self.write_all_deadline(payload)?;
        self.channel.tcp()?.flush()?;
        Ok(())
    }

    fn remaining_operation_time(&self) -> io::Result<Duration> {
        self.operation_deadline
            .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "RPC operation deadline exceeded")
            })
    }
    fn read_exact_deadline(&mut self, mut bytes: &mut [u8]) -> io::Result<()> {
        if self.operation_deadline.is_none() {
            return self.channel.tcp()?.read_exact(bytes);
        }
        while !bytes.is_empty() {
            let remaining = self.remaining_operation_time()?;
            self.channel.tcp()?.set_read_timeout(Some(remaining))?;
            match self.channel.tcp()?.read(bytes) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => bytes = &mut bytes[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    fn write_all_deadline(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        if self.operation_deadline.is_none() {
            return self.channel.tcp()?.write_all(bytes);
        }
        while !bytes.is_empty() {
            let remaining = self.remaining_operation_time()?;
            self.channel.tcp()?.set_write_timeout(Some(remaining))?;
            match self.channel.tcp()?.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => bytes = &bytes[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    fn read_record(&mut self) -> Result<Vec<u8>> {
        let mut record = Vec::new();
        loop {
            let mut header_bytes = [0; 4];
            self.read_exact_deadline(&mut header_bytes)?;
            let header = u32::from_be_bytes(header_bytes);
            let is_last = (header & LAST_FRAGMENT) != 0;
            let fragment_len = (header & FRAGMENT_LEN_MASK) as usize;
            if fragment_len == 0 && !is_last {
                return Err(Error::Protocol(
                    "RPC record contained zero-length non-final fragment".to_owned(),
                ));
            }

            let next_len =
                record
                    .len()
                    .checked_add(fragment_len)
                    .ok_or(Error::RpcRecordTooLarge {
                        len: usize::MAX,
                        max: self.max_record_size,
                    })?;
            if next_len > self.max_record_size {
                return Err(Error::RpcRecordTooLarge {
                    len: next_len,
                    max: self.max_record_size,
                });
            }

            let start = record.len();
            record.resize(next_len, 0);
            self.read_exact_deadline(&mut record[start..])?;

            if is_last {
                return Ok(record);
            }
        }
    }
}

pub(crate) fn connect_tcp_stream<A: ToSocketAddrs>(
    addr: A,
    timeout: Option<Duration>,
    reserved_port: bool,
) -> Result<TcpStream> {
    if !reserved_port && timeout.is_none() {
        return Ok(TcpStream::connect(addr)?);
    }

    let mut last_error = None;
    for socket_addr in addr.to_socket_addrs()? {
        let result = if reserved_port {
            (|| -> io::Result<TcpStream> {
                let socket = socket2::Socket::new(
                    socket2::Domain::for_address(socket_addr),
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )?;
                crate::socket::bind_reserved_port(socket_addr, |local| socket.bind(&local.into()))?;
                match timeout {
                    Some(timeout) => socket.connect_timeout(&socket_addr.into(), timeout)?,
                    None => socket.connect(&socket_addr.into())?,
                }
                Ok(socket.into())
            })()
        } else {
            TcpStream::connect_timeout(&socket_addr, timeout.expect("timeout was checked"))
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(err) => last_error = Some(err),
        }
    }

    Err(last_error
        .unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "no socket address resolved")
        })
        .into())
}

pub(crate) fn encode_call<T: Encode + ?Sized>(
    xid: u32,
    program: u32,
    version: u32,
    procedure: u32,
    auth: &Auth,
    args: &T,
) -> Result<Vec<u8>> {
    let mut encoder = Encoder::new();
    encoder.write_u32(xid);
    encoder.write_u32(MSG_CALL);
    encoder.write_u32(RPC_VERSION);
    encoder.write_u32(program);
    encoder.write_u32(version);
    encoder.write_u32(procedure);
    auth.encode_opaque_auth(&mut encoder)?;
    Auth::None.encode_opaque_auth(&mut encoder)?;
    args.encode(&mut encoder)?;
    Ok(encoder.into_bytes())
}

pub(crate) fn decode_reply(expected_xid: u32, reply: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = Decoder::new(reply);
    let actual_xid = decoder.read_u32()?;
    if actual_xid != expected_xid {
        return Err(Error::RpcMismatch {
            expected: expected_xid,
            actual: actual_xid,
        });
    }

    let message_type = decoder.read_u32()?;
    if message_type != MSG_REPLY {
        return Err(Error::RpcUnexpectedMessageType(message_type));
    }

    match decoder.read_u32()? {
        REPLY_ACCEPTED => decode_accepted_reply(&mut decoder),
        REPLY_DENIED => decode_denied_reply(&mut decoder),
        value => {
            ensure_rpc_reply_consumed(&decoder)?;
            Err(Error::RpcDenied {
                reject_stat: value,
                detail: 0,
            })
        }
    }
}

fn decode_accepted_reply(decoder: &mut Decoder<'_>) -> Result<Vec<u8>> {
    read_opaque_auth(decoder)?;
    match decoder.read_u32()? {
        ACCEPT_SUCCESS => {
            let remaining = decoder.remaining();
            let payload = decoder.read_fixed_opaque_unpadded(remaining)?;
            Ok(payload.to_vec())
        }
        ACCEPT_PROG_MISMATCH => {
            let low = decoder.read_u32()?;
            let high = decoder.read_u32()?;
            ensure_rpc_reply_consumed(decoder)?;
            Err(Error::RpcProgramMismatch { low, high })
        }
        accept_stat => {
            ensure_rpc_reply_consumed(decoder)?;
            Err(Error::RpcAcceptedError { accept_stat })
        }
    }
}

fn decode_denied_reply(decoder: &mut Decoder<'_>) -> Result<Vec<u8>> {
    match decoder.read_u32()? {
        REJECT_RPC_MISMATCH => {
            let low = decoder.read_u32()?;
            let high = decoder.read_u32()?;
            ensure_rpc_reply_consumed(decoder)?;
            Err(Error::RpcProgramMismatch { low, high })
        }
        REJECT_AUTH_ERROR => {
            let auth_stat = decoder.read_u32()?;
            ensure_rpc_reply_consumed(decoder)?;
            Err(Error::RpcDenied {
                reject_stat: REJECT_AUTH_ERROR,
                detail: auth_stat,
            })
        }
        reject_stat => {
            ensure_rpc_reply_consumed(decoder)?;
            Err(Error::RpcDenied {
                reject_stat,
                detail: 0,
            })
        }
    }
}

fn ensure_rpc_reply_consumed(decoder: &Decoder<'_>) -> Result<()> {
    if decoder.is_finished() {
        Ok(())
    } else {
        Err(crate::xdr::Error::TrailingBytes {
            remaining: decoder.remaining(),
        }
        .into())
    }
}

pub(crate) fn read_opaque_auth(decoder: &mut Decoder<'_>) -> Result<(u32, Vec<u8>)> {
    let flavor = decoder.read_u32()?;
    let body = decoder.read_opaque(400)?.to_vec();
    Ok((flavor, body))
}

pub(crate) fn max_record_size_for_payloads(payload_sizes: &[u32]) -> usize {
    let configured = payload_sizes
        .iter()
        .map(|size| *size as usize)
        .max()
        .unwrap_or(0)
        .saturating_add(MAX_RECORD_HEADROOM);
    configured.max(DEFAULT_MAX_RECORD_SIZE)
}

pub(crate) fn validate_max_record_size(max_record_size: usize) -> Result<()> {
    if max_record_size == 0 {
        return Err(Error::Protocol(
            "RPC max_record_size must be greater than zero".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn default_stamp() -> u32 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (duration.as_secs() as u32) ^ duration.subsec_nanos()
}

#[cfg(unix)]
fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not dereference pointers.
    unsafe { libc::geteuid() as u32 }
}

#[cfg(not(unix))]
fn current_uid() -> u32 {
    0
}

#[cfg(unix)]
fn current_gid() -> u32 {
    // SAFETY: getegid has no preconditions and does not dereference pointers.
    unsafe { libc::getegid() as u32 }
}

#[cfg(not(unix))]
fn current_gid() -> u32 {
    0
}

#[cfg(unix)]
fn current_auxiliary_gids(primary_gid: u32) -> Vec<u32> {
    // SAFETY: getgroups is called with size 0 and a null pointer to query the
    // required group count, as specified by POSIX.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count <= 0 {
        return Vec::new();
    }

    let mut groups = vec![0 as libc::gid_t; count as usize];
    // SAFETY: groups has capacity for `count` gid_t values and the pointer is
    // valid for writes of that length.
    let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
    if count <= 0 {
        return Vec::new();
    }

    groups.truncate(count as usize);
    normalize_auxiliary_gids(primary_gid, groups)
}

#[cfg(not(unix))]
fn current_auxiliary_gids(_primary_gid: u32) -> Vec<u32> {
    Vec::new()
}

fn normalize_auxiliary_gids(primary_gid: u32, groups: impl IntoIterator<Item = u32>) -> Vec<u32> {
    let mut normalized = Vec::new();
    for gid in groups {
        if gid == primary_gid || normalized.contains(&gid) {
            continue;
        }
        normalized.push(gid);
        if normalized.len() == AUTH_SYS_MAX_GROUPS {
            break;
        }
    }
    normalized
}

fn normalize_machine_name(mut machine_name: String) -> String {
    let len = normalized_machine_name_len(&machine_name);
    machine_name.truncate(len);
    machine_name
}

fn normalized_machine_name_ref(machine_name: &str) -> &str {
    &machine_name[..normalized_machine_name_len(machine_name)]
}

fn normalized_machine_name_len(machine_name: &str) -> usize {
    if machine_name.len() <= AUTH_SYS_MACHINE_NAME_MAX {
        return machine_name.len();
    }

    let mut len = AUTH_SYS_MACHINE_NAME_MAX;
    while !machine_name.is_char_boundary(len) {
        len -= 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn opt_in_operation_deadline_stops_a_trickled_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let sender = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(&(LAST_FRAGMENT | 128).to_be_bytes())
                .unwrap();
            for _ in 0..128 {
                if stream.write_all(&[0]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let mut rpc =
            RpcClient::connect_with_timeout(address, Auth::None, Some(Duration::from_secs(1)))
                .unwrap();
        rpc.set_operation_timeout(Duration::from_millis(100));
        let started = Instant::now();
        assert!(matches!(
            rpc.call(100003, 4, 0, &()),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(matches!(
            rpc.call(100003, 4, 0, &()),
            Err(Error::RpcConnectionInvalid)
        ));
        drop(rpc);
        sender.join().unwrap();
    }

    #[test]
    fn record_limit_keeps_default_for_small_payloads() {
        assert_eq!(
            max_record_size_for_payloads(&[128 * 1024]),
            DEFAULT_MAX_RECORD_SIZE
        );
    }

    #[test]
    fn record_limit_adds_headroom_for_large_payloads() {
        assert_eq!(
            max_record_size_for_payloads(&[DEFAULT_MAX_RECORD_SIZE as u32]),
            DEFAULT_MAX_RECORD_SIZE + MAX_RECORD_HEADROOM
        );
    }

    #[test]
    fn rejects_zero_max_record_size() {
        assert!(matches!(
            validate_max_record_size(0),
            Err(Error::Protocol(_))
        ));
        assert!(validate_max_record_size(1).is_ok());
    }

    #[test]
    fn connects_with_configured_timeout() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = std::thread::spawn(move || {
            let _ = listener.accept();
        });

        let client =
            RpcClient::connect_with_timeout(addr, Auth::none(), Some(Duration::from_secs(1)))
                .unwrap();
        drop(client);
        accept.join().unwrap();
    }

    #[test]
    fn rejects_zero_length_nonfinal_record_fragments() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(&0_u32.to_be_bytes()).unwrap();
        });

        let stream = TcpStream::connect(addr).unwrap();
        let mut client = RpcClient::new(stream, Auth::none()).unwrap();
        let err = client.read_record().unwrap_err();
        assert!(matches!(
            err,
            Error::Protocol(message) if message.contains("zero-length non-final")
        ));
        accept.join().unwrap();
    }

    #[test]
    fn accepted_error_reply_rejects_trailing_bytes() {
        let mut reply = rpc_reply_prefix(7, REPLY_ACCEPTED);
        Auth::None.encode_opaque_auth(&mut reply).unwrap();
        reply.write_u32(ACCEPT_PROG_MISMATCH);
        reply.write_u32(1);
        reply.write_u32(3);
        reply.write_u32(0);

        assert!(matches!(
            decode_reply(7, reply.as_slice()).unwrap_err(),
            Error::Xdr(crate::xdr::Error::TrailingBytes { remaining: 4 })
        ));
    }

    #[test]
    fn denied_reply_rejects_trailing_bytes() {
        let mut reply = rpc_reply_prefix(7, REPLY_DENIED);
        reply.write_u32(REJECT_AUTH_ERROR);
        reply.write_u32(1);
        reply.write_u32(0);

        assert!(matches!(
            decode_reply(7, reply.as_slice()).unwrap_err(),
            Error::Xdr(crate::xdr::Error::TrailingBytes { remaining: 4 })
        ));
    }

    #[test]
    fn unknown_reply_stat_rejects_trailing_bytes() {
        let mut reply = rpc_reply_prefix(7, 99);
        reply.write_u32(0);

        assert!(matches!(
            decode_reply(7, reply.as_slice()).unwrap_err(),
            Error::Xdr(crate::xdr::Error::TrailingBytes { remaining: 4 })
        ));
    }

    #[test]
    fn normalizes_auxiliary_groups_for_auth_sys() {
        let groups = normalize_auxiliary_gids(
            10,
            [
                10, 1, 2, 1, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18,
            ],
        );

        assert_eq!(
            groups,
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17]
        );
        assert_eq!(groups.len(), AUTH_SYS_MAX_GROUPS);
        assert!(!groups.contains(&10));
    }

    #[test]
    fn current_auth_sys_has_bounded_auxiliary_groups() {
        let auth = AuthSys::current();
        assert!(auth.gids.len() <= AUTH_SYS_MAX_GROUPS);
        assert!(!auth.gids.contains(&auth.gid));
    }

    #[test]
    fn auth_sys_new_normalizes_machine_name() {
        let auth = AuthSys::new(
            "a".repeat(AUTH_SYS_MACHINE_NAME_MAX + 1),
            20,
            10,
            Vec::new(),
        );

        assert_eq!(auth.machine_name.len(), AUTH_SYS_MACHINE_NAME_MAX);
        assert!(auth.machine_name.bytes().all(|byte| byte == b'a'));
    }

    #[test]
    fn auth_sys_new_truncates_machine_name_at_utf8_boundary() {
        let mut machine_name = "a".repeat(AUTH_SYS_MACHINE_NAME_MAX - 1);
        machine_name.push('é');
        let auth = AuthSys::new(machine_name, 20, 10, Vec::new());

        assert_eq!(auth.machine_name.len(), AUTH_SYS_MACHINE_NAME_MAX - 1);
        assert!(auth.machine_name.ends_with('a'));
    }

    #[test]
    fn auth_sys_new_normalizes_auxiliary_groups() {
        let auth = AuthSys::new(
            "host",
            20,
            10,
            vec![10, 1, 2, 1, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17],
        );

        assert_eq!(
            auth.gids,
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17]
        );
        assert_eq!(auth.gids.len(), AUTH_SYS_MAX_GROUPS);
        assert!(!auth.gids.contains(&auth.gid));
    }

    #[test]
    fn auth_sys_encode_normalizes_public_group_field() {
        let auth = AuthSys {
            stamp: 1,
            machine_name: "host".to_owned(),
            uid: 20,
            gid: 10,
            gids: vec![10, 1, 2, 1, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17],
        };

        let bytes = crate::xdr::to_bytes(&auth).unwrap();
        let mut decoder = Decoder::new(&bytes);
        assert_eq!(decoder.read_u32().unwrap(), 1);
        assert_eq!(decoder.read_string(255).unwrap(), "host");
        assert_eq!(decoder.read_u32().unwrap(), 20);
        assert_eq!(decoder.read_u32().unwrap(), 10);
        assert_eq!(
            decoder.read_array::<u32>(AUTH_SYS_MAX_GROUPS).unwrap(),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17]
        );
        decoder.finish().unwrap();
    }

    #[test]
    fn auth_sys_encode_normalizes_public_machine_name_field() {
        let auth = AuthSys {
            stamp: 1,
            machine_name: "a".repeat(AUTH_SYS_MACHINE_NAME_MAX + 1),
            uid: 20,
            gid: 10,
            gids: Vec::new(),
        };

        let bytes = crate::xdr::to_bytes(&auth).unwrap();
        let mut decoder = Decoder::new(&bytes);
        assert_eq!(decoder.read_u32().unwrap(), 1);
        assert_eq!(
            decoder.read_string(AUTH_SYS_MACHINE_NAME_MAX).unwrap(),
            "a".repeat(AUTH_SYS_MACHINE_NAME_MAX)
        );
        assert_eq!(decoder.read_u32().unwrap(), 20);
        assert_eq!(decoder.read_u32().unwrap(), 10);
        assert!(
            decoder
                .read_array::<u32>(AUTH_SYS_MAX_GROUPS)
                .unwrap()
                .is_empty()
        );
        decoder.finish().unwrap();
    }

    fn rpc_reply_prefix(xid: u32, reply_stat: u32) -> Encoder {
        let mut encoder = Encoder::new();
        encoder.write_u32(xid);
        encoder.write_u32(MSG_REPLY);
        encoder.write_u32(reply_stat);
        encoder
    }
}

#[cfg(test)]
mod interruption_tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn partial_reply_timeout_requires_reconnect() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut marker = [0; 4];
            stream.read_exact(&mut marker).unwrap();
            let mut request = vec![0; (u32::from_be_bytes(marker) & FRAGMENT_LEN_MASK) as usize];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(&[0x80, 0]).unwrap();
            // The poisoned connection must not carry a second request.
            assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
        });
        let mut client =
            RpcClient::connect_with_timeout(addr, Auth::none(), Some(Duration::from_millis(50)))
                .unwrap();
        let error = client.call(1, 1, 0, &()).unwrap_err();
        assert!(error.is_outcome_unknown());
        assert!(!error.is_retryable());
        assert!(matches!(
            client.call(1, 1, 0, &()),
            Err(Error::RpcConnectionInvalid)
        ));
        drop(client);
        peer.join().unwrap();
    }
}
