#![cfg_attr(not(feature = "protocol"), allow(dead_code))]

use std::net::ToSocketAddrs;
use std::time::Duration;

use super::blocking_rpc::RpcClient;
use crate::error::{Error, Result};
use crate::rpc::Auth;
use crate::xdr::{Decode, Decoder, Encode, Encoder};

/// RPC program number of the portmapper service.
pub const PMAP_PROGRAM: u32 = 100000;
/// Portmapper protocol version used for GETPORT requests.
pub const PMAP_VERSION: u32 = 2;
/// Conventional portmapper port for both TCP and UDP.
pub const PMAP_PORT: u16 = 111;
/// IP protocol number selecting TCP in a port mapping.
pub const IPPROTO_TCP: u32 = 6;
/// IP protocol number selecting UDP in a port mapping.
pub const IPPROTO_UDP: u32 = 17;

const PMAPPROC_GETPORT: u32 = 3;

/// RPC program, version and transport identifying a portmapper registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    /// RPC program to locate, such as MOUNT.
    pub program: u32,
    /// Requested version of the service protocol.
    pub version: u32,
    /// Transport number, typically [`IPPROTO_TCP`] or [`IPPROTO_UDP`].
    pub protocol: u32,
    /// Service port on the wire. Use zero for GETPORT queries.
    pub port: u32,
}

impl Mapping {
    /// Constructs a TCP GETPORT query with a zero port field.
    pub fn tcp(program: u32, version: u32) -> Self {
        Self {
            program,
            version,
            protocol: IPPROTO_TCP,
            port: 0,
        }
    }
}

impl Encode for Mapping {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_u32(self.program);
        encoder.write_u32(self.version);
        encoder.write_u32(self.protocol);
        encoder.write_u32(self.port);
        Ok(())
    }
}

/// Blocking TCP client for portmapper v2. Queries use AUTH_NONE.
#[derive(Debug)]
pub struct PortmapperClient {
    pub(super) rpc: RpcClient,
}

impl PortmapperClient {
    /// Connects to a portmapper address without a socket timeout.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if address resolution or TCP connection setup fails.
    pub fn connect<A: ToSocketAddrs>(addr: A) -> Result<Self> {
        Self::connect_with_timeout(addr, None)
    }

    /// Connects with an optional timeout for each TCP connect, read and write operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the address cannot be resolved, the connection times out or
    /// the socket rejects the timeout.
    pub fn connect_with_timeout<A: ToSocketAddrs>(
        addr: A,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        Ok(Self {
            rpc: RpcClient::connect_with_timeout(addr, Auth::none(), timeout)?,
        })
    }

    /// Changes the read and write timeouts. Use `None` to disable both.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if either socket timeout cannot be set, including a zero
    /// duration.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.rpc.set_timeout(timeout)
    }

    /// Queries the mapping and returns zero when the service is unregistered.
    ///
    /// # Errors
    ///
    /// Returns a protocol error for a port above 65535. RPC and decoding errors propagate to the
    /// caller.
    pub fn get_port(&mut self, mapping: Mapping) -> Result<u16> {
        let payload = self
            .rpc
            .call(PMAP_PROGRAM, PMAP_VERSION, PMAPPROC_GETPORT, &mapping)?;
        let mut decoder = Decoder::new(&payload);
        let port = u32::decode(&mut decoder)?;
        decoder.finish()?;
        u16::try_from(port).map_err(|_| {
            Error::Protocol(format!(
                "portmapper returned out-of-range port {port} for program {} version {}",
                mapping.program, mapping.version
            ))
        })
    }
}

/// Resolves a registered TCP service through port 111 without a socket timeout.
///
/// # Errors
///
/// Returns [`crate::Error::PortUnavailable`] for an unregistered program and version.
pub fn get_tcp_port(host: &str, program: u32, version: u32) -> Result<u16> {
    get_tcp_port_with_timeout(host, program, version, None)
}

/// Resolves a registered TCP service with an optional per-operation socket timeout.
///
/// # Errors
///
/// A zero port becomes [`crate::Error::PortUnavailable`]. Connection and malformed reply errors
/// propagate to the caller.
pub fn get_tcp_port_with_timeout(
    host: &str,
    program: u32,
    version: u32,
    timeout: Option<Duration>,
) -> Result<u16> {
    let mut client = PortmapperClient::connect_with_timeout((host, PMAP_PORT), timeout)?;
    let port = client.get_port(Mapping::tcp(program, version))?;
    if port == 0 {
        return Err(Error::PortUnavailable { program, version });
    }
    Ok(port)
}

/// Resolves a service port using the selected transport for both portmapper
/// and the requested service.
///
/// # Errors
///
/// Returns [`crate::Error::PortUnavailable`] when no service is registered for this
/// transport. RPC or decoding failures propagate.
pub fn get_port_with_transport(
    host: &str,
    program: u32,
    version: u32,
    timeout: Option<Duration>,
    transport: super::Transport,
) -> Result<u16> {
    get_port_with_transport_and_reserved_port(host, program, version, timeout, transport, false)
}

/// Resolves a service port, optionally requiring a reserved local source port.
///
/// # Errors
///
/// Returns a socket error if a required reserved port cannot be bound and
/// [`crate::Error::PortUnavailable`] for an unregistered service.
pub fn get_port_with_transport_and_reserved_port(
    host: &str,
    program: u32,
    version: u32,
    timeout: Option<Duration>,
    transport: super::Transport,
    reserved_port: bool,
) -> Result<u16> {
    let rpc = RpcClient::connect_transport_with_reserved_port(
        (host, PMAP_PORT),
        Auth::none(),
        timeout,
        transport,
        reserved_port,
    )?;
    let mut client = PortmapperClient { rpc };
    let port = client.get_port(Mapping {
        program,
        version,
        protocol: transport.protocol(),
        port: 0,
    })?;
    if port == 0 {
        return Err(Error::PortUnavailable { program, version });
    }
    Ok(port)
}
