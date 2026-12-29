#![cfg_attr(not(feature = "blocking"), allow(dead_code))]
use super::transport::{MAX_DATAGRAM, Transport, check_request_size, matching_xid};
use crate::rpc::{Auth, decode_reply, default_stamp, encode_call};
use crate::rpcsec_gss::{GssNegotiation, GssSession};
use crate::xdr::Encode;
use crate::{Error, Result};
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) enum RpcClient {
    Tcp(crate::rpc::RpcClient),
    #[cfg(feature = "rdma")]
    Rdma(Box<crate::rdma::Client>),
    Udp {
        socket: UdpSocket,
        auth: Auth,
        xid: u32,
        max_record_size: usize,
        gss: Option<GssSession>,
    },
}
impl RpcClient {
    #[cfg(feature = "tls")]
    pub(crate) fn secure(
        self,
        tls: Option<&crate::tls::ClientConfig>,
        program: u32,
        version: u32,
    ) -> Result<Self> {
        match self {
            Self::Tcp(rpc) => Ok(Self::Tcp(rpc.secure(tls, program, version)?)),
            _ if tls.is_some() => Err(Error::Protocol("RPC-with-TLS requires TCP".into())),
            _ => Ok(self),
        }
    }
    pub(crate) fn connect_with_timeout<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::connect_transport(addr, auth, timeout, Transport::Tcp)
    }
    pub(crate) fn connect_transport<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
        transport: Transport,
    ) -> Result<Self> {
        Self::connect_transport_with_reserved_port(addr, auth, timeout, transport, false)
    }
    pub(crate) fn connect_transport_with_reserved_port<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
        transport: Transport,
        reserved_port: bool,
    ) -> Result<Self> {
        if transport == Transport::Tcp {
            if !reserved_port {
                return Ok(Self::Tcp(crate::rpc::RpcClient::connect_with_timeout(
                    addr, auth, timeout,
                )?));
            }
            return Ok(Self::Tcp(
                crate::rpc::RpcClient::connect_with_reserved_port(
                    addr,
                    auth,
                    timeout,
                    reserved_port,
                )?,
            ));
        }
        let mut last_error = None;
        for remote in addr.to_socket_addrs()? {
            let result = (|| -> std::io::Result<UdpSocket> {
                let socket = crate::socket::bind_udp(remote, reserved_port)?;
                socket.connect(remote)?;
                socket.set_read_timeout(timeout)?;
                socket.set_write_timeout(timeout)?;
                Ok(socket)
            })();
            match result {
                Ok(socket) => {
                    return Ok(Self::Udp {
                        socket,
                        auth,
                        xid: default_stamp(),
                        max_record_size: MAX_DATAGRAM,
                        gss: None,
                    });
                }
                Err(err) => last_error = Some(err),
            }
        }
        Err(last_error
            .unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "no UDP address resolved",
                )
            })
            .into())
    }
    pub(crate) fn set_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        match self {
            Self::Tcp(rpc) => rpc.set_timeout(timeout),
            #[cfg(feature = "rdma")]
            Self::Rdma(rpc) => rpc.set_timeout(timeout),
            Self::Udp { socket, .. } => {
                socket.set_read_timeout(timeout)?;
                socket.set_write_timeout(timeout)?;
                Ok(())
            }
        }
    }
    pub(crate) fn set_max_record_size(&mut self, max: usize) -> Result<()> {
        match self {
            Self::Tcp(rpc) => rpc.set_max_record_size(max),
            #[cfg(feature = "rdma")]
            Self::Rdma(rpc) => rpc.set_max_record_size(max),
            Self::Udp {
                max_record_size, ..
            } => {
                crate::rpc::validate_max_record_size(max)?;
                *max_record_size = max.min(MAX_DATAGRAM);
                Ok(())
            }
        }
    }
    pub(crate) fn call<T: Encode + ?Sized>(
        &mut self,
        program: u32,
        version: u32,
        procedure: u32,
        args: &T,
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "rdma")]
        if let Self::Rdma(rpc) = self {
            return rpc.call(program, version, procedure, args);
        }
        let Self::Udp {
            socket,
            auth,
            xid,
            max_record_size,
            gss,
        } = self
        else {
            let Self::Tcp(rpc) = self else { unreachable!() };
            return rpc.call(program, version, procedure, args);
        };
        if let Auth::Gss(config) = auth
            && !gss
                .as_ref()
                .is_some_and(|context| context.matches(program, version))
        {
            let mut negotiation = GssNegotiation::new(config, program, version)?;
            loop {
                *xid = xid.wrapping_add(1).max(1);
                let request = negotiation.request(*xid)?;
                let reply = exchange(socket, *xid, &request, *max_record_size)?;
                if negotiation.accept(*xid, &reply)? {
                    break;
                }
            }
            *gss = Some(negotiation.finish());
        }
        *xid = xid.wrapping_add(1).max(1);
        let request = match gss {
            Some(context) => context.encode(*xid, procedure, args)?,
            None => encode_call(*xid, program, version, procedure, auth, args)?,
        };
        check_request_size(&request)?;
        let result =
            exchange(socket, *xid, &request, *max_record_size).and_then(|reply| match gss {
                Some(context) => context.decode(*xid, &reply),
                None => decode_reply(*xid, &reply),
            });
        result.map_err(|err| match err {
            Error::RpcDenied { .. }
            | Error::RpcAcceptedError { .. }
            | Error::RpcProgramMismatch { .. } => err,
            _ => Error::OutcomeUnknown(Box::new(err)),
        })
    }
    pub(crate) fn destroy_gss_context(&mut self) -> Result<()> {
        match self {
            Self::Tcp(rpc) => rpc.destroy_gss_context(),
            #[cfg(feature = "rdma")]
            Self::Rdma(rpc) => rpc.destroy_gss_context(),
            Self::Udp {
                socket,
                xid,
                max_record_size,
                gss,
                ..
            } => {
                let Some(mut context) = gss.take() else {
                    return Ok(());
                };
                *xid = xid.wrapping_add(1).max(1);
                let request = context.destroy(*xid)?;
                let reply = exchange(socket, *xid, &request, *max_record_size)?;
                context.decode_destroy(*xid, &reply)
            }
        }
    }
}

fn exchange(
    socket: &UdpSocket,
    xid: u32,
    request: &[u8],
    max_record_size: usize,
) -> Result<Vec<u8>> {
    check_request_size(request)?;
    let timeout = socket.read_timeout()?;
    let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
    let result = (|| -> Result<Vec<u8>> {
        socket.send(request)?;
        let mut reply = vec![0u8; MAX_DATAGRAM + 1];
        loop {
            if let Some(deadline) = deadline {
                let remaining =
                    deadline
                        .checked_duration_since(Instant::now())
                        .ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "UDP RPC deadline expired",
                            )
                        })?;
                socket.set_read_timeout(Some(remaining))?;
            }
            let received = socket.recv(&mut reply)?;
            if !matching_xid(&reply[..received], xid) {
                continue;
            }
            if received > max_record_size {
                return Err(Error::RpcRecordTooLarge {
                    len: received,
                    max: max_record_size,
                });
            }
            reply.truncate(received);
            return Ok(reply);
        }
    })();
    // A late datagram is harmless: future calls discard its old XID.
    let _ = socket.set_read_timeout(timeout);
    result
}
