use super::transport::{MAX_DATAGRAM, Transport, check_request_size, matching_xid};
use crate::rpc::{Auth, decode_reply, default_stamp, encode_call};
use crate::rpcsec_gss::{GssNegotiation, GssSession};
use crate::xdr::Encode;
use crate::{Error, Result};
use ::tokio::net::{ToSocketAddrs, UdpSocket};
use std::time::Duration;

#[derive(Debug)]
pub(crate) enum RpcClient {
    Tcp(crate::tokio_rpc::RpcClient),
    Udp {
        socket: UdpSocket,
        auth: Auth,
        xid: u32,
        max_record_size: usize,
        timeout: Option<Duration>,
        gss: Option<GssSession>,
    },
}
impl RpcClient {
    #[cfg(feature = "tokio-tls")]
    pub(crate) async fn secure(
        self,
        tls: Option<&crate::tls::ClientConfig>,
        program: u32,
        version: u32,
    ) -> Result<Self> {
        match self {
            Self::Tcp(rpc) => Ok(Self::Tcp(rpc.secure(tls, program, version).await?)),
            _ if tls.is_some() => Err(Error::Protocol("RPC-with-TLS requires TCP".into())),
            _ => Ok(self),
        }
    }
    pub(crate) async fn connect_with_timeout<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::connect_transport(addr, auth, timeout, Transport::Tcp).await
    }
    pub(crate) async fn connect_transport<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
        transport: Transport,
    ) -> Result<Self> {
        Self::connect_transport_with_reserved_port(addr, auth, timeout, transport, false).await
    }
    pub(crate) async fn connect_transport_with_reserved_port<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
        transport: Transport,
        reserved_port: bool,
    ) -> Result<Self> {
        if transport == Transport::Tcp {
            if !reserved_port {
                return Ok(Self::Tcp(
                    crate::tokio_rpc::RpcClient::connect_with_timeout(addr, auth, timeout).await?,
                ));
            }
            return Ok(Self::Tcp(
                crate::tokio_rpc::RpcClient::connect_with_reserved_port(
                    addr,
                    auth,
                    timeout,
                    reserved_port,
                )
                .await?,
            ));
        }
        let connect = async {
            let mut last_error = None;
            for remote in ::tokio::net::lookup_host(addr).await? {
                let result = async {
                    let socket = crate::socket::bind_udp(remote, reserved_port)?;
                    socket.set_nonblocking(true)?;
                    let socket = UdpSocket::from_std(socket)?;
                    socket.connect(remote).await?;
                    Ok::<_, std::io::Error>(socket)
                }
                .await;
                match result {
                    Ok(socket) => return Ok(socket),
                    Err(err) => last_error = Some(err),
                }
            }
            Err(last_error.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "no UDP address resolved",
                )
            }))
        };
        let socket = if let Some(timeout) = timeout {
            ::tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| timeout_error())??
        } else {
            connect.await?
        };
        Ok(Self::Udp {
            socket,
            auth,
            xid: default_stamp(),
            max_record_size: MAX_DATAGRAM,
            timeout,
            gss: None,
        })
    }
    pub(crate) fn set_timeout(&mut self, value: Option<Duration>) {
        match self {
            Self::Tcp(rpc) => rpc.set_timeout(value),
            Self::Udp { timeout, .. } => *timeout = value,
        }
    }
    pub(crate) fn set_max_record_size(&mut self, max: usize) -> Result<()> {
        match self {
            Self::Tcp(rpc) => rpc.set_max_record_size(max),
            Self::Udp {
                max_record_size, ..
            } => {
                crate::rpc::validate_max_record_size(max)?;
                *max_record_size = max.min(MAX_DATAGRAM);
                Ok(())
            }
        }
    }
    pub(crate) async fn call<T: Encode + ?Sized>(
        &mut self,
        program: u32,
        version: u32,
        procedure: u32,
        args: &T,
    ) -> Result<Vec<u8>> {
        let Self::Udp {
            socket,
            auth,
            xid,
            max_record_size,
            timeout,
            gss,
        } = self
        else {
            let Self::Tcp(rpc) = self else { unreachable!() };
            return rpc.call(program, version, procedure, args).await;
        };
        if let Auth::Gss(config) = auth
            && !gss
                .as_ref()
                .is_some_and(|context| context.matches(program, version))
        {
            let config = config.clone();
            let mut negotiation = ::tokio::task::spawn_blocking(move || {
                GssNegotiation::new(&config, program, version)
            })
            .await
            .map_err(|err| Error::Protocol(format!("GSS provider task failed: {err}")))??;
            loop {
                *xid = xid.wrapping_add(1).max(1);
                let current_xid = *xid;
                let request = negotiation.request(current_xid)?;
                let reply =
                    exchange(socket, current_xid, &request, *max_record_size, *timeout).await?;
                let (next, complete) = ::tokio::task::spawn_blocking(move || {
                    let complete = negotiation.accept(current_xid, &reply)?;
                    Ok::<_, Error>((negotiation, complete))
                })
                .await
                .map_err(|err| Error::Protocol(format!("GSS provider task failed: {err}")))??;
                negotiation = next;
                if complete {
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
        let result = exchange(socket, *xid, &request, *max_record_size, *timeout)
            .await
            .and_then(|reply| match gss {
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
    pub(crate) async fn destroy_gss_context(&mut self) -> Result<()> {
        match self {
            Self::Tcp(rpc) => rpc.destroy_gss_context().await,
            Self::Udp {
                socket,
                xid,
                max_record_size,
                timeout,
                gss,
                ..
            } => {
                let Some(mut context) = gss.take() else {
                    return Ok(());
                };
                *xid = xid.wrapping_add(1).max(1);
                let request = context.destroy(*xid)?;
                let reply = exchange(socket, *xid, &request, *max_record_size, *timeout).await?;
                context.decode_destroy(*xid, &reply)
            }
        }
    }
}
fn timeout_error() -> Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "UDP RPC deadline expired").into()
}

async fn exchange(
    socket: &UdpSocket,
    xid: u32,
    request: &[u8],
    max_record_size: usize,
    timeout: Option<Duration>,
) -> Result<Vec<u8>> {
    check_request_size(request)?;
    let exchange = async {
        socket.send(request).await?;
        let mut reply = vec![0u8; MAX_DATAGRAM + 1];
        loop {
            let received = socket.recv(&mut reply).await?;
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
    };
    if let Some(timeout) = timeout {
        ::tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| timeout_error())?
    } else {
        exchange.await
    }
}
