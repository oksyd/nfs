use std::time::Duration;

use ::tokio::io::{AsyncReadExt, AsyncWriteExt};
use ::tokio::net::{TcpStream, ToSocketAddrs};

use crate::error::{Error, Result};
use crate::rpc::{
    Auth, DEFAULT_MAX_RECORD_SIZE, FRAGMENT_LEN_MASK, LAST_FRAGMENT, decode_reply, default_stamp,
    encode_call, validate_max_record_size,
};
use crate::rpcsec_gss::{GssNegotiation, SharedSession};
use crate::xdr::Encode;

#[cfg(not(feature = "tokio-tls"))]
type Stream = TcpStream;
#[cfg(feature = "tokio-tls")]
#[derive(Debug)]
enum Stream {
    Plain(TcpStream),
    Secure(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}
#[cfg(feature = "tokio-tls")]
impl From<TcpStream> for Stream {
    fn from(stream: TcpStream) -> Self {
        Self::Plain(stream)
    }
}
#[cfg(feature = "tokio-tls")]
impl std::ops::Deref for Stream {
    type Target = TcpStream;
    fn deref(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Secure(s) => s.get_ref().0,
        }
    }
}
#[cfg(feature = "tokio-tls")]
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
#[cfg(feature = "tokio-tls")]
impl ::tokio::io::AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ::tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Secure(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}
#[cfg(feature = "tokio-tls")]
impl ::tokio::io::AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Secure(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Secure(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Secure(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
pub(crate) struct RpcClient {
    stream: Stream,
    xid: u32,
    auth: Auth,
    max_record_size: usize,
    timeout: Option<Duration>,
    interrupted: bool,
    gss: Option<SharedSession>,
    #[cfg(feature = "ssv")]
    pub(crate) ssv: Option<SharedSession>,
    #[cfg(feature = "ssv")]
    use_ssv: bool,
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

    #[cfg(feature = "tokio-tls")]
    pub(crate) async fn secure(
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
        self.write_record(&crate::tls::probe(xid, program, version))
            .await?;
        let reply = self.read_record().await?;
        self.max_record_size = cap;
        crate::tls::verify(xid, &reply)?;
        let Stream::Plain(socket) = self.stream else {
            return Err(Error::Protocol("duplicate RPC-with-TLS negotiation".into()));
        };
        let handshake =
            tokio_rustls::TlsConnector::from(tls.config.clone()).connect(tls.name.clone(), socket);
        let stream = if let Some(time) = self.timeout {
            ::tokio::time::timeout(time, handshake)
                .await
                .map_err(|_| timeout_error())??
        } else {
            handshake.await?
        };
        crate::tls::check(stream.get_ref().1)?;
        self.stream = Stream::Secure(Box::new(stream));
        Ok(self)
    }

    pub(crate) fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.stream.local_addr()?)
    }
    pub(crate) fn peer_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.stream.peer_addr()?)
    }

    pub(crate) async fn connect_with_timeout<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::connect_with_reserved_port(addr, auth, timeout, false).await
    }

    pub(crate) async fn connect_with_reserved_port<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
        reserved_port: bool,
    ) -> Result<Self> {
        let stream = connect_tcp_stream(addr, timeout, reserved_port).await?;
        stream.set_nodelay(true)?;
        Ok(Self {
            #[cfg(feature = "tokio-tls")]
            stream: stream.into(),
            #[cfg(not(feature = "tokio-tls"))]
            stream,
            xid: default_stamp(),
            auth,
            max_record_size: DEFAULT_MAX_RECORD_SIZE,
            timeout,
            interrupted: false,
            gss: None,
            #[cfg(feature = "ssv")]
            ssv: None,
            #[cfg(feature = "ssv")]
            use_ssv: false,
        })
    }

    pub(crate) fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout;
    }

    pub(crate) fn set_max_record_size(&mut self, max_record_size: usize) -> Result<()> {
        validate_max_record_size(max_record_size)?;
        self.max_record_size = max_record_size;
        Ok(())
    }

    pub(crate) async fn call<T: Encode + ?Sized>(
        &mut self,
        program: u32,
        version: u32,
        procedure: u32,
        args: &T,
    ) -> Result<Vec<u8>> {
        if self.interrupted {
            return Err(Error::RpcConnectionInvalid);
        }
        #[cfg(feature = "ssv")]
        let use_ssv = std::mem::take(&mut self.use_ssv);
        #[cfg(not(feature = "ssv"))]
        let use_ssv = false;
        if !use_ssv {
            self.ensure_gss_context(program, version).await?;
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
        // This stays set if the future is cancelled during either await.
        self.interrupted = true;
        self.write_record(&request)
            .await
            .map_err(|err| Error::OutcomeUnknown(Box::new(err)))?;
        let reply = self
            .read_record()
            .await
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

    async fn ensure_gss_context(&mut self, program: u32, version: u32) -> Result<()> {
        let Auth::Gss(config) = &self.auth else {
            return Ok(());
        };
        if self.gss.as_ref().is_some_and(|gss| {
            gss.lock()
                .is_ok_and(|session| session.matches(program, version))
        }) {
            return Ok(());
        }
        let config = config.clone();
        // A system provider may contact its KDC. Do not block the Tokio reactor.
        // Mark the stream unusable before the first await so cancellation cannot
        // leave a half-negotiated context attached to a reusable connection.
        self.interrupted = true;
        let mut negotiation =
            ::tokio::task::spawn_blocking(move || GssNegotiation::new(&config, program, version))
                .await
                .map_err(|err| Error::Protocol(format!("GSS provider task failed: {err}")))??;
        loop {
            let xid = self.next_xid();
            let request = negotiation.request(xid)?;
            self.write_record(&request).await?;
            let reply = self.read_record().await?;
            let (next, complete) = ::tokio::task::spawn_blocking(move || {
                let complete = negotiation.accept(xid, &reply)?;
                Ok::<_, Error>((negotiation, complete))
            })
            .await
            .map_err(|err| Error::Protocol(format!("GSS provider task failed: {err}")))??;
            negotiation = next;
            if complete {
                break;
            }
        }
        self.gss = Some(SharedSession::new(negotiation.finish()));
        self.interrupted = false;
        Ok(())
    }

    pub(crate) async fn destroy_gss_context(&mut self) -> Result<()> {
        let Some(gss) = self.gss.take() else {
            return Ok(());
        };
        if self.interrupted {
            return Err(Error::RpcConnectionInvalid);
        }
        let xid = self.next_xid();
        let request = gss.lock()?.destroy(xid)?;
        self.interrupted = true;
        self.write_record(&request).await?;
        let reply = self.read_record().await?;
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

    async fn write_record(&mut self, payload: &[u8]) -> Result<()> {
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
        write_all(&mut self.stream, &header.to_be_bytes(), self.timeout).await?;
        write_all(&mut self.stream, payload, self.timeout).await?;
        flush(&mut self.stream, self.timeout).await
    }

    async fn read_record(&mut self) -> Result<Vec<u8>> {
        let mut record = Vec::new();
        loop {
            let mut header_bytes = [0; 4];
            read_exact(&mut self.stream, &mut header_bytes, self.timeout).await?;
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
            read_exact(&mut self.stream, &mut record[start..], self.timeout).await?;

            if is_last {
                return Ok(record);
            }
        }
    }
}

async fn connect_tcp_stream<A: ToSocketAddrs>(
    addr: A,
    timeout: Option<Duration>,
    reserved_port: bool,
) -> Result<TcpStream> {
    let connect = async {
        if !reserved_port {
            return TcpStream::connect(addr).await;
        }
        let mut last_error = None;
        for remote in ::tokio::net::lookup_host(addr).await? {
            let result = async {
                let socket = if remote.is_ipv4() {
                    ::tokio::net::TcpSocket::new_v4()?
                } else {
                    ::tokio::net::TcpSocket::new_v6()?
                };
                crate::socket::bind_reserved_port(remote, |local| socket.bind(local))?;
                socket.connect(remote).await
            }
            .await;
            match result {
                Ok(stream) => return Ok(stream),
                Err(err) => last_error = Some(err),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no socket address resolved",
            )
        }))
    };
    if let Some(timeout) = timeout {
        ::tokio::time::timeout(timeout, connect)
            .await
            .map_err(|_| timeout_error())?
            .map_err(Error::from)
    } else {
        connect.await.map_err(Error::from)
    }
}

async fn write_all(stream: &mut Stream, buf: &[u8], timeout: Option<Duration>) -> Result<()> {
    if let Some(timeout) = timeout {
        ::tokio::time::timeout(timeout, stream.write_all(buf))
            .await
            .map_err(|_| timeout_error())??;
    } else {
        stream.write_all(buf).await?;
    }
    Ok(())
}

async fn flush(stream: &mut Stream, timeout: Option<Duration>) -> Result<()> {
    if let Some(timeout) = timeout {
        ::tokio::time::timeout(timeout, stream.flush())
            .await
            .map_err(|_| timeout_error())??;
    } else {
        stream.flush().await?;
    }
    Ok(())
}

async fn read_exact(stream: &mut Stream, buf: &mut [u8], timeout: Option<Duration>) -> Result<()> {
    if let Some(timeout) = timeout {
        ::tokio::time::timeout(timeout, stream.read_exact(buf))
            .await
            .map_err(|_| timeout_error())??;
    } else {
        stream.read_exact(buf).await?;
    }
    Ok(())
}

fn timeout_error() -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "NFS async operation timed out",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::tokio::io::AsyncWriteExt;
    use ::tokio::net::TcpListener;

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_zero_length_nonfinal_record_fragments() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(&0_u32.to_be_bytes()).await.unwrap();
        });

        let mut client =
            RpcClient::connect_with_timeout(addr, Auth::none(), Some(Duration::from_secs(1)))
                .await
                .unwrap();
        let err = client.read_record().await.unwrap_err();
        assert!(matches!(
            err,
            Error::Protocol(message) if message.contains("zero-length non-final")
        ));
        accept.await.unwrap();
    }
}

#[cfg(test)]
mod interruption_tests {
    use super::*;
    use ::tokio::net::TcpListener;

    async fn interrupted_reply(external_cancel: bool) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut marker = [0; 4];
            stream.read_exact(&mut marker).await.unwrap();
            let mut request = vec![0; (u32::from_be_bytes(marker) & FRAGMENT_LEN_MASK) as usize];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(&[0x80, 0]).await.unwrap();
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        });
        let timeout = if external_cancel {
            None
        } else {
            Some(Duration::from_millis(50))
        };
        let mut client = RpcClient::connect_with_timeout(addr, Auth::none(), timeout)
            .await
            .unwrap();
        if external_cancel {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), client.call(1, 1, 0, &()))
                    .await
                    .is_err()
            );
        } else {
            let error = client.call(1, 1, 0, &()).await.unwrap_err();
            assert!(error.is_outcome_unknown());
            assert!(!error.is_retryable());
        }
        assert!(matches!(
            client.call(1, 1, 0, &()).await,
            Err(Error::RpcConnectionInvalid)
        ));
        drop(client);
        peer.await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn partial_reply_timeout_requires_reconnect() {
        interrupted_reply(false).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancellation_requires_reconnect() {
        interrupted_reply(true).await;
    }
}
