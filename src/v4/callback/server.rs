use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::*;
use crate::rpc::{Auth, decode_reply, encode_call};

/// An independently running NFS callback channel.
///
/// Keep this value alive for as long as the client holds delegated state or
/// layouts. Dropping it closes all sockets and joins the workers. AUTH_SYS is
/// not cryptographic authentication: restrict the callback network accordingly.
pub struct CallbackServer {
    endpoint: CallbackClient,
    ident: u32,
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<Vec<(u64, TcpStream)>>>,
    worker: Option<JoinHandle<()>>,
    failed: Arc<AtomicBool>,
}

impl std::fmt::Debug for CallbackServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallbackServer")
            .field("endpoint", &self.endpoint)
            .field("failed", &self.failed())
            .finish()
    }
}

impl CallbackServer {
    /// Starts a v4.0 listener. `server_ip` restricts incoming connections to the
    /// expected NFS peer. Advertise the returned endpoint using `builder.callback`.
    pub fn listen(
        bind: SocketAddr,
        advertised_ip: IpAddr,
        server_ip: IpAddr,
        handler: Arc<dyn CallbackHandler>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        if address.is_ipv4() != advertised_ip.is_ipv4() || address.is_ipv4() != server_ip.is_ipv4()
        {
            return Err(Error::Protocol(
                "callback bind, advertised, and server address families must match".into(),
            ));
        }
        if advertised_ip.is_unspecified() {
            return Err(Error::Protocol(
                "callback advertised address must be routable".into(),
            ));
        }
        let ident = crate::rpc::default_stamp();
        let endpoint = CallbackClient {
            program: CALLBACK_PROGRAM,
            location: NetAddr {
                netid: if advertised_ip.is_ipv4() {
                    "tcp"
                } else {
                    "tcp6"
                }
                .into(),
                addr: format!(
                    "{}.{}.{}",
                    advertised_ip,
                    address.port() >> 8,
                    address.port() & 255
                ),
            },
        };
        let dispatcher = Arc::new(CallbackDispatcher::new(
            CALLBACK_PROGRAM,
            ident,
            None,
            handler,
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let sockets = Arc::new(Mutex::new(Vec::<(u64, TcpStream)>::new()));
        let failed = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let thread_sockets = sockets.clone();
        let thread_failed = failed.clone();
        let worker = std::thread::Builder::new()
            .name("nfs-callback-listener".into())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                let mut connection_id = 0u64;
                while !thread_stop.load(Ordering::Acquire) {
                    workers.retain(|worker| !worker.is_finished());
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            if peer.ip() != server_ip || workers.len() >= 8 {
                                continue;
                            }
                            let Ok(clone) = stream.try_clone() else {
                                continue;
                            };
                            let id = connection_id;
                            connection_id = connection_id.wrapping_add(1);
                            if let Ok(mut sockets) = thread_sockets.lock() {
                                sockets.push((id, clone));
                            }
                            let stop = thread_stop.clone();
                            let dispatcher = dispatcher.clone();
                            let sockets = thread_sockets.clone();
                            match std::thread::Builder::new()
                                .name("nfs-callback".into())
                                .spawn(move || {
                                    let _ = serve(stream, &dispatcher, &stop);
                                    if let Ok(mut sockets) = sockets.lock() {
                                        sockets.retain(|(key, _)| *key != id);
                                    }
                                }) {
                                Ok(worker) => workers.push(worker),
                                Err(_) => {
                                    if let Ok(mut sockets) = thread_sockets.lock() {
                                        sockets.retain(|(key, _)| *key != id);
                                    }
                                }
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20))
                        }
                        Err(_) => {
                            thread_failed.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
                for worker in workers {
                    let _ = worker.join();
                }
            })?;
        Ok(Self {
            endpoint,
            ident,
            stop,
            sockets,
            worker: Some(worker),
            failed,
        })
    }

    /// Binds a dedicated TCP connection to an existing v4.1/v4.2 session's backchannel.
    /// The session must have negotiated `CALLBACK_PROGRAM` and AUTH_SYS or AUTH_NONE.
    /// This synchronous constructor can be called via Tokio's `spawn_blocking`.
    pub fn backchannel<A: ToSocketAddrs>(
        address: A,
        session: SessionId,
        minor: u32,
        auth: crate::AuthSys,
        timeout: Duration,
        handler: Arc<dyn CallbackHandler>,
    ) -> Result<Self> {
        if !(1..=2).contains(&minor) || timeout.is_zero() {
            return Err(Error::Protocol(
                "backchannel requires v4.1/v4.2 and a finite timeout".into(),
            ));
        }
        let addresses = address.to_socket_addrs()?;
        let mut last = None;
        let mut connection = None;
        for addr in addresses {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => {
                    connection = Some(stream);
                    break;
                }
                Err(err) => last = Some(err),
            }
        }
        let mut stream = connection.ok_or_else(|| {
            Error::Io(last.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "no NFS callback peer addresses",
                )
            }))
        })?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        stream.set_write_timeout(Some(timeout))?;
        let dispatcher = Arc::new(CallbackDispatcher::new(
            CALLBACK_PROGRAM,
            0,
            Some(session),
            handler,
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let xid = crate::rpc::default_stamp();
        let args = CompoundArgs {
            tag: "bind-backchannel".into(),
            minor_version: minor,
            operations: vec![Operation::BindConnToSession(BindConnToSessionArgs {
                session_id: session,
                direction: ChannelDirFromClient::Back,
                use_conn_in_rdma_mode: false,
            })],
        };
        write_record(
            &mut stream,
            &encode_call(xid, NFS4_PROGRAM, NFS4_VERSION, 1, &Auth::sys(auth), &args)?,
        )?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::Protocol("callback timeout overflow".into()))?;
        loop {
            let record = read_record(&mut stream, &stop, Some(deadline))?;
            if record.get(4..8) == Some(&0u32.to_be_bytes()) {
                let _serial = dispatcher.send_lock.lock().unwrap();
                write_record(&mut stream, &dispatcher.dispatch(&record)?)?;
                dispatcher.reply_sent();
                continue;
            }
            let payload = decode_reply(xid, &record)?;
            let mut d = Decoder::new(&payload);
            let response = CompoundResponse::decode(&mut d)?;
            d.finish()?;
            super::super::client::validate_compound_response_shape(
                "bind-backchannel",
                &[OpCode::BindConnToSession],
                &response,
            )?;
            response.ensure_ok()?;
            let bound = super::super::client::response_bind_conn_to_session(&response)?;
            if bound.session_id != session
                || !matches!(
                    bound.direction,
                    ChannelDirFromServer::Back | ChannelDirFromServer::Both
                )
                || bound.use_conn_in_rdma_mode
            {
                return Err(Error::Protocol(
                    "server did not bind the requested callback channel".into(),
                ));
            }
            break;
        }
        let sockets = Arc::new(Mutex::new(vec![(0, stream.try_clone()?)]));
        let failed = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let thread_failed = failed.clone();
        let worker = std::thread::Builder::new()
            .name("nfs-backchannel".into())
            .spawn(move || {
                let _ = serve(stream, &dispatcher, &thread_stop);
                if !thread_stop.load(Ordering::Acquire) {
                    thread_failed.store(true, Ordering::Release);
                }
            })?;
        Ok(Self {
            endpoint: CallbackClient {
                program: CALLBACK_PROGRAM,
                location: NetAddr {
                    netid: "tcp".into(),
                    addr: String::new(),
                },
            },
            ident: 0,
            stop,
            sockets,
            worker: Some(worker),
            failed,
        })
    }

    pub fn endpoint(&self) -> &CallbackClient {
        &self.endpoint
    }
    pub fn ident(&self) -> u32 {
        self.ident
    }
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }
}

impl Drop for CallbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(sockets) = self.sockets.lock() {
            for (_, socket) in sockets.iter() {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn serve(mut stream: TcpStream, dispatcher: &CallbackDispatcher, stop: &AtomicBool) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(100)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    while !stop.load(Ordering::Acquire) {
        let record = read_record(&mut stream, stop, None)?;
        let _serial = dispatcher.send_lock.lock().unwrap();
        write_record(&mut stream, &dispatcher.dispatch(&record)?)?;
        dispatcher.reply_sent();
    }
    Ok(())
}

fn read_bytes(
    stream: &mut TcpStream,
    mut bytes: &mut [u8],
    stop: &AtomicBool,
    deadline: &mut Option<Instant>,
) -> Result<()> {
    while !bytes.is_empty() {
        if stop.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::ErrorKind::Interrupted.into()));
        }
        if deadline.is_some_and(|at| Instant::now() >= at) {
            return Err(Error::Io(std::io::ErrorKind::TimedOut.into()));
        }
        match stream.read(bytes) {
            Ok(0) => return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into())),
            Ok(count) => {
                if deadline.is_none() {
                    *deadline = Some(Instant::now() + Duration::from_secs(30));
                }
                bytes = &mut bytes[count..];
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn read_record(
    stream: &mut TcpStream,
    stop: &AtomicBool,
    mut deadline: Option<Instant>,
) -> Result<Vec<u8>> {
    let mut record = Vec::new();
    loop {
        let mut bytes = [0; 4];
        read_bytes(stream, &mut bytes, stop, &mut deadline)?;
        let header = u32::from_be_bytes(bytes);
        let len = (header & 0x7fff_ffff) as usize;
        if len > MAX_RECORD.saturating_sub(record.len()) {
            return Err(Error::RpcRecordTooLarge {
                len: record.len().saturating_add(len),
                max: MAX_RECORD,
            });
        }
        if len == 0 && header & 0x8000_0000 == 0 {
            return Err(Error::Protocol(
                "empty intermediate callback fragment".into(),
            ));
        }
        let start = record.len();
        record.resize(start + len, 0);
        read_bytes(stream, &mut record[start..], stop, &mut deadline)?;
        if header & 0x8000_0000 != 0 {
            return Ok(record);
        }
    }
}

fn write_record(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    stream.write_all(&(0x8000_0000 | bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)?;
    Ok(())
}
