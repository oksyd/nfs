//! RPC callbacks over an NFS backchannel or a bounded NFSv4.0 TCP connection.
use std::collections::HashMap;
use std::io;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{Control, MAX_RECORD_SIZE, read_exact_until, write_all_until};
use crate::xdr::Encoder;

#[derive(Clone, Default)]
pub(super) struct Auth {
    pub flavor: u32,
    pub body: Vec<u8>,
    pub gss: Vec<super::security::CallbackSecurity>,
    pub direct: Option<crate::rpcsec_gss::GssConfig>,
}
impl Auth {
    pub fn expired(&self) -> bool {
        !self.gss.is_empty() && self.gss.iter().all(|g| g.expired())
    }

    pub fn add_contexts(&mut self, prior: &Self) -> bool {
        for g in &prior.gss {
            if !g.expired() && !self.gss.iter().any(|existing| existing.same_mapping(g)) {
                if self.gss.len() >= 16 {
                    return false;
                }
                self.gss.push(g.clone());
            }
        }
        if !self.gss.is_empty() {
            self.flavor = crate::rpcsec_gss::RPCSEC_GSS;
            self.body.clear();
        }
        true
    }

    fn valid(&self) -> bool {
        match self.flavor {
            0 | 1 => self.body.len() <= 400 && self.gss.is_empty(),
            crate::rpcsec_gss::RPCSEC_GSS => !self.gss.is_empty() && !self.expired(),
            _ => false,
        }
    }
}

pub(super) struct Ticket {
    receiver: mpsc::Receiver<Vec<u8>>,
    started: Instant,
    verifier: Option<super::security::CallbackReply>,
}
impl Ticket {
    pub fn poll(&self) -> io::Result<Option<Vec<u8>>> {
        match self.receiver.try_recv() {
            Ok(reply) => match &self.verifier {
                Some(verifier) => verifier.verify(&reply).map(Some).map_err(io::Error::other),
                None => Ok(Some(reply)),
            },
            Err(mpsc::TryRecvError::Disconnected) => Err(io::ErrorKind::ConnectionAborted.into()),
            Err(mpsc::TryRecvError::Empty) if self.started.elapsed() >= Duration::from_secs(5) => {
                Err(io::ErrorKind::TimedOut.into())
            }
            Err(mpsc::TryRecvError::Empty) => Ok(None),
        }
    }
}

const MAX_CALLBACK_BODY: usize = 64 * 1024;

type Pending = HashMap<u32, (Instant, mpsc::SyncSender<Vec<u8>>)>;

pub(super) struct Connection {
    local: SocketAddr,
    writer: Mutex<TcpStream>,
    pending: Mutex<Pending>,
    control: Arc<Control>,
    timeout: Duration,
}
impl Connection {
    pub fn new(
        stream: TcpStream,
        timeout: Duration,
        control: Arc<Control>,
    ) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            local: stream.local_addr()?,
            writer: Mutex::new(stream),
            pending: Mutex::new(HashMap::new()),
            control,
            timeout,
        }))
    }

    fn write_record(
        &self,
        writer: &mut TcpStream,
        bytes: &[u8],
        deadline: Instant,
    ) -> io::Result<()> {
        let result = write_all_until(
            writer,
            &(0x8000_0000 | bytes.len() as u32).to_be_bytes(),
            deadline,
            &self.control,
        )
        .and_then(|()| write_all_until(writer, bytes, deadline, &self.control));
        if result.is_err() {
            // A timeout can occur after any prefix of the record was sent.
            // Never append another record to that incomplete TCP frame.
            let _ = writer.shutdown(Shutdown::Both);
            if let Ok(mut pending) = self.pending.lock() {
                pending.clear();
            }
        }
        result
    }

    pub fn write(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > MAX_RECORD_SIZE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("RPC writer poisoned"))?;
        let deadline = Instant::now() + self.timeout;
        self.write_record(&mut writer, bytes, deadline)
    }

    pub fn deliver(&self, bytes: Vec<u8>) {
        if bytes.len() < 8 || bytes[4..8] != 1u32.to_be_bytes() {
            return;
        }
        let xid = u32::from_be_bytes(bytes[..4].try_into().expect("checked size"));
        if let Ok(mut pending) = self.pending.lock()
            && let Some((_, sender)) = pending.remove(&xid)
        {
            // Do not retain up to MAX_RECORD_SIZE bytes for each outstanding
            // callback. An oversized reply cancels the ticket instead.
            if bytes.len() <= MAX_CALLBACK_BODY {
                let _ = sender.try_send(bytes);
            }
        }
    }

    fn call(&self, program: u32, auth: &Auth, args: &[u8]) -> io::Result<Ticket> {
        if !auth.valid() || args.len() > MAX_CALLBACK_BODY {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        static NEXT: AtomicU32 = AtomicU32::new(0x8000_0000);
        let (sender, receiver) = mpsc::sync_channel(1);
        let xid = {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| io::Error::other("callback registry poisoned"))?;
            pending.retain(|_, (start, _)| start.elapsed() < Duration::from_secs(5));
            if pending.len() >= 16 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let xid = loop {
                let next = NEXT.fetch_add(1, Ordering::Relaxed);
                if !pending.contains_key(&next) {
                    break next;
                }
            };
            pending.insert(xid, (Instant::now(), sender));
            xid
        };
        let mut verifier = None;
        // Bound contention for the shared RPC writer and socket I/O so a
        // stalled peer cannot monopolize a callback worker.
        let mut send = || -> io::Result<()> {
            let bytes = if auth.flavor == crate::rpcsec_gss::RPCSEC_GSS {
                let gss = auth
                    .gss
                    .iter()
                    .find(|c| !c.expired())
                    .ok_or(io::ErrorKind::PermissionDenied)?;
                let (request, check) = gss.request(xid, program, args).map_err(io::Error::other)?;
                verifier = Some(check);
                request
            } else {
                let mut e = Encoder::new();
                for value in [xid, 0, 2, program, 1, 1, auth.flavor] {
                    e.write_u32(value);
                }
                e.write_opaque(&auth.body, 400).map_err(io::Error::other)?;
                e.write_u32(0);
                e.write_u32(0);
                e.write_fixed_opaque(args);
                e.into_bytes()
            };
            if bytes.len() > MAX_RECORD_SIZE {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let deadline = Instant::now() + self.timeout.min(Duration::from_secs(2));
            let mut writer = loop {
                match self.writer.try_lock() {
                    Ok(writer) => break writer,
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        return Err(io::Error::other("RPC writer poisoned"));
                    }
                    Err(std::sync::TryLockError::WouldBlock) => {
                        super::remaining_time(deadline, &self.control)?;
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            };
            self.write_record(&mut writer, &bytes, deadline)
        };
        if let Err(error) = send() {
            if let Ok(mut pending) = self.pending.lock() {
                pending.remove(&xid);
            }
            return Err(error);
        }
        Ok(Ticket {
            receiver,
            verifier,
            started: Instant::now(),
        })
    }
}

#[derive(Default)]
pub(super) struct Registry {
    connections: Mutex<HashMap<SocketAddr, Weak<Connection>>>,
    control: Mutex<Weak<Control>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}
pub(super) struct Registration {
    registry: Arc<Registry>,
    peer: SocketAddr,
    pub connection: Arc<Connection>,
}
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut connections) = self.registry.connections.lock()
            && connections
                .get(&self.peer)
                .is_some_and(|current| Weak::ptr_eq(current, &Arc::downgrade(&self.connection)))
        {
            connections.remove(&self.peer);
        }
    }
}
impl Registry {
    fn start(
        &self,
        control: Arc<Control>,
        work: impl FnOnce(Instant, &Control) -> io::Result<Vec<u8>> + Send + 'static,
    ) -> io::Result<Ticket> {
        let started = Instant::now();
        super::remaining_time(started + Duration::from_secs(5), &control)?;
        let mut workers = self
            .workers
            .lock()
            .map_err(|_| io::Error::other("callback worker registry poisoned"))?;
        let mut index = 0;
        while index < workers.len() {
            if workers[index].is_finished() {
                let _ = workers.swap_remove(index).join();
            } else {
                index += 1;
            }
        }
        if workers.len() >= 16 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        workers.push(
            std::thread::Builder::new()
                .name("nfs-callback".into())
                .spawn(move || {
                    if let Ok(reply) = work(started, &control) {
                        let _ = sender.try_send(reply);
                    }
                })?,
        );
        Ok(Ticket {
            receiver,
            started,
            verifier: None,
        })
    }

    pub fn set_control(&self, control: &Arc<Control>) {
        *self.control.lock().expect("new callback registry") = Arc::downgrade(control);
    }

    /// Starts a v4.0 callback without waiting for TCP while protocol state is
    /// locked. The caller validates the RPC and callback operation results.
    pub fn call_direct(
        &self,
        address: SocketAddr,
        program: u32,
        procedure: u32,
        auth: &Auth,
        args: &[u8],
    ) -> io::Result<Ticket> {
        if !(matches!(auth.flavor, 0 | 1)
            || (auth.flavor == crate::rpcsec_gss::RPCSEC_GSS && auth.direct.is_some()))
            || auth.body.len() > 400
            || args.len() > MAX_CALLBACK_BODY
            || procedure > 1
            || address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let control = self
            .control
            .lock()
            .map_err(|_| io::Error::other("callback registry poisoned"))?
            .upgrade()
            .ok_or(io::ErrorKind::NotConnected)?;
        static NEXT_DIRECT: AtomicU32 = AtomicU32::new(0xc000_0000);
        let xid = NEXT_DIRECT.fetch_add(1, Ordering::Relaxed);
        if let Some(config) = auth.direct.clone() {
            let body = CallbackBody(args.to_vec());
            return self.start(control, move |started, control| {
                let deadline = started + Duration::from_secs(5);
                super::remaining_time(deadline, control)?;
                let timeout = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(2));
                let stream = TcpStream::connect_timeout(&address, timeout)?;
                let mut client = crate::rpc::RpcClient::new(stream, crate::rpc::Auth::Gss(config))
                    .map_err(io::Error::other)?;
                client
                    .set_max_record_size(MAX_CALLBACK_BODY)
                    .map_err(io::Error::other)?;
                super::remaining_time(deadline, control)?;
                client.set_operation_timeout(deadline.saturating_duration_since(Instant::now()));
                let reply = client
                    .call(program, 1, procedure, &body)
                    .map_err(io::Error::other)?;
                if let Ok(time) = super::remaining_time(deadline, control) {
                    client.set_operation_timeout(time.min(Duration::from_millis(300)));
                    let _ = client.destroy_gss_context();
                }
                Ok(super::rpc::accepted(xid, 0, &reply))
            });
        }
        let mut encoder = Encoder::new();
        for value in [xid, 0, 2, program, 1, procedure, auth.flavor] {
            encoder.write_u32(value);
        }
        encoder
            .write_opaque(&auth.body, 400)
            .map_err(io::Error::other)?;
        encoder.write_u32(0);
        encoder.write_u32(0);
        encoder.write_fixed_opaque(args);
        let request = encoder.as_slice().to_vec();
        self.start(control, move |started, control| {
            direct_call(address, xid, &request, started, control)
        })
    }

    /// Called after stopping server I/O; direct workers observe that same stop.
    pub fn shutdown(&self) {
        if let Ok(mut workers) = self.workers.lock() {
            for worker in workers.drain(..) {
                let _ = worker.join();
            }
        }
    }

    pub fn register(
        self: &Arc<Self>,
        peer: SocketAddr,
        stream: TcpStream,
        timeout: Duration,
        control: Arc<Control>,
    ) -> io::Result<Registration> {
        let connection = Connection::new(stream, timeout, control)?;
        let mut connections = self
            .connections
            .lock()
            .map_err(|_| io::Error::other("callback registry poisoned"))?;
        // A wildcard listener can accept the same source IP/port through two
        // different local IPs. Core callback state identifies a channel by
        // peer; reject an ambiguous second transport instead of redirecting
        // an existing client's callbacks onto it.
        if connections.get(&peer).and_then(Weak::upgrade).is_some() {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        connections.insert(peer, Arc::downgrade(&connection));
        drop(connections);
        Ok(Registration {
            registry: self.clone(),
            peer,
            connection,
        })
    }
    pub fn call(
        &self,
        peer: SocketAddr,
        program: u32,
        auth: &Auth,
        args: &[u8],
    ) -> io::Result<Ticket> {
        let connection = self
            .connections
            .lock()
            .map_err(|_| io::Error::other("callback registry poisoned"))?
            .get(&peer)
            .and_then(Weak::upgrade)
            .ok_or(io::ErrorKind::NotConnected)?;
        if !auth.valid() || args.len() > MAX_CALLBACK_BODY {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let auth = auth.clone();
        let args = args.to_vec();
        self.start(connection.control.clone(), move |started, control| {
            let ticket = connection.call(program, &auth, &args)?;
            loop {
                super::remaining_time(started + Duration::from_secs(5), control)?;
                if let Some(reply) = ticket.poll()? {
                    return Ok(reply);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    }
    pub fn local_address(&self, peer: SocketAddr) -> Option<SocketAddr> {
        self.connections
            .lock()
            .ok()?
            .get(&peer)?
            .upgrade()
            .map(|connection| connection.local)
    }
}

struct CallbackBody(Vec<u8>);
impl crate::xdr::Encode for CallbackBody {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_fixed_opaque(&self.0);
        Ok(())
    }
}

fn direct_call(
    address: SocketAddr,
    xid: u32,
    request: &[u8],
    started: Instant,
    control: &Control,
) -> io::Result<Vec<u8>> {
    let deadline = started + Duration::from_secs(5);
    super::remaining_time(deadline, control)?;
    let connect_timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(2));
    let mut stream = TcpStream::connect_timeout(&address, connect_timeout)?;
    stream.set_nodelay(true)?;
    write_all_until(
        &mut stream,
        &(0x8000_0000 | request.len() as u32).to_be_bytes(),
        deadline,
        control,
    )?;
    write_all_until(&mut stream, request, deadline, control)?;
    let mut reply = Vec::new();
    for fragment in 0..128 {
        let mut marker = [0; 4];
        read_exact_until(&mut stream, &mut marker, deadline, control)?;
        let marker = u32::from_be_bytes(marker);
        let length = (marker & 0x7fff_ffff) as usize;
        let last = marker & 0x8000_0000 != 0;
        if length > MAX_CALLBACK_BODY.saturating_sub(reply.len())
            || (length == 0 && (!last || reply.is_empty()))
            || (!last && fragment == 127)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let offset = reply.len();
        reply.resize(offset + length, 0);
        read_exact_until(&mut stream, &mut reply[offset..], deadline, control)?;
        if last {
            if reply.len() < 8
                || reply[..4] != xid.to_be_bytes()
                || reply[4..8] != 1u32.to_be_bytes()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok(reply);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;

    fn control() -> Arc<Control> {
        Arc::new(Control {
            stopped: AtomicBool::new(false),
            sockets: Mutex::new(HashMap::new()),
        })
    }
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (listener.accept().unwrap().0, client)
    }

    fn wait_reply(ticket: &Ticket) -> io::Result<Vec<u8>> {
        loop {
            if let Some(reply) = ticket.poll()? {
                return Ok(reply);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn read_call(stream: &mut TcpStream) -> Vec<u8> {
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut marker = [0; 4];
        stream.read_exact(&mut marker).unwrap();
        let mut call = vec![0; (u32::from_be_bytes(marker) & 0x7fff_ffff) as usize];
        stream.read_exact(&mut call).unwrap();
        call
    }

    #[test]
    fn direct_callback_null_and_compound_accept_fragmented_rpc_replies() {
        for procedure in [0u32, 1] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let peer = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let call = read_call(&mut stream);
                assert_eq!(
                    &call[12..24],
                    [0x4000_0000u32, 1, procedure]
                        .into_iter()
                        .flat_map(u32::to_be_bytes)
                        .collect::<Vec<_>>()
                );
                let mut reply = call[..4].to_vec();
                for value in [1u32, 0, 0, 0, 0] {
                    reply.extend_from_slice(&value.to_be_bytes());
                }
                // An RPC reply can split even in the middle of a word.
                stream.write_all(&3u32.to_be_bytes()).unwrap();
                stream.write_all(&reply[..3]).unwrap();
                stream
                    .write_all(&(0x8000_0000 | (reply.len() - 3) as u32).to_be_bytes())
                    .unwrap();
                stream.write_all(&reply[3..]).unwrap();
                reply
            });
            let registry = Registry::default();
            let control = control();
            registry.set_control(&control);
            let ticket = registry
                .call_direct(address, 0x4000_0000, procedure, &Auth::default(), &[])
                .unwrap();
            assert_eq!(wait_reply(&ticket).unwrap(), peer.join().unwrap());
            control.stop();
            registry.shutdown();
        }
    }

    #[test]
    fn direct_callback_rejects_oversize_fragments_and_unrelated_xids() {
        for oversized in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let peer = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let call = read_call(&mut stream);
                if oversized {
                    stream
                        .write_all(&(0x8000_0000 | (MAX_CALLBACK_BODY + 1) as u32).to_be_bytes())
                        .unwrap();
                } else {
                    let mut reply = call[..4].to_vec();
                    reply[0] ^= 1;
                    reply.extend_from_slice(&1u32.to_be_bytes());
                    stream.write_all(&0x8000_0008u32.to_be_bytes()).unwrap();
                    stream.write_all(&reply).unwrap();
                }
            });
            let registry = Registry::default();
            let control = control();
            registry.set_control(&control);
            let ticket = registry
                .call_direct(address, 0x4000_0000, 0, &Auth::default(), &[])
                .unwrap();
            assert_eq!(
                wait_reply(&ticket).unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
            peer.join().unwrap();
            control.stop();
            registry.shutdown();
        }
    }

    #[test]
    fn direct_callback_worker_bound_and_server_stop_cancel_stalled_peers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let registry = Registry::default();
        let control = control();
        registry.set_control(&control);
        let mut tickets = Vec::new();
        let mut peers = Vec::new();
        for _ in 0..16 {
            tickets.push(
                registry
                    .call_direct(address, 0x4000_0000, 0, &Auth::default(), &[])
                    .unwrap(),
            );
            let mut peer = listener.accept().unwrap().0;
            let _ = read_call(&mut peer);
            peers.push(peer);
        }
        assert_eq!(
            registry
                .call_direct(address, 0x4000_0000, 0, &Auth::default(), &[])
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        let stopped = Instant::now();
        control.stop();
        registry.shutdown();
        assert!(stopped.elapsed() < Duration::from_secs(2));
        assert!(tickets.iter().all(|ticket| ticket.poll().is_err()));
        assert_eq!(
            registry
                .call_direct(address, 0x4000_0000, 0, &Auth::default(), &[])
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[test]
    fn backchannel_callback_does_not_wait_for_a_busy_rpc_writer() {
        let registry = Arc::new(Registry::default());
        let control = control();
        let (server, mut peer) = pair();
        let address = server.peer_addr().unwrap();
        let registration = registry
            .register(address, server, Duration::from_secs(5), control.clone())
            .unwrap();
        let writer = registration.connection.writer.lock().unwrap();
        let started = Instant::now();
        let ticket = registry
            .call(address, 0x4000_0000, &Auth::default(), &[])
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        // The protocol caller can release its state lock while this unrelated
        // RPC write still owns the stream; the worker sends afterward.
        drop(writer);
        let call = read_call(&mut peer);
        let mut reply = call[..4].to_vec();
        reply.extend_from_slice(&1u32.to_be_bytes());
        registration.connection.deliver(reply.clone());
        assert_eq!(wait_reply(&ticket).unwrap(), reply);
        control.stop();
        registry.shutdown();
    }

    #[test]
    fn duplicate_peer_cannot_replace_a_live_callback_connection() {
        let registry = Arc::new(Registry::default());
        let (server, _client) = pair();
        let peer = server.peer_addr().unwrap();
        let first = registry
            .register(peer, server, Duration::from_secs(1), control())
            .unwrap();
        let (server, _client) = pair();
        assert!(matches!(
            registry.register(peer, server, Duration::from_secs(1), control()),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse
        ));
        let current = registry
            .connections
            .lock()
            .unwrap()
            .get(&peer)
            .and_then(Weak::upgrade)
            .unwrap();
        assert!(Arc::ptr_eq(&current, &first.connection));
        drop(first);
        let (server, _client) = pair();
        let second = registry
            .register(peer, server, Duration::from_secs(1), control())
            .unwrap();
        drop(second);
        assert!(registry.connections.lock().unwrap().is_empty());
    }

    #[test]
    fn callback_reply_bound_and_message_type_are_enforced() {
        let (server, _client) = pair();
        let connection = Connection::new(server, Duration::from_secs(1), control()).unwrap();
        let (sender, receiver) = mpsc::sync_channel(1);
        connection
            .pending
            .lock()
            .unwrap()
            .insert(9, (Instant::now(), sender));
        let ticket = Ticket {
            receiver,
            verifier: None,
            started: Instant::now(),
        };
        let mut reply = vec![0; MAX_CALLBACK_BODY + 1];
        reply[..4].copy_from_slice(&9u32.to_be_bytes());
        connection.deliver(reply.clone()); // CALL is not a callback response.
        assert!(ticket.poll().unwrap().is_none());
        reply[4..8].copy_from_slice(&1u32.to_be_bytes());
        connection.deliver(reply);
        assert_eq!(
            ticket.poll().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(connection.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn partial_callback_write_closes_stream_instead_of_corrupting_next_record() {
        let listener = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        listener.set_recv_buffer_size(1024).unwrap();
        listener
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        listener.listen(1).unwrap();
        let sender =
            TcpStream::connect(listener.local_addr().unwrap().as_socket().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let mut peer: TcpStream = peer.into();
        socket2::SockRef::from(&sender)
            .set_send_buffer_size(1024)
            .unwrap();
        let connection = Connection::new(sender, Duration::from_millis(30), control()).unwrap();
        let error = connection
            .call(0x4000_0000, &Auth::default(), &vec![0; MAX_CALLBACK_BODY])
            .err()
            .expect("stalled peer must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(connection.pending.lock().unwrap().is_empty());
        assert!(connection.write(b"next record").is_err());
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).unwrap();
        assert!(bytes.len() >= 4, "record marker should have been sent");
        let promised = (u32::from_be_bytes(bytes[..4].try_into().unwrap()) & 0x7fff_ffff) as usize;
        assert!(
            bytes.len() < promised + 4,
            "failure must leave a partial record"
        );
        // The receiving side observed EOF rather than a later response being
        // mistaken for the rest of the callback's body.
        let _ = peer.write(b"ignored");
    }
}
